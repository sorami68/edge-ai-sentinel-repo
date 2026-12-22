"""Tier A detectors: score every event in milliseconds.

Learned detectors (autoencoders trained in PyTorch anywhere, see training/train_tier_a.py):
  * upf   - the 5G user-plane model (per-UE flow windows from the UPF mirror)
  * robot - the robot model (AMR telemetry windows from ROS 2)
Rule detectors (deterministic, no AI involved):
  * pfcp  - SMF changed a forwarding rule (Update FAR) with no handover or new session behind it
  * amf   - same SUPI registered from a new gNB
  * dfw   - distributed-firewall drops (vDefend DFW, or nftables on plain Ubuntu)
  * idps  - IDPS signatures (vDefend IDPS, or Suricata EVE on plain Ubuntu)
  * plc   - PLC writes outside the configured envelope (context for Tier B, never actuated by AI)

Runtime selection for learned models: OpenVINO (AMX BF16/INT8) -> ONNX Runtime -> NumPy.
"""
from __future__ import annotations

import json
import math
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import numpy as np

from .config import Topology
from .events import Event, Score
from .features import ROBOT_FEATURES, UPF_FEATURES, robot_window_features, upf_window_features


# ============================================================== model runtime
class AEModel:
    """Autoencoder scorer. Normalisation is done in NumPy so every runtime sees identical inputs."""

    def __init__(self, models_dir: Path, name: str, runtime: str = "auto", precision: str = "bf16"):
        meta = np.load(models_dir / f"{name}.npz", allow_pickle=False)
        self.name = name
        self.mean = meta["mean"].astype(np.float32)
        self.std = meta["std"].astype(np.float32)
        self.thr = float(meta["thr"])
        # optional class-conditional thresholds (e.g. upf: cameras vs robots share one model)
        self.class_idx = int(meta["class_idx"]) if "class_idx" in meta.files else -1
        self.thr_by = meta["thr_by"].astype(np.float32) if "thr_by" in meta.files else None
        self.features = [str(x) for x in meta["features"]]
        self.acts = [str(x) for x in meta["acts"]]
        self.W = [meta[f"W{i}"].astype(np.float32) for i in range(len(self.acts))]
        self.b = [meta[f"b{i}"].astype(np.float32) for i in range(len(self.acts))]
        self.runtime = "numpy"
        self._ov = self._ort = None
        if runtime in ("auto", "openvino"):
            self._try_openvino(models_dir, precision)
        if self.runtime == "numpy" and runtime in ("auto", "onnxruntime"):
            self._try_ort(models_dir)

    def _try_openvino(self, d: Path, precision: str) -> None:
        cand = [d / f"{self.name}_int8.xml"] if precision == "int8" else []
        cand += [d / f"{self.name}.xml", d / f"{self.name}.onnx"]
        path = next((p for p in cand if p.exists()), None)
        if not path:
            return
        try:
            import openvino as ov
            core = ov.Core()
            cfg = {"PERFORMANCE_HINT": "LATENCY"}
            if precision in ("bf16", "int8"):
                # On Xeon with AMX the CPU plugin executes BF16 matmuls on the AMX tiles.
                cfg["INFERENCE_PRECISION_HINT"] = "bf16"
            self._ov = core.compile_model(str(path), "CPU", cfg)
            self.runtime = f"openvino:{path.name}"
        except Exception as e:  # pragma: no cover - depends on host
            print(f"[detector:{self.name}] OpenVINO unavailable ({e}); falling back")

    def _try_ort(self, d: Path) -> None:
        p = d / f"{self.name}.onnx"
        if not p.exists():
            return
        try:
            import onnxruntime as ort
            self._ort = ort.InferenceSession(str(p), providers=["CPUExecutionProvider"])
            self.runtime = "onnxruntime"
        except Exception as e:  # pragma: no cover
            print(f"[detector:{self.name}] onnxruntime unavailable ({e}); using numpy")

    def reconstruct(self, xn: np.ndarray) -> np.ndarray:
        x = xn.reshape(1, -1).astype(np.float32)
        if self._ov is not None:
            return np.asarray(self._ov(x)[0]).reshape(-1)
        if self._ort is not None:
            name = self._ort.get_inputs()[0].name
            return np.asarray(self._ort.run(None, {name: x})[0]).reshape(-1)
        h = x
        for W, b, a in zip(self.W, self.b, self.acts):
            h = h @ W + b
            if a == "tanh":
                h = np.tanh(h)
            elif a == "relu":
                h = np.maximum(h, 0)
        return h.reshape(-1)

    def score(self, x: np.ndarray) -> tuple[float, dict[str, float], float]:
        xn = (x - self.mean) / self.std
        y = self.reconstruct(xn)
        per = (xn - y) ** 2
        err = float(per.mean())
        thr = self.thr
        if self.thr_by is not None and self.class_idx >= 0:
            thr = float(self.thr_by[int(round(float(x[self.class_idx])))])
        s = 1.0 - math.exp(-0.7 * err / max(thr, 1e-9))   # 0.5 at the p99.5 training error
        top = {self.features[i]: float(per[i]) for i in np.argsort(-per)[:3]}
        return s, top, err


# ============================================================== detectors
class TierA:
    def __init__(self, cfg: dict, topo: Topology, models_dir: Path | None = None):
        self.cfg = cfg
        self.topo = topo
        ta = cfg["sentinel"]["tier_a"]
        root = Path(cfg.get("_root", "."))
        self.models_dir = models_dir or (root / ta.get("models_dir", "models"))
        self.models: dict[str, AEModel] = {}
        for name in ("upf", "robot"):
            if (self.models_dir / f"{name}.npz").exists():
                self.models[name] = AEModel(self.models_dir, name, ta.get("runtime", "auto"), ta.get("precision", "bf16"))
        self.latency_ms: deque[float] = deque(maxlen=2000)
        # state for rule detectors
        self.dfw_drops: dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self.amf_last: dict[str, dict] = {}       # imsi -> last registration / handover
        self.cell_of: dict[str, str] = {}         # imsi -> last gNB
        self.known_gnbs = {x for g in cfg["plant"].get("gnbs", []) for x in (g["name"], g["n3"])}

    def runtimes(self) -> dict[str, str]:
        return {k: m.runtime for k, m in self.models.items()}

    def p99_ms(self) -> float:
        if not self.latency_ms:
            return 0.0
        return float(np.percentile(np.asarray(self.latency_ms), 99))

    # ------------------------------------------------------------ dispatch
    def handle(self, ev: Event) -> list[Score]:
        t0 = time.perf_counter()
        fn = getattr(self, f"_on_{ev.source}", None)
        out = fn(ev) if fn else []
        self.latency_ms.append((time.perf_counter() - t0) * 1000)
        return out

    def _entity(self, ev: Event) -> str:
        if ev.entity:
            return ev.entity
        if ev.imsi and ev.imsi in self.topo.by_imsi:
            return self.topo.by_imsi[ev.imsi].name
        return self.topo.name_of(ev.ip) if ev.ip else "unknown"

    # ------------------------------------------------------------ learned
    def _on_upf_flow(self, ev: Event) -> list[Score]:
        m = self.models.get("upf")
        ent = self._entity(ev)
        dev = self.topo.devices.get(ent)
        is_robot = bool(dev and dev.kind == "robot")
        peers = set(ev.data.get("expected_peers") or [])
        if not peers:
            peers = ({self.topo.services["fleet_manager"]} if is_robot
                     else {self.topo.services["inspection_ai"], self.topo.services["recorder"]})
        flows = ev.data.get("flows", [])
        if m is None or not flows:      # no traffic in the window: nothing to score
            return []
        x = upf_window_features(flows, peers, is_robot)
        s, top, err = m.score(x)
        return [Score("upf", "upf_flow", ent, s, ev.ts, f"5G user-plane model: reconstruction error {err:.3f}", top)]

    def _on_robot(self, ev: Event) -> list[Score]:
        m = self.models.get("robot")
        if m is None:
            return []
        x = robot_window_features(ev.data.get("samples", []), float(ev.data.get("window_s", 1.0)))
        s, top, err = m.score(x)
        ent = self._entity(ev)
        return [Score("robot", "robot", ent, s, ev.ts, f"Robot model: reconstruction error {err:.3f}", top)]

    # ------------------------------------------------------------ rules
    def _on_amf(self, ev: Event) -> list[Score]:
        imsi = ev.imsi
        out: list[Score] = []
        gnb = ev.data.get("gnb")
        if ev.kind in ("registration", "handover", "pdu_session"):
            prev = self.cell_of.get(imsi)
            self.amf_last[imsi] = {"kind": ev.kind, "ts": ev.ts, "gnb": gnb}
            if ev.kind == "registration" and prev and gnb and prev != gnb:
                d = self.topo.by_imsi.get(imsi)
                # stationary devices (cameras) should never move cell
                # context, not proof: stays below the 0.5 "strong signal" bar on its own
                s = 0.45 if d and d.kind == "camera" else 0.2
                out.append(Score("amf", "amf", self._entity(ev), s, ev.ts,
                                 f"Same SUPI registered from a new gNB ({prev} -> {gnb})"))
            if gnb:
                self.cell_of[imsi] = gnb
        return out

    def _on_pfcp(self, ev: Event) -> list[Score]:
        if ev.kind != "session_modification" or not ev.data.get("far_changed"):
            return []
        imsi = ev.imsi or (self.topo.by_ip[ev.ip].imsi if ev.ip in self.topo.by_ip else "")
        last = self.amf_last.get(imsi)
        handover = bool(last and ev.ts - last["ts"] <= 10 and last["kind"] in ("handover", "pdu_session"))
        peer = str(ev.data.get("new_peer", ""))
        known_peer = peer in self.known_gnbs
        smf = ev.data.get("smf", "smf")
        ent = self._entity(ev)
        if not known_peer:
            return [Score("pfcp", "pfcp", ent, 0.92, ev.ts,
                          f"{smf} changed one forwarding rule toward {peer}, which is not a gNB N3 address"
                          + ("" if handover else ", with no handover or new session behind it"))]
        if not handover:
            return [Score("pfcp", "pfcp", ent, 0.75, ev.ts,
                          f"{smf} changed one forwarding rule with no handover or new session behind it")]
        return [Score("pfcp", "pfcp", ent, 0.05, ev.ts, "FAR update matches a handover to a known gNB")]

    def _on_dfw(self, ev: Event) -> list[Score]:
        if ev.data.get("action", "").upper() not in ("DROP", "REJECT"):
            return []
        ent = self._entity(ev)
        q = self.dfw_drops[ent]
        q.append(ev.ts)
        while q and ev.ts - q[0] > 60:
            q.popleft()
        s = 1.0 - math.exp(-len(q) / 5.0)
        return [Score("dfw", "dfw", ent, s, ev.ts,
                      f"{len(q)} drops in 60 s by rule {ev.data.get('rule', '?')} toward {self.topo.name_of(ev.data.get('dst', ''))}")]

    _on_nftables = _on_dfw

    def _on_idps(self, ev: Event) -> list[Score]:
        sev = int(ev.data.get("severity", 2))          # 1 = high (Suricata convention)
        s = {1: 0.9, 2: 0.7, 3: 0.5}.get(sev, 0.4)
        return [Score("idps", ev.source, self._entity(ev), s, ev.ts,
                      f"IDPS signature {ev.data.get('signature_id', '?')}: {ev.data.get('signature', '')}")]

    _on_suricata = _on_idps

    def _on_plc(self, ev: Event) -> list[Score]:
        if ev.kind == "write" and not ev.data.get("in_envelope", True):
            return [Score("plc", "plc", ev.entity, 0.7, ev.ts,
                          f"write {ev.data.get('value')} to {ev.data.get('register')} outside envelope "
                          f"[{ev.data.get('min')}..{ev.data.get('max')}] from {ev.data.get('src', '?')}")]
        return []

    def _on_hyperarmor(self, ev: Event) -> list[Score]:
        return [Score("hyperarmor", "hyperarmor", self._entity(ev), 0.8, ev.ts, ev.data.get("rule", "host alert"))]

    def _on_vision(self, ev: Event) -> list[Score]:
        # Inspection AI health: replayed / frozen frames or confidence collapse on one camera
        dup = float(ev.data.get("dup_ratio", 0.0))
        conf = float(ev.data.get("mean_conf", 1.0))
        s = max(min(dup * 1.2, 1.0), min(max(0.0, (0.75 - conf) * 2.5), 1.0))
        if s < 0.2:
            return []
        return [Score("vision", "vision", self._entity(ev), s, ev.ts,
                      f"Inspection stream anomaly: dup_ratio={dup:.2f} mean_conf={conf:.2f}")]


def load_model_card(models_dir: Path) -> dict[str, Any]:
    p = models_dir / "model_card.json"
    return json.loads(p.read_text()) if p.exists() else {}
