"""Train the Tier A detectors (5G user-plane model, robot model) and export them for AMX.

Train anywhere PyTorch runs (CPU, CUDA, ROCm, Intel XPU, Apple MPS): the device only changes speed.
The artefacts are runtime-neutral and land in models/:
    upf.npz / robot.npz      weights + normalisation + threshold (NumPy runtime, always)
    upf.onnx / robot.onnx    ONNX (ONNX Runtime, OpenVINO)
    upf.xml  / robot.xml     OpenVINO IR (if openvino installed)
    upf_int8.xml ...         NNCF post-training INT8 (if nncf installed)
    model_card.json          data, threshold, held-out FPR and detection rate
    manifest.json            signed SHA-256 digests (the guard refuses autonomy on mismatch)

Usage:
    python -m training.train_tier_a --out models                 # torch if present, else numpy PCA
    python -m training.train_tier_a --backend numpy --quick      # seconds, no torch needed
    python -m training.train_tier_a --device cuda --epochs 60    # on a GPU box, then copy models/ to the edge
Training data comes from the plant simulator by default, or from recorded live windows:
    --data var/recorded_windows.jsonl   (written by `sentinel record`)
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from edgesentinel.config import Topology, load_config  # noqa: E402
from edgesentinel.features import ROBOT_FEATURES, UPF_FEATURES, robot_window_features, upf_window_features  # noqa: E402
from edgesentinel.security import load_key, write_manifest  # noqa: E402
from edgesentinel.sim.plant import PlantSim  # noqa: E402

STD_FLOOR = 0.05


# ------------------------------------------------------------------ data
def featurize(ev, topo: Topology) -> tuple[str, np.ndarray] | None:
    svc = topo.services
    if ev.source == "upf_flow":
        dev = topo.devices.get(ev.entity)
        is_robot = bool(dev and dev.kind == "robot")
        peers = {svc["fleet_manager"]} if is_robot else {svc["inspection_ai"], svc["recorder"]}
        return "upf", upf_window_features(ev.data["flows"], peers, is_robot)
    if ev.source == "robot":
        return "robot", robot_window_features(ev.data["samples"], ev.data.get("window_s", 1.0))
    return None


def sim_windows(cfg: dict, seconds: int, seeds: list[int], attack: bool = False) -> dict[str, np.ndarray]:
    topo = Topology(cfg)
    out: dict[str, list] = {"upf": [], "robot": []}
    for seed in seeds:
        sim = PlantSim(cfg, seed=seed, t0=1_700_000_000.0 + seed * 10_000)
        if attack:
            sim.cam_compromised["camera-7"] = sim.t0 + 5
            sim.robot_hijacked["AMR-2"] = sim.t0 + 5
        for ev in sim.run(seconds):
            if attack and ev.entity not in ("camera-7", "AMR-2"):
                continue
            f = featurize(ev, topo)
            if f and (not attack or ev.ts >= sim.t0 + 8):
                out[f[0]].append(f[1])
    return {k: np.stack(v) for k, v in out.items() if v}


def recorded_windows(path: Path, cfg: dict) -> dict[str, np.ndarray]:
    from edgesentinel.events import Event
    topo = Topology(cfg)
    out: dict[str, list] = {"upf": [], "robot": []}
    for line in path.read_text().splitlines():
        f = featurize(Event.from_json(line), topo)
        if f:
            out[f[0]].append(f[1])
    return {k: np.stack(v) for k, v in out.items() if v}


# ------------------------------------------------------------------ models
def train_numpy_pca(xn: np.ndarray, k: int = 4):
    """Linear autoencoder (PCA). Deterministic, needs only NumPy."""
    _, _, vt = np.linalg.svd(xn - xn.mean(0), full_matrices=False)
    V = vt[:k].T.astype(np.float32)
    return [V, V.T.copy()], [np.zeros(k, np.float32), np.zeros(xn.shape[1], np.float32)], ["linear", "linear"], None


def train_torch_ae(xn: np.ndarray, epochs: int, device: str, seed: int = 0):
    import torch
    from torch import nn

    torch.manual_seed(seed)
    d = xn.shape[1]
    net = nn.Sequential(nn.Linear(d, 16), nn.Tanh(), nn.Linear(16, 4), nn.Tanh(),
                        nn.Linear(4, 16), nn.Tanh(), nn.Linear(16, d))
    dev = torch.device(device)
    net.to(dev)
    opt = torch.optim.AdamW(net.parameters(), lr=3e-3, weight_decay=1e-4)
    X = torch.tensor(xn, dtype=torch.float32, device=dev)
    # BF16 autocast on CPU uses AMX on Xeon 4th gen+; on CUDA it uses tensor cores. Same code.
    use_bf16 = dev.type in ("cpu", "cuda")
    for ep in range(epochs):
        perm = torch.randperm(len(X), device=dev)
        for i in range(0, len(X), 256):
            xb = X[perm[i:i + 256]]
            with torch.autocast(device_type=dev.type, dtype=torch.bfloat16, enabled=use_bf16):
                loss = ((net(xb).float() - xb) ** 2).mean()
            opt.zero_grad()
            loss.backward()
            opt.step()
        if ep % 10 == 0 or ep == epochs - 1:
            print(f"    epoch {ep:3d} loss {loss.item():.5f}")
    net = net.cpu().eval()
    lin = [m for m in net if isinstance(m, nn.Linear)]
    W = [m.weight.detach().numpy().T.copy() for m in lin]
    b = [m.bias.detach().numpy().copy() for m in lin]
    return W, b, ["tanh", "tanh", "tanh", "linear"], net


def forward_np(xn, W, b, acts):
    h = xn
    for Wi, bi, a in zip(W, b, acts):
        h = h @ Wi + bi
        h = np.tanh(h) if a == "tanh" else h
    return h


def export(name: str, net, d: int, out: Path, calib: np.ndarray) -> list[str]:
    made = []
    if net is None:
        return made
    import torch
    onnx_path = out / f"{name}.onnx"
    x = torch.zeros(1, d)
    try:
        try:
            torch.onnx.export(net, x, str(onnx_path), input_names=["x"], output_names=["y"],
                              dynamic_axes={"x": {0: "n"}, "y": {0: "n"}}, opset_version=17, dynamo=False)
        except TypeError:
            torch.onnx.export(net, x, str(onnx_path), input_names=["x"], output_names=["y"],
                              dynamic_axes={"x": {0: "n"}, "y": {0: "n"}}, opset_version=17)
        made.append(onnx_path.name)
    except Exception as e:
        print(f"    ONNX export skipped ({e})")
        return made
    try:
        import openvino as ov
        m = ov.convert_model(str(onnx_path))
        ov.save_model(m, str(out / f"{name}.xml"), compress_to_fp16=False)
        made.append(f"{name}.xml")
        try:
            import nncf
            ds = nncf.Dataset([c.reshape(1, -1).astype(np.float32) for c in calib[:300]])
            q = nncf.quantize(m, ds, subset_size=min(300, len(calib)))
            ov.save_model(q, str(out / f"{name}_int8.xml"))
            made.append(f"{name}_int8.xml")
        except Exception as e:
            print(f"    INT8 (NNCF) skipped ({e})")
    except Exception as e:
        print(f"    OpenVINO IR skipped ({e})")
    return made


# ------------------------------------------------------------------ main
def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=None)
    ap.add_argument("--out", default=str(ROOT / "models"))
    ap.add_argument("--backend", choices=["auto", "torch", "numpy"], default="auto")
    ap.add_argument("--device", default="cpu", help="cpu | cuda | xpu | mps")
    ap.add_argument("--epochs", type=int, default=40)
    ap.add_argument("--seconds", type=int, default=600, help="simulated seconds per seed")
    ap.add_argument("--seeds", type=int, default=6)
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--data", default=None, help="recorded live windows (jsonl) instead of the simulator")
    a = ap.parse_args(argv)
    if a.quick:
        a.seconds, a.seeds, a.epochs = 400, 4, 20

    backend = a.backend
    if backend == "auto":
        try:
            import torch  # noqa: F401
            backend = "torch"
        except ImportError:
            backend = "numpy"

    cfg = load_config(a.config)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    print(f"[train] generating windows ({'recorded' if a.data else 'simulator'}), backend={backend}")
    data = recorded_windows(Path(a.data), cfg) if a.data else sim_windows(cfg, a.seconds, list(range(1, a.seeds + 1)))
    held = sim_windows(cfg, 300, [101, 102])
    attack = sim_windows(cfg, 60, [201, 202], attack=True)
    card = {"created": time.time(), "backend": backend, "device": a.device, "models": {}}

    for name, feats in (("upf", UPF_FEATURES), ("robot", ROBOT_FEATURES)):
        X = data[name].astype(np.float32)
        mean = X.mean(0)
        std = np.maximum(X.std(0), STD_FLOOR)
        xn = (X - mean) / std
        print(f"[train] {name}: {len(X)} normal windows x {X.shape[1]} features")
        if backend == "torch":
            W, b, acts, net = train_torch_ae(xn, a.epochs, a.device)
        else:
            W, b, acts, net = train_numpy_pca(xn)
        err = lambda Z: (((Z - mean) / std - forward_np((Z - mean) / std, W, b, acts)) ** 2).mean(1)  # noqa: E731
        thr = float(np.percentile(err(X), 99.5))
        cls = feats.index("is_robot") if "is_robot" in feats else -1
        thr_by = None
        if cls >= 0:   # calibrate per device class so the minority class (robots) is not over-alerted
            thr_by = np.array([float(np.percentile(err(X[X[:, cls] == c]), 99.5)) for c in (0, 1)], np.float32)

        def score(Z):
            t = thr if thr_by is None else thr_by[np.rint(Z[:, cls]).astype(int)]
            return 1 - np.exp(-0.7 * err(Z) / t)
        fpr = float((score(held[name]) >= 0.6).mean())
        tpr = float((score(attack[name]) >= 0.6).mean()) if name in attack else None
        arrays = {"mean": mean, "std": std, "thr": np.float32(thr), "features": np.array(feats), "acts": np.array(acts)}
        if thr_by is not None:
            arrays["thr_by"], arrays["class_idx"] = thr_by, np.int32(cls)
        for i, (Wi, bi) in enumerate(zip(W, b)):
            arrays[f"W{i}"], arrays[f"b{i}"] = Wi.astype(np.float32), bi.astype(np.float32)
        np.savez(out / f"{name}.npz", **arrays)
        made = export(name, net, X.shape[1], out, xn)
        card["models"][name] = {"features": feats, "train_windows": int(len(X)), "threshold": thr,
                                "heldout_fpr@0.6": round(fpr, 4), "attack_detect@0.6": None if tpr is None else round(tpr, 4),
                                "artefacts": [f"{name}.npz"] + made}
        print(f"[train] {name}: thr={thr:.4f}  held-out FPR={fpr:.4f}  attack detection={tpr}")

    (out / "model_card.json").write_text(json.dumps(card, indent=2))
    write_manifest(out, load_key(path=str(ROOT / "var" / "sentinel.key")))
    print(f"[train] done in {time.time() - t0:.1f}s -> {out} (manifest signed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
