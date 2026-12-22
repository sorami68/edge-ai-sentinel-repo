"""Lite plant simulator: produces the same event copies the live lab collectors produce.

  cameras  -> upf_flow windows (RTSP to inspection AI + recorder), AMF registrations
  robots   -> robot telemetry windows (ROS 2), upf_flow windows (fleet manager), handovers + PFCP
  OT       -> MES writes to PLC-3 within envelope, DFW drop logs
Attacks are injected by scenario hooks (edgesentinel/scenarios.py). The simulator reads the
dry-run adapters' state so that containment changes the plant (robot stops, camera cut off).
"""
from __future__ import annotations

import math
from typing import Callable, Iterator

import numpy as np

from ..config import Topology
from ..events import Event

ROGUE_RELAY = "10.30.0.66"
SCAN_PORTS = [502, 102, 44818, 20000, 2404, 80, 443, 22, 23, 161, 1911, 4840, 47808]


class PlantSim:
    def __init__(self, cfg: dict, seed: int = 7, t0: float = 1_800_000_000.0, benign_noise: bool = True):
        self.cfg = cfg
        self.topo = Topology(cfg)
        self.rng = np.random.default_rng(seed)
        self.t0 = t0
        self.benign_noise = benign_noise
        self.svc = self.topo.services
        self.scene = {d.name: float(self.rng.uniform(0.6, 1.4)) for d in self.topo.cameras()}
        self.robot_state = {d.name: {"moving": True, "until": t0 + float(self.rng.uniform(10, 40)), "gnb": "gnb-1"}
                            for d in self.topo.robots()}
        # attack state written by scenarios
        self.cam_compromised: dict[str, float] = {}     # camera -> start ts
        self.robot_hijacked: dict[str, float] = {}      # robot -> start ts
        self.spoof_robot: dict[str, float] = {}         # robot -> start ts (telemetry-only spoof)
        self.injection_text: str | None = None
        self.hooks: list[Callable[[float], list[Event]]] = []
        self.sentinel = None                            # set to read dry-run adapter state

    # ------------------------------------------------------------ containment feedback
    def _contained_cam(self, name: str) -> bool:
        s = self.sentinel
        return bool(s and self.topo.devices[name].ip in getattr(s.act.seg, "quarantined", set()))

    def _stopped(self, name: str) -> bool:
        s = self.sentinel
        return bool(s and name in getattr(s.act.fleet, "stopped", set()))

    def _released(self, name: str) -> bool:
        s = self.sentinel
        return bool(s and self.topo.devices[name].imsi in getattr(s.act.fiveg, "released", set()))

    # ------------------------------------------------------------ generators
    def _camera_window(self, name: str, ts: float) -> Event:
        d = self.topo.devices[name]
        r = self.rng
        sc = self.scene[name] * float(r.uniform(0.85, 1.15))
        flows = []
        if not self._released(name):
            for dst in (self.svc["inspection_ai"], self.svc["recorder"]):
                bu = max(1e5, r.normal(1.0e6 * sc, 6e4))
                flows.append({"dst": dst, "dport": 8554, "bytes_up": bu, "bytes_dn": max(2e3, r.normal(1.5e4, 2e3)),
                              "pkts": int(bu / 1250 + r.integers(5, 30)), "failed": False})
            if r.random() < 0.1:
                flows.append({"dst": self.svc["inspection_ai"], "dport": 8080, "bytes_up": 3e3, "bytes_dn": 1e3,
                              "pkts": 12, "failed": False})
        t_att = self.cam_compromised.get(name)
        if t_att is not None and ts >= t_att and not self._contained_cam(name) and not self._released(name):
            for _ in range(int(r.integers(8, 20))):
                dst = self.svc["plc_gateway"] if r.random() < 0.7 else f"10.20.1.{int(r.integers(2, 40))}"
                flows.append({"dst": dst, "dport": int(r.choice(SCAN_PORTS)), "bytes_up": 60, "bytes_dn": 0,
                              "pkts": int(r.integers(1, 3)), "failed": True})
        return Event("upf_flow", "window", name, d.ip, d.imsi, ts, {"window_s": 2.0, "flows": flows})

    def _robot_window(self, name: str, ts: float) -> list[Event]:
        d = self.topo.devices[name]
        r = self.rng
        st = self.robot_state[name]
        if ts >= st["until"]:
            st["moving"] = not st["moving"]
            st["until"] = ts + (float(r.uniform(15, 45)) if st["moving"] else float(r.uniform(3, 10)))
        hijack = self.robot_hijacked.get(name)
        spoof = self.spoof_robot.get(name)
        stopped = self._stopped(name)
        attacked = (hijack is not None and ts >= hijack and not self._released(name)) or (spoof is not None and ts >= spoof)
        samples = []
        for k in range(10):
            if stopped:
                samples.append({"cross_track": 0.05, "heading_err": 0.0, "speed": 0.0, "accel": 0.0, "progress": 0.0,
                                "cmds": int(r.random() < 0.2), "unsigned": 0, "unknown_src": 0})
                continue
            if attacked:
                t_in = ts - (hijack if hijack is not None else spoof) + k * 0.1
                rogue = int(r.integers(1, 3))
                samples.append({"cross_track": min(0.1 + 0.25 * t_in, 3.0), "heading_err": float(r.normal(0.7, 0.15)),
                                "speed": float(r.normal(1.3, 0.05)), "accel": float(abs(r.normal(1.2, 0.4))),
                                "progress": float(r.normal(-0.5, 0.1)), "cmds": rogue + int(r.random() < 0.2),
                                "unsigned": rogue, "unknown_src": rogue})
                continue
            moving = st["moving"]
            sp = float(r.normal(1.0, 0.05)) if moving else 0.0
            he = float(r.normal(0, 0.04))
            samples.append({"cross_track": float(abs(r.normal(0, 0.04))), "heading_err": he, "speed": sp,
                            "accel": float(abs(r.normal(0, 0.15))) + (0.6 if abs(ts - st["until"]) < 1 else 0.0),
                            "progress": sp * math.cos(he), "cmds": int(r.random() < 0.2), "unsigned": 0, "unknown_src": 0})
        out = [Event("robot", "window", name, d.ip, d.imsi, ts, {"window_s": 1.0, "samples": samples})]
        return out

    def _robot_flows(self, name: str, ts: float) -> Event:
        d = self.topo.devices[name]
        r = self.rng
        flows = []
        if not self._released(name):
            flows.append({"dst": self.svc["fleet_manager"], "dport": 8088, "bytes_up": max(5e3, r.normal(4e4, 5e3)),
                          "bytes_dn": max(1e3, r.normal(8e3, 1e3)), "pkts": int(r.integers(50, 80)), "failed": False})
            hj = self.robot_hijacked.get(name)
            if hj is not None and ts >= hj:
                flows.append({"dst": ROGUE_RELAY, "dport": 7400, "bytes_up": 2e3, "bytes_dn": max(1e4, r.normal(3e4, 4e3)),
                              "pkts": int(r.integers(100, 160)), "failed": False})
        return Event("upf_flow", "window", name, d.ip, d.imsi, ts, {"window_s": 2.0, "flows": flows})

    # ------------------------------------------------------------ main loop
    def run(self, duration_s: float, start: float | None = None) -> Iterator[Event]:
        t = self.t0 if start is None else start
        end = t + duration_s
        cams = self.topo.cameras()
        robots = self.topo.robots()
        if start is None:
            for d in cams + robots:
                yield Event("amf", "registration", d.name, d.ip, d.imsi, t - 600, {"gnb": "gnb-1"})
        step = 0
        while t < end:
            evs: list[Event] = []
            for i, d in enumerate(cams):
                if (step + i) % 2 == 0:
                    evs.append(self._camera_window(d.name, t))
            for d in robots:
                evs += self._robot_window(d.name, t)
                if step % 2 == 0:
                    evs.append(self._robot_flows(d.name, t))
                # legitimate handovers: AMF handover then a justified PFCP FAR update
                if self.rng.random() < 0.004 and self.robot_state[d.name]["moving"]:
                    st = self.robot_state[d.name]
                    st["gnb"] = "gnb-2" if st["gnb"] == "gnb-1" else "gnb-1"
                    evs.append(Event("amf", "handover", d.name, d.ip, d.imsi, t, {"gnb": st["gnb"]}))
                    evs.append(Event("pfcp", "session_modification", d.name, d.ip, d.imsi, t + 0.2,
                                     {"far_changed": True, "smf": "smf-01", "new_peer": st["gnb"]}))
            if step % 10 == 0:
                plc = self.topo.plcs.get("PLC-3")
                if plc:
                    env = plc["envelope"]
                    evs.append(Event("plc", "write", "PLC-3", plc["ip"], "", t,
                                     {"register": env["register"], "value": int(self.rng.integers(300, 1100)),
                                      "min": env["min"], "max": env["max"], "in_envelope": True,
                                      "src": self.svc["mes"], "src_name": "mes"}))
            if self.benign_noise and self.rng.random() < 0.02:
                c = cams[int(self.rng.integers(0, len(cams)))]
                evs.append(Event("dfw", "drop", c.name, c.ip, c.imsi, t,
                                 {"action": "DROP", "rule": 3103, "dst": "10.0.0.53", "dport": 123, "proto": "UDP"}))
            for h in self.hooks:
                evs += h(t)
            evs.sort(key=lambda e: e.ts)
            yield from evs
            t += 1.0
            step += 1
