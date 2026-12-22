"""Feature extraction shared by training (training/*.py), the lite simulator and live collectors.

Keeping one implementation guarantees the model sees the same features in the lab, on VCF
and in training, wherever the training ran.
"""
from __future__ import annotations

import math
from typing import Iterable

import numpy as np

# --------------------------------------------------------------- 5G user plane (per UE, per window)
UPF_FEATURES = [
    "log_bytes_up", "log_bytes_dn", "log_pkts", "log_flows", "log_unique_dst", "log_unique_dport",
    "frac_failed", "frac_expected_peer", "mean_pkt_size", "is_robot",
]


def upf_window_features(flows: Iterable[dict], expected_peers: set[str], is_robot: bool) -> np.ndarray:
    """flows: dicts with dst, dport, bytes_up, bytes_dn, pkts, failed (SYN without answer / RST)."""
    flows = list(flows)
    n = len(flows)
    bu = sum(f.get("bytes_up", 0) for f in flows)
    bd = sum(f.get("bytes_dn", 0) for f in flows)
    pk = sum(f.get("pkts", 0) for f in flows)
    dsts = {f["dst"] for f in flows}
    dports = {f.get("dport", 0) for f in flows}
    failed = sum(1 for f in flows if f.get("failed"))
    expected = sum(1 for f in flows if f["dst"] in expected_peers)
    v = [
        math.log1p(bu) / 20.0,
        math.log1p(bd) / 20.0,
        math.log1p(pk) / 12.0,
        math.log1p(n) / 6.0,
        math.log1p(len(dsts)) / 4.0,
        math.log1p(len(dports)) / 5.0,
        failed / n if n else 0.0,
        expected / n if n else 1.0,
        ((bu + bd) / pk / 1500.0) if pk else 0.0,
        1.0 if is_robot else 0.0,
    ]
    return np.asarray(v, dtype=np.float32)


# --------------------------------------------------------------- AMR telemetry (per robot, per window)
ROBOT_FEATURES = [
    "cross_track_m", "heading_err", "speed", "cmd_rate", "frac_unsigned", "frac_unknown_src",
    "accel", "progress_rate",
]


def robot_window_features(samples: list[dict], window_s: float) -> np.ndarray:
    """samples: telemetry dicts from the AMR node:
    cross_track, heading_err, speed, accel, progress (m/s toward goal),
    cmds (count received since last sample), unsigned (count), unknown_src (count)."""
    if not samples:
        return np.zeros(len(ROBOT_FEATURES), dtype=np.float32)
    m = len(samples)
    cmds = sum(s.get("cmds", 0) for s in samples)
    unsigned = sum(s.get("unsigned", 0) for s in samples)
    unknown = sum(s.get("unknown_src", 0) for s in samples)
    v = [
        min(max(abs(s.get("cross_track", 0.0)) for s in samples) / 2.0, 3.0),
        sum(abs(s.get("heading_err", 0.0)) for s in samples) / m / math.pi,
        sum(s.get("speed", 0.0) for s in samples) / m / 1.5,
        cmds / max(window_s, 1e-3) / 20.0,
        unsigned / cmds if cmds else 0.0,
        unknown / cmds if cmds else 0.0,
        max(abs(s.get("accel", 0.0)) for s in samples) / 3.0,
        sum(s.get("progress", 0.0) for s in samples) / m / 1.5,
    ]
    return np.asarray(v, dtype=np.float32)
