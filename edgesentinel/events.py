"""Normalized event schema shared by collectors, simulator, detectors and the engine.

Every input is a *copy*: mirrors, flow export, logs and telemetry. The Sentinel is
inline in nothing (not GTP-U, not the PLC path, not the robot control loop).
"""
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any

# Event sources and the domain they belong to (5G / OT / RB / AI, as in the demo map)
SOURCE_DOMAIN = {
    "upf_flow": "5G",     # per-UE flow windows from a UPF N6/N3 mirror
    "pfcp": "5G",         # N4 control plane (SMF <-> UPF) mirror
    "amf": "5G",          # registrations / handovers from AMF logs
    "dfw": "OT",          # vDefend DFW packet logs (or nftables log on plain Ubuntu)
    "idps": "OT",         # vDefend IDPS (or Suricata EVE on plain Ubuntu)
    "suricata": "OT",
    "nftables": "OT",
    "plc": "OT",          # PLC write log (envelope check)
    "robot": "RB",        # ROS 2 AMR telemetry windows
    "vision": "AI",       # inspection AI output statistics
    "hyperarmor": "HOST", # ESX host runtime alerts (VCF)
    "sentinel": "SYS",
}


@dataclass
class Event:
    source: str
    kind: str
    entity: str = ""                 # device / workload name, e.g. camera-7, AMR-2, smf-01
    ip: str = ""
    imsi: str = ""
    ts: float = field(default_factory=time.time)
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def domain(self) -> str:
        return SOURCE_DOMAIN.get(self.source, "OT")

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"), default=str)

    @staticmethod
    def from_json(s: str | bytes) -> "Event":
        d = json.loads(s)
        return Event(**d)


@dataclass
class Score:
    """A Tier A score for one entity from one detector."""
    detector: str          # upf | robot | pfcp | dfw | idps | vision ...
    source: str            # event source that fed it (evidence group is derived from this)
    entity: str
    score: float           # 0..1
    ts: float
    reason: str = ""
    features: dict[str, float] = field(default_factory=dict)
