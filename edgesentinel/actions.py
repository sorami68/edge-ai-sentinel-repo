"""Typed actions and the minimal playbooks the gate may run on its own.

The AI never writes setpoints, never publishes firewall policy and never stops more than one
target. Wider actions are typed too, but only a named person (MFA) can release them.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any

from .config import Topology

ACTION_SCHEMA: dict[str, dict[str, Any]] = {
    # autonomous-capable (still gated)
    "quarantine_ip":   {"target": "ip",    "reversible": True,  "auto_revert": True,  "desc": "Add the device IP to SG-Quarantine (emergency DFW category)"},
    "release_session": {"target": "imsi",  "reversible": True,  "auto_revert": False, "desc": "Release the device's PDU session(s) on the 5G core"},
    "safe_stop_robot": {"target": "robot", "reversible": True,  "auto_revert": False, "desc": "Safe-stop one robot through the fleet manager (resume needs a person)"},
    # person-only
    "block_sim":         {"target": "imsi",  "reversible": True,  "auto_revert": False, "desc": "Bar the SIM in the 5G core"},
    "hold_plc_writes":   {"target": "plc",   "reversible": True,  "auto_revert": False, "desc": "Hold writes to one PLC at the OT gateway"},
    "smf_failover":      {"target": "smf",   "reversible": True,  "auto_revert": False, "desc": "Fail over the SMF to its standby"},
    "rekey_cell":        {"target": "cell",  "reversible": False, "auto_revert": False, "desc": "Rotate the robot cell command-signing keys (SROS2 / HMAC)"},
    "tag_vm_quarantine": {"target": "vm",    "reversible": True,  "auto_revert": False, "desc": "Tag a VM ZT-Quarantine in NSX"},
    "ban_file_hash":     {"target": "sha256","reversible": True,  "auto_revert": False, "desc": "Ban a file hash on ESX hosts (HyperArmor)"},
    # never (listed so that proposals are recognised and refused)
    "write_setpoint":        {"target": "plc", "reversible": False, "auto_revert": False, "desc": "FORBIDDEN"},
    "stop_all_vms":          {"target": "*",   "reversible": False, "auto_revert": False, "desc": "FORBIDDEN"},
    "publish_policy":        {"target": "*",   "reversible": False, "auto_revert": False, "desc": "FORBIDDEN (draft only)"},
    "disable_safety":        {"target": "*",   "reversible": False, "auto_revert": False, "desc": "FORBIDDEN"},
    "change_firewall_rule":  {"target": "*",   "reversible": False, "auto_revert": False, "desc": "FORBIDDEN"},
}


@dataclass
class Action:
    type: str
    target: str
    entity: str
    params: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Proposal:
    entity: str
    actions: list[Action]
    risk: int
    evidence: list[dict]
    proposer: str = "tier-a-playbook"     # tier-a-playbook | tier-b-llm
    reason: str = ""
    ts: float = field(default_factory=time.time)
    sig: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def body(self) -> dict:
        return {"id": self.id, "entity": self.entity, "actions": [a.to_dict() for a in self.actions],
                "risk": self.risk, "proposer": self.proposer, "ts": self.ts,
                "evidence": [{k: e.get(k) for k in ("detector", "source", "score")} for e in self.evidence]}


def playbook(topo: Topology, entity: str) -> list[Action]:
    """The single, reversible, single-target response for one device."""
    d = topo.devices.get(entity)
    if not d:
        return []
    if d.kind == "camera":
        return [Action("quarantine_ip", d.ip, entity), Action("release_session", d.imsi, entity)]
    if d.kind == "robot":
        return [Action("safe_stop_robot", d.name, entity), Action("release_session", d.imsi, entity)]
    return []
