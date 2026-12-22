"""Configuration loading and plant topology helpers."""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG = ROOT / "config" / "plant.yaml"


def load_config(path: str | os.PathLike | None = None) -> dict[str, Any]:
    p = Path(path or os.environ.get("SENTINEL_CONFIG", DEFAULT_CONFIG))
    with open(p, "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    cfg["_path"] = str(p)
    cfg["_root"] = os.environ.get("SENTINEL_HOME") or str(p.resolve().parent.parent)
    return cfg


@dataclass(frozen=True)
class Device:
    name: str
    kind: str          # camera | robot
    imsi: str
    ip: str


class Topology:
    """Resolves names <-> IPs <-> IMSIs for the plant in plant.yaml."""

    def __init__(self, cfg: dict[str, Any]):
        p = cfg["plant"]
        self.cfg = p
        self.devices: dict[str, Device] = {}
        cams = p["cameras"]
        base_ip = ipaddress.ip_address(cams["ip_base"])
        for n in range(1, int(cams["count"]) + 1):
            name = f"camera-{n}"
            imsi = str(int(cams["imsi_base"]) + n).zfill(15)
            self.devices[name] = Device(name, "camera", imsi, str(base_ip + n))
        for r in p["robots"]:
            self.devices[r["name"]] = Device(r["name"], "robot", str(r["imsi"]), r["ip"])
        self.by_ip = {d.ip: d for d in self.devices.values()}
        self.by_imsi = {d.imsi: d for d in self.devices.values()}
        self.services = {k: v["ip"] for k, v in p["services"].items()}
        self.plcs = {x["name"]: x for x in p.get("plcs", [])}

    def camera_allowed(self, dst_ip: str) -> bool:
        """Rule 3103: cameras may reach only the inspection AI and the recorder."""
        return dst_ip in (self.services["inspection_ai"], self.services["recorder"])

    def name_of(self, ip: str) -> str:
        d = self.by_ip.get(ip)
        if d:
            return d.name
        for k, v in self.services.items():
            if v == ip:
                return k
        for name, plc in self.plcs.items():
            if plc["ip"] == ip:
                return name
        return ip

    def cameras(self) -> list[Device]:
        return [d for d in self.devices.values() if d.kind == "camera"]

    def robots(self) -> list[Device]:
        return [d for d in self.devices.values() if d.kind == "robot"]
