"""Suricata EVE collector (plain Ubuntu stand-in for vDefend IDPS). Tails eve.json, forwards alerts.

Use deploy/ubuntu/suricata-ot.rules for Modbus/OT probe signatures on the N6 side of the UPF.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from apps.common import Publisher  # noqa: E402
from edgesentinel.config import Topology, load_config  # noqa: E402
from edgesentinel.events import Event  # noqa: E402


def to_event(j: dict, topo: Topology) -> Event | None:
    if j.get("event_type") != "alert":
        return None
    al = j.get("alert", {})
    s = j.get("src_ip", "")
    return Event("suricata", "alert", topo.name_of(s), s, getattr(topo.by_ip.get(s), "imsi", ""), time.time(),
                 {"signature_id": al.get("signature_id"), "signature": al.get("signature", ""),
                  "severity": int(al.get("severity", 2)), "dst": j.get("dest_ip", ""), "dport": j.get("dest_port", 0)})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--eve", default="/var/log/suricata/eve.json")
    a = ap.parse_args(argv)
    topo = Topology(load_config())
    pub = Publisher("collector-suricata")
    with open(a.eve, "r", errors="replace") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            try:
                ev = to_event(json.loads(line), topo)
            except ValueError:
                continue
            if ev:
                pub(ev)


if __name__ == "__main__":
    raise SystemExit(main())
