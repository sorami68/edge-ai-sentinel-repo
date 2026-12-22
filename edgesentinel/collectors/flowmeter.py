"""UPF flow meter: per-UE flow windows from a copy of user-plane traffic (N6 side, decapsulated).

Lab: sniff the UPF tun devices (ogstun for cameras, ogstun2 for robots) or a SPAN/mirror port.
Production: consume the UPF's flow export (IPFIX) or an NSX port mirror instead; the window format is the same.

  sudo python -m edgesentinel.collectors.flowmeter --iface ogstun --iface ogstun2 --window 2
"""
from __future__ import annotations

import argparse
import ipaddress
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))


class FlowWindow:
    def __init__(self, ue_nets: list[str]):
        self.nets = [ipaddress.ip_network(n) for n in ue_nets]
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        self.flows: dict[str, dict] = defaultdict(dict)   # ue -> key -> stats

    def is_ue(self, ip: str) -> bool:
        a = ipaddress.ip_address(ip)
        return any(a in n for n in self.nets)

    def add(self, src: str, dst: str, proto: str, sport: int, dport: int, size: int, flags: str = "") -> None:
        up = self.is_ue(src)
        if not up and not self.is_ue(dst):
            return
        ue, peer, port = (src, dst, dport) if up else (dst, src, sport)
        k = (peer, port, proto)
        with self.lock:
            f = self.flows[ue].setdefault(k, {"dst": peer, "dport": port, "proto": proto, "bytes_up": 0, "bytes_dn": 0,
                                              "pkts": 0, "syn": False, "answered": False, "rst": False})
            f["pkts"] += 1
            f["bytes_up" if up else "bytes_dn"] += size
            if proto == "TCP":
                if up and "S" in flags and "A" not in flags:
                    f["syn"] = True
                if not up:
                    f["answered"] = f["answered"] or ("A" in flags and "R" not in flags)
                    f["rst"] = f["rst"] or "R" in flags

    def drain(self) -> dict[str, list[dict]]:
        with self.lock:
            out = {}
            for ue, fl in self.flows.items():
                out[ue] = [{**{k: v for k, v in f.items() if k not in ("syn", "answered", "rst")},
                            "failed": bool(f["syn"] and (not f["answered"] or f["rst"]))} for f in fl.values()]
            self.reset()
            return out


def main(argv=None) -> int:
    from apps.common import Publisher
    from edgesentinel.config import Topology, load_config
    from edgesentinel.events import Event
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", action="append", required=True)
    ap.add_argument("--window", type=float, default=2.0)
    a = ap.parse_args(argv)
    from scapy.all import IP, TCP, UDP, sniff
    cfg = load_config()
    topo = Topology(cfg)
    nets = [cfg["plant"]["networks"]["cams_dnn"]["subnet"], cfg["plant"]["networks"]["robots_dnn"]["subnet"]]
    fw = FlowWindow(nets)
    pub = Publisher("collector-flow")

    def handle(p) -> None:
        if IP not in p:
            return
        if TCP in p:
            fw.add(p[IP].src, p[IP].dst, "TCP", p[TCP].sport, p[TCP].dport, len(p), str(p[TCP].flags))
        elif UDP in p:
            fw.add(p[IP].src, p[IP].dst, "UDP", p[UDP].sport, p[UDP].dport, len(p))
        else:
            fw.add(p[IP].src, p[IP].dst, str(p[IP].proto), 0, 0, len(p))

    def flusher() -> None:
        while True:
            time.sleep(a.window)
            for ue, flows in fw.drain().items():
                d = topo.by_ip.get(ue)
                pub(Event("upf_flow", "window", d.name if d else ue, ue, d.imsi if d else "", time.time(),
                          {"window_s": a.window, "flows": flows}))

    threading.Thread(target=flusher, daemon=True).start()
    sniff(iface=a.iface, prn=handle, store=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
