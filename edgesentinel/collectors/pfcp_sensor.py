"""PFCP (N4, 3GPP TS 29.244) sensor on a *mirror* of SMF<->UPF traffic. Never inline.

Learns UE IP <-> UP SEID from Session Establishment Request/Response, then flags every
Session Modification Request whose Update FAR carries a new Outer Header Creation (the
forwarding target). The detector decides whether a handover justifies it and whether the new
peer is a known gNB N3 address.

  sudo python -m edgesentinel.collectors.pfcp_sensor --iface br-n4      # lab: bridge/veth carrying N4
  python -m edgesentinel.collectors.pfcp_sensor --pcap n4.pcap           # offline replay
"""
from __future__ import annotations

import argparse
import ipaddress
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

GROUPED = {1, 2, 3, 4, 9, 10, 11, 12, 13, 14}   # PDR/PDI/FAR/Forwarding params (create/update) etc.
MSG = {50: "session_establishment_request", 51: "session_establishment_response",
       52: "session_modification_request", 53: "session_modification_response", 54: "session_deletion_request"}


def parse_ies(buf: bytes) -> list[tuple[int, object]]:
    out, i = [], 0
    while i + 4 <= len(buf):
        t, n = struct.unpack(">HH", buf[i:i + 4])
        v = buf[i + 4:i + 4 + n]
        if t & 0x8000:          # vendor-specific IE: skip enterprise id
            v = v[2:]
        out.append((t, parse_ies(v) if t in GROUPED else v))
        i += 4 + n
    return out


def parse_pfcp(pkt: bytes) -> dict | None:
    if len(pkt) < 8:
        return None
    flags, mtype, length = pkt[0], pkt[1], struct.unpack(">H", pkt[2:4])[0]
    if flags >> 5 != 1:
        return None
    s = bool(flags & 0x01)
    off = 4
    seid = None
    if s:
        seid = struct.unpack(">Q", pkt[4:12])[0]
        off = 12
    seq = int.from_bytes(pkt[off:off + 3], "big")
    body = pkt[off + 4:4 + length]
    return {"type": mtype, "name": MSG.get(mtype, str(mtype)), "seid": seid, "seq": seq, "ies": parse_ies(body)}


def find(ies, t: int):
    for k, v in ies:
        if k == t:
            yield v
        if isinstance(v, list):
            yield from find(v, t)


def ue_ipv4(v: bytes) -> str | None:
    if v and v[0] & 0x02 and len(v) >= 5:
        return str(ipaddress.IPv4Address(v[1:5]))
    return None


def fseid(v: bytes) -> int | None:
    return struct.unpack(">Q", v[1:9])[0] if len(v) >= 9 else None


def ohc_ipv4(v: bytes) -> str | None:
    if len(v) < 2:
        return None
    d = v[0]               # octet 5 of the IE: bit1 GTP-U/UDP/IPv4, bit2 GTP-U/UDP/IPv6, bit3 UDP/IPv4
    off = 2
    if d & 0x01 or d & 0x02:
        off += 4           # TEID
    if (d & 0x01 or d & 0x04) and len(v) >= off + 4:
        return str(ipaddress.IPv4Address(v[off:off + 4]))
    return None


class PfcpTracker:
    def __init__(self) -> None:
        self.req: dict[int, dict] = {}         # seq -> {ue_ip, cp_seid}
        self.up2ue: dict[int, str] = {}

    def feed(self, payload: bytes, src_ip: str = "") -> dict | None:
        m = parse_pfcp(payload)
        if not m:
            return None
        if m["type"] == 50:
            ue = next((ue_ipv4(v) for v in find(m["ies"], 93)), None)
            cp = next((fseid(v) for v in find(m["ies"], 57)), None)
            self.req[m["seq"]] = {"ue_ip": ue, "cp_seid": cp}
        elif m["type"] == 51:
            r = self.req.pop(m["seq"], None)
            up = next((fseid(v) for v in find(m["ies"], 57)), None)
            if r and up is not None and r["ue_ip"]:
                self.up2ue[up] = r["ue_ip"]
        elif m["type"] == 52:
            peers = [ohc_ipv4(v) for uf in find(m["ies"], 10) for v in find(uf, 84)]
            peers = [p for p in peers if p]
            if peers:
                return {"far_changed": True, "new_peer": peers[0], "seid": hex(m["seid"] or 0),
                        "ue_ip": self.up2ue.get(m["seid"] or -1, ""), "smf": src_ip or "smf"}
        return None


def main(argv=None) -> int:
    from apps.common import Publisher
    from edgesentinel.config import Topology, load_config
    from edgesentinel.events import Event
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default=None)
    ap.add_argument("--pcap", default=None)
    ap.add_argument("--smf-names", default="", help="ip=name,... e.g. 10.10.4.21=smf-01")
    a = ap.parse_args(argv)
    from scapy.all import IP, UDP, rdpcap, sniff  # needs CAP_NET_RAW for live capture
    cfg = load_config()
    topo = Topology(cfg)
    names = dict(x.split("=") for x in a.smf_names.split(",") if "=" in x)
    tr = PfcpTracker()
    pub = Publisher("collector-pfcp")

    def handle(p) -> None:
        if UDP not in p or 8805 not in (p[UDP].sport, p[UDP].dport):
            return
        r = tr.feed(bytes(p[UDP].payload), p[IP].src if IP in p else "")
        if r:
            d = topo.by_ip.get(r["ue_ip"])
            r["smf"] = names.get(r["smf"], r["smf"])
            pub(Event("pfcp", "session_modification", d.name if d else r["ue_ip"], r["ue_ip"],
                      d.imsi if d else "", time.time(), r))

    if a.pcap:
        for p in rdpcap(a.pcap):
            handle(p)
    else:
        sniff(iface=a.iface, filter="udp port 8805", prn=handle, store=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
