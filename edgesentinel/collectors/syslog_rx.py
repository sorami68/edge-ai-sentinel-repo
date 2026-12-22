"""Syslog receiver: vDefend DFW packet logs, vDefend IDPS, nftables (Ubuntu), HyperArmor.

Configure NSX: System > Fabric > Profiles > Node Profiles > Syslog servers -> <sentinel>:5514 (UDP or TLS),
and enable logging on the DFW rules you want copied (e.g. rule 3103 cameras-drop-all).

NSX DFW packet log line (ESX dfwpktlogs.log), e.g.:
  ... FIREWALL_PKTLOG: 8c4d2a9b INET match DROP 3103 OUT 60 TCP 10.45.0.17/51834->10.20.1.10/502 S
nftables (deploy/ubuntu/nftables-sentinel.nft logs with prefix "SENTINEL-DROP rule=<id> "):
  ... SENTINEL-DROP rule=3103 IN=ogstun OUT=eth1 SRC=10.45.0.17 DST=10.20.1.10 ... PROTO=TCP SPT=51834 DPT=502
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import socketserver
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from apps.common import Publisher  # noqa: E402
from edgesentinel.config import Topology, load_config  # noqa: E402
from edgesentinel.events import Event  # noqa: E402

DFW = re.compile(r"INET\s+\w+\s+(?P<action>PASS|DROP|REJECT)\s+(?P<rule>\d+)\s+(?P<dir>IN|OUT)\s+\d+\s+"
                 r"(?P<proto>TCP|UDP|PROTO \d+|ICMP)\s+(?P<src>[\d.]+)(?:/(?P<sport>\d+))?->(?P<dst>[\d.]+)(?:/(?P<dport>\d+))?")
NFT = re.compile(r"SENTINEL-(?P<action>DROP|REJECT)\s+rule=(?P<rule>\d+).*?SRC=(?P<src>[\d.]+)\s+DST=(?P<dst>[\d.]+).*?"
                 r"PROTO=(?P<proto>\w+)(?:\s+SPT=(?P<sport>\d+)\s+DPT=(?P<dport>\d+))?")
IDPS = re.compile(r"(?:IDPS|idps)[^{]*(?P<json>\{.*\})")


def parse(line: str, topo: Topology) -> Event | None:
    m = DFW.search(line)
    src = "dfw"
    if not m:
        m = NFT.search(line)
        src = "nftables"
    if m:
        g = m.groupdict()
        ent = topo.name_of(g["src"])
        return Event(src, g["action"].lower(), ent, g["src"], getattr(topo.by_ip.get(g["src"]), "imsi", ""), time.time(),
                     {"action": g["action"], "rule": int(g["rule"]), "dst": g["dst"], "dport": int(g.get("dport") or 0),
                      "proto": g["proto"]})
    m = IDPS.search(line)
    if m:
        try:
            j = json.loads(m.group("json"))
        except ValueError:
            return None
        s = j.get("source_ip") or j.get("src_ip", "")
        return Event("idps", "alert", topo.name_of(s), s, "", time.time(),
                     {"signature_id": j.get("signature_id"), "signature": j.get("signature_name", j.get("signature", "")),
                      "severity": int(j.get("severity", 2)), "dst": j.get("destination_ip", j.get("dest_ip", ""))})
    if "HyperArmor" in line or "hyperarmor" in line:
        host = re.search(r"\b(esx[-\w]*)\b", line)
        return Event("hyperarmor", "alert", host.group(1) if host else "esx", data={"rule": line[-300:]})
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5514)
    ap.add_argument("--file", default=None, help="tail a log file instead of listening (e.g. kern.log)")
    a = ap.parse_args(argv)
    topo = Topology(load_config())
    pub = Publisher("collector-syslog")
    if a.file:
        with open(a.file, "r", errors="replace") as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.2)
                    continue
                ev = parse(line, topo)
                if ev:
                    pub(ev)

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            data = self.request[0] if isinstance(self.request, tuple) else self.request.recv(65535)
            for line in data.decode(errors="replace").splitlines():
                ev = parse(line, topo)
                if ev:
                    pub(ev)

    srv = socketserver.ThreadingUDPServer(("0.0.0.0", a.port), H)
    srv.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    print(f"[syslog] UDP :{a.port}")
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
