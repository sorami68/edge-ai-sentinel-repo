"""Open5GS AMF log collector: registrations (with the serving gNB) and handovers, per SUPI.

Open5GS 2.7 AMF lines this parser relies on (format varies slightly between releases; the regexes
are deliberately tolerant):
  [amf] INFO: gNB-N2 accepted[10.10.3.11]:38412 in ng-path module
  [amf] INFO: InitialUEMessage (../src/amf/ngap-handler.c:...)
  [amf] INFO:     RAN_UE_NGAP_ID[1] AMF_UE_NGAP_ID[3] TAC[1] CellID[0x10]
  [amf] INFO: [imsi-999700000000107] Registration complete
  [amf] INFO: [imsi-999700000000202] Handover ... / HandoverRequired / PathSwitchRequest
The gNB is resolved from the N2 peer of the most recent InitialUEMessage / CellID seen before the
SUPI line. For a production 5GC use its event exposure (NWDAF / NEF / OAM) instead of logs.
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from apps.common import Publisher  # noqa: E402
from edgesentinel.config import Topology, load_config  # noqa: E402
from edgesentinel.events import Event  # noqa: E402

N2 = re.compile(r"gNB-N2 accepted\[(?P<ip>[\d.]+)\]")
CELL = re.compile(r"CellID\[(?P<cell>0x[0-9a-fA-F]+)\]")
REG = re.compile(r"\[(?:imsi|suci)-(?P<imsi>\d{10,15})\].*Registration complete", re.I)
HO = re.compile(r"(?:\[(?:imsi)-(?P<imsi>\d{10,15})\].*)?(HandoverRequired|Handover Required|PathSwitchRequest|Handover Notify)", re.I)
PDU = re.compile(r"\[(?:imsi)-(?P<imsi>\d{10,15}):\d+\].*(?:PDU Session|Session Establishment)", re.I)


class AmfParser:
    def __init__(self, topo: Topology, gnb_by_ip: dict[str, str]):
        self.topo = topo
        self.gnb_by_ip = gnb_by_ip
        self.last_gnb = "unknown"
        self.last_cell = None
        self.pending_ho = False

    def feed(self, line: str) -> Event | None:
        m = N2.search(line)
        if m:
            self.last_gnb = self.gnb_by_ip.get(m.group("ip"), m.group("ip"))
            return None
        m = CELL.search(line)
        if m:
            self.last_cell = m.group("cell")
            return None
        m = REG.search(line)
        if m:
            return self._ev("registration", m.group("imsi"))
        m = HO.search(line)
        if m:
            if m.group("imsi"):
                return self._ev("handover", m.group("imsi"))
            self.pending_ho = True
            return None
        m = PDU.search(line)
        if m:
            return self._ev("pdu_session", m.group("imsi"))
        return None

    def _ev(self, kind: str, imsi: str) -> Event:
        d = self.topo.by_imsi.get(imsi)
        return Event("amf", kind, d.name if d else imsi, d.ip if d else "", imsi, time.time(),
                     {"gnb": self.last_gnb, "cell": self.last_cell})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--amf-log", default="/var/log/open5gs/amf.log")
    a = ap.parse_args(argv)
    cfg = load_config()
    topo = Topology(cfg)
    gnbs = {g["n3"]: g["name"] for g in cfg["plant"].get("gnbs", [])}
    p = AmfParser(topo, gnbs)
    pub = Publisher("collector-open5gs")
    with open(a.amf_log, "r", errors="replace") as f:
        f.seek(0, 2)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.2)
                continue
            ev = p.feed(line)
            if ev:
                pub(ev)


if __name__ == "__main__":
    raise SystemExit(main())
