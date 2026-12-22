"""Minimal Modbus/TCP PLC (FC3 read holding, FC6 write single, FC16 write multiple) with an envelope.

No dependencies, so the OT side runs anywhere. Every write is logged as a `plc` event *copy*
(source IP, register, value, in_envelope) for the Sentinel. The PLC itself never asks the AI
anything: out-of-envelope writes are rejected by the PLC's own logic (exception 03) when
--enforce is set, exactly like a real interlock. The AI never writes setpoints.

  python -m apps.plc.plc_sim --host 0.0.0.0 --port 502 --name PLC-3 --register 40001 --min 0 --max 1200
"""
from __future__ import annotations

import argparse
import asyncio
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from apps.common import Publisher  # noqa: E402
from edgesentinel.events import Event  # noqa: E402


class Plc:
    def __init__(self, a):
        self.a = a
        self.regs = [0] * 200
        self.base = a.register - 40001          # 40001 -> offset 0
        self.publish = Publisher(f"plc-{a.name}")
        self.hold = False                        # "hold writes" set by an OT engineer (person-only action)

    def check(self, addr: int, value: int) -> bool:
        if addr != self.base:
            return True
        return self.a.min <= value <= self.a.max

    def on_write(self, peer: str, addr: int, value: int) -> bool:
        ok = self.check(addr, value)
        self.publish(Event("plc", "write", self.a.name, self.a.ip, data={
            "register": 40001 + addr, "value": value, "min": self.a.min, "max": self.a.max,
            "in_envelope": ok, "src": peer, "accepted": (ok or not self.a.enforce) and not self.hold}))
        return (ok or not self.a.enforce) and not self.hold

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")[0]
        try:
            while True:
                hdr = await reader.readexactly(7)
                tid, pid, length, uid = struct.unpack(">HHHB", hdr)
                pdu = await reader.readexactly(length - 1)
                fc = pdu[0]
                resp: bytes
                if fc == 3:
                    addr, qty = struct.unpack(">HH", pdu[1:5])
                    vals = self.regs[addr:addr + qty]
                    resp = bytes([3, 2 * qty]) + b"".join(struct.pack(">H", v) for v in vals)
                elif fc == 6:
                    addr, val = struct.unpack(">HH", pdu[1:5])
                    if self.on_write(peer, addr, val):
                        self.regs[addr] = val
                        resp = pdu[:5]
                    else:
                        resp = bytes([0x86, 0x03])
                elif fc == 16:
                    addr, qty, n = struct.unpack(">HHB", pdu[1:6])
                    vals = list(struct.unpack(f">{qty}H", pdu[6:6 + n]))
                    if all(self.on_write(peer, addr + i, v) for i, v in enumerate(vals)):
                        self.regs[addr:addr + qty] = vals
                        resp = struct.pack(">BHH", 16, addr, qty)
                    else:
                        resp = bytes([0x90, 0x03])
                else:
                    resp = bytes([fc | 0x80, 0x01])
                writer.write(struct.pack(">HHHB", tid, pid, len(resp) + 1, uid) + resp)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass
        finally:
            writer.close()


async def amain(a) -> None:
    plc = Plc(a)
    srv = await asyncio.start_server(plc.handle, a.host, a.port)
    print(f"[{a.name}] Modbus/TCP on {a.host}:{a.port} envelope {a.register}=[{a.min}..{a.max}] enforce={a.enforce}")
    async with srv:
        await srv.serve_forever()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=502)
    ap.add_argument("--name", default="PLC-3")
    ap.add_argument("--ip", default="10.20.1.13")
    ap.add_argument("--register", type=int, default=40001)
    ap.add_argument("--min", type=int, default=0)
    ap.add_argument("--max", type=int, default=1200)
    ap.add_argument("--enforce", action="store_true", help="reject out-of-envelope writes (PLC interlock)")
    asyncio.run(amain(ap.parse_args(argv)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
