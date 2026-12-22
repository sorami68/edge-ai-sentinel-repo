"""AMR process on the robot (lab): runs AMRCore at 10 Hz, talks to the fleet manager over private 5G.

  UDP :7401  <- signed commands (fleet manager), and anything else that reaches the robot
  UDP  ->    telemetry samples to fleet-manager:7402, sourced from the UE address

  python -m apps.amr.robot_node --name AMR-2 --bind-ip 10.60.8.2 --fleet 10.30.0.20 --key-file /etc/sentinel/cell.key [--permissive]
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from apps.amr.core import AMRCore  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="AMR-2")
    ap.add_argument("--bind-ip", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=7401)
    ap.add_argument("--fleet", default="10.30.0.20")
    ap.add_argument("--fleet-port", type=int, default=7402)
    ap.add_argument("--key-file", default="var/cell.key")
    ap.add_argument("--permissive", action="store_true", help="legacy firmware: accept unsigned velocity (drill)")
    ap.add_argument("--hz", type=float, default=10)
    a = ap.parse_args(argv)
    key = bytes.fromhex(Path(a.key_file).read_text().strip())
    core = AMRCore(a.name, key, fleet_ips=(a.fleet,), permissive=a.permissive)
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind((a.bind_ip, a.port))
    rx.setblocking(False)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if a.bind_ip != "0.0.0.0":
        tx.bind((a.bind_ip, 0))
    print(f"[{a.name}] listening {a.bind_ip}:{a.port}, telemetry -> {a.fleet}:{a.fleet_port}, permissive={a.permissive}")
    dt = 1.0 / a.hz
    while True:
        t0 = time.time()
        while True:
            try:
                data, (src, _) = rx.recvfrom(8192)
            except BlockingIOError:
                break
            try:
                core.receive(json.loads(data), src)
            except (ValueError, TypeError):
                core.cnt["cmds"] += 1
                core.cnt["unsigned"] += 1
        s = core.step(dt)
        s["robot"] = a.name
        tx.sendto(json.dumps(s).encode(), (a.fleet, a.fleet_port))
        time.sleep(max(0.0, dt - (time.time() - t0)))


if __name__ == "__main__":
    raise SystemExit(main())
