"""Least-privilege RAN helper (root) for the lab: the Sentinel may ask for exactly three things.

The UERANSIM UEs live in netns 'ran'; reaching their nr-cli needs `ip netns exec`, i.e. root.
Instead of giving the guard that power, this helper accepts only
{"op": "release"|"deregister"|"ps-list"|"bar"|"unbar", "imsi": "<15 digits>"}
(bar/unbar = subscriber_status 1/0 in the Open5GS DB, for the person-approved block_sim and its undo):
  * Unix socket /run/sentinel-ran.sock (group sentinel)       single-host lab
  * --tcp 0.0.0.0:7443 with RAN_HELPER_KEY                      Sentinel on another VM (VCF layout);
    requests carry ts + HMAC-SHA256(key, op|imsi|ts), max skew 30 s; NSX DFW allows only the Sentinel VM.
"""
from __future__ import annotations

import argparse

import hashlib
import hmac
import json
import os
import re
import socket
import subprocess
import time

SOCK = "/run/sentinel-ran.sock"
NRCLI = "/opt/UERANSIM/build/nr-cli"
OPS = {"release": "ps-release-all", "deregister": "deregister switch-off", "ps-list": "ps-list",
       "bar": "bar", "unbar": "unbar"}
IMSI = re.compile(r"^\d{15}$")


def run(req: dict, key: bytes | None) -> dict:
    try:
        op, imsi = OPS[req["op"]], str(req["imsi"])
        if not IMSI.match(imsi):
            raise ValueError("bad imsi")
        if key is not None:
            msg = f"{req['op']}|{imsi}|{req['ts']}".encode()
            if abs(time.time() - float(req["ts"])) > 30 or not hmac.compare_digest(
                    hmac.new(key, msg, hashlib.sha256).hexdigest(), str(req.get("mac", ""))):
                raise PermissionError("bad mac")
        if req["op"] in ("bar", "unbar"):
            st = 1 if req["op"] == "bar" else 0
            cmd = ["mongosh", "--quiet", "open5gs", "--eval",
                   f'db.subscribers.updateOne({{imsi:"{imsi}"}},{{$set:{{subscriber_status:{st}}}}})']
        else:
            cmd = ["ip", "netns", "exec", "ran", NRCLI, f"imsi-{imsi}", "-e", op]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return {"rc": r.returncode, "stdout": r.stdout[-2000:], "stderr": r.stderr[-500:]}
    except Exception as e:  # refuse anything unexpected
        return {"rc": 2, "stderr": f"refused: {e.__class__.__name__}"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tcp", default=None, help="host:port for the VCF multi-VM layout")
    a = ap.parse_args()
    if a.tcp:
        key = os.environ["RAN_HELPER_KEY"].encode()
        host, port = a.tcp.rsplit(":", 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, int(port)))
    else:
        key = None
        if os.path.exists(SOCK):
            os.unlink(SOCK)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(SOCK)
        import grp
        os.chown(SOCK, 0, grp.getgrnam("sentinel").gr_gid)
        os.chmod(SOCK, 0o660)
    s.listen(8)
    while True:
        c, _ = s.accept()
        with c:
            c.settimeout(5)
            try:
                out = run(json.loads(c.recv(4096)), key)
            except Exception as e:
                out = {"rc": 2, "stderr": f"refused: {e.__class__.__name__}"}
            c.sendall(json.dumps(out).encode())


if __name__ == "__main__":
    raise SystemExit(main())
