"""Least-privilege quarantine helper (root) on the edge-gw router VM: the vDefend stand-in for VMs without NSX.

The Sentinel VM may ask for exactly three things, each about one IPv4 address:
  {"op": "add"|"del"|"get", "ip": "<IPv4>", "ts": <unix time>, "mac": HMAC-SHA256(key, "op|ip|ts")}
  add -> nft add element inet sentinel quarantine4 { ip }   (forward chain drops it both ways)
  del -> nft delete element ...                              (TTL expiry / person revert)
  get -> nft get element ...                                 (read-back)
Requests older than 30 s, with a bad MAC, from a source other than --allow, or for protected addresses
(the gateway itself, the Sentinel, zone gateways) are refused. The key is SEG_HELPER_KEY (sentinel.env).

  python seg_helper.py --listen 10.10.0.1:7444 --allow 10.10.0.21
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import socket
import subprocess
import time

TABLE, SET = "sentinel", "quarantine4"
OPS = {"add": "add", "del": "delete", "get": "get"}


def handle(req: dict, key: bytes, protected: set[str], nft=None) -> dict:
    nft = nft or (lambda args: subprocess.run(["nft", *args], capture_output=True, text=True, timeout=10))
    try:
        op, ip, ts = str(req["op"]), str(req["ip"]), float(req["ts"])
        if op not in OPS:
            raise ValueError("op")
        ipaddress.IPv4Address(ip)
        msg = f"{op}|{ip}|{req['ts']}".encode()
        if abs(time.time() - ts) > 30 or not hmac.compare_digest(
                hmac.new(key, msg, hashlib.sha256).hexdigest(), str(req.get("mac", ""))):
            raise PermissionError("bad mac")
        if op == "add" and ip in protected:
            raise PermissionError("protected address")
        r = nft([OPS[op], "element", "inet", TABLE, SET, "{", ip, "}"])
        return {"rc": r.returncode, "stdout": r.stdout[-500:], "stderr": r.stderr[-500:]}
    except Exception as e:  # refuse anything unexpected
        return {"rc": 2, "stderr": f"refused: {e.__class__.__name__}"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="10.10.0.1:7444")
    ap.add_argument("--allow", action="append", default=[], help="client address allowed (the Sentinel VM)")
    ap.add_argument("--protect", action="append", default=[], help="address that may never be quarantined")
    a = ap.parse_args()
    key = os.environ["SEG_HELPER_KEY"].encode()
    host, port = a.listen.rsplit(":", 1)
    protected = set(a.protect) | set(a.allow) | {host}
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, int(port)))
    s.listen(8)
    while True:
        c, peer = s.accept()
        with c:
            c.settimeout(5)
            try:
                if a.allow and peer[0] not in a.allow:
                    out = {"rc": 2, "stderr": "refused: source"}
                else:
                    out = handle(json.loads(c.recv(4096)), key, protected)
            except Exception as e:
                out = {"rc": 2, "stderr": f"refused: {e.__class__.__name__}"}
            c.sendall(json.dumps(out).encode())


if __name__ == "__main__":
    raise SystemExit(main())
