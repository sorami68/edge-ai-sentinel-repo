"""Fleet manager: sends signed missions to AMRs over private 5G, exposes safe-stop to the Sentinel gate.

  UDP :7402        <- robot telemetry samples (10 Hz)
  UDP -> robot:7401   signed commands (mission heartbeat 2 Hz, safe_stop, resume, rekey)
  REST :8088
     GET  /robots                      fleet state
     GET  /robots/{name}               state: RUN | SAFE_STOP | PROTECTIVE_STOP
     POST /robots/{name}/safe_stop     called by the Sentinel gate (one robot; others keep working)
     POST /robots/{name}/resume        person only (approvals happen in the Sentinel console)
     POST /cell/rekey                  person only: rotate the cell key, disable permissive firmware
It forwards 1 s telemetry windows as `robot` event *copies* to the Sentinel bus.

  CELL_KEY_FILE=var/cell.key SENTINEL_MQTT_HOST=10.99.0.10 uvicorn apps.amr.fleet_manager:app --host 0.0.0.0 --port 8088
"""
from __future__ import annotations

import json
import os
import secrets
import socket
import sys
import threading
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from apps.amr.core import sign_cmd  # noqa: E402
from apps.common import Publisher  # noqa: E402
from edgesentinel.config import Topology, load_config  # noqa: E402
from edgesentinel.events import Event  # noqa: E402

KEY_FILE = Path(os.environ.get("CELL_KEY_FILE", "var/cell.key"))
if not KEY_FILE.exists():
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    KEY_FILE.write_text(secrets.token_hex(32))
cfg = load_config()
topo = Topology(cfg)
ROBOTS = {d.name: d for d in topo.robots()}
key = bytes.fromhex(KEY_FILE.read_text().strip())
seq = int(time.time() * 10)
state: dict[str, dict] = {n: {"state": "UNKNOWN", "last": 0.0, "x": None, "y": None} for n in ROBOTS}
windows: dict[str, list] = defaultdict(list)
publish = Publisher("fleet-manager")
tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
lock = threading.Lock()


def send(name: str, type_: str, body: dict | None = None) -> None:
    global seq
    with lock:
        seq += 1
        c = sign_cmd(key, type_, seq, body or {})
    tx.sendto(json.dumps(c).encode(), (ROBOTS[name].ip, 7401))


def telemetry_rx() -> None:
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("0.0.0.0", int(os.environ.get("FLEET_UDP_PORT", "7402"))))
    while True:
        data, (src, _) = rx.recvfrom(8192)
        try:
            s = json.loads(data)
        except ValueError:
            continue
        name = s.get("robot")
        if name not in ROBOTS:
            continue
        st = state[name]
        st.update({"state": s.get("mode"), "last": time.time(), "x": s.get("x"), "y": s.get("y"), "src": src})
        w = windows[name]
        w.append(s)
        if len(w) >= 10:
            d = ROBOTS[name]
            publish(Event("robot", "window", name, d.ip, d.imsi, w[-1].get("ts", time.time()),
                          {"window_s": 1.0, "samples": [{k: x.get(k, 0) for k in
                           ("cross_track", "heading_err", "speed", "accel", "progress", "cmds", "unsigned", "unknown_src")}
                           for x in w]}))
            windows[name] = []


def mission_loop() -> None:
    while True:
        for n in ROBOTS:
            if state[n]["state"] in ("RUN", "UNKNOWN"):
                send(n, "mission", {"route": "loop-A"})
        time.sleep(0.5)


from fastapi import FastAPI, HTTPException  # noqa: E402

app = FastAPI(title="Fleet manager")


@app.on_event("startup")
def _start() -> None:
    threading.Thread(target=telemetry_rx, daemon=True).start()
    threading.Thread(target=mission_loop, daemon=True).start()


@app.get("/robots")
def robots():
    return state


@app.get("/robots/{name}")
def robot(name: str):
    if name not in state:
        raise HTTPException(404)
    return state[name]


@app.post("/robots/{name}/safe_stop")
def safe_stop(name: str, body: dict | None = None):
    if name not in ROBOTS:
        raise HTTPException(404)
    for _ in range(3):                    # UDP: repeat; robot ignores replays by seq
        send(name, "safe_stop", body or {})
        time.sleep(0.05)
    t0 = time.time()
    while time.time() - t0 < 2:
        if state[name]["state"] == "SAFE_STOP":
            return {"ok": True, "state": "SAFE_STOP", "ms": round((time.time() - t0) * 1000)}
        time.sleep(0.05)
    return {"ok": True, "state": state[name]["state"], "note": "command sent; read-back pending"}


@app.post("/robots/{name}/resume")
def resume(name: str):
    send(name, "resume")
    return {"ok": True}


@app.post("/cell/rekey")
def rekey():
    global key
    new = secrets.token_hex(32)
    for n in ROBOTS:
        send(n, "rekey", {"new_key": new})
    time.sleep(0.2)
    key = bytes.fromhex(new)
    KEY_FILE.write_text(new)
    return {"ok": True, "note": "cell re-keyed; permissive firmware disabled"}
