"""ROS 2 fleet bridge: signed missions -> /<robot>/cmd, telemetry -> Sentinel bus, safe-stop REST.

It speaks the same REST contract as apps/amr/fleet_manager.py so the Sentinel's `http` fleet
adapter works unchanged whether robots are UDP-over-5G processes or ROS 2 nodes:
  POST /robots/{name}/safe_stop   GET /robots/{name}   POST /robots/{name}/resume
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import rclpy
from rclpy.node import Node
from std_msgs.msg import String
from std_srvs.srv import Trigger

ADDON = os.environ.get("SENTINEL_ADDON", str(Path(__file__).resolve().parents[5]))
sys.path.insert(0, ADDON)
from apps.amr.core import sign_cmd  # noqa: E402
from apps.common import Publisher  # noqa: E402
from edgesentinel.events import Event  # noqa: E402

FEATS = ("cross_track", "heading_err", "speed", "accel", "progress", "cmds", "unsigned", "unknown_src")


class FleetBridge(Node):
    def __init__(self) -> None:
        super().__init__("fleet_bridge")
        self.declare_parameter("robots", ["AMR_1", "AMR_2", "AGV_3"])
        self.declare_parameter("key_file", "/etc/sentinel/cell.key")
        self.declare_parameter("http_port", 8088)
        self.key = bytes.fromhex(Path(self.get_parameter("key_file").value).read_text().strip())
        self.robots = list(self.get_parameter("robots").value)
        self.seq = int(time.time() * 10)
        self.state = {r: "UNKNOWN" for r in self.robots}
        self.win: dict[str, list] = {r: [] for r in self.robots}
        self.publish = Publisher("fleet-bridge")
        self.pub = {r: self.create_publisher(String, f"/{r}/cmd", 10) for r in self.robots}
        self.cli = {r: self.create_client(Trigger, f"/{r}/safe_stop") for r in self.robots}
        for r in self.robots:
            self.create_subscription(String, f"/{r}/telemetry", lambda m, r=r: self.on_tel(r, m), 50)
        self.create_timer(0.5, self.missions)
        port = int(self.get_parameter("http_port").value)
        threading.Thread(target=self.serve, args=(port,), daemon=True).start()

    def send(self, r: str, t: str, body: dict | None = None) -> None:
        self.seq += 1
        c = sign_cmd(self.key, t, self.seq, body or {})
        c["src"] = "fleet-manager"
        self.pub[r].publish(String(data=json.dumps(c)))

    def missions(self) -> None:
        for r in self.robots:
            if self.state[r] in ("RUN", "UNKNOWN"):
                self.send(r, "mission", {"route": "loop-A"})

    def on_tel(self, r: str, m: String) -> None:
        s = json.loads(m.data)
        self.state[r] = s.get("mode", "UNKNOWN")
        w = self.win[r]
        w.append({k: s.get(k, 0) for k in FEATS})
        if len(w) >= 10:
            self.publish(Event("robot", "window", r.replace("_", "-"), data={"window_s": 1.0, "samples": w}))
            self.win[r] = []

    def safe_stop(self, r: str) -> dict:
        self.send(r, "safe_stop")
        if self.cli[r].wait_for_service(timeout_sec=0.5):
            self.cli[r].call_async(Trigger.Request())
        return {"ok": True}

    def serve(self, port: int) -> None:
        node = self

        class H(BaseHTTPRequestHandler):
            def _json(self, code: int, obj) -> None:
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):  # noqa: N802
                r = self.path.rstrip("/").split("/")[-1].replace("-", "_")
                self._json(200, {"state": node.state.get(r, "UNKNOWN")})

            def do_POST(self):  # noqa: N802
                parts = self.path.strip("/").split("/")
                if len(parts) == 3 and parts[0] == "robots":
                    r = parts[1].replace("-", "_")
                    if r not in node.robots:
                        return self._json(404, {"error": "unknown robot"})
                    if parts[2] == "safe_stop":
                        return self._json(200, node.safe_stop(r))
                    if parts[2] == "resume":
                        node.send(r, "resume")
                        return self._json(200, {"ok": True})
                self._json(404, {"error": "not found"})

        ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()


def main() -> None:
    rclpy.init()
    n = FleetBridge()
    try:
        rclpy.spin(n)
    finally:
        n.destroy_node()
        rclpy.shutdown()
