"""AMR core (transport-independent): kinematics, path following, signed command channel, safety.

Used by: apps/amr/robot_node.py (UDP over private 5G), the ROS 2 node (apps/amr/ros2), and tests.

Command channel: JSON {type, seq, ts, body, sig}; sig = HMAC-SHA256(cell key, canonical(type,seq,ts,body)).
In a ROS 2 deployment SROS2 (DDS-Security, Enforce) authenticates participants as well; the HMAC
layer protects the fleet->robot hop that crosses the 5G user plane.

Vulnerability kept on purpose for the drills: `permissive=True` models legacy firmware that still
accepts *unsigned* velocity overrides. The rogue relay (S2) exploits it; the robot model sees the
unsigned commands and the path deviation. Fix = re-key the cell and disable permissive mode.

Safety function (independent of any AI): corridor check; > max_cross_track -> PROTECTIVE_STOP.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from dataclasses import dataclass, field


def canonical(d: dict) -> bytes:
    return json.dumps({k: d[k] for k in ("type", "seq", "ts", "body")}, sort_keys=True, separators=(",", ":")).encode()


def sign_cmd(key: bytes, type_: str, seq: int, body: dict, ts: float | None = None) -> dict:
    c = {"type": type_, "seq": seq, "ts": ts if ts is not None else time.time(), "body": body}
    c["sig"] = hmac.new(key, canonical(c), hashlib.sha256).hexdigest()
    return c


@dataclass
class AMRCore:
    name: str
    key: bytes
    path: list = field(default_factory=lambda: [(0.0, 0.0), (12.0, 0.0), (12.0, 6.0), (0.0, 6.0)])
    fleet_ips: tuple = ("10.30.0.20",)
    permissive: bool = False
    max_cross_track: float = 1.2
    cruise: float = 1.0

    def __post_init__(self) -> None:
        self.x, self.y, self.th = self.path[0][0], self.path[0][1], 0.0
        self.v = self.w = 0.0
        self.wp = 1
        self.mode = "RUN"                 # RUN | SAFE_STOP | PROTECTIVE_STOP
        self.last_seq = -1
        self.override: tuple[float, float, float] | None = None   # (v, w, until)
        self.cnt = {"cmds": 0, "unsigned": 0, "unknown_src": 0}
        self._v_prev = 0.0
        self.t = 0.0

    # ------------------------------------------------------------ commands
    def receive(self, cmd: dict, src: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        self.cnt["cmds"] += 1
        signed = False
        try:
            good = hmac.compare_digest(hmac.new(self.key, canonical(cmd), hashlib.sha256).hexdigest(), str(cmd.get("sig", "")))
            fresh = abs(now - float(cmd["ts"])) < 2.0 and int(cmd["seq"]) > self.last_seq
            signed = good and fresh
        except (KeyError, TypeError, ValueError):
            signed = False
        if src not in self.fleet_ips:
            self.cnt["unknown_src"] += 1
        if not signed:
            self.cnt["unsigned"] += 1
        t = cmd.get("type")
        if signed:
            self.last_seq = int(cmd["seq"])
            if t == "safe_stop":
                self.mode = "SAFE_STOP"
            elif t == "resume" and self.mode != "PROTECTIVE_STOP":
                self.mode = "RUN"
            elif t == "reset_protective" and self.mode == "PROTECTIVE_STOP":
                self.mode = "RUN"
            elif t == "rekey":
                self.key = bytes.fromhex(cmd["body"]["new_key"])
                self.permissive = False
            return True
        if self.permissive and t == "velocity":      # legacy firmware flaw
            b = cmd.get("body", {})
            self.override = (float(b.get("v", 0)), float(b.get("w", 0)), now + 0.5)
            return True
        return False

    # ------------------------------------------------------------ motion
    def _segment(self):
        a = self.path[self.wp - 1]
        b = self.path[self.wp % len(self.path)]
        return a, b

    def cross_track(self) -> tuple[float, float]:
        (ax, ay), (bx, by) = self._segment()
        dx, dy = bx - ax, by - ay
        L = math.hypot(dx, dy) or 1.0
        ct = ((self.x - ax) * dy - (self.y - ay) * dx) / L
        seg_th = math.atan2(dy, dx)
        he = (self.th - seg_th + math.pi) % (2 * math.pi) - math.pi
        return ct, he

    def step(self, dt: float, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        self.t += dt
        (ax, ay), (bx, by) = self._segment()
        ct, he = self.cross_track()
        if self.mode == "RUN":
            if self.override and now < self.override[2]:
                self.v, self.w = self.override[0], self.override[1]
            else:
                # pure pursuit toward a look-ahead point on the segment
                dx, dy = bx - ax, by - ay
                L = math.hypot(dx, dy) or 1.0
                s = ((self.x - ax) * dx + (self.y - ay) * dy) / L
                la = min(s + 1.0, L)
                tx, ty = ax + dx / L * la, ay + dy / L * la
                ang = math.atan2(ty - self.y, tx - self.x)
                err = (ang - self.th + math.pi) % (2 * math.pi) - math.pi
                self.v, self.w = self.cruise * max(0.2, math.cos(err)), 2.0 * err
                if math.hypot(bx - self.x, by - self.y) < 0.3:
                    self.wp = self.wp % len(self.path) + 1
            # certified safety function: leave the corridor -> protective stop
            if abs(ct) > self.max_cross_track:
                self.mode = "PROTECTIVE_STOP"
        if self.mode != "RUN":
            self.v, self.w = 0.0, 0.0
        self.x += self.v * math.cos(self.th) * dt
        self.y += self.v * math.sin(self.th) * dt
        self.th = (self.th + self.w * dt + math.pi) % (2 * math.pi) - math.pi
        acc = (self.v - self._v_prev) / dt if dt else 0.0
        self._v_prev = self.v
        gx, gy = bx - self.x, by - self.y
        dist = math.hypot(gx, gy) or 1.0
        progress = self.v * (math.cos(self.th) * gx + math.sin(self.th) * gy) / dist
        sample = {"cross_track": ct, "heading_err": he, "speed": self.v, "accel": acc, "progress": progress,
                  **self.cnt, "mode": self.mode, "x": round(self.x, 3), "y": round(self.y, 3), "ts": now}
        self.cnt = {"cmds": 0, "unsigned": 0, "unknown_src": 0}
        return sample
