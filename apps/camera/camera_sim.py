"""Industrial camera simulator: streams synthetic parts to the inspection AI over private 5G.

Two transports:
  http  POST raw 96x96 frames to the inspection service (simple, no codecs)
  rtsp  pipe frames through ffmpeg (H.264) to MediaMTX; the inspection service pulls RTSP

To make the traffic cross the 5G user plane, send from the camera's UE address:
  python -m apps.camera.camera_sim --name camera-7 --bind-ip 10.45.0.17 --url http://10.30.0.10:8080
  # RTSP through UERANSIM's binder (LD_PRELOAD helper shipped with UERANSIM):
  nr-binder 10.45.0.17 python -m apps.camera.camera_sim --name camera-7 --transport rtsp --rtsp rtsp://10.30.0.11:8554/camera-7

--replay N    attacker-style frame replay (freezes the feed): the inspection AI's dup ratio rises
"""
from __future__ import annotations

import argparse
import http.client
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from apps.camera.synth import SIZE, make_part  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", default="camera-7")
    ap.add_argument("--transport", choices=["http", "rtsp"], default="http")
    ap.add_argument("--url", default="http://10.30.0.10:8080")
    ap.add_argument("--rtsp", default="rtsp://127.0.0.1:8554/camera-7")
    ap.add_argument("--bind-ip", default=None, help="UE IP (uesimtunX) to source traffic from")
    ap.add_argument("--fps", type=float, default=5)
    ap.add_argument("--defect-rate", type=float, default=0.08)
    ap.add_argument("--replay", type=int, default=0, help="repeat each frame N times (tamper drill)")
    ap.add_argument("--seconds", type=float, default=0, help="0 = forever")
    a = ap.parse_args(argv)
    rng = np.random.default_rng(abs(hash(a.name)) % 2**32)

    ff = None
    conn = None
    if a.transport == "rtsp":
        ff = subprocess.Popen(["ffmpeg", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "gray", "-s", f"{SIZE}x{SIZE}",
                               "-r", str(a.fps), "-i", "-", "-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency",
                               "-pix_fmt", "yuv420p", "-f", "rtsp", "-rtsp_transport", "tcp", a.rtsp], stdin=subprocess.PIPE)
    else:
        u = urlparse(a.url)
        conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=5,
                                          source_address=(a.bind_ip, 0) if a.bind_ip else None)
    t_end = time.time() + a.seconds if a.seconds else float("inf")
    seq = 0
    frame = None
    while time.time() < t_end:
        t0 = time.time()
        if frame is None or not a.replay or seq % max(a.replay, 1) == 0:
            label = 0 if rng.random() > a.defect_rate else int(rng.integers(1, 4))
            frame = make_part(label, rng)
        seq += 1
        try:
            if ff:
                ff.stdin.write(frame.tobytes())
            else:
                conn.request("POST", "/infer", body=frame.tobytes(),
                             headers={"Content-Type": "application/octet-stream", "X-Camera": a.name,
                                      "X-Seq": str(seq), "X-Shape": f"{SIZE}x{SIZE}"})
                r = conn.getresponse()
                r.read()
        except (OSError, http.client.HTTPException) as e:
            print(f"[{a.name}] send failed: {e}", file=sys.stderr)
            time.sleep(1)
            if conn:
                conn.close()
        time.sleep(max(0.0, 1 / a.fps - (time.time() - t0)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
