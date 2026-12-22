"""Inspection AI (vision ML) on Intel AMX: classifies parts from the 24 cameras.

Model: training/train_vision.py (PyTorch, anywhere) -> models/vision.onnx -> OpenVINO IR / NNCF INT8.
Runtime: OpenVINO CPU plugin; on Xeon with AMX, INT8 and BF16 run on the AMX tiles. No GPU.

Endpoints
  POST /infer        raw 96x96 uint8 frame (camera_sim --transport http), headers X-Camera, X-Seq
  GET  /metrics      Prometheus: per-camera fps, mean confidence, defect rate, latency p99
  GET  /healthz
It also pulls RTSP streams (--rtsp camera-1=rtsp://...) and every 5 s publishes a *copy* of
per-camera health (`vision` events: mean_conf, dup_ratio, fps) for the Sentinel's AI domain.

  uvicorn apps.inspection.service:app --host 0.0.0.0 --port 8080
  env: MODELS_DIR=models  VISION_PRECISION=int8|bf16|f32  SENTINEL_MQTT_HOST=10.99.0.10
"""
from __future__ import annotations

import hashlib
import os
import sys
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from apps.camera.synth import CLASSES, SIZE  # noqa: E402
from apps.common import Publisher  # noqa: E402
from edgesentinel.events import Event  # noqa: E402


class VisionModel:
    def __init__(self, models_dir: Path, precision: str = "int8"):
        self.runtime = None
        xml = models_dir / ("vision_int8.xml" if precision == "int8" else "vision.xml")
        onnx = models_dir / "vision.onnx"
        try:
            import openvino as ov
            core = ov.Core()
            path = xml if xml.exists() else onnx
            cfg = {"PERFORMANCE_HINT": "LATENCY"}
            if precision in ("bf16", "int8"):
                cfg["INFERENCE_PRECISION_HINT"] = "bf16"
            self.m = core.compile_model(str(path), "CPU", cfg)
            self.runtime = f"openvino:{path.name}"
            self._run = lambda x: np.asarray(self.m(x)[0])
        except Exception:
            import onnxruntime as ort
            sess = ort.InferenceSession(str(onnx), providers=["CPUExecutionProvider"])
            name = sess.get_inputs()[0].name
            self.runtime = "onnxruntime"
            self._run = lambda x: np.asarray(sess.run(None, {name: x})[0])

    def predict(self, frame: np.ndarray) -> tuple[int, float]:
        x = (frame.astype(np.float32) / 255.0 - 0.5).reshape(1, 1, SIZE, SIZE)
        logits = self._run(x)[0]
        p = np.exp(logits - logits.max())
        p /= p.sum()
        k = int(p.argmax())
        return k, float(p[k])


class CameraStats:
    def __init__(self) -> None:
        self.conf: deque = deque(maxlen=200)
        self.hashes: deque = deque(maxlen=50)
        self.times: deque = deque(maxlen=200)
        self.defects = 0
        self.frames = 0

    def add(self, frame: np.ndarray, k: int, c: float) -> None:
        self.conf.append(c)
        self.hashes.append(hashlib.blake2b(frame.tobytes(), digest_size=8).hexdigest())
        self.times.append(time.time())
        self.frames += 1
        self.defects += int(k != 0)

    def window(self) -> dict:
        n = len(self.hashes)
        dup = 1 - len(set(self.hashes)) / n if n else 0.0
        t = list(self.times)
        fps = (len(t) - 1) / (t[-1] - t[0]) if len(t) > 1 and t[-1] > t[0] else 0.0
        return {"mean_conf": float(np.mean(self.conf)) if self.conf else 1.0, "dup_ratio": dup, "fps": fps,
                "frames": self.frames, "defects": self.defects}


MODELS = Path(os.environ.get("MODELS_DIR", Path(__file__).resolve().parent.parent.parent / "models"))
model = VisionModel(MODELS, os.environ.get("VISION_PRECISION", "int8"))
stats: dict[str, CameraStats] = defaultdict(CameraStats)
lat: deque = deque(maxlen=2000)
publish = Publisher("inspection-ai")
lock = threading.Lock()


def infer(cam: str, frame: np.ndarray) -> dict:
    t0 = time.perf_counter()
    k, c = model.predict(frame)
    lat.append((time.perf_counter() - t0) * 1000)
    with lock:
        stats[cam].add(frame, k, c)
    return {"camera": cam, "class": CLASSES[k], "confidence": round(c, 3)}


def reporter() -> None:
    while True:
        time.sleep(5)
        with lock:
            items = [(cam, st.window()) for cam, st in stats.items()]
        for cam, w in items:
            publish(Event("vision", "window", cam, data=w))


def rtsp_reader(cam: str, url: str) -> None:
    import cv2
    while True:
        cap = cv2.VideoCapture(url)
        while cap.isOpened():
            ok, img = cap.read()
            if not ok:
                break
            g = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            if g.shape != (SIZE, SIZE):
                g = cv2.resize(g, (SIZE, SIZE))
            infer(cam, g)
        time.sleep(2)


try:
    from fastapi import FastAPI, Request
    from fastapi.responses import PlainTextResponse

    app = FastAPI(title="Inspection AI")

    @app.on_event("startup")
    def _start() -> None:
        threading.Thread(target=reporter, daemon=True).start()
        for spec in filter(None, os.environ.get("RTSP_STREAMS", "").split(",")):
            cam, url = spec.split("=", 1)
            threading.Thread(target=rtsp_reader, args=(cam, url), daemon=True).start()

    @app.post("/infer")
    async def infer_ep(req: Request):
        body = await req.body()
        frame = np.frombuffer(body, dtype=np.uint8)
        if frame.size != SIZE * SIZE:
            return {"error": f"expected {SIZE * SIZE} bytes"}
        return infer(req.headers.get("x-camera", req.client.host if req.client else "?"), frame.reshape(SIZE, SIZE))

    @app.get("/metrics", response_class=PlainTextResponse)
    def metrics():
        out = [f'inspection_runtime_info{{runtime="{model.runtime}"}} 1',
               f"inspection_latency_p99_ms {np.percentile(lat, 99) if lat else 0:.3f}"]
        with lock:
            for cam, st in stats.items():
                w = st.window()
                for k in ("mean_conf", "dup_ratio", "fps", "frames", "defects"):
                    out.append(f'inspection_{k}{{camera="{cam}"}} {w[k]:.4f}')
        return "\n".join(out) + "\n"

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "runtime": model.runtime}
except ImportError:  # pragma: no cover
    app = None
