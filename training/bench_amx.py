"""Benchmark the add-on's models on this CPU: FP32 vs BF16 (AMX) vs INT8 (AMX), OpenVINO runtime.

  python -m training.bench_amx                     # Tier A (upf, robot) + vision if present
  python -m training.bench_amx --llm http://127.0.0.1:8000/v3 --llm-model sentinel-narrator
Writes var/bench.json. On Xeon 4th gen+ the BF16/INT8 rows run on AMX tiles; elsewhere they fall
back to AVX-512/AVX2 and the report says so (amx_ready=false).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from edgesentinel.amx import report as amx_report  # noqa: E402


def bench_ov(path: Path, shape: tuple, hint: str | None, iters: int = 300) -> dict:
    import openvino as ov
    core = ov.Core()
    cfg = {"PERFORMANCE_HINT": "LATENCY"}
    if hint:
        cfg["INFERENCE_PRECISION_HINT"] = hint
    cm = core.compile_model(str(path), "CPU", cfg)
    x = np.random.rand(*shape).astype(np.float32)
    for _ in range(20):
        cm(x)
    t = []
    for _ in range(iters):
        t0 = time.perf_counter()
        cm(x)
        t.append((time.perf_counter() - t0) * 1000)
    t.sort()
    return {"p50_ms": round(t[len(t) // 2], 4), "p99_ms": round(t[int(.99 * (len(t) - 1))], 4)}


def bench_llm(endpoint: str, model: str, n: int = 5) -> dict:
    msgs = [{"role": "user", "content": "Explain in two sentences why a camera should never scan a PLC gateway."}]
    lat, toks = [], []
    for _ in range(n):
        body = json.dumps({"model": model, "messages": msgs, "max_tokens": 128, "temperature": 0}).encode()
        t0 = time.perf_counter()
        req = urllib.request.Request(endpoint.rstrip("/") + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=300) as r:
            j = json.loads(r.read())
        dt = time.perf_counter() - t0
        lat.append(dt)
        toks.append(j.get("usage", {}).get("completion_tokens", 0) / dt)
    return {"narrative_s_p50": round(sorted(lat)[n // 2], 2), "tokens_per_s": round(float(np.mean(toks)), 1)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", default=str(ROOT / "models"))
    ap.add_argument("--llm", default=None)
    ap.add_argument("--llm-model", default="sentinel-narrator")
    a = ap.parse_args(argv)
    md = Path(a.models)
    out = {"host": {k: v for k, v in amx_report().items() if k != "bench"}, "models": {}}
    specs = {"upf": (1, 10), "robot": (1, 8), "vision": (1, 1, 96, 96)}
    for name, shape in specs.items():
        rows = {}
        fp = md / f"{name}.xml"
        q = md / f"{name}_int8.xml"
        if fp.exists():
            rows["fp32"] = bench_ov(fp, shape, "f32")
            rows["bf16"] = bench_ov(fp, shape, "bf16")
        if q.exists():
            rows["int8"] = bench_ov(q, shape, "bf16")
        if rows:
            out["models"][name] = rows
            print(name, rows)
    if a.llm:
        out["llm"] = bench_llm(a.llm, a.llm_model)
        print("llm", out["llm"])
    p = ROOT / "var" / "bench.json"
    p.parent.mkdir(exist_ok=True)
    p.write_text(json.dumps(out, indent=2))
    print(f"-> {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
