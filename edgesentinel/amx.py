"""Intel AMX readiness report (bare metal Ubuntu, or a VM on VCF/ESX).

AMX reaches a guest only when: the host is Xeon 4th gen (Sapphire Rapids) or newer, the VM uses
virtual hardware version 20+ (vSphere 8.0 U1+ / VCF 5+/9), the guest kernel is >= 5.16 and the
EVC mode (if any) does not mask AMX. Inside the guest the CPU flags amx_tile/amx_bf16/amx_int8
must be visible. OpenVINO and PyTorch (oneDNN) then use AMX automatically for BF16 / INT8.
"""
from __future__ import annotations

import os
import platform
import time
from pathlib import Path


def cpu_flags() -> set[str]:
    p = Path("/proc/cpuinfo")
    if not p.exists():
        return set()
    for line in p.read_text().splitlines():
        if line.startswith("flags"):
            return set(line.split(":", 1)[1].split())
    return set()


def bench_matmul(n: int = 1024, iters: int = 20) -> dict:
    out = {}
    try:
        import torch
        a = torch.randn(n, n)
        b = torch.randn(n, n)
        for name, dt in (("fp32", torch.float32), ("bf16", torch.bfloat16)):
            x, y = a.to(dt), b.to(dt)
            torch.matmul(x, y)
            t = time.perf_counter()
            for _ in range(iters):
                torch.matmul(x, y)
            dtm = (time.perf_counter() - t) / iters
            out[f"torch_{name}_tflops"] = round(2 * n ** 3 / dtm / 1e12, 2)
        out["bf16_speedup"] = round(out["torch_bf16_tflops"] / max(out["torch_fp32_tflops"], 1e-9), 2)
    except Exception as e:
        out["torch"] = f"unavailable: {e}"
    return out


def report() -> dict:
    f = cpu_flags()
    amx = sorted(x for x in f if x.startswith("amx"))
    r = {
        "platform": platform.platform(),
        "kernel": platform.release(),
        "cpus": os.cpu_count(),
        "amx_flags": amx,
        "amx_ready": {"amx_tile", "amx_bf16", "amx_int8"} <= set(amx),
        "avx512_bf16": "avx512_bf16" in f,
        "tdx_guest": Path("/dev/tdx_guest").exists(),
        "hypervisor": "hypervisor" in f,
    }
    try:
        import openvino as ov
        core = ov.Core()
        r["openvino"] = ov.__version__ if hasattr(ov, "__version__") else "present"
        r["openvino_cpu_caps"] = list(core.get_property("CPU", "OPTIMIZATION_CAPABILITIES"))
    except Exception as e:
        r["openvino"] = f"unavailable: {e}"
    r["bench"] = bench_matmul()
    if not r["amx_ready"]:
        r["hint"] = ("No AMX flags. On VCF: VM hardware version >= 20, no EVC mask below Sapphire Rapids, "
                     "guest kernel >= 5.16 (Ubuntu 24.04 ok). On bare metal: Xeon 4th gen or newer.")
    return r
