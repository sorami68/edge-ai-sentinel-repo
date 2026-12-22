"""Summarise a LeRobot eval dir (eval_info.json) and add the CPU/AMX context of this host."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from edgesentinel.amx import cpu_flags  # noqa: E402

d = Path(sys.argv[1] if len(sys.argv) > 1 else "outputs/lerobot")
info = next(d.rglob("eval_info.json"), None)
if not info:
    sys.exit(f"no eval_info.json under {d}")
j = json.loads(info.read_text())
agg = j.get("aggregated", j.get("overall", {}))
rep = {"success_rate_pct": agg.get("pc_success"), "avg_sum_reward": agg.get("avg_sum_reward"),
       "eval_s": agg.get("eval_s"), "eval_ep_s": agg.get("eval_ep_s"),
       "amx": sorted(f for f in cpu_flags() if f.startswith("amx"))}
print(json.dumps(rep, indent=2))
(d / "amx_report.json").write_text(json.dumps(rep, indent=2))
