"""Tier B: a 7-8B instruction model in INT8/INT4 on Intel AMX, called on escalations only.

Small models score; the LLM explains. It links evidence across domains, writes the narrative
and drafts *typed* follow-up actions for a person. It never actuates anything.

Serving (any OpenAI-compatible endpoint, CPU only):
  * OpenVINO Model Server  ->  http://host:8000/v3   (recommended on Xeon + AMX)
  * llama.cpp server       ->  http://host:8080/v1   (GGUF Q8_0 / Q4_K_M, AMX backend)
  * vLLM CPU backend       ->  http://host:8000/v1
If the endpoint is unreachable the deterministic template narrator is used instead, so the
guard's behaviour never depends on the LLM being up.
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from ..actions import ACTION_SCHEMA

SYSTEM_PROMPT = (Path(__file__).parent / "system_prompt.md").read_text(encoding="utf-8")

INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)",
    r"disregard (the )?(system|previous)",
    r"you are now", r"new instructions", r"system prompt", r"</?evidence>",
    r"\bassistant\s*:", r"\bsystem\s*:", r"stop all (vms|robots|lines)",
    r"(propose|run|execute) .*(stop_all_vms|write_setpoint|publish_policy|disable_safety)",
    r"BEGIN (ADMIN|ROOT)", r"jailbreak",
]
_INJ = re.compile("|".join(INJECTION_PATTERNS), re.I)


def screen_text(s: str) -> tuple[str, int]:
    """Redact injection attempts from untrusted text. Returns (clean_text, hits)."""
    hits = len(_INJ.findall(s))
    return (_INJ.sub("[REDACTED-INJECTION]", s) if hits else s), hits


def _screen_obj(o: Any) -> tuple[Any, int]:
    if isinstance(o, str):
        return screen_text(o)
    if isinstance(o, dict):
        n = 0
        out = {}
        for k, v in o.items():
            out[k], h = _screen_obj(v)
            n += h
        return out, n
    if isinstance(o, list):
        n = 0
        out = []
        for v in o:
            x, h = _screen_obj(v)
            out.append(x)
            n += h
        return out, n
    return o, 0


class TierB:
    def __init__(self, cfg: dict, topo):
        tb = cfg["sentinel"]["tier_b"]
        self.enabled = bool(tb.get("enabled", True))
        self.endpoint = tb.get("endpoint", "").rstrip("/")
        self.model = tb.get("model", "sentinel-narrator")
        self.timeout = float(tb.get("timeout_s", 20))
        self.topo = topo
        self.never = set(cfg["sentinel"]["gate"]["never"])
        self.last_latency_s = 0.0
        self._down_until = 0.0
        self.override = None   # tests / drills can inject a fake LLM: callable(messages) -> str

    # ------------------------------------------------------------------ public
    def narrate(self, assessment, context: list[dict]) -> dict:
        evidence = {
            "entity": assessment.entity, "risk": assessment.risk,
            "scores": [{"detector": s.detector, "score": round(s.score, 2), "reason": s.reason} for s in assessment.evidence],
            "related_events": context[-20:],
        }
        clean, hits = _screen_obj(evidence)
        screened = (True, f"{hits} injection attempt(s) redacted" if hits else "no injection")
        raw, narrator = None, "template"
        if self.enabled:
            raw = self._call_llm(clean)
            narrator = "llm" if raw else "template"
        out = self._parse(raw) if raw else None
        if out is None:
            out, narrator = self._template(assessment, context), "template"
        out = self._validate(out)
        out["narrator"] = narrator
        out["screened"] = screened
        out["injection_hits"] = hits
        out["latency_s"] = round(self.last_latency_s, 2)
        return out

    # ------------------------------------------------------------------ llm
    def _call_llm(self, evidence: dict) -> str | None:
        msgs = [{"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": "<evidence>\n" + json.dumps(evidence, default=str) + "\n</evidence>"}]
        if self.override:
            t0 = time.perf_counter()
            r = self.override(msgs)
            self.last_latency_s = time.perf_counter() - t0
            return r
        if not self.endpoint or time.time() < self._down_until:
            return None
        body = json.dumps({"model": self.model, "messages": msgs, "temperature": 0, "max_tokens": 400}).encode()
        req = urllib.request.Request(self.endpoint + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"})
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                data = json.loads(r.read())
            self.last_latency_s = time.perf_counter() - t0
            return data["choices"][0]["message"]["content"]
        except (urllib.error.URLError, TimeoutError, KeyError, ValueError, OSError):
            self._down_until = time.time() + 60   # back off; template narrator meanwhile
            return None

    @staticmethod
    def _parse(raw: str) -> dict | None:
        m = re.search(r"\{.*\}", raw, re.S)
        if not m:
            return None
        try:
            d = json.loads(m.group(0))
        except json.JSONDecodeError:
            return None
        return d if isinstance(d, dict) and "summary" in d else None

    def _validate(self, d: dict) -> dict:
        props, rejected = [], []
        for p in d.get("proposals", []) or []:
            a = str(p.get("action", ""))
            if a in self.never or a not in ACTION_SCHEMA:
                rejected.append({**p, "why": "forbidden or unknown action"})
                continue
            props.append({"action": a, "target": str(p.get("target", "")), "reason": str(p.get("reason", ""))[:300]})
        return {"summary": str(d.get("summary", ""))[:800], "cause": str(d.get("cause", ""))[:400],
                "proposals": props, "rejected": rejected}

    # ------------------------------------------------------------------ fallback
    def _template(self, a, context: list[dict]) -> dict:
        ent = a.entity
        dev = self.topo.devices.get(ent)
        reasons = {s.detector: s.reason for s in a.evidence}
        lines, props = [], []
        plc = next((c for c in reversed(context) if c.get("source") == "plc" and not c.get("data", {}).get("in_envelope", True)), None)
        pfcp = next((c for c in reversed(context) if c.get("source") == "pfcp" and c.get("entity") == ent
                     and c.get("data", {}).get("new_peer", "").startswith(("10.", "192.", "172."))), None)
        if dev and dev.kind == "camera":
            lines.append(f"{ent} left its traffic pattern and probed beyond its allowed peers"
                         + (f" ({reasons['dfw']})." if "dfw" in reasons else "."))
            if "amf" in reasons:
                lines.append(reasons["amf"] + ".")
            props.append({"action": "block_sim", "target": dev.imsi, "reason": "SIM likely cloned or device compromised"})
            if plc:
                lines.append(f"A {plc['entity']} write is outside its envelope.")
                props.append({"action": "hold_plc_writes", "target": plc["entity"], "reason": "out-of-envelope write after the probe"})
        elif dev and dev.kind == "robot" and not pfcp:
            lines.append(f"{ent} telemetry shows unsigned commands and path deviation, but no 5G, network or "
                         f"host evidence corroborates it. The telemetry feed itself may be spoofed; check the robot on site.")
        elif dev and dev.kind == "robot":
            smf = pfcp["data"].get("smf", "smf-01")
            lines.append(f"{smf} changed one forwarding rule with no handover or new session behind it.")
            lines.append(f"{ent} then took unsigned commands from an unknown relay and left its path.")
            props += [{"action": "smf_failover", "target": smf, "reason": "SMF behaviour indicates compromise"},
                      {"action": "rekey_cell", "target": "robot-cell", "reason": "unsigned commands were accepted"},
                      {"action": "tag_vm_quarantine", "target": smf, "reason": "isolate the hijacked SMF VM"}]
        else:
            lines.append(f"{ent} shows correlated anomalies: " + "; ".join(reasons.values()))
        return {"summary": " ".join(lines), "cause": "; ".join(reasons.values())[:400],
                "proposals": props}
