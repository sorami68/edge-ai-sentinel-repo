"""Policy gate: the only path from a proposal to the plant.

Checks (in the order shown on the demo dock):
  1. Proposer attested and signed
  2. Prompt screened, no injection          (for Tier B proposals)
  3. Typed action in the allow-list          (never-list -> DENY)
  4. Single-target, reversible, with TTL
  5. Two independent signals
  6. Rate limit (5/hour) and circuit breaker
  7. Autonomy level permits

Outcome: ALLOW (run now, TTL armed), HOLD (queue for a named approver with MFA) or DENY.
The same logic is expressed in deploy/opa/gate.rego for teams that run OPA as the gate;
tests/test_gate.py keeps both in step.
"""
from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field

from .actions import ACTION_SCHEMA, Proposal
from .ladder import Ladder
from .security import verify


@dataclass
class Decision:
    decision: str                      # ALLOW | HOLD | DENY
    checks: list[tuple[str, bool, str]] = field(default_factory=list)
    ttl_s: int = 0

    def failed(self) -> list[str]:
        return [n for n, ok, _ in self.checks if not ok]


class Gate:
    def __init__(self, cfg: dict, key: bytes, ladder: Ladder):
        g = cfg["sentinel"]["gate"]
        self.allowed = set(g["allowed_autonomous"])
        self.person_only = set(g["person_only"])
        self.never = set(g["never"])
        self.ttl = int(g["ttl_s"])
        self.rate = int(g["rate_limit_per_hour"])
        self.cb_entities = int(g["circuit_breaker"]["entities"])
        self.cb_window = float(g["circuit_breaker"]["window_s"])
        self.two = bool(g["require_two_signals"])
        self.group_of = {s: grp for grp, srcs in g["independent_sources"].items() for s in srcs}
        self.key = key
        self.ladder = ladder
        self.allowed_times: deque[float] = deque()
        self.alert_last: dict[str, float] = {}     # entity -> last alert ts
        self.breaker_open_until = 0.0
        self.attestation_ok = True
        self.opa_url = g.get("opa_url") or ""

    # --------------------------------------------------------------- circuit breaker input
    def note_alert(self, ts: float, entity: str) -> bool:
        """Count alerting *entities* in the window; returns True if the breaker just tripped.
        One attacked device raising many alerts is an incident, not a burst. Many devices
        alerting at once is the pattern used to exhaust automatic actions."""
        self.alert_last[entity] = ts
        for e in [e for e, t in self.alert_last.items() if ts - t > self.cb_window]:
            del self.alert_last[e]
        if len(self.alert_last) >= self.cb_entities and ts >= self.breaker_open_until:
            self.breaker_open_until = ts + 3600
            return True
        return False

    # --------------------------------------------------------------- decision
    def evaluate(self, p: Proposal, now: float | None = None, screened: tuple[bool, str] = (True, "")) -> Decision:
        now = time.time() if now is None else now
        c: list[tuple[str, bool, str]] = []

        sig_ok = verify(p.body(), p.sig, self.key)
        c.append(("Proposer attested and signed", sig_ok and self.attestation_ok,
                  "signature ok" if sig_ok else "bad signature"))

        c.append(("Prompt screened · no injection", screened[0], screened[1] or "clean"))

        types = [a.type for a in p.actions]
        never = [t for t in types if t in self.never or t not in ACTION_SCHEMA]
        if never:
            c.append(("Typed action in allow-list", False, f"forbidden: {', '.join(never)}"))
            return Decision("DENY", c)
        auto = all(t in self.allowed for t in types)
        c.append(("Typed action in allow-list", True,
                  "autonomous allow-list" if auto else "person-only action"))

        entities = {a.entity for a in p.actions}
        reversible = all(ACTION_SCHEMA[t]["reversible"] for t in types)
        c.append(("Single-target, reversible, with TTL", len(entities) == 1 and reversible,
                  f"target={','.join(sorted(entities))} ttl={self.ttl}s"))

        groups = {self.group_of.get(e.get("source", ""), e.get("source", "")) for e in p.evidence
                  if float(e.get("score", 0)) >= 0.5}
        two_ok = (len(groups) >= 2) or not self.two
        c.append(("Two independent signals", two_ok, ", ".join(sorted(groups)) or "none"))

        while self.allowed_times and now - self.allowed_times[0] > 3600:
            self.allowed_times.popleft()
        rate_ok = len(self.allowed_times) < self.rate
        breaker_ok = now >= self.breaker_open_until
        c.append(("Rate limit and circuit breaker", rate_ok and breaker_ok,
                  f"{len(self.allowed_times)}/{self.rate} this hour" + ("" if breaker_ok else "; breaker OPEN")))

        lvl = self.ladder.level
        c.append(("Autonomy level permits", lvl >= 3, f"level {lvl} {self.ladder.name}"))

        if lvl <= 1 or not screened[0]:
            # Monitor-only / quarantined, or a proposal built on injected text: refuse outright
            return Decision("DENY", c)
        if all(ok for _, ok, _ in c) and auto and p.proposer == "tier-a-playbook":
            if self.opa_url:
                ok, why = self._opa(p, sig_ok, groups, screened[0], now)
                c.append(("OPA co-signature", ok, why))
                if not ok:
                    return Decision("HOLD", c)
            self.allowed_times.append(now)
            return Decision("ALLOW", c, self.ttl)
        return Decision("HOLD", c)

    def _opa(self, p: Proposal, sig_ok: bool, groups: set, screened: bool, now: float) -> tuple[bool, str]:
        """Second, independent gate (deploy/opa/gate.rego). Fails closed: no answer -> HOLD."""
        import json
        import urllib.request
        inp = {"input": {"proposal": {**p.body(), "evidence": p.evidence}, "signature_valid": sig_ok,
                         "attested": self.attestation_ok, "screened": screened, "level": self.ladder.level,
                         "allowed_last_hour": len(self.allowed_times), "breaker_open": now < self.breaker_open_until}}
        try:
            req = urllib.request.Request(self.opa_url, data=json.dumps(inp, default=str).encode(),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=2) as r:
                res = json.loads(r.read()).get("result", {})
            return res.get("decision") == "ALLOW", f"opa: {res.get('decision')}"
        except Exception as e:
            return False, f"opa unreachable: {e.__class__.__name__}"
