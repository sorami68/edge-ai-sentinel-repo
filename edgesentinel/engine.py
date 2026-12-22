"""The Sentinel engine: copies in -> Tier A -> correlator -> gate -> adapters (+ Tier B on escalation).

Time comes from the events themselves, so the same engine runs in real time on the live lab and
in compressed virtual time in the lite simulator and the tests.
"""
from __future__ import annotations

import os
import time
import uuid
from collections import deque
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from .actions import ACTION_SCHEMA, Action, Proposal, playbook
from .actuators import Actuators
from .audit import AuditLog
from .config import Topology
from .correlator import Assessment, Correlator
from .detectors import TierA
from .events import Event
from .gate import Gate
from .ladder import Ladder
from .llm import TierB
from .security import attestation_status, check_manifest, load_key, sign, totp_verify

CONTEXT_SOURCES = {"amf", "pfcp", "plc", "dfw", "idps", "suricata", "hyperarmor"}


class Sentinel:
    def __init__(self, cfg: dict, models_dir: Path | None = None, audit_path: str | None = None,
                 key: bytes | None = None, echo: bool = False):
        self.cfg = cfg
        sc = cfg["sentinel"]
        root = Path(cfg.get("_root", "."))
        self.key = key or load_key(path=str(root / "var" / "sentinel.key"))
        self.audit = AuditLog(audit_path or (root / cfg["audit"]["path"]), self.key, echo=echo)
        self.topo = Topology(cfg)
        self.tier_a = TierA(cfg, self.topo, models_dir)
        self.correlator = Correlator(cfg)
        self.ladder = Ladder(level=int(sc.get("start_level", 3)))
        self.ladder.on_change = lambda o, n, r, w: self.audit.write("ladder", self.now, frm=o, to=n, reason=r, by=w)
        self.gate = Gate(cfg, self.key, self.ladder)
        self.act = Actuators(cfg)
        self.tier_b = TierB(cfg, self.topo)
        self.alert_thr = float(sc["tier_a"]["alert_threshold"])
        self.escalate = int(sc["correlator"]["escalate_risk"])
        self.corroboration_s = float(sc["correlator"].get("corroboration_s", 10))
        self.lone: dict[tuple[str, str], deque] = {}
        self.approvers = {a["id"]: a for a in sc.get("approvers", [])}

        self.now = time.time()
        self.context: deque[dict] = deque(maxlen=500)
        self.incidents: list[dict] = []
        self.pending: dict[str, dict] = {}        # proposal id -> {proposal, incident}
        self.active: dict[str, dict] = {}         # action id -> {action, expires, confirmed, incident}
        self.handled: dict[str, float] = {}       # entity -> ts of last incident
        self.flagged_feeds: set[str] = set()
        self.listeners: list[Callable[[str, dict], None]] = []
        self._next_integrity = 0.0
        self.stats = {"events": 0, "scores": 0, "alerts": 0}
        self._startup_checks()

    # ================================================================ self-preservation
    def _startup_checks(self) -> None:
        att = attestation_status()
        self.gate.attestation_ok = att["ok"]
        self.audit.write("startup", self.now, attestation=att, runtimes=self.tier_a.runtimes())
        if not att["ok"]:
            self.ladder.demote(0, f"TDX attestation failed: {att['detail']}", self.now)
        self.integrity_check(self.now)

    def integrity_check(self, now: float) -> bool:
        ok, problems = check_manifest(self.tier_a.models_dir, self.key)
        if not ok:
            self.ladder.demote(1, "Digest mismatch at load: Monitor-only (" + "; ".join(problems)[:200] + ")", now)
        self._next_integrity = now + 30
        return ok

    def emit(self, kind: str, data: dict) -> None:
        for fn in self.listeners:
            try:
                fn(kind, data)
            except Exception:
                pass

    # ================================================================ ingest
    def ingest(self, ev: Event) -> None:
        self.now = ev.ts
        self.stats["events"] += 1
        self.tick(ev.ts)
        if ev.source in CONTEXT_SOURCES:
            self.context.append({"ts": ev.ts, "source": ev.source, "kind": ev.kind,
                                 "entity": ev.entity or self.topo.name_of(ev.ip), "data": ev.data})
        if self.ladder.level == 0:
            return    # self-quarantined: standby guard has taken over
        for s in self.tier_a.handle(ev):
            self.stats["scores"] += 1
            if s.score >= self.alert_thr and not self._contained(s.entity):
                self.stats["alerts"] += 1
                self.emit("alert", {"entity": s.entity, "detector": s.detector, "score": round(s.score, 2), "reason": s.reason, "ts": s.ts})
                if self.gate.note_alert(s.ts, s.entity):
                    self.ladder.demote(2, "Alert burst: rate limit holds, circuit breaker trips", s.ts)
            a = self.correlator.add(s)
            self.emit("risk", {"entity": a.entity, "risk": a.risk, "groups": a.groups, "ts": s.ts})
            self._on_assessment(a, s.ts, s)

    def _contained(self, entity: str) -> bool:
        """Entities already under an active action do not feed the circuit breaker again."""
        return any(r["action"].entity == entity for r in self.active.values())

    def tick(self, now: float) -> None:
        if now >= self._next_integrity:
            self.integrity_check(now)
        for aid, rec in list(self.active.items()):
            if rec["expires"] and not rec["confirmed"] and now >= rec["expires"]:
                a: Action = rec["action"]
                res = self.act.revert(a)
                self.audit.write("ttl_revert", now, action=a.to_dict(), result=res)
                self.emit("revert", {"action": a.to_dict(), "ts": now})
                del self.active[aid]

    # ================================================================ decisions
    def _on_assessment(self, a: Assessment, now: float, s=None) -> None:
        last = self.handled.get(a.entity)
        if last is not None and now - last < self.correlator.window:
            return
        strong = a.strong_groups
        if a.risk >= self.escalate and len(strong) >= 2:
            self._incident(a, now, two_signal=True)
            return
        if len(strong) == 1 and s is not None and s.score >= 0.85 and a.entity in self.topo.devices:
            # One feed screams, nothing corroborates. Wait `corroboration_s` for a second signal;
            # if the lone signal persists, hold for a person and flag the feed.
            key = (a.entity, strong[0])
            hits = self.lone.setdefault(key, deque(maxlen=50))
            hits.append(now)
            while hits and now - hits[0] > 3 * self.corroboration_s:
                hits.popleft()
            if len(hits) >= 3 and now - hits[0] >= self.corroboration_s:
                self._incident(a, now, two_signal=False)

    def _sign(self, p: Proposal) -> Proposal:
        p.sig = sign(p.body(), self.key)
        return p

    def _incident(self, a: Assessment, now: float, two_signal: bool) -> None:
        self.handled[a.entity] = now
        inc: dict[str, Any] = {"id": uuid.uuid4().hex[:8], "ts": now, "entity": a.entity, "risk": a.risk,
                               "groups": {k: round(v, 2) for k, v in a.groups.items()},
                               "evidence": [{"detector": s.detector, "source": s.source, "score": round(s.score, 2),
                                             "reason": s.reason, "features": s.features} for s in a.evidence],
                               "timeline": [], "level": self.ladder.name}
        self.incidents.append(inc)
        self.audit.write("escalation", now, entity=a.entity, risk=a.risk, groups=inc["groups"])

        if self.ladder.level <= 1:
            inc["decision"] = "ALERT_ONLY"
            inc["timeline"].append((now, f"Level {self.ladder.name}: scores and alerts only"))
            self.emit("incident", inc)
            return

        if not two_signal:
            src = max(a.groups, key=a.groups.get)
            self.flagged_feeds.add(src)
            inc["timeline"].append((now, f"Two-signal rule fails: only '{src}' evidence. Held for a person; feed flagged"))

        # ---- fast path: Tier A playbook through the gate
        acts = playbook(self.topo, a.entity)
        if acts:
            p = self._sign(Proposal(a.entity, acts, a.risk, inc["evidence"], "tier-a-playbook", ts=now))
            d = self.gate.evaluate(p, now)
            inc["decision"] = d.decision
            inc["checks"] = d.checks
            inc["proposal"] = p.id
            self.audit.write("gate", now, proposal=p.body(), decision=d.decision, checks=d.checks)
            inc["timeline"].append((now, f"Gate {d.decision}: " + " + ".join(x.type for x in acts)))
            if d.decision == "ALLOW":
                self._execute(p, inc, now, ttl=d.ttl_s, by="gate")
            elif d.decision == "HOLD":
                self.pending[p.id] = {"proposal": p, "incident": inc["id"]}

        # ---- Tier B: narrative + wider actions for a person (escalations only)
        nb = self.tier_b.narrate(a, list(self.context))
        inc["narrative"] = nb
        self.audit.write("tier_b", now, entity=a.entity, narrator=nb["narrator"], summary=nb["summary"],
                         proposals=nb["proposals"], rejected=nb["rejected"], screened=nb["screened"])
        for r in nb["rejected"]:
            inc["timeline"].append((now, f"LLM overreach refused by gate: {r.get('action')}"))
        for pr in nb["proposals"]:
            act = Action(pr["action"], pr["target"], a.entity, {"reason": pr["reason"]})
            p = self._sign(Proposal(a.entity, [act], a.risk, inc["evidence"], "tier-b-llm", pr["reason"], ts=now))
            d = self.gate.evaluate(p, now, screened=nb["screened"])
            self.audit.write("gate", now, proposal=p.body(), decision=d.decision, checks=d.checks)
            if d.decision == "HOLD":
                self.pending[p.id] = {"proposal": p, "incident": inc["id"]}
                inc["timeline"].append((now, f"Held for a named approver: {pr['action']}({pr['target']})"))
        self.emit("incident", inc)

    def _execute(self, p: Proposal, inc: dict, now: float, ttl: int, by: str) -> None:
        for a in p.actions:
            try:
                res = self.act.apply(a)
                ok = self.act.verify(a)
            except Exception as e:     # adapter failure never cascades into a wider action
                res, ok = {"ok": False, "error": str(e)}, False
            auto = ACTION_SCHEMA[a.type]["auto_revert"]
            self.active[a.id] = {"action": a, "expires": (now + ttl) if (ttl and auto) else 0,
                                 "confirmed": by != "gate", "incident": inc["id"], "by": by}
            self.audit.write("actuate", now, action=a.to_dict(), by=by, result=res, readback=ok)
            inc["timeline"].append((now, f"{a.type}({a.target}) -> {'read-back OK' if ok else 'READ-BACK FAILED'}"))
        if by == "gate":
            inc["contained_at"] = now

    # ================================================================ people
    def _mfa(self, approver: str, code: str) -> bool:
        ap = self.approvers.get(approver)
        if not ap:
            return False
        secret = os.environ.get(ap.get("totp_secret_env", ""), "")
        return bool(secret) and totp_verify(secret, code, t=time.time())

    def approve(self, proposal_id: str, approver: str, code: str) -> dict:
        item = self.pending.get(proposal_id)
        if not item:
            return {"ok": False, "error": "unknown proposal"}
        if not self._mfa(approver, code):
            self.audit.write("approval_denied", self.now, proposal=proposal_id, approver=approver)
            return {"ok": False, "error": "MFA failed"}
        p: Proposal = item["proposal"]
        if any(x.type in self.gate.never for x in p.actions):
            return {"ok": False, "error": "forbidden action cannot be approved"}
        inc = next(i for i in self.incidents if i["id"] == item["incident"])
        self.audit.write("approved", self.now, proposal=p.body(), approver=approver)
        self._execute(p, inc, self.now, ttl=0, by=approver)
        del self.pending[proposal_id]
        return {"ok": True}

    def reject(self, proposal_id: str, approver: str, code: str) -> dict:
        if proposal_id not in self.pending or not self._mfa(approver, code):
            return {"ok": False}
        self.audit.write("rejected", self.now, proposal=proposal_id, approver=approver)
        del self.pending[proposal_id]
        return {"ok": True}

    def confirm(self, action_id: str, approver: str, code: str) -> dict:
        rec = self.active.get(action_id)
        if not rec or not self._mfa(approver, code):
            return {"ok": False}
        rec["confirmed"] = True
        self.audit.write("confirmed", self.now, action=rec["action"].to_dict(), approver=approver)
        return {"ok": True}

    def restore_level(self, to: int, approver: str, code: str) -> tuple[bool, str]:
        att = attestation_status()
        ok_m, _ = check_manifest(self.tier_a.models_dir, self.key)
        self.gate.attestation_ok = att["ok"]
        r = self.ladder.restore(to, approver, self._mfa(approver, code), att["ok"], ok_m, self.now)
        if r[0] and to >= 3:
            self.gate.breaker_open_until = 0.0
        return r

    # ================================================================ views
    def status(self) -> dict:
        return {"level": self.ladder.level, "level_name": self.ladder.name, "ladder": self.ladder.history[-10:],
                "runtimes": self.tier_a.runtimes(), "p99_ms": round(self.tier_a.p99_ms(), 3),
                "stats": self.stats, "pending": [{"id": k, **v["proposal"].body()} for k, v in self.pending.items()],
                "active": [{"id": k, "action": v["action"].to_dict(), "expires": v["expires"], "confirmed": v["confirmed"],
                            "incident": v.get("incident")}
                           for k, v in self.active.items()],
                "incidents": [_jsonable(i) for i in self.incidents[-20:]], "flagged_feeds": sorted(self.flagged_feeds)}


def _jsonable(o: Any) -> Any:
    if isinstance(o, dict):
        return {k: _jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_jsonable(v) for v in o]
    if hasattr(o, "__dataclass_fields__"):
        return asdict(o)
    return o
