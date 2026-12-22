"""Self-preservation ladder: the guard can lose autonomy, never take it.

  3  AUTONOMOUS   reversible, single-target actions through the gate
  2  PROPOSALS    every action held for a person
  1  MONITOR      scores and alerts; no proposals
  0  QUARANTINED  self-quarantined; standby takes over

Automatic transitions only go DOWN. Going up needs a named person (TOTP), a fresh
attestation and a clean model manifest ("back up only by a named person, after re-attestation").
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

NAMES = {3: "AUTONOMOUS", 2: "PROPOSALS", 1: "MONITOR", 0: "QUARANTINED"}


@dataclass
class Ladder:
    level: int = 3
    history: list[dict] = field(default_factory=list)
    on_change: object = None   # callable(old, new, reason, who)

    @property
    def name(self) -> str:
        return NAMES[self.level]

    def demote(self, to: int, reason: str, ts: float | None = None) -> bool:
        if to >= self.level:
            return False
        old, self.level = self.level, to
        self._record(old, to, reason, "sentinel", ts)
        return True

    def restore(self, to: int, approver: str, mfa_ok: bool, attestation_ok: bool, manifest_ok: bool,
                ts: float | None = None) -> tuple[bool, str]:
        if to <= self.level:
            return False, "not an increase"
        if not mfa_ok:
            return False, "approver MFA failed"
        if not attestation_ok:
            return False, "re-attestation failed"
        if not manifest_ok:
            return False, "model manifest not clean"
        old, self.level = self.level, to
        self._record(old, to, "restored by named person after re-attestation", approver, ts)
        return True, "ok"

    def _record(self, old: int, new: int, reason: str, who: str, ts: float | None) -> None:
        rec = {"ts": ts or time.time(), "from": NAMES[old], "to": NAMES[new], "reason": reason, "by": who}
        self.history.append(rec)
        if callable(self.on_change):
            self.on_change(old, new, reason, who)
