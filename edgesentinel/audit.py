"""Tamper-evident audit log: hash-chained, HMAC-signed JSON lines.

Every score escalation, gate decision, actuation, read-back, revert and ladder change is written
here. `sentinel audit verify` re-computes the chain. Ship the file to the HQ SIEM (copies only).
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any

from .security import canonical, sign, verify


class AuditLog:
    def __init__(self, path: str | Path, key: bytes, echo: bool = False) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = key
        self.echo = echo
        self._lock = threading.Lock()
        self.records: list[dict] = []
        self._prev = "0" * 64
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    self._prev = json.loads(line)["hash"]

    def write(self, kind: str, ts: float | None = None, **data: Any) -> dict:
        with self._lock:
            body = {"ts": ts if ts is not None else time.time(), "kind": kind, "data": data, "prev": self._prev}
            h = hashlib.sha256(canonical(body)).hexdigest()
            rec = {**body, "hash": h, "sig": sign(h, self.key)}
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, default=str) + "\n")
            self._prev = h
            self.records.append(rec)
            if self.echo:
                print(f"[audit] {kind}: {json.dumps(data, default=str)[:200]}")
            return rec


def verify_file(path: str | Path, key: bytes) -> tuple[bool, int, str]:
    prev = "0" * 64
    n = 0
    for n, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        rec = json.loads(line)
        body = {k: rec[k] for k in ("ts", "kind", "data", "prev")}
        if rec["prev"] != prev:
            return False, n, "chain broken"
        if hashlib.sha256(canonical(body)).hexdigest() != rec["hash"]:
            return False, n, "hash mismatch"
        if not verify(rec["hash"], rec["sig"], key):
            return False, n, "signature invalid"
        prev = rec["hash"]
    return True, n, "ok"
