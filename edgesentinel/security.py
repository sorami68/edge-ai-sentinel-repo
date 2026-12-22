"""Security primitives: signing, TOTP (RFC 6238) for named approvers, model digests, attestation.

Only the Python standard library is used so the guard has a minimal dependency surface.
In production the signing key is sealed to the TDX VM (released by an attestation service)
and the approver secrets live in the HQ identity provider, not on the Sentinel.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------- signing
def load_key(env: str = "SENTINEL_SIGNING_KEY", path: str | None = None) -> bytes:
    v = os.environ.get(env)
    if v:
        return v.encode()
    p = Path(path or os.environ.get("SENTINEL_KEY_FILE", "var/sentinel.key"))
    if not p.exists():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(secrets.token_hex(32).encode())
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    return p.read_bytes().strip()


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def sign(obj: Any, key: bytes) -> str:
    return hmac.new(key, canonical(obj), hashlib.sha256).hexdigest()


def verify(obj: Any, sig: str, key: bytes) -> bool:
    return hmac.compare_digest(sign(obj, key), sig or "")


# ---------------------------------------------------------------- TOTP (RFC 6238)
def totp_now(secret_b32: str, t: float | None = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.upper() + "=" * (-len(secret_b32) % 8))
    counter = int((t if t is not None else time.time()) // step)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_verify(secret_b32: str, code: str, t: float | None = None, window: int = 1) -> bool:
    t = time.time() if t is None else t
    return any(hmac.compare_digest(totp_now(secret_b32, t + k * 30), str(code)) for k in range(-window, window + 1))


def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


# ---------------------------------------------------------------- model integrity
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_manifest(models_dir: Path, key: bytes) -> dict:
    files = {p.name: sha256_file(p) for p in sorted(models_dir.iterdir())
             if p.is_file() and p.name not in ("manifest.json",)}
    m = {"files": files, "created": time.time()}
    m["sig"] = sign({"files": files, "created": m["created"]}, key)
    (models_dir / "manifest.json").write_text(json.dumps(m, indent=2))
    return m


def check_manifest(models_dir: Path, key: bytes) -> tuple[bool, list[str]]:
    """Returns (ok, problems). A mismatch drops the guard to Monitor-only (ladder level 1)."""
    mp = models_dir / "manifest.json"
    if not mp.exists():
        return False, ["manifest.json missing"]
    m = json.loads(mp.read_text())
    problems = []
    if not verify({"files": m["files"], "created": m["created"]}, m.get("sig", ""), key):
        problems.append("manifest signature invalid")
    for name, digest in m["files"].items():
        p = models_dir / name
        if not p.exists():
            problems.append(f"{name}: missing")
        elif sha256_file(p) != digest:
            problems.append(f"{name}: digest mismatch")
    return (not problems), problems


# ---------------------------------------------------------------- attestation
def attestation_status() -> dict:
    """Best-effort local evidence that we run inside an Intel TDX confidential VM.

    Linux >= 6.7 exposes TDX quote generation through configfs-tsm (/sys/kernel/config/tsm/report)
    and the guest device /dev/tdx_guest. A real deployment sends the quote to a verifier
    (Intel Trust Authority or an on-prem verifier) and only then releases the signing key.
    SENTINEL_ATTESTATION=simulated|fail overrides for lab drills.
    """
    forced = os.environ.get("SENTINEL_ATTESTATION")
    if forced == "fail":
        return {"ok": False, "mode": "forced-fail", "detail": "attestation drill"}
    if forced == "simulated":
        return {"ok": True, "mode": "simulated", "detail": "lab: no TDX"}
    tdx = Path("/dev/tdx_guest").exists()
    tsm = Path("/sys/kernel/config/tsm/report").exists()
    if tdx:
        return {"ok": True, "mode": "tdx", "detail": f"tdx_guest present, configfs-tsm={'yes' if tsm else 'no'}"}
    return {"ok": True, "mode": "none", "detail": "not a TDX guest (lab/dev); treat as untrusted for autonomy > 2"}
