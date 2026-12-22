"""End-to-end check against a running Sentinel console (stdlib only: runs on any host that can reach it).

  python deploy/e2e_check.py --url http://127.0.0.1:8443                 # demo-mode console: replays both attacks
  python deploy/e2e_check.py --url http://127.0.0.1:8443 --approve      # ...and approves one held action with TOTP
  python deploy/e2e_check.py --url http://127.0.0.1:8443 --live         # live console: only health/status/metrics

What it proves, through the same HTTP API the console uses:
  1. /healthz and /metrics answer; autonomy level is reported
  2. camera_compromise -> incident for camera-7, gate ALLOW, quarantine_ip + release_session active,
     block_sim / hold_plc_writes pending for a person
  3. smf_hijack -> incident for AMR-2, gate ALLOW, safe_stop_robot active, smf_failover etc. pending
  4. (--approve) a pending action is approved by a named approver with a TOTP code (SENTINEL_TOTP_OT)
  5. a wrong TOTP code is refused
Exit code 0 = all checks passed.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request

RESULTS: list[tuple[str, bool, str]] = []


def http(url: str, timeout: float = 10) -> dict | str:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        raw = r.read().decode()
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def post(url: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body or {}).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())


def totp(secret: str, t: float | None = None) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    c = struct.pack(">Q", int((t or time.time()) // 30))
    h = hmac.new(key, c, hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""), flush=True)
    return ok


def wait_incident(base: str, entity: str, timeout: float) -> dict | None:
    t_end = time.time() + timeout
    while time.time() < t_end:
        st = http(f"{base}/api/status")
        for inc in reversed(st.get("incidents", [])):
            if inc.get("entity") == entity and inc.get("decision"):
                time.sleep(2)            # let Tier B proposals and read-backs land
                return inc
        time.sleep(1)
    return None


def attack(base: str, scenario: str, entity: str, want_actions: set[str], want_pending: set[str], timeout: float):
    print(f"\n== {scenario}")
    post(f"{base}/api/demo/{scenario}?speed=3")
    inc = wait_incident(base, entity, timeout)
    if not check(f"{entity} incident raised", inc is not None, "no incident within timeout" if inc is None else ""):
        return
    check("risk >= 70", inc["risk"] >= 70, f"risk {inc['risk']}")
    check("two independent evidence groups", sum(v >= 0.5 for v in inc["groups"].values()) >= 2, str(inc["groups"]))
    check("gate decision ALLOW", inc["decision"] == "ALLOW", inc["decision"])
    st = http(f"{base}/api/status")
    active = {a["action"]["type"] for a in st["active"] if a.get("incident") in (None, inc["id"])}
    check("autonomous actions active: " + ", ".join(sorted(want_actions)), want_actions <= active, ", ".join(sorted(active)))
    pend = {p["actions"][0]["type"] for p in st["pending"] if p.get("entity") == entity}
    check("held for a person: " + ", ".join(sorted(want_pending)), bool(want_pending & pend) if want_pending else True,
          ", ".join(sorted(pend)) or "none pending")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8443")
    ap.add_argument("--live", action="store_true", help="console runs --live: skip the demo replays")
    ap.add_argument("--approve", action="store_true", help="approve one pending action with SENTINEL_TOTP_OT")
    ap.add_argument("--approver", default="ot-oncall")
    ap.add_argument("--timeout", type=float, default=60)
    a = ap.parse_args()
    base = a.url.rstrip("/")

    print("== health")
    try:
        h = http(f"{base}/healthz")
    except (urllib.error.URLError, OSError) as e:
        check("console reachable", False, str(e))
        return 1
    check("console reachable", bool(h.get("ok")), f"level {h.get('level')}")
    m = http(f"{base}/metrics")
    check("metrics exported", "sentinel_autonomy_level" in m)
    st = http(f"{base}/api/status")
    check("Tier A runtimes loaded", bool(st.get("runtimes")), json.dumps(st.get("runtimes")))
    if a.live:
        print(f"\nlive console at level {st['level_name']}: events={st['stats'].get('events')} "
              f"p99={st['p99_ms']} ms. Use the live drills for attacks.")
    else:
        if st["level"] < 3:
            print(f"  note: console at level {st['level_name']}; autonomous checks expect AUTONOMOUS (3)")
        attack(base, "camera_compromise", "camera-7", {"quarantine_ip", "release_session"},
               {"block_sim", "hold_plc_writes"}, a.timeout)
        attack(base, "smf_hijack", "AMR-2", {"safe_stop_robot"},
               {"smf_failover", "rekey_cell", "tag_vm_quarantine"}, a.timeout)

    if a.approve and not a.live:
        print("\n== named approver + MFA")
        st = http(f"{base}/api/status")
        if check("a proposal is pending", bool(st["pending"])):
            pid = st["pending"][0]["id"]
            r = post(f"{base}/api/approve", {"id": pid, "approver": a.approver, "code": "000000"})
            check("wrong TOTP refused", not r.get("ok"), r.get("error", ""))
            secret = os.environ.get("SENTINEL_TOTP_OT")
            if check("SENTINEL_TOTP_OT available to the checker", bool(secret), "export it from sentinel.env"):
                r = post(f"{base}/api/approve", {"id": pid, "approver": a.approver, "code": totp(secret)})
                check(f"approved {st['pending'][0]['actions'][0]['type']} by {a.approver}", bool(r.get("ok")), str(r))

    n_ok = sum(ok for _, ok, _ in RESULTS)
    print(f"\n{n_ok}/{len(RESULTS)} checks passed")
    return 0 if n_ok == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
