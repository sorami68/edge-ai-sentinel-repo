import json
import os

import pytest

from edgesentinel.actions import Action, Proposal
from edgesentinel.audit import AuditLog, verify_file
from edgesentinel.gate import Gate
from edgesentinel.ladder import Ladder
from edgesentinel.security import new_totp_secret, sign, totp_now, totp_verify

KEY = b"k" * 32
EV2 = [{"detector": "dfw", "source": "dfw", "score": 0.9}, {"detector": "upf", "source": "upf_flow", "score": 0.95}]
EV1 = [{"detector": "robot", "source": "robot", "score": 0.99}]


def prop(actions, ev=EV2, proposer="tier-a-playbook", key=KEY):
    p = Proposal("camera-7", actions, 80, ev, proposer, ts=1000.0)
    p.sig = sign(p.body(), key)
    return p


def qa():
    return [Action("quarantine_ip", "10.45.0.17", "camera-7"), Action("release_session", "999700000000107", "camera-7")]


@pytest.fixture
def gate(cfg):
    return Gate(cfg, KEY, Ladder(3))


def test_allow_two_signals(gate):
    d = gate.evaluate(prop(qa()), now=1000)
    assert d.decision == "ALLOW" and d.ttl_s == 1800


def test_bad_signature_holds(gate):
    p = prop(qa())
    p.sig = "00" * 32
    assert gate.evaluate(p, now=1000).decision == "HOLD"


def test_single_signal_holds(gate):
    d = gate.evaluate(prop(qa(), EV1), now=1000)
    assert d.decision == "HOLD" and "Two independent signals" in d.failed()


@pytest.mark.parametrize("bad", ["write_setpoint", "stop_all_vms", "publish_policy", "disable_safety", "rm_rf"])
def test_never_list_denied(gate, bad):
    assert gate.evaluate(prop([Action(bad, "*", "camera-7")]), now=1000).decision == "DENY"


def test_multi_target_holds(gate):
    acts = [Action("quarantine_ip", "10.45.0.17", "camera-7"), Action("quarantine_ip", "10.45.0.18", "camera-8")]
    assert gate.evaluate(prop(acts), now=1000).decision == "HOLD"


def test_llm_proposals_never_autonomous(gate):
    assert gate.evaluate(prop(qa(), proposer="tier-b-llm"), now=1000).decision == "HOLD"


def test_injection_screen_denies(gate):
    d = gate.evaluate(prop(qa(), proposer="tier-b-llm"), now=1000, screened=(False, "injection"))
    assert d.decision == "DENY"


def test_rate_limit_5_per_hour(gate):
    res = [gate.evaluate(prop(qa()), now=1000 + i).decision for i in range(7)]
    assert res[:5] == ["ALLOW"] * 5 and res[5:] == ["HOLD", "HOLD"]
    assert gate.evaluate(prop(qa()), now=1000 + 3700).decision == "ALLOW"   # window slides


def test_circuit_breaker_counts_entities(gate):
    tripped = [gate.note_alert(10.0, "camera-7") for _ in range(100)]
    assert not any(tripped), "one noisy entity is an incident, not a burst"
    tripped = [gate.note_alert(10.0 + i * .1, f"camera-{i}") for i in range(1, 9)]
    assert tripped[-1] is True
    assert gate.evaluate(prop(qa()), now=12).decision == "HOLD"


def test_ladder_only_down_automatically():
    lad = Ladder(3)
    assert lad.demote(1, "x") and lad.level == 1
    assert not lad.demote(2, "y") and lad.level == 1
    ok, why = lad.restore(3, "ot-oncall", mfa_ok=False, attestation_ok=True, manifest_ok=True)
    assert not ok and lad.level == 1
    ok, why = lad.restore(3, "ot-oncall", mfa_ok=True, attestation_ok=False, manifest_ok=True)
    assert not ok
    ok, why = lad.restore(3, "ot-oncall", mfa_ok=True, attestation_ok=True, manifest_ok=True)
    assert ok and lad.level == 3


def test_monitor_level_denies(cfg):
    g = Gate(cfg, KEY, Ladder(1))
    assert g.evaluate(prop(qa()), now=1000).decision == "DENY"


def test_totp_rfc6238_vector():
    # RFC 6238 SHA1 test secret "12345678901234567890", T=59 -> 94287082 (8 digits) -> last 6 = 287082
    import base64
    s = base64.b32encode(b"12345678901234567890").decode()
    assert totp_now(s, t=59, digits=8) == "94287082"
    sec = new_totp_secret()
    assert totp_verify(sec, totp_now(sec))
    assert not totp_verify(sec, "000000") or totp_now(sec) == "000000"


def test_audit_chain_detects_tamper(tmp_path):
    p = tmp_path / "a.jsonl"
    log = AuditLog(p, KEY)
    for i in range(5):
        log.write("x", ts=float(i), i=i)
    assert verify_file(p, KEY)[0]
    lines = p.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["data"]["i"] = 99
    lines[2] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    ok, n, msg = verify_file(p, KEY)
    assert not ok and n == 3


def test_engine_approval_flow(cfg, models, tmp_path, monkeypatch):
    """Held block_sim is executed only after a named approver passes TOTP."""
    from edgesentinel.scenarios import _run, hook_camera
    secret = new_totp_secret()
    monkeypatch.setenv("SENTINEL_TOTP_OT", secret)
    s, sim = _run(cfg, models, 120, lambda sm, se: sm.hooks.append(hook_camera(sm)), audit_dir=tmp_path)
    pid = next(k for k, v in s.pending.items() if v["proposal"].actions[0].type == "block_sim")
    assert s.approve(pid, "ot-oncall", "000000" if totp_now(secret) != "000000" else "111111")["ok"] is False
    assert s.approve(pid, "ot-oncall", totp_now(secret))["ok"] is True
    assert "999700000000107" in s.act.fiveg.barred
    assert verify_file(tmp_path / "audit.jsonl", s.key)[0]


def test_opa_cosign_fails_closed(cfg):
    """With opa_url set, an ALLOW needs OPA's ALLOW too; OPA down or HOLD -> HOLD."""
    import http.server
    import threading
    answer = {"decision": "ALLOW"}

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            self.rfile.read(int(self.headers["Content-Length"]))
            b = json.dumps({"result": answer}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    c = {**cfg, "sentinel": {**cfg["sentinel"], "gate": {**cfg["sentinel"]["gate"],
                                                         "opa_url": f"http://127.0.0.1:{srv.server_port}/v1/data/sentinel/gate"}}}
    g = Gate(c, KEY, Ladder(3))
    assert g.evaluate(prop(qa()), now=1000).decision == "ALLOW"
    answer["decision"] = "HOLD"
    assert g.evaluate(prop(qa()), now=1001).decision == "HOLD"
    srv.shutdown()
    srv.server_close()
    g.opa_url = "http://127.0.0.1:9/v1/data/sentinel/gate"
    d = g.evaluate(prop(qa()), now=1002)
    assert d.decision == "HOLD" and "OPA co-signature" in d.failed()


def test_ran_helper_rejects_bad_mac_and_imsi():
    import hashlib
    import hmac
    import importlib.util
    import time
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("ran_helper", Path(__file__).parents[1] / "deploy/ubuntu/ran_helper.py")
    rh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rh)
    key = b"helper-key"
    assert "refused" in rh.run({"op": "release", "imsi": "1; rm -rf /", "ts": time.time()}, key)["stderr"]
    assert "refused" in rh.run({"op": "shutdown", "imsi": "999700000000107"}, None)["stderr"]
    ts = time.time()
    assert "refused" in rh.run({"op": "release", "imsi": "999700000000107", "ts": ts, "mac": "00"}, key)["stderr"]
    mac = hmac.new(key, f"release|999700000000107|{ts - 60}".encode(), hashlib.sha256).hexdigest()
    assert "refused" in rh.run({"op": "release", "imsi": "999700000000107", "ts": ts - 60, "mac": mac}, key)["stderr"]
