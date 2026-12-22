"""Console API: status, approvals with TOTP, metrics."""
import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402


def test_console(cfg, models, tmp_path, monkeypatch):
    from edgesentinel.api import build_app
    from edgesentinel.scenarios import hook_camera
    from edgesentinel.security import new_totp_secret, totp_now
    from edgesentinel.sim.plant import PlantSim
    c = dict(cfg)
    c["sentinel"] = {**cfg["sentinel"], "tier_a": {**cfg["sentinel"]["tier_a"], "models_dir": str(models)},
                     "tier_b": {**cfg["sentinel"]["tier_b"], "enabled": False}}
    c["audit"] = {"path": str(tmp_path / "audit.jsonl")}
    secret = new_totp_secret()
    monkeypatch.setenv("SENTINEL_TOTP_HQ", secret)
    app = build_app(c, demo=True)
    s = app.state.sentinel
    sim = PlantSim(c, seed=4)
    sim.sentinel = s
    sim.hooks.append(hook_camera(sim))
    for ev in sim.run(100):
        s.ingest(ev)
    with TestClient(app) as cl:
        st = cl.get("/api/status").json()
        assert st["level_name"] == "AUTONOMOUS" and st["incidents"][0]["decision"] == "ALLOW"
        assert "<title>Edge AI Sentinel" in cl.get("/").text
        pid = next(p["id"] for p in st["pending"] if p["actions"][0]["type"] == "hold_plc_writes")
        assert cl.post("/api/approve", json={"id": pid, "approver": "hq-change", "code": "abc"}).json()["ok"] is False
        assert cl.post("/api/approve", json={"id": pid, "approver": "hq-change", "code": totp_now(secret)}).json()["ok"]
        act = next(a for a in cl.get("/api/status").json()["active"] if a["action"]["type"] == "quarantine_ip")
        assert cl.post("/api/confirm", json={"id": act["id"], "approver": "hq-change", "code": totp_now(secret)}).json()["ok"]
        m = cl.get("/metrics").text
        assert "sentinel_autonomy_level 3" in m and "sentinel_incidents_total 1" in m
