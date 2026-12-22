"""End-to-end security scenarios in lite mode, several seeds each."""
import pytest

from edgesentinel.scenarios import SCENARIOS, run_scenario


@pytest.mark.parametrize("name", SCENARIOS)
@pytest.mark.parametrize("seed", [11, 23])
def test_scenario(name, seed, cfg, models):
    r = run_scenario(name, cfg, models, seed=seed)
    failed = [c for c, ok in r.checks if not ok]
    assert r.passed, f"{name} seed={seed}: {r.summary}; failed checks: {failed}"


def test_containment_time_matches_demo(cfg, models):
    """Demo: 'contained in about 3 seconds'."""
    for name in ("camera_compromise", "smf_hijack"):
        r = run_scenario(name, cfg, models, seed=5)
        assert r.contain_s is not None and r.contain_s <= 5, (name, r.contain_s)
