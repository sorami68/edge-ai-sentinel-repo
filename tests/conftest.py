import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SENTINEL_SIGNING_KEY", "test-signing-key-not-for-production")
os.environ.setdefault("SENTINEL_ATTESTATION", "simulated")


@pytest.fixture(scope="session")
def cfg():
    from edgesentinel.config import load_config
    return load_config(ROOT / "config" / "plant.yaml")


@pytest.fixture(scope="session")
def models(tmp_path_factory):
    """Train Tier A once per session (torch if installed, else NumPy PCA) into a temp dir."""
    from training.train_tier_a import main
    d = tmp_path_factory.mktemp("models")
    assert main(["--out", str(d), "--quick"]) == 0
    return d
