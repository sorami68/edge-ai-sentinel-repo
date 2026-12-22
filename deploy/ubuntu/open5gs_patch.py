"""Patch the Open5GS 2.7 YAML configs shipped by the PPA for the Sentinel lab (idempotent).

  amf.yaml  amf.ngap.server[0].address  -> 10.10.3.1   (gNB in netns 'ran' reaches the AMF over veth)
  upf.yaml  upf.gtpu.server[0].address  -> 10.10.3.1   (N3)
  smf.yaml  smf.session += robots DNN 10.60.8.1/24 ; existing IPv4 pool tagged dnn: internet
  upf.yaml  upf.session += robots DNN 10.60.8.1/24 on ogstun2
Backups: <file>.orig (first run only). Fails loudly if a key is missing (config layout changed).
"""
from __future__ import annotations

import argparse
import shutil
from pathlib import Path

import yaml

N23 = "10.10.3.1"
ROBOTS = {"subnet": "10.60.8.1/24", "gateway": "10.60.8.1", "dnn": "robots"}


def load(p: Path) -> dict:
    if not (p.with_suffix(".yaml.orig")).exists():
        shutil.copy2(p, p.with_suffix(".yaml.orig"))
    return yaml.safe_load(p.read_text())


def save(p: Path, d: dict) -> None:
    p.write_text(yaml.safe_dump(d, sort_keys=False))


def tag_internet(sessions: list) -> None:
    for s in sessions:
        if ":" not in str(s.get("subnet", "")) and s.get("subnet", "").startswith("10.45."):
            s.setdefault("dnn", "internet")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--etc", default="/etc/open5gs")
    a = ap.parse_args()
    etc = Path(a.etc)

    amf = load(etc / "amf.yaml")
    amf["amf"]["ngap"]["server"][0]["address"] = N23
    save(etc / "amf.yaml", amf)

    smf = load(etc / "smf.yaml")
    sess = smf["smf"].setdefault("session", [])
    tag_internet(sess)
    if not any(s.get("dnn") == "robots" for s in sess):
        sess.append(dict(ROBOTS))
    save(etc / "smf.yaml", smf)

    upf = load(etc / "upf.yaml")
    upf["upf"]["gtpu"]["server"][0]["address"] = N23
    us = upf["upf"].setdefault("session", [])
    tag_internet(us)
    if not any(s.get("dnn") == "robots" for s in us):
        us.append({**ROBOTS, "dev": "ogstun2"})
    save(etc / "upf.yaml", upf)
    print("[open5gs_patch] amf/smf/upf patched")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
