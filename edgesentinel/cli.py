"""`sentinel` command line.

  sentinel train [--quick] [--backend torch|numpy] [--device cpu|cuda|xpu]
  sentinel scenario list | run <name|all> [--json]
  sentinel serve [--live] [--host 0.0.0.0 --port 8443]     dashboard + approvals API (+ MQTT bus)
  sentinel record --seconds 3600 --out var/windows.jsonl     record live windows for retraining
  sentinel audit verify [path]
  sentinel totp new | code <secret>
  sentinel amx-check
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import load_config


def _models_dir(cfg: dict) -> Path:
    return Path(cfg["_root"]) / cfg["sentinel"]["tier_a"]["models_dir"]


def cmd_train(a, rest) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from training.train_tier_a import main as train_main
    return train_main(rest)


def cmd_scenario(a, rest) -> int:
    from .scenarios import SCENARIOS, run_scenario
    if a.action == "list":
        print("\n".join(SCENARIOS))
        return 0
    cfg = load_config(a.config)
    names = SCENARIOS if a.name in (None, "all") else [a.name]
    results = []
    for n in names:
        r = run_scenario(n, cfg, _models_dir(cfg))
        results.append(r)
        print(f"\n=== {n}: {'PASS' if r.passed else 'FAIL'}  ({r.summary})")
        for name, ok in r.checks:
            print(f"   [{'x' if ok else ' '}] {name}")
        for inc in r.incidents[:3]:
            print(f"   incident {inc['entity']} risk={inc['risk']} decision={inc.get('decision')} groups={inc['groups']}")
            for chk in inc.get("checks", []):
                print(f"      {'OK ' if chk[1] else 'NO '} {chk[0]}: {chk[2]}")
            nb = inc.get("narrative")
            if nb:
                print(f"      Tier B ({nb['narrator']}): {nb['summary']}")
    if a.json:
        Path(a.json).write_text(json.dumps([{"name": r.name, "passed": r.passed, "summary": r.summary,
                                             "checks": r.checks, "detect_s": r.detect_s, "contain_s": r.contain_s}
                                            for r in results], indent=2))
    failed = [r.name for r in results if not r.passed]
    print(f"\n{len(results) - len(failed)}/{len(results)} scenarios passed" + (f"; FAILED: {failed}" if failed else ""))
    return 1 if failed else 0


def cmd_serve(a, rest) -> int:
    import uvicorn

    from .api import build_app
    cfg = load_config(a.config)
    if a.live:
        cfg["bus"]["backend"] = "mqtt"
    app = build_app(cfg, demo=not a.live)
    ssl = {}
    if a.tls_cert:
        ssl = {"ssl_certfile": a.tls_cert, "ssl_keyfile": a.tls_key, "ssl_ca_certs": a.tls_ca}
        if a.tls_ca:
            import ssl as _ssl
            ssl["ssl_cert_reqs"] = _ssl.CERT_REQUIRED      # mTLS for the gate / approvals API
    uvicorn.run(app, host=a.host, port=a.port, log_level="info", **ssl)
    return 0


def cmd_record(a, rest) -> int:
    import time

    from .bus import make_bus
    cfg = load_config(a.config)
    bus = make_bus(cfg)
    out = open(a.out, "a", encoding="utf-8")
    bus.subscribe(lambda ev: out.write(ev.to_json() + "\n") if ev.source in ("upf_flow", "robot") else None)
    bus.start()
    time.sleep(a.seconds)
    bus.stop()
    out.close()
    return 0


def cmd_audit(a, rest) -> int:
    from .audit import verify_file
    from .security import load_key
    cfg = load_config(a.config)
    path = a.path or str(Path(cfg["_root"]) / cfg["audit"]["path"])
    ok, n, msg = verify_file(path, load_key(path=str(Path(cfg["_root"]) / "var" / "sentinel.key")))
    print(f"{path}: {n} records, {msg}")
    return 0 if ok else 1


def cmd_totp(a, rest) -> int:
    from .security import new_totp_secret, totp_now
    if a.action == "new":
        s = new_totp_secret()
        print(s)
        print(f"otpauth://totp/EdgeSentinel?secret={s}&issuer=EdgeSentinel")
    else:
        print(totp_now(a.secret))
    return 0


def cmd_amx(a, rest) -> int:
    from .amx import report
    print(json.dumps(report(), indent=2))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinel")
    ap.add_argument("--config", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("train", add_help=False)
    sp = sub.add_parser("scenario")
    sp.add_argument("action", choices=["list", "run"])
    sp.add_argument("name", nargs="?")
    sp.add_argument("--json", default=None)
    sv = sub.add_parser("serve")
    sv.add_argument("--live", action="store_true")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8443)
    sv.add_argument("--tls-cert")
    sv.add_argument("--tls-key")
    sv.add_argument("--tls-ca")
    rc = sub.add_parser("record")
    rc.add_argument("--seconds", type=int, default=3600)
    rc.add_argument("--out", default="var/windows.jsonl")
    au = sub.add_parser("audit")
    au.add_argument("action", choices=["verify"])
    au.add_argument("path", nargs="?")
    tp = sub.add_parser("totp")
    tp.add_argument("action", choices=["new", "code"])
    tp.add_argument("secret", nargs="?")
    sub.add_parser("amx-check")
    a, rest = ap.parse_known_args(argv)
    fn = {"train": cmd_train, "scenario": cmd_scenario, "serve": cmd_serve, "record": cmd_record,
          "audit": cmd_audit, "totp": cmd_totp, "amx-check": cmd_amx}[a.cmd]
    return fn(a, rest)


if __name__ == "__main__":
    raise SystemExit(main())
