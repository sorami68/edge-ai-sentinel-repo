"""Adapters that carry out gate-approved actions, read them back, and revert them.

  segmentation:  nsx (VCF: vDefend DFW group SG-Quarantine / VM tag)  | nftables (Ubuntu, one host)
                 | gateway (VMs without NSX: nftables on the edge-gw router VM via seg_helper) | dryrun
  fiveg:         open5gs (lab 5GC: UERANSIM nr-cli + open5gs-dbctl)  | dryrun
  fleet:         http (fleet manager REST -> ROS 2 safe-stop service) | dryrun

Every adapter implements apply / verify (read-back) / revert. Dry-run keeps real state in
memory so the read-back and TTL logic are exercised in tests exactly as in production.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
from typing import Any

from .actions import Action


class AdapterError(RuntimeError):
    pass


# ================================================================ segmentation
class DryRunSegmentation:
    def __init__(self) -> None:
        self.quarantined: set[str] = set()
        self.vm_tags: dict[str, str] = {}

    def apply(self, a: Action) -> dict:
        if a.type == "quarantine_ip":
            self.quarantined.add(a.target)
        elif a.type == "tag_vm_quarantine":
            self.vm_tags[a.target] = "ZT-Quarantine"
        return {"ok": True, "adapter": "dryrun"}

    def verify(self, a: Action) -> bool:
        if a.type == "quarantine_ip":
            return a.target in self.quarantined
        if a.type == "tag_vm_quarantine":
            return self.vm_tags.get(a.target) == "ZT-Quarantine"
        return True

    def revert(self, a: Action) -> dict:
        self.quarantined.discard(a.target)
        self.vm_tags.pop(a.target, None)
        return {"ok": True}


class NsxSegmentation:
    """VMware vDefend (NSX Policy API). Requires the group SG-Quarantine with an IPAddressExpression
    whose id is `quarantine_ip_expression`, referenced by an Emergency-category drop rule
    (created by deploy/vcf/terraform/nsx.tf). Credentials: NSX_USER / NSX_PASSWORD, or a
    principal-identity client certificate (NSX_CERT / NSX_KEY) for mTLS."""

    def __init__(self, c: dict):
        import os

        import httpx
        self.c = c
        auth = None
        cert = None
        if os.environ.get("NSX_CERT"):
            cert = (os.environ["NSX_CERT"], os.environ["NSX_KEY"])
        else:
            auth = (os.environ.get("NSX_USER", "admin"), os.environ.get("NSX_PASSWORD", ""))
        mgr = os.environ.get("NSX_MANAGER") or c["manager"]
        if not mgr.startswith("http"):
            mgr = "https://" + mgr
        self.http = httpx.Client(base_url=mgr.rstrip("/"), auth=auth, cert=cert,
                                 verify=c.get("verify_tls", True), timeout=15)
        d, g, e = c.get("domain", "default"), c["quarantine_group"], c.get("quarantine_ip_expression", "auto")
        self.group = f"/policy/api/v1/infra/domains/{d}/groups/{g}"
        self.members = f"{self.group}/members/ip-addresses"
        self._expr = None if e == "auto" else f"{self.group}/ip-address-expressions/{e}"

    @property
    def expr(self) -> str:
        """Path of the group's IPAddressExpression (ids are generated when Terraform creates the group)."""
        if self._expr is None:
            g = self.http.get(self.group)
            g.raise_for_status()
            ex = next((x for x in g.json().get("expression", []) if x.get("resource_type") == "IPAddressExpression"), None)
            if not ex:
                raise AdapterError("SG-Quarantine has no IPAddressExpression; apply deploy/vcf/terraform first")
            self._expr = f"{self.group}/ip-address-expressions/{ex['id']}"
        return self._expr

    def apply(self, a: Action) -> dict:
        if a.type == "quarantine_ip":
            r = self.http.post(self.expr, params={"action": "add"}, json={"ip_addresses": [a.target]})
        elif a.type == "tag_vm_quarantine":
            t = self.c["vm_quarantine_tag"]
            vm = self._vm_external_id(a.target)
            r = self.http.post("/api/v1/fabric/virtual-machines", params={"action": "add_tags"},
                               json={"external_id": vm, "tags": [{"scope": t["scope"], "tag": t["tag"]}]})
        else:
            raise AdapterError(f"nsx cannot {a.type}")
        if r.status_code >= 300:
            raise AdapterError(f"NSX {r.status_code}: {r.text[:300]}")
        return {"ok": True, "adapter": "nsx", "status": r.status_code}

    def verify(self, a: Action) -> bool:
        if a.type == "quarantine_ip":
            r = self.http.get(self.members)
            ips = [x.get("ip_address", x) if isinstance(x, dict) else x for x in r.json().get("results", [])]
            return a.target in ips
        return True

    def revert(self, a: Action) -> dict:
        if a.type == "quarantine_ip":
            r = self.http.post(self.expr, params={"action": "remove"}, json={"ip_addresses": [a.target]})
            return {"ok": r.status_code < 300}
        if a.type == "tag_vm_quarantine":
            t = self.c["vm_quarantine_tag"]
            r = self.http.post("/api/v1/fabric/virtual-machines", params={"action": "remove_tags"},
                               json={"external_id": self._vm_external_id(a.target),
                                     "tags": [{"scope": t["scope"], "tag": t["tag"]}]})
            return {"ok": r.status_code < 300}
        return {"ok": True}

    def _vm_external_id(self, name: str) -> str:
        r = self.http.get("/api/v1/fabric/virtual-machines", params={"display_name": name})
        res = r.json().get("results", [])
        if not res:
            raise AdapterError(f"VM {name} not found in NSX inventory")
        return res[0]["external_id"]


class NftSegmentation:
    """Plain Ubuntu: an nftables set dropped in forward/input (deploy/ubuntu/nftables-sentinel.nft)."""

    def __init__(self, c: dict):
        self.table, self.set = c.get("table", "sentinel"), c.get("set", "quarantine4")
        # default: the service runs with CAP_NET_ADMIN (systemd AmbientCapabilities), no sudo
        self.pre = ["sudo", "-n"] if c.get("sudo") else []

    def _nft(self, cmd: str) -> subprocess.CompletedProcess:
        return subprocess.run(self.pre + ["nft"] + shlex.split(cmd), capture_output=True, text=True, timeout=10)

    def apply(self, a: Action) -> dict:
        import ipaddress
        ipaddress.IPv4Address(a.target)          # never pass anything but an address to nft
        r = self._nft(f"add element inet {self.table} {self.set} {{ {a.target} }}")
        if r.returncode:
            raise AdapterError(r.stderr)
        return {"ok": True, "adapter": "nftables"}

    def verify(self, a: Action) -> bool:
        r = self._nft(f"get element inet {self.table} {self.set} {{ {a.target} }}")
        return r.returncode == 0

    def revert(self, a: Action) -> dict:
        r = self._nft(f"delete element inet {self.table} {self.set} {{ {a.target} }}")
        return {"ok": r.returncode == 0}


def helper_mac(key: bytes, op: str, target: str, ts: float) -> str:
    """HMAC shared by the Sentinel and deploy/ubuntu/seg_helper.py (same scheme as the RAN helper)."""
    import hashlib
    import hmac
    return hmac.new(key, f"{op}|{target}|{ts}".encode(), hashlib.sha256).hexdigest()


class GatewaySegmentation:
    """Virtualized layout without NSX (VMware Workstation, or VCF without vDefend): the zone router VM
    edge-gw enforces the plant policy in nftables (deploy/ubuntu/nftables-gateway.nft) and runs
    deploy/ubuntu/seg_helper.py, which accepts only add/del/get of one IPv4 address in its quarantine set.

    SEG_HELPER=tcp://<edge-gw mgmt address>:7444 and SEG_HELPER_KEY (shared secret) come from sentinel.env.
    tag_vm_quarantine is mapped to the VM's addresses through adapters.gateway.vm_ips (no VM tags without NSX).
    """

    def __init__(self, c: dict):
        url = os.environ.get("SEG_HELPER", c.get("helper", ""))
        if not url.startswith("tcp://"):
            raise AdapterError("gateway segmentation needs SEG_HELPER=tcp://<edge-gw>:7444")
        self.host, port = url[6:].rsplit(":", 1)
        self.port = int(port)
        self.vm_ips: dict[str, list[str]] = {k: list(v) for k, v in (c.get("vm_ips") or {}).items()}

    def _call(self, op: str, ip: str) -> dict:
        import ipaddress
        import json
        import socket
        import time
        ipaddress.IPv4Address(ip)                 # only an address ever leaves this process
        key = os.environ.get("SEG_HELPER_KEY", "").encode()
        if not key:
            raise AdapterError("SEG_HELPER_KEY not set")
        ts = time.time()
        req = {"op": op, "ip": ip, "ts": ts, "mac": helper_mac(key, op, ip, ts)}
        with socket.create_connection((self.host, self.port), timeout=10) as s:
            s.sendall(json.dumps(req).encode())
            r = json.loads(s.recv(65536) or b"{}")
        return r

    def _targets(self, a: Action) -> list[str]:
        if a.type == "quarantine_ip":
            return [a.target]
        if a.type == "tag_vm_quarantine":
            return self.vm_ips.get(a.target, [])
        raise AdapterError(f"gateway cannot {a.type}")

    def apply(self, a: Action) -> dict:
        ips = self._targets(a)
        if not ips:   # e.g. smf-01, a process inside edge-5gc: isolating the VM would cut the whole cell
            return {"ok": True, "adapter": "ticket",
                    "note": f"no addresses for {a.target} in adapters.gateway.vm_ips: handed to the change process"}
        for ip in ips:
            r = self._call("add", ip)
            if r.get("rc") != 0:
                raise AdapterError(f"seg_helper: {r.get('stderr', r)}")
        return {"ok": True, "adapter": "gateway"}

    def verify(self, a: Action) -> bool:
        return all(self._call("get", ip).get("rc") == 0 for ip in self._targets(a))

    def revert(self, a: Action) -> dict:
        return {"ok": all(self._call("del", ip).get("rc") == 0 for ip in self._targets(a))}


# ================================================================ 5G core
class DryRunFiveG:
    def __init__(self) -> None:
        self.released: set[str] = set()
        self.barred: set[str] = set()

    def apply(self, a: Action) -> dict:
        (self.released if a.type == "release_session" else self.barred).add(a.target)
        return {"ok": True, "adapter": "dryrun"}

    def verify(self, a: Action) -> bool:
        return a.target in (self.released if a.type == "release_session" else self.barred)

    def revert(self, a: Action) -> dict:
        self.released.discard(a.target)
        self.barred.discard(a.target)
        return {"ok": True}


class Open5gsFiveG:
    """Lab 5GC adapter. Open5GS has no northbound session API, so in the lab:
      release_session -> UERANSIM `nr-cli imsi-<IMSI> -e "ps-release-all"`
      block_sim       -> subscriber_status=1 (operator determined barring) in the Open5GS DB,
                         then `deregister switch-off` so the barring takes effect.
    A production 5GC exposes the same intent through its OAM/NEF API: swap this class."""

    def __init__(self, c: dict):
        self.nrcli = c.get("ueransim_nr_cli", "nr-cli")
        # deploy/ubuntu/ran_helper.py: "/run/sentinel-ran.sock" (one host) or "tcp://<5gc-vm>:7443" (VCF)
        self.helper = os.environ.get("RAN_HELPER", c.get("ran_helper_socket"))

    def _run(self, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(args, capture_output=True, text=True, timeout=15)

    def _ue(self, op: str, imsi: str) -> subprocess.CompletedProcess:
        if not re.fullmatch(r"\d{15}", imsi):
            raise AdapterError("bad IMSI")
        if self.helper:
            import hashlib
            import hmac
            import json
            import os
            import socket
            import time
            req = {"op": op, "imsi": imsi}
            if self.helper.startswith("tcp://"):
                host, port = self.helper[6:].rsplit(":", 1)
                s = socket.create_connection((host, int(port)), timeout=15)
                req["ts"] = time.time()
                key = os.environ["RAN_HELPER_KEY"].encode()
                req["mac"] = hmac.new(key, f"{op}|{imsi}|{req['ts']}".encode(), hashlib.sha256).hexdigest()
            else:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(15)
                s.connect(self.helper)
            s.sendall(json.dumps(req).encode())
            r = json.loads(s.recv(65536))
            s.close()
            return subprocess.CompletedProcess([], r["rc"], r.get("stdout", ""), r.get("stderr", ""))
        if op in ("bar", "unbar"):   # operator-determined barring in the Open5GS subscriber DB
            st = 1 if op == "bar" else 0
            return self._run(["mongosh", "--quiet", "open5gs", "--eval",
                              f'db.subscribers.updateOne({{imsi:"{imsi}"}},{{$set:{{subscriber_status:{st}}}}})'])
        cmd = {"release": "ps-release-all", "deregister": "deregister switch-off", "ps-list": "ps-list"}[op]
        return self._run([self.nrcli, f"imsi-{imsi}", "-e", cmd])

    def apply(self, a: Action) -> dict:
        if a.type == "release_session":
            r = self._ue("release", a.target)
        elif a.type == "block_sim":
            if not re.fullmatch(r"\d{15}", a.target):
                raise AdapterError("bad IMSI")
            r = self._ue("bar", a.target)
            self._ue("deregister", a.target)
        else:
            raise AdapterError(f"open5gs cannot {a.type}")
        if r.returncode:
            raise AdapterError(r.stderr or r.stdout)
        return {"ok": True, "adapter": "open5gs", "out": r.stdout[-200:]}

    def verify(self, a: Action) -> bool:
        if a.type == "release_session":
            r = self._ue("ps-list", a.target)
            return "PDU Session" not in r.stdout or "pdu-sessions: []" in r.stdout or r.stdout.strip() == ""
        return True

    def revert(self, a: Action) -> dict:
        if a.type == "block_sim":
            if not re.fullmatch(r"\d{15}", a.target):
                raise AdapterError("bad IMSI")
            r = self._ue("unbar", a.target)
            return {"ok": r.returncode == 0}
        return {"ok": True, "note": "session may re-establish on its own"}


# ================================================================ robot fleet
class DryRunFleet:
    def __init__(self) -> None:
        self.stopped: set[str] = set()

    def apply(self, a: Action) -> dict:
        self.stopped.add(a.target)
        return {"ok": True, "adapter": "dryrun"}

    def verify(self, a: Action) -> bool:
        return a.target in self.stopped

    def revert(self, a: Action) -> dict:
        self.stopped.discard(a.target)
        return {"ok": True}


class HttpFleet:
    """apps/amr/fleet_manager.py: POST /robots/{name}/safe_stop -> ROS 2 service /<name>/safe_stop."""

    def __init__(self, c: dict):
        import httpx
        self.http = httpx.Client(base_url=c["url"].rstrip("/"), timeout=5)

    def apply(self, a: Action) -> dict:
        r = self.http.post(f"/robots/{a.target}/safe_stop", json={"reason": "sentinel gate", "action_id": a.id})
        if r.status_code >= 300:
            raise AdapterError(r.text)
        return {"ok": True, "adapter": "http", **r.json()}

    def verify(self, a: Action) -> bool:
        return self.http.get(f"/robots/{a.target}").json().get("state") == "SAFE_STOP"

    def revert(self, a: Action) -> dict:
        r = self.http.post(f"/robots/{a.target}/resume", json={"action_id": a.id})
        return {"ok": r.status_code < 300}


# ================================================================ routing
class Actuators:
    def __init__(self, cfg: dict):
        ad = cfg.get("adapters", {})
        seg = ad.get("segmentation", "dryrun")
        self.seg: Any = (NsxSegmentation(ad["nsx"]) if seg == "nsx" else
                         NftSegmentation(ad.get("nftables", {})) if seg == "nftables" else
                         GatewaySegmentation(ad.get("gateway", {})) if seg == "gateway" else DryRunSegmentation())
        self.fiveg: Any = Open5gsFiveG(ad.get("open5gs", {})) if ad.get("fiveg") == "open5gs" else DryRunFiveG()
        self.fleet: Any = HttpFleet(ad["fleet"]) if ad.get("fleet") == "http" else DryRunFleet()
        self.person: dict[str, Any] = {}   # person-only actions without an adapter are recorded as tickets

    def route(self, a: Action) -> Any:
        if a.type in ("quarantine_ip", "tag_vm_quarantine"):
            return self.seg
        if a.type in ("release_session", "block_sim"):
            return self.fiveg
        if a.type == "safe_stop_robot":
            return self.fleet
        return None

    def apply(self, a: Action) -> dict:
        ad = self.route(a)
        if ad is None:
            self.person[a.id] = a
            return {"ok": True, "adapter": "ticket", "note": f"{a.type} handed to the change process"}
        return ad.apply(a)

    def verify(self, a: Action) -> bool:
        ad = self.route(a)
        return True if ad is None else ad.verify(a)

    def revert(self, a: Action) -> dict:
        ad = self.route(a)
        return {"ok": True} if ad is None else ad.revert(a)
