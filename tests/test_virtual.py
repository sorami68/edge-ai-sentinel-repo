"""Virtualized layout without NSX: edge-gw quarantine helper, the Sentinel's gateway adapter, and the VM builder."""
import importlib.util
import json
import socket
import threading
import time
from pathlib import Path

import pytest

from edgesentinel.actions import Action
from edgesentinel.actuators import Actuators, GatewaySegmentation, helper_mac

ROOT = Path(__file__).resolve().parent.parent
KEY = "k" * 64


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


seg_helper = _load("seg_helper", ROOT / "deploy" / "ubuntu" / "seg_helper.py")


class FakeNft:
    """Stands in for `nft` on the gateway: one set of addresses."""

    def __init__(self):
        self.members: set[str] = set()
        self.calls: list[list[str]] = []

    def __call__(self, args):
        import subprocess
        self.calls.append(args)
        op, ip = args[0], args[6]
        rc = 0
        if op == "add":
            self.members.add(ip)
        elif op == "delete":
            rc = 0 if ip in self.members else 1
            self.members.discard(ip)
        elif op == "get":
            rc = 0 if ip in self.members else 1
        return subprocess.CompletedProcess(args, rc, "", "" if rc == 0 else "No such file or directory")


def req(op, ip, key=KEY, ts=None):
    ts = time.time() if ts is None else ts
    return {"op": op, "ip": ip, "ts": ts, "mac": helper_mac(key.encode(), op, ip, ts)}


def test_helper_accepts_signed_request():
    nft = FakeNft()
    r = seg_helper.handle(req("add", "10.45.0.17"), KEY.encode(), set(), nft)
    assert r["rc"] == 0 and "10.45.0.17" in nft.members
    assert nft.calls[0] == ["add", "element", "inet", "sentinel", "quarantine4", "{", "10.45.0.17", "}"]


@pytest.mark.parametrize("bad", [
    req("add", "10.45.0.17", key="x" * 64),                 # wrong key
    req("add", "10.45.0.17", ts=time.time() - 120),          # replay / clock skew
    req("flush", "10.45.0.17"),                              # unknown op
    req("add", "10.45.0.17; nft flush ruleset"),             # not an address
    {"op": "add", "ip": "10.45.0.17"},                       # unsigned
])
def test_helper_refuses(bad):
    nft = FakeNft()
    r = seg_helper.handle(bad, KEY.encode(), set(), nft)
    assert r["rc"] == 2 and r["stderr"].startswith("refused") and not nft.calls


def test_helper_never_quarantines_protected_addresses():
    nft = FakeNft()
    r = seg_helper.handle(req("add", "10.10.0.21"), KEY.encode(), {"10.10.0.21"}, nft)
    assert r["rc"] == 2 and not nft.members


@pytest.fixture
def helper_server(monkeypatch):
    """seg_helper's request handling on a local TCP port, as the Sentinel would reach it on edge-gw."""
    nft = FakeNft()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            with c:
                c.sendall(json.dumps(seg_helper.handle(json.loads(c.recv(4096)), KEY.encode(), {"10.10.4.21"}, nft)).encode())

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    monkeypatch.setenv("SEG_HELPER", f"tcp://127.0.0.1:{port}")
    monkeypatch.setenv("SEG_HELPER_KEY", KEY)
    yield nft
    stop.set()
    th.join(1)
    srv.close()


def test_gateway_adapter_apply_verify_revert(helper_server):
    seg = GatewaySegmentation({"vm_ips": {"edge-ot": ["10.20.1.13"]}})
    a = Action("quarantine_ip", "10.45.0.17", "camera-7")
    assert seg.apply(a)["ok"] and seg.verify(a)
    assert seg.revert(a)["ok"] and not seg.verify(a)
    v = Action("tag_vm_quarantine", "edge-ot", "edge-ot")
    assert seg.apply(v)["adapter"] == "gateway" and helper_server.members == {"10.20.1.13"}
    # a VM without addresses here (smf-01 is a process inside edge-5gc) becomes a ticket, not an outage
    assert seg.apply(Action("tag_vm_quarantine", "smf-01", "AMR-2"))["adapter"] == "ticket"


def test_gateway_adapter_surfaces_refusal(helper_server, monkeypatch):
    monkeypatch.setenv("SEG_HELPER_KEY", "y" * 64)
    from edgesentinel.actuators import AdapterError
    with pytest.raises(AdapterError):
        GatewaySegmentation({}).apply(Action("quarantine_ip", "10.45.0.17", "camera-7"))


def test_actuators_route_to_gateway(cfg, monkeypatch):
    monkeypatch.setenv("SEG_HELPER", "tcp://10.10.0.1:7444")
    c = {**cfg, "adapters": {**cfg["adapters"], "segmentation": "gateway"}}
    assert isinstance(Actuators(c).seg, GatewaySegmentation)


# ------------------------------------------------------------------ builder (deploy/virtual/edgelab.py)
edgelab = _load("edgelab", ROOT / "deploy" / "virtual" / "edgelab.py")


@pytest.fixture(scope="module")
def topo():
    return edgelab.load_topology(ROOT / "deploy" / "virtual" / "topology.yaml")


def test_topology_matches_plant_config(topo, cfg):
    svc = cfg["plant"]["services"]
    apps = topo["vms"]["edge-apps"]["nics"]["apps"]
    for s in ("inspection_ai", "recorder", "fleet_manager"):
        assert f"{svc[s]['ip']}/24" in apps
    assert f"{svc['plc_gateway']['ip']}/24" in topo["vms"]["edge-ot"]["nics"]["ot"]
    assert cfg["adapters"]["gateway"]["helper"] == f"tcp://{topo['zones']['mgmt']['gw']}:7444"


def test_secrets_are_least_privilege(topo, tmp_path):
    s = edgelab.load_secrets(tmp_path)
    assert edgelab.load_secrets(tmp_path) == s                       # stable across runs
    env, mqtt = edgelab.role_env(topo, "sentinel", s)
    assert {"SENTINEL_SIGNING_KEY", "SEG_HELPER", "RAN_HELPER"} <= set(env) and len(mqtt) == 6
    for role in ("gateway", "fivegc", "apps", "ot", "robotcell"):
        env, mqtt = edgelab.role_env(topo, role, s)
        assert "SENTINEL_SIGNING_KEY" not in env and "SENTINEL_TOTP_OT" not in env
        assert "MQTT_SENTINEL_PASSWORD" not in mqtt and mqtt["SENTINEL_MQTT_HOST"] == "10.10.0.21"
    assert edgelab.role_env(topo, "fivegc", s)[0]["CELL_KEY"] == edgelab.role_env(topo, "apps", s)[0]["CELL_KEY"]


def test_gateway_network_routes_ue_pools(topo):
    up = {"mode": "static", "address": "192.168.79.100/24", "gateway": "192.168.79.2", "dns": ["192.168.79.2"],
          "host": "192.168.79.100"}
    gw = edgelab.network_config(topo, "edge-gw", up)["ethernets"]
    assert list(gw) == ["uplink0", "mgmt0", "core0", "apps0", "ot0", "robot0"]
    assert {r["to"] for r in gw["core0"]["routes"]} == {"10.45.0.0/16", "10.60.8.0/24"}
    assert gw["uplink0"]["routes"] == [{"to": "default", "via": "192.168.79.2"}]
    s = edgelab.network_config(topo, "edge-sentinel", up)["ethernets"]["mgmt0"]
    assert s["routes"] == [{"to": "default", "via": "10.10.0.1"}]
    macs = [e["match"]["macaddress"] for name in topo["vms"]
            for e in edgelab.network_config(topo, name, up)["ethernets"].values()]
    assert len(macs) == len(set(macs)) and all(m.startswith("00:50:56:3e:") for m in macs)


def test_bundle_is_lf_and_has_no_secrets():
    import io
    import tarfile
    t = tarfile.open(fileobj=io.BytesIO(edgelab.bundle()))
    names = t.getnames()
    assert "deploy/ubuntu/install.sh" in names and "deploy/ubuntu/seg_helper.py" in names
    assert not [n for n in names if n.startswith(("var/", "models/")) or "/out/" in n or n.endswith(".pyc")]
    for n in names:
        if n.endswith((".sh", ".service", ".nft")):
            assert b"\r" not in t.extractfile(n).read(), n


def test_seed_iso_round_trip(topo, tmp_path):
    pycdlib = pytest.importorskip("pycdlib")
    p = tmp_path / "x.iso"
    edgelab.make_iso(p, {"user-data": b"#cloud-config\n", "meta-data": b"instance-id: x\n"})
    iso = pycdlib.PyCdlib()
    iso.open(str(p))
    assert iso.pvd.volume_identifier.decode().strip() == "CIDATA"
    names = {c.rock_ridge.name().decode() for c in iso.list_children(iso_path="/") if c.rock_ridge}
    iso.close()
    assert {"user-data", "meta-data"} <= names


def test_vmx_patch(topo, tmp_path):
    vmx = tmp_path / "edge-gw.vmx"
    vmx.write_text('ethernet0.present = "TRUE"\nethernet0.connectionType = "bridged"\n'
                   'sata0:1.deviceType = "cdrom-raw"\nsata0:1.present = "TRUE"\nmemsize = "1024"\n')
    edgelab.patch_vmx(topo, "edge-gw", vmx, tmp_path / "seed.iso", 21)
    d = edgelab.read_vmx(vmx)
    assert d["ethernet0.connectionType"] == "nat" and d["ethernet1.connectionType"] == "pvn"
    assert d["ethernet1.pvnID"] == edgelab.pvn_id("edge-sentinel", "mgmt") and "ethernet6.present" not in d
    assert "sata0:1.present" not in d and d["ide1:0.deviceType"] == "cdrom-image"
    assert d["memsize"] == "2048" and d["virtualHW.version"] == "21"


# ------------------------------------------------------------------ VMware Fusion (macOS, Intel or Apple silicon)
def test_fusion_zone_networks_are_isolated(topo):
    vn = edgelab.fusion_vnets(topo)
    assert list(vn) == list(topo["zones"]) and len(set(vn.values())) == len(vn)
    keys = dict(edgelab.fusion_net_settings(topo))
    n = vn["mgmt"].removeprefix("vmnet")
    assert keys[f"VNET_{n}_DHCP"] == "no" and keys[f"VNET_{n}_VIRTUAL_ADAPTER"] == "no"   # no DHCP, Mac not attached
    assert keys[f"VNET_{n}_HOSTONLY_SUBNET"] == "10.10.0.0" and keys[f"VNET_{n}_HOSTONLY_NETMASK"] == "255.255.255.0"


def test_fusion_nets_missing_reads_networking_file(topo, tmp_path):
    f = tmp_path / "networking"
    f.write_text("VERSION=1,0\nanswer VNET_8_NAT yes\n")
    assert edgelab.fusion_nets_missing(topo, f) == list(edgelab.fusion_vnets(topo).values())
    f.write_text("".join(f"answer {k} {v}\n" for k, v in edgelab.fusion_net_settings(topo)))
    assert edgelab.fusion_nets_missing(topo, f) == []


def test_vmx_patch_fusion_intel(topo, tmp_path):
    vmx = tmp_path / "edge-gw.vmx"
    vmx.write_text('ethernet0.present = "TRUE"\nmemsize = "1024"\n')
    edgelab.patch_vmx(topo, "edge-gw", vmx, tmp_path / "seed.iso", 21, "fusion", "amd64")
    d = edgelab.read_vmx(vmx)
    vn = edgelab.fusion_vnets(topo)
    assert d["ethernet0.connectionType"] == "nat"
    assert d["ethernet1.connectionType"] == "custom" and d["ethernet1.vnet"] == vn["mgmt"] and "ethernet1.pvnID" not in d
    assert d["ethernet5.vnet"] == vn["robot"] and d["ethernet1.virtualDev"] == "vmxnet3"
    assert d["guestOS"] == "ubuntu-64" and d["ide1:0.deviceType"] == "cdrom-image"


def test_vmx_patch_fusion_apple_silicon(topo, tmp_path):
    vmx = tmp_path / "edge-sentinel.vmx"
    vmx.write_text('firmware = "efi"\nnvme0:0.fileName = "edge-sentinel.vmdk"\n')
    edgelab.patch_vmx(topo, "edge-sentinel", vmx, tmp_path / "seed.iso", 21, "fusion", "arm64")
    d = edgelab.read_vmx(vmx)
    assert d["guestOS"] == "arm-ubuntu-64" and d["firmware"] == "efi" and d["nvme0:0.fileName"] == "edge-sentinel.vmdk"
    assert d["sata0:1.deviceType"] == "cdrom-image" and not any(k.startswith("ide") for k in d)   # no IDE on arm64
    assert d["ethernet0.virtualDev"] == "e1000e" and d["ethernet0.vnet"] == edgelab.fusion_vnets(topo)["mgmt"]


def test_nat_detection_fusion(tmp_path):
    conf = tmp_path / "nat.conf"
    conf.write_text("[host]\n# NAT gateway address\nip = 172.16.111.2\nnetmask = 255.255.255.0\n")
    assert edgelab.detect_workstation_nat((tmp_path / "missing.conf", conf)) == ("172.16.111.2", "172.16.111")


def test_size_small_fits_a_32gb_host():
    t = edgelab.apply_size(edgelab.load_topology(ROOT / "deploy" / "virtual" / "topology.yaml"), "small")
    core = {n: v for n, v in t["vms"].items() if not v.get("optional")}
    assert sum(v["memory_mb"] for v in core.values()) <= 22 * 1024
    assert t["vms"]["edge-sentinel"]["memory_mb"] >= 8192                 # the Sentinel's floor
    assert t["vms"]["edge-sentinel"]["disk_gb"] == 60                     # only cpus/memory change
