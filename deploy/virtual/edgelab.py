#!/usr/bin/env python3
"""Edge AI Sentinel, end to end as Ubuntu 24.04 virtual machines.

Builds the multi-VM layout of deploy/virtual/topology.yaml: edge-gw (zone router + nftables stand-in for vDefend DFW),
edge-sentinel, edge-5gc, edge-apps, edge-ot and, optionally, edge-robotcell. Each VM boots the official Ubuntu cloud
image with a NoCloud seed ISO (cloud-init: addresses, per-role secrets, a copy of this add-on) and runs
deploy/ubuntu/install.sh --profile <role> on first boot. Without NSX, quarantine goes through edge-gw
(adapters.segmentation: gateway). On VCF with vDefend use deploy/vcf/terraform instead; VCF without vDefend:
deploy/vcf/terraform-gateway.

  pip install pyyaml pycdlib                                  # host requirements (any OS with Python 3.10+)

  python deploy/virtual/edgelab.py seed                       # secrets, cloud-init, seed ISOs, ssh config -> out/
  python deploy/virtual/edgelab.py netsetup                   # VMware Fusion only, once: one isolated vmnet per zone (sudo)
  python deploy/virtual/edgelab.py up                         # Workstation or Fusion: import, configure, start (gw first)
  python deploy/virtual/edgelab.py status                     # first-boot install progress per VM
  python deploy/virtual/edgelab.py e2e                        # verify every VM, start the 5G lab, run both live attacks
  python deploy/virtual/edgelab.py console                    # tunnel: http://127.0.0.1:8443 on this host
  python deploy/virtual/edgelab.py ssh edge-5gc [command]     # shell on any VM (through edge-gw)
  python deploy/virtual/edgelab.py down                       # power off (reverse order)
  python deploy/virtual/edgelab.py destroy --yes              # delete the VMs (keeps out/secrets.env)

Hypervisor: `seed --hypervisor workstation|fusion` (default: Fusion on macOS, Workstation elsewhere; the later
commands read it back from out/lab.json). VMware Workstation 17.5+ or Fusion 13.5+ must be installed. Workstation puts the
zones on LAN segments; Fusion has none, so `netsetup` creates custom vmnets without DHCP or a host adapter. On Apple
silicon the guests are arm64 (Ubuntu arm64 cloud image converted with qemu-img: `brew install qemu`); no AMX there.
`--size small` fits the lab in ~21 GB RAM.

Other hypervisors (standalone ESXi, KVM...): `seed --uplink <ip/len>,<gateway>` (or dhcp), import the Ubuntu
cloud image per VM with the NICs of topology.yaml in order (uplink first on edge-gw), attach out/seed/<vm>.iso as a
CD-ROM, set each NIC's MAC to the one in out/seed/<vm>.macs, power on edge-gw first.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent                          # sentinel-addon/
OUT = HERE / "out"
DST = "/opt/edge-sentinel"
TEXT = {".py", ".sh", ".service", ".in", ".nft", ".yaml", ".yml", ".conf", ".rules", ".md", ".rego", ".tf", ".tftpl",
        ".toml", ".txt", ".json", ".html", ".cfg", ".tpl", ""}
EXCLUDE_DIRS = {".git", ".venv", "venv", "var", "models", "__pycache__", ".pytest_cache", "out", "node_modules"}


def die(msg: str) -> None:
    print(f"edgelab: {msg}", file=sys.stderr)
    sys.exit(1)


def say(msg: str) -> None:
    print(f"\033[1;36m[edgelab]\033[0m {msg}", flush=True)


def load_topology(path: Path) -> dict:
    try:
        import yaml
    except ImportError:
        die("needs PyYAML: pip install pyyaml pycdlib")
    t = yaml.safe_load(path.read_text(encoding="utf-8"))
    for name, vm in t["vms"].items():
        for z in vm["nics"]:
            if z not in t["zones"]:
                die(f"{name}: unknown zone {z}")
    return t


def apply_size(t: dict, size: str | None) -> dict:
    """Override cpus/memory_mb from topology `sizes.<size>` (e.g. small for a 32 GB laptop)."""
    if not size or size == "default":
        return t
    over = t.get("sizes", {}).get(size)
    if over is None:
        die(f"unknown --size {size}; topology has: default, {', '.join(t.get('sizes', {}))}")
    for name, o in over.items():
        if name in t["vms"]:
            t["vms"][name].update(o)
    return t


def selected(t: dict, with_robotcell: bool) -> dict:
    return {k: v for k, v in t["vms"].items() if with_robotcell or not v.get("optional")}


def order(vms: dict) -> list[str]:
    """edge-gw first (internet for everyone), then the Sentinel (MQTT bus), then the rest."""
    rank = {"gateway": 0, "sentinel": 1}
    return sorted(vms, key=lambda n: (rank.get(vms[n]["role"], 2), n))


# ===================================================================== secrets and per-role environment
def load_secrets(out: Path) -> dict:
    p = out / "secrets.env"
    if p.exists():
        return dict(line.split("=", 1) for line in p.read_text().splitlines() if "=" in line)
    b32 = lambda: base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")  # noqa: E731
    s = {"SENTINEL_SIGNING_KEY": secrets.token_hex(32), "SENTINEL_TOTP_OT": b32(), "SENTINEL_TOTP_HQ": b32(),
         "RAN_HELPER_KEY": secrets.token_hex(32), "SEG_HELPER_KEY": secrets.token_hex(32), "CELL_KEY": secrets.token_hex(32)}
    for r in ("sentinel", "collector", "fleet", "inspection", "plc"):
        s[f"MQTT_{r.upper()}_PASSWORD"] = secrets.token_hex(12)
    out.mkdir(parents=True, exist_ok=True)
    p.write_text("".join(f"{k}={v}\n" for k, v in s.items()))
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    say(f"new lab secrets in {p} (approver TOTP seeds: enrol SENTINEL_TOTP_OT / _HQ in an authenticator app)")
    return s


ROLE_KEYS = {   # least privilege: each VM receives only the secrets its services use
    "sentinel": ["SENTINEL_SIGNING_KEY", "SENTINEL_TOTP_OT", "SENTINEL_TOTP_HQ", "RAN_HELPER_KEY", "SEG_HELPER_KEY"],
    "gateway": ["SEG_HELPER_KEY"],
    "fivegc": ["RAN_HELPER_KEY", "CELL_KEY"],
    "apps": ["CELL_KEY"],
    "robotcell": ["CELL_KEY"],
    "ot": [],
}
ROLE_MQTT = {"sentinel": ["sentinel", "collector", "fleet", "inspection", "plc"], "gateway": ["collector"],
             "fivegc": ["collector"], "apps": ["fleet", "inspection"], "ot": ["plc"], "robotcell": []}


def role_env(t: dict, role: str, s: dict) -> tuple[dict, dict]:
    sentinel_ip = ip_of(t, "sentinel")
    env = {"SENTINEL_CONFIG": "/etc/edge-sentinel/plant.yaml", "SENTINEL_HOME": DST}
    env.update({k: s[k] for k in ROLE_KEYS[role]})
    if role == "sentinel":
        env["RAN_HELPER"] = f"tcp://{ip_of(t, 'fivegc')}:7443"
        env["SEG_HELPER"] = f"tcp://{t['zones']['mgmt']['gw']}:7444"
    mqtt = {f"MQTT_{r.upper()}_PASSWORD": s[f"MQTT_{r.upper()}_PASSWORD"] for r in ROLE_MQTT[role]}
    mqtt["SENTINEL_MQTT_HOST"] = sentinel_ip
    return env, mqtt


def ip_of(t: dict, role: str) -> str:
    vm = next(v for v in t["vms"].values() if v["role"] == role)
    return next(iter(vm["nics"].values()))[0].split("/")[0]


# ===================================================================== networking
def mac(index: int, nic: int) -> str:
    # VMware static MAC range 00:50:56:00:00:00 - 00:50:56:3F:FF:FF
    return f"00:50:56:3e:{index:02x}:{nic:02x}"


def nic_plan(t: dict, name: str) -> list[tuple[str, str]]:
    """[(ifname, zone-or-'uplink')] in NIC order; the MAC follows the position."""
    vm = t["vms"][name]
    plan = [("uplink0", "uplink")] if vm.get("uplink") else []
    return plan + [(f"{z}0", z) for z in vm["nics"]]


def network_config(t: dict, name: str, uplink: dict) -> dict:
    vm, idx = t["vms"][name], list(t["vms"]).index(name) + 1
    eth: dict = {}
    for n, (ifname, zone) in enumerate(nic_plan(t, name)):
        e = {"match": {"macaddress": mac(idx, n)}, "set-name": ifname}
        if zone == "uplink":
            if uplink["mode"] == "dhcp":
                e["dhcp4"] = True
            else:
                e["addresses"] = [uplink["address"]]
                e["routes"] = [{"to": "default", "via": uplink["gateway"]}]
            e["nameservers"] = {"addresses": uplink["dns"]}
        else:
            e["addresses"] = list(vm["nics"][zone])
            if vm["role"] == "gateway":
                if zone == "core":
                    e["routes"] = [{"to": p, "via": t["ue_router"]} for p in t["ue_pools"]]
            else:
                e["routes"] = [{"to": "default", "via": t["zones"][zone]["gw"]}]
                e["nameservers"] = {"addresses": uplink["dns"]}
        eth[ifname] = e
    return {"version": 2, "ethernets": eth}


NAT_CONF = (Path(os.environ.get("ProgramData", "C:/ProgramData")) / "VMware" / "vmnetnat.conf",   # Workstation, Windows
            Path("/etc/vmware/vmnet8/nat/nat.conf"),                                            # Workstation, Linux
            Path("/Library/Preferences/VMware Fusion/vmnet8/nat.conf"))                         # Fusion, macOS


def detect_workstation_nat(paths=NAT_CONF) -> tuple[str, str] | None:
    """(gateway, prefix) of the VMware NAT network (vmnet8), e.g. ('192.168.79.2', '192.168.79')."""
    for p in paths:
        if p.exists():
            m = re.search(r"^\s*ip\s*=\s*([\d.]+)", p.read_text(errors="ignore"), re.M)
            if m:
                gw = m.group(1)
                return gw, gw.rsplit(".", 1)[0]
    return None


def parse_uplink(spec: str, host_octet: int) -> dict:
    if spec == "dhcp":
        return {"mode": "dhcp", "dns": ["1.1.1.1", "9.9.9.9"], "host": None}
    if spec == "auto":
        nat = detect_workstation_nat()
        if not nat:
            die("could not find the VMware NAT network (vmnet8 nat.conf of Workstation or Fusion); "
                "pass --uplink <ip>/<len>,<gateway> or dhcp")
        gw, prefix = nat
        return {"mode": "static", "address": f"{prefix}.{host_octet}/24", "gateway": gw, "dns": [gw],
                "host": f"{prefix}.{host_octet}"}
    addr, gw = spec.split(",")
    ipaddress.ip_interface(addr)
    return {"mode": "static", "address": addr, "gateway": gw, "dns": [gw, "1.1.1.1"], "host": addr.split("/")[0]}


# ===================================================================== cloud-init
BOOTSTRAP = r"""#!/bin/bash
# First boot (cloud-init runcmd): wait for internet through edge-gw, unpack the add-on from the seed ISO, install the role.
set -uo pipefail
ST=/var/lib/edge-sentinel/install.status; mkdir -p /var/lib/edge-sentinel
exec >>/var/log/edge-sentinel-install.log 2>&1
fail() { echo "failed: $*" > $ST; echo "[bootstrap] FAILED: $*"; exit 1; }
echo running > $ST
echo "[bootstrap] $(date -Is) role __ROLE__: waiting for internet"
for i in $(seq 1 360); do curl -fsI --max-time 5 http://archive.ubuntu.com/ubuntu/ >/dev/null 2>&1 && break; sleep 5; done
curl -fsI --max-time 5 http://archive.ubuntu.com/ubuntu/ >/dev/null 2>&1 || fail "no internet (is edge-gw up?)"
mkdir -p /mnt/seed __DST__
DEV=$(blkid -L CIDATA || blkid -L cidata || echo /dev/sr0)
mount -o ro "$DEV" /mnt/seed || fail "cannot mount seed ISO $DEV"
tar -xzf /mnt/seed/edge-sentinel.tgz -C __DST__ || fail "cannot unpack the add-on"
umount /mnt/seed || true
DEBIAN_FRONTEND=noninteractive apt-get install -y open-vm-tools || true
bash __DST__/deploy/ubuntu/install.sh __ARGS__ || fail "install.sh exited $?"
echo ok > $ST
echo "[bootstrap] $(date -Is) done"
"""


def install_args(vm: dict) -> str:
    role = vm["role"]
    if role == "sentinel":
        return f"--profile sentinel --segmentation gateway --llm {vm.get('llm', 'none')}"
    return f"--profile {role}"


def user_data(t: dict, name: str, s: dict, pubkey: str, password: str | None) -> str:
    import yaml
    vm = t["vms"][name]
    env, mqtt = role_env(t, vm["role"], s)
    boot = BOOTSTRAP.replace("__ROLE__", vm["role"]).replace("__DST__", DST).replace("__ARGS__", install_args(vm))
    doc = {
        "hostname": name,
        "manage_etc_hosts": True,
        "users": [{"name": t.get("user", "ubuntu"), "groups": ["sudo"], "shell": "/bin/bash",
                   "sudo": "ALL=(ALL) NOPASSWD:ALL", "lock_passwd": password is None,
                   "ssh_authorized_keys": [pubkey]}],
        "ssh_pwauth": False,
        "write_files": [
            {"path": "/etc/edge-sentinel/sentinel.env", "permissions": "0640",
             "content": "".join(f"{k}={v}\n" for k, v in env.items())},
            {"path": "/etc/edge-sentinel/mqtt.env", "permissions": "0640",
             "content": "".join(f"{k}={v}\n" for k, v in mqtt.items())},
            {"path": "/usr/local/sbin/edge-bootstrap", "permissions": "0755", "content": boot},
        ],
        "runcmd": [["/usr/local/sbin/edge-bootstrap"]],
        "final_message": f"edge-sentinel {vm['role']}: cloud-init finished after $UPTIME s",
    }
    if password:
        doc["chpasswd"] = {"expire": False, "users": [{"name": t.get("user", "ubuntu"), "password": password,
                                                        "type": "text"}]}
    return "#cloud-config\n" + yaml.safe_dump(doc, sort_keys=False, width=200)


def bundle() -> bytes:
    """The add-on as a tar.gz, text files normalised to LF (scripts edited on Windows must still run in bash)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for p in sorted(ROOT.rglob("*")):
            rel = p.relative_to(ROOT)
            if any(part in EXCLUDE_DIRS for part in rel.parts) or p.is_dir() or p.suffix in (".pyc", ".iso", ".ova"):
                continue
            if rel.parts[:2] == ("deploy", "virtual") and len(rel.parts) > 2 and rel.parts[2] == "out":
                continue
            data = p.read_bytes()
            if p.suffix in TEXT and b"\0" not in data[:4096]:
                data = data.replace(b"\r\n", b"\n")
            info = tarfile.TarInfo(rel.as_posix())
            info.size, info.mtime = len(data), int(p.stat().st_mtime)
            info.mode = 0o755 if p.suffix in (".sh", ".py") else 0o644
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def make_iso(path: Path, files: dict[str, bytes]) -> None:
    try:
        import pycdlib
    except ImportError:
        die("needs pycdlib to write seed ISOs: pip install pycdlib")
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="CIDATA")
    for i, (name, data) in enumerate(files.items()):
        short = re.sub(r"[^A-Z0-9]", "", name.upper())[:8] or f"F{i}"
        iso.add_fp(io.BytesIO(data), len(data), f"/{short}{i}.;1", rr_name=name, joliet_path=f"/{name}")
    tmp = path.with_suffix(".tmp")
    iso.write(str(tmp))
    iso.close()
    tmp.replace(path)


def ssh_config(t: dict, vms: dict, out: Path, uplink: dict) -> Path:
    key, kh = (out / "id_ed25519").as_posix(), (out / "known_hosts").as_posix()
    common = (f"  User {t.get('user', 'ubuntu')}\n  IdentityFile \"{key}\"\n  IdentitiesOnly yes\n"
              f"  UserKnownHostsFile \"{kh}\"\n  StrictHostKeyChecking accept-new\n  ConnectTimeout 10\n"
              f"  ServerAliveInterval 30\n")
    gw = next(n for n in vms if vms[n]["role"] == "gateway")
    lines = [f"Host {gw}\n  HostName {uplink['host'] or 'SET-EDGE-GW-ADDRESS'}\n{common}"]
    for n in vms:
        if n != gw:
            lines.append(f"Host {n}\n  HostName {next(iter(vms[n]['nics'].values()))[0].split('/')[0]}\n"
                         f"  ProxyJump {gw}\n{common}")
    p = out / "ssh_config"
    p.write_text("\n".join(lines))
    return p


def cmd_seed(a, t: dict) -> None:
    out = a.out
    vms = selected(t, a.with_robotcell)
    s = load_secrets(out)
    uplink = parse_uplink(a.uplink, a.gw_host_octet)
    (out / "seed").mkdir(parents=True, exist_ok=True)
    if a.ssh_pubkey:
        pub = Path(a.ssh_pubkey).read_text().strip()
    else:
        k = out / "id_ed25519"
        if not k.exists():
            if not shutil.which("ssh-keygen"):
                die("ssh-keygen not found: install OpenSSH or pass --ssh-pubkey")
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "edge-lab", "-f", str(k)], check=True)
        pub = (out / "id_ed25519.pub").read_text().strip()
    if a.llm:
        for v in vms.values():
            if v["role"] == "sentinel":
                v["llm"] = a.llm
    if a.arch == "arm64" and a.hypervisor != "fusion":
        die("arm64 guests are for VMware Fusion on Apple silicon; Workstation runs amd64 guests")
    if a.arch == "arm64" and any(v.get("llm") == "ovms" for v in vms.values()):
        die("--llm ovms needs amd64 guests (the OpenVINO Model Server image is x86-64); use --llm llamacpp or none")
    code = bundle()
    say(f"add-on bundle {len(code) / 1e6:.1f} MB (models are trained on the VMs)")
    import yaml
    for name in vms:
        ud = user_data(t, name, s, pub, a.console_password)
        nc = yaml.safe_dump(network_config(t, name, uplink), sort_keys=False)
        iid = hashlib.sha256((ud + nc).encode()).hexdigest()[:12]
        md = f"instance-id: {name}-{iid}\nlocal-hostname: {name}\n"
        make_iso(out / "seed" / f"{name}.iso", {"user-data": ud.encode(), "meta-data": md.encode(),
                                                 "network-config": nc.encode(), "edge-sentinel.tgz": code})
        idx = list(t["vms"]).index(name) + 1
        (out / "seed" / f"{name}.macs").write_text(
            "".join(f"{mac(idx, n)} {ifn} ({z})\n" for n, (ifn, z) in enumerate(nic_plan(t, name))))
        say(f"seed {name:15} role {vms[name]['role']:9} -> {out / 'seed' / (name + '.iso')}")
    cfg = ssh_config(t, vms, out, uplink)
    (out / "lab.json").write_text(json.dumps({"uplink": uplink, "vms": list(vms), "size": a.size or "default",
                                              "hypervisor": a.hypervisor, "arch": a.arch}, indent=1))
    say(f"lab for {a.hypervisor} ({a.arch} guests, size {a.size or 'default'}): "
        + ("next 'netsetup' (once), then 'up'" if a.hypervisor == "fusion" else "next 'up'"))
    say(f"ssh config {cfg}" + ("" if uplink["host"] else "  (set edge-gw HostName once DHCP gives it an address)"))


# ===================================================================== VMware Workstation and VMware Fusion
FUSION_LIB = Path("/Applications/VMware Fusion.app/Contents/Library")
FUSION_NETWORKING = Path("/Library/Preferences/VMware Fusion/networking")


def host_defaults() -> tuple[str, str]:
    """(hypervisor, guest arch) for this host: Fusion on macOS (arm64 guests on Apple silicon), else Workstation."""
    if platform.system() == "Darwin":
        return "fusion", "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"
    return "workstation", "amd64"


def vm_tools(kind: str) -> dict:
    """Paths of vmrun, vmware-vdiskmanager and ovftool (+ vmnet-cli/-cfgcli on Fusion). kind: workstation|fusion."""
    exe = ".exe" if platform.system() == "Windows" else ""
    if kind == "fusion":
        cands = [FUSION_LIB, Path("/usr/local/bin")]
        names = {"vmrun": ("vmrun", ""), "vdisk": ("vmware-vdiskmanager", ""), "ovftool": ("ovftool", "VMware OVF Tool"),
                 "vmnetcli": ("vmnet-cli", ""), "vmnetcfg": ("vmnet-cfgcli", "")}
    else:
        cands = [Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)")) / "VMware" / "VMware Workstation",
                 Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "VMware" / "VMware Workstation",
                 Path("/usr/bin"), Path("/usr/local/bin")]
        names = {"vmrun": ("vmrun", ""), "vdisk": ("vmware-vdiskmanager", ""), "ovftool": ("ovftool", "OVFTool")}
    found = {"type": "fusion" if kind == "fusion" else "ws"}
    for tool, (fname, sub) in names.items():
        fname += exe
        for c in cands:
            p = (c / sub / fname) if sub else (c / fname)
            if p.exists():
                found[tool] = str(p)
                break
        else:
            w = shutil.which(fname)
            if w:
                found[tool] = w
    missing = set(names) - set(found)
    if missing:
        die(f"VMware {kind.title()} tools not found: {', '.join(sorted(missing))} "
            f"(is VMware {'Fusion 13' if kind == 'fusion' else 'Workstation 17'} or later installed?)")
    return found


def run(args: list[str], check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    r = subprocess.run(args, text=True, capture_output=capture)
    if check and r.returncode:
        die(f"failed ({r.returncode}): {' '.join(args)}\n{(r.stdout or '') + (r.stderr or '')}")
    return r


def fetch_image(t: dict, cache: Path, arch: str = "amd64") -> Path:
    """The Ubuntu 24.04 cloud image, checksum verified: the OVA (amd64) or the qcow2 .img (arm64)."""
    cache.mkdir(parents=True, exist_ok=True)
    url = t["ubuntu_ova"] if arch == "amd64" else t["ubuntu_img_arm64"]
    img = cache / url.rsplit("/", 1)[1]
    sums = urllib.request.urlopen(t["ubuntu_sums"], timeout=30).read().decode()
    want = next((ln.split()[0] for ln in sums.splitlines() if ln.strip().endswith(img.name)), None)
    if not want:
        die(f"{img.name} not listed in {t['ubuntu_sums']}")

    def sha(p: Path) -> str:
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    if img.exists() and sha(img) == want:
        return img
    say(f"downloading {url}")
    tmp = img.with_suffix(".part")
    urllib.request.urlretrieve(url, tmp)
    if sha(tmp) != want:
        tmp.unlink()
        die("Ubuntu image checksum mismatch")
    tmp.replace(img)
    return img


def pvn_id(lab: str, zone: str) -> str:
    h = hashlib.md5(f"{lab}/{zone}".encode()).hexdigest()
    b = [h[i:i + 2] for i in range(0, 32, 2)]
    return " ".join(b[:8]) + "-" + " ".join(b[8:])


def fusion_vnets(t: dict) -> dict[str, str]:
    """zone -> custom Fusion network, e.g. {'mgmt': 'vmnet20', 'core': 'vmnet21', ...}."""
    base = int(t.get("fusion_vnet_base", 20))
    return {z: f"vmnet{base + i}" for i, z in enumerate(t["zones"])}


def fusion_net_settings(t: dict) -> list[tuple[str, str]]:
    """The `answer` keys of Fusion's networking file for one isolated network per zone: no DHCP, no host adapter
    (the Mac cannot reach the zones directly; everything goes through edge-gw, as on Workstation LAN segments)."""
    out = []
    for zone, vnet in fusion_vnets(t).items():
        n = vnet.removeprefix("vmnet")
        net = ipaddress.ip_network(t["zones"][zone]["cidr"])
        out += [(f"VNET_{n}_DHCP", "no"), (f"VNET_{n}_HOSTONLY_NETMASK", str(net.netmask)),
                (f"VNET_{n}_HOSTONLY_SUBNET", str(net.network_address)), (f"VNET_{n}_VIRTUAL_ADAPTER", "no")]
    return out


def fusion_nets_missing(t: dict, networking: Path = FUSION_NETWORKING) -> list[str]:
    have = networking.read_text(errors="ignore") if networking.exists() else ""
    return [v for v in fusion_vnets(t).values() if f"VNET_{v.removeprefix('vmnet')}_HOSTONLY_SUBNET" not in have]


def cmd_netsetup(a, t: dict) -> None:
    """Fusion only: create the zone networks with vmnet-cfgcli, then restart Fusion networking (asks for sudo)."""
    if a.hypervisor != "fusion":
        say("Workstation uses LAN segments created by 'up': nothing to do")
        return
    tools = vm_tools("fusion")
    if not fusion_nets_missing(t):
        say(f"Fusion zone networks present: {', '.join(f'{z}={v}' for z, v in fusion_vnets(t).items())}")
        return
    for k, v in fusion_net_settings(t):
        run(["sudo", tools["vmnetcfg"], "vnetcfgadd", k, v])
    for step in ("--configure", "--stop", "--start"):
        run(["sudo", tools["vmnetcli"], step])
    left = fusion_nets_missing(t)
    if left:
        die(f"Fusion networking still lacks {', '.join(left)}: create them in Fusion > Settings > Network "
            "(custom network, DHCP off, 'Connect Macs to this network' off), one per zone")
    say(f"Fusion zone networks: {', '.join(f'{z}={v}' for z, v in fusion_vnets(t).items())} (isolated, no DHCP)")


def read_vmx(p: Path) -> dict[str, str]:
    d = {}
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = re.match(r'\s*([^=#]+?)\s*=\s*"(.*)"\s*$', line)
        if m:
            d[m.group(1)] = m.group(2)
    return d


def write_vmx(p: Path, d: dict[str, str]) -> None:
    p.write_text("".join(f'{k} = "{v}"\n' for k, v in d.items()), encoding="utf-8")


def patch_vmx(t: dict, name: str, vmx: Path, iso: Path, hw: int, hv: str = "workstation", arch: str = "amd64") -> None:
    vm, idx = t["vms"][name], list(t["vms"]).index(name) + 1
    d = read_vmx(vmx)
    cd_devs = {k.rsplit(".", 1)[0] for k, v in d.items() if k.endswith(".deviceType") and "cdrom" in v.lower()}
    d = {k: v for k, v in d.items()
         if not k.lower().startswith("ethernet") and k.rsplit(".", 1)[0] not in cd_devs
         and not k.startswith("serial0") and not k.startswith("floppy0")}
    # arm64 VMs (Fusion on Apple silicon) have no IDE: the seed ISO goes on SATA
    cd = "sata0:1" if arch == "arm64" else "ide1:0"
    d.update({
        "displayName": name, "guestOS": "arm-ubuntu-64" if arch == "arm64" else "ubuntu-64",
        "virtualHW.version": str(hw),
        "numvcpus": str(vm["cpus"]), "cpuid.coresPerSocket": str(vm["cpus"]), "memsize": str(vm["memory_mb"]),
        "uuid.action": "create", "msg.autoAnswer": "TRUE", "tools.syncTime": "TRUE", "floppy0.present": "FALSE",
        f"{cd}.present": "TRUE", f"{cd}.deviceType": "cdrom-image", f"{cd}.fileName": str(iso),
        f"{cd}.startConnected": "TRUE",
        "annotation": f"Edge AI Sentinel lab - role {vm['role']} - zones {' '.join(vm['nics'])}",
    })
    if arch == "arm64":
        d["sata0.present"] = "TRUE"
    vnets = fusion_vnets(t) if hv == "fusion" else {}
    for n, (_ifname, zone) in enumerate(nic_plan(t, name)):
        e = f"ethernet{n}"
        d.update({f"{e}.present": "TRUE", f"{e}.virtualDev": "e1000e" if arch == "arm64" else "vmxnet3",
                  f"{e}.addressType": "static", f"{e}.address": mac(idx, n), f"{e}.startConnected": "TRUE"})
        if zone == "uplink":
            d[f"{e}.connectionType"] = "nat"
        elif hv == "fusion":
            d.update({f"{e}.connectionType": "custom", f"{e}.vnet": vnets[zone]})
        else:
            d.update({f"{e}.connectionType": "pvn", f"{e}.pvnID": pvn_id(t["lab"], zone)})
    write_vmx(vmx, d)


def new_arm64_vm(tools: dict, img: Path, name: str, vmx: Path, disk_gb: int) -> None:
    """Fusion on Apple silicon: no arm64 OVA exists, so convert the cloud image and write a minimal EFI/NVMe VM;
    patch_vmx then adds CPU, memory, NICs and the seed ISO."""
    qemu = shutil.which("qemu-img")
    if not qemu:
        die("arm64 guests need qemu-img to convert the Ubuntu cloud image: brew install qemu")
    vmx.parent.mkdir(parents=True, exist_ok=True)
    disk = vmx.parent / f"{name}.vmdk"
    run([qemu, "convert", "-p", "-O", "vmdk", "-o", "adapter_type=lsilogic,subformat=monolithicSparse",
         str(img), str(disk)])
    run([tools["vdisk"], "-x", f"{disk_gb}GB", str(disk)])
    write_vmx(vmx, {".encoding": "UTF-8", "config.version": "8", "firmware": "efi", "nvme0.present": "TRUE",
                    "nvme0:0.present": "TRUE", "nvme0:0.fileName": disk.name, "usb.present": "TRUE",
                    "usb_xhci.present": "TRUE", "ehci.present": "FALSE", "svga.present": "TRUE",
                    "pciBridge0.present": "TRUE", "vmci0.present": "TRUE", "tools.upgrade.policy": "manual"})


def name_lan_segments(t: dict) -> None:
    """Best effort: show the LAN segments by name in the Workstation UI (preferences.ini). Only when it is closed."""
    if platform.system() != "Windows":
        return
    pref = Path(os.environ.get("APPDATA", "")) / "VMware" / "preferences.ini"
    if not pref.exists():
        return
    running = subprocess.run(["tasklist", "/FI", "IMAGENAME eq vmware.exe"], capture_output=True, text=True).stdout
    if "vmware.exe" in running.lower():
        say("Workstation is open: LAN segments work but are listed unnamed (close it and rerun 'up' to name them)")
        return
    d = read_vmx(pref)
    have = {d.get(f"pref.namedPVNs{i}.pvnID") for i in range(int(d.get("pref.namedPVNs.count", "0")))}
    n = int(d.get("pref.namedPVNs.count", "0"))
    for zone in t["zones"]:
        pid = pvn_id(t["lab"], zone)
        if pid not in have:
            d[f"pref.namedPVNs{n}.name"] = f"{t['lab']}-{zone}"
            d[f"pref.namedPVNs{n}.pvnID"] = pid
            n += 1
    if n != int(d.get("pref.namedPVNs.count", "0")):
        shutil.copy2(pref, pref.with_suffix(".ini.edgelab-bak"))
        d["pref.namedPVNs.count"] = str(n)
        write_vmx(pref, d)


def vmx_path(a, name: str) -> Path:
    return a.vm_dir / name / f"{name}.vmx"


def running_vmx(tools: dict) -> set[str]:
    r = run([tools["vmrun"], "-T", tools["type"], "list"], capture=True, check=False)
    return {str(Path(x.strip()).resolve()).lower() for x in r.stdout.splitlines()[1:] if x.strip()}


def wait_tcp(host: str, port: int, timeout: float) -> bool:
    import socket
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection((host, port), timeout=3).close()
            return True
        except OSError:
            time.sleep(5)
    return False


def lab_info(a) -> dict:
    p = a.out / "lab.json"
    if not p.exists():
        die("run 'seed' first")
    lab = json.loads(p.read_text())
    lab.setdefault("hypervisor", "workstation")
    lab.setdefault("arch", "amd64")
    return lab


def cmd_up(a, t: dict) -> None:
    lab = lab_info(a)
    hv, arch = lab["hypervisor"], lab["arch"]
    apply_size(t, lab.get("size"))
    tools = vm_tools(hv)
    if hv == "fusion":
        left = fusion_nets_missing(t)
        if left:
            die(f"Fusion zone networks missing ({', '.join(left)}): run 'python deploy/virtual/edgelab.py netsetup'")
    vms = {n: t["vms"][n] for n in lab["vms"]}
    need = sum(v["memory_mb"] for v in vms.values()) / 1024
    say(f"{hv}, {arch} guests: {len(vms)} VMs, {sum(v['cpus'] for v in vms.values())} vCPU, {need:.0f} GB RAM "
        f"-> {a.vm_dir}")
    img = None
    if hv == "workstation":
        name_lan_segments(t)
    on = running_vmx(tools)
    for name in order(vms):
        vmx = vmx_path(a, name)
        iso = a.out / "seed" / f"{name}.iso"
        if not vmx.exists():
            img = img or fetch_image(t, a.out / "cache", arch)
            say(f"import {name}")
            a.vm_dir.mkdir(parents=True, exist_ok=True)
            if arch == "arm64":
                new_arm64_vm(tools, img, name, vmx, vms[name]["disk_gb"])
            else:
                run([tools["ovftool"], "--acceptAllEulas", "--allowExtraConfig", "--noSSLVerify", f"--name={name}",
                     str(img), str(a.vm_dir)])
                disks = sorted(vmx.parent.glob("*.vmdk"), key=lambda p: p.stat().st_size, reverse=True)
                disk = next(p for p in disks if not re.search(r"-s\d{3}\.vmdk$", p.name))
                run([tools["vdisk"], "-x", f"{vms[name]['disk_gb']}GB", str(disk)])
        if str(vmx.resolve()).lower() in on:
            say(f"{name} already running")
            continue
        local_iso = vmx.parent / "seed.iso"
        shutil.copy2(iso, local_iso)
        patch_vmx(t, name, vmx, local_iso, a.hw_version, hv, arch)
        say(f"start {name}")
        run([tools["vmrun"], "-T", tools["type"], "start", str(vmx), "nogui" if not a.gui else "gui"])
        if vms[name]["role"] == "gateway" and lab["uplink"]["host"]:
            say(f"waiting for edge-gw SSH on {lab['uplink']['host']} (first boot: 1-3 min)")
            if not wait_tcp(lab["uplink"]["host"], 22, 600):
                die(f"edge-gw did not come up; open it in {hv.title()} and check cloud-init")
    say("all VMs started. First-boot installs take 15-40 min (torch, OpenVINO, Open5GS, UERANSIM build).")
    say("follow with:  python deploy/virtual/edgelab.py status   then   python deploy/virtual/edgelab.py e2e")


def cmd_down(a, t: dict) -> None:
    tools = vm_tools(lab_info(a)["hypervisor"] if (a.out / "lab.json").exists() else a.hypervisor)
    on = running_vmx(tools)
    for name in reversed(order(t["vms"])):
        vmx = vmx_path(a, name)
        if str(vmx.resolve()).lower() in on:
            say(f"stop {name}")
            if run([tools["vmrun"], "-T", tools["type"], "stop", str(vmx), "soft"], check=False).returncode:
                run([tools["vmrun"], "-T", tools["type"], "stop", str(vmx), "hard"], check=False)


def cmd_destroy(a, t: dict) -> None:
    if not a.yes:
        die("destroy deletes the lab VMs and their disks: rerun with --yes")
    cmd_down(a, t)
    tools = vm_tools(lab_info(a)["hypervisor"] if (a.out / "lab.json").exists() else a.hypervisor)
    for name in t["vms"]:
        vmx = vmx_path(a, name)
        if vmx.exists():
            say(f"delete {name}")
            if run([tools["vmrun"], "-T", tools["type"], "deleteVM", str(vmx)], check=False).returncode:
                shutil.rmtree(vmx.parent, ignore_errors=True)
    (a.out / "known_hosts").unlink(missing_ok=True)


# ===================================================================== SSH and the end-to-end run
def ssh(a, host: str, command: str | None = None, capture: bool = True, timeout: float = 600) -> subprocess.CompletedProcess:
    cfg = a.out / "ssh_config"
    if not cfg.exists():
        die("run 'seed' first")
    args = ["ssh", "-F", str(cfg), "-o", "BatchMode=yes", host] + ([command] if command else [])
    try:
        return subprocess.run(args, text=True, capture_output=capture, timeout=timeout)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args, 124, "", "timeout")


def lab_vms(a, t: dict) -> dict:
    p = a.out / "lab.json"
    names = json.loads(p.read_text())["vms"] if p.exists() else list(selected(t, a.with_robotcell))
    return {n: t["vms"][n] for n in names}


def cmd_status(a, t: dict) -> int:
    bad = 0
    for name in order(lab_vms(a, t)):
        r = ssh(a, name, "cat /var/lib/edge-sentinel/install.status 2>/dev/null || echo booting; "
                         "tail -n 1 /var/log/edge-sentinel-install.log 2>/dev/null", timeout=60)
        if r.returncode:
            print(f"  {name:15} unreachable ({(r.stderr or '').strip().splitlines()[-1:] or ['?']})")
            bad += 1
            continue
        lines = r.stdout.strip().splitlines() or ["?"]
        state = lines[0]
        bad += state != "ok"
        print(f"  {name:15} {state:10} {lines[1][:100] if len(lines) > 1 else ''}")
    return bad


def totp(secret: str) -> str:
    import hmac
    import struct
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


RESULTS: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok))
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""), flush=True)
    return ok


def console_api(a, sentinel: str, path: str, body: dict | None = None) -> dict:
    if body is None:
        c = f"curl -fsS --max-time 10 http://127.0.0.1:8443{path}"
    else:
        c = (f"curl -fsS --max-time 10 -X POST -H 'Content-Type: application/json' "
             f"-d '{json.dumps(body)}' http://127.0.0.1:8443{path}")
    r = ssh(a, sentinel, c, timeout=60)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"error": (r.stderr or r.stdout).strip()[-300:]}


def wait_incident(a, sentinel: str, entity: str, since: int, timeout: float) -> dict | None:
    end = time.time() + timeout
    while time.time() < end:
        st = console_api(a, sentinel, "/api/status")
        for inc in st.get("incidents", [])[since:]:
            if inc.get("entity") == entity and inc.get("decision"):
                return inc
        time.sleep(3)
    return None


def cmd_e2e(a, t: dict) -> int:
    vms = lab_vms(a, t)
    by_role = {v["role"]: n for n, v in vms.items()}
    sen, five, apps, gw = by_role["sentinel"], by_role["fivegc"], by_role["apps"], by_role["gateway"]
    s = load_secrets(a.out)

    print("== 1. first-boot installs")
    if cmd_status(a, t):
        check("every VM finished its install", False, "see 'status'; logs in /var/log/edge-sentinel-install.log")
        return 1
    check("every VM finished its install", True)

    print("== 2. private 5G lab: gNB + 24 cameras + 3 robots in netns 'ran' on " + five)
    r = ssh(a, five, f"sudo {DST}/deploy/ubuntu/start-lab.sh --stop; sleep 2; "
                     f"sudo {DST}/deploy/ubuntu/start-lab.sh --permissive", timeout=300)
    check("start-lab.sh (robot firmware in legacy permissive mode for the SMF drill)", r.returncode == 0,
          (r.stdout or r.stderr).strip().splitlines()[-1] if (r.stdout or r.stderr).strip() else "")
    time.sleep(10)

    print("== 3. per-VM verification (deploy/ubuntu/verify.sh)")
    for name in order(vms):
        r = ssh(a, name, f"sudo {DST}/deploy/ubuntu/verify.sh {vms[name]['role']}", timeout=600)
        fails = [ln for ln in r.stdout.splitlines() if "FAIL" in ln]
        check(f"{name} ({vms[name]['role']})", r.returncode == 0, "; ".join(f.strip() for f in fails)[:300])

    print("== 4. Sentinel console and autonomy")
    h = console_api(a, sen, "/healthz")
    check("console healthy (live mode)", bool(h.get("ok")), str(h)[:200])
    st = console_api(a, sen, "/api/status")
    if st.get("level", 0) < 3:
        r = console_api(a, sen, "/api/ladder/restore", {"level": 3, "approver": "ot-oncall",
                                                       "code": totp(s["SENTINEL_TOTP_OT"])})
        check("named approver + TOTP restores AUTONOMOUS (after attestation + manifest checks)", bool(r.get("ok")),
              r.get("detail", r.get("error", "")))
    else:
        check("console already AUTONOMOUS", True)

    print("== 5. live attack 1: camera-7 compromised (probes the PLC gateway from its UE address)")
    since = len(console_api(a, sen, "/api/status").get("incidents", []))
    r = ssh(a, five, f"sudo ip netns exec ran {DST}/.venv/bin/python {DST}/scenarios/live/drills.py s1 "
                     f"--bind-ip 10.45.0.17 --i-own-this-lab", timeout=180)
    check("drill s1 ran from 10.45.0.17 through the UPF", r.returncode == 0, (r.stdout or r.stderr)[-200:].strip())
    g = ssh(a, gw, "sudo nft list chain inet sentinel forward | grep -o 'rule=3103.*packets [0-9]*' | head -1")
    check("edge-gw rule 3103 dropped the probes", bool(re.search(r"packets [1-9]", g.stdout)), g.stdout.strip())
    inc = wait_incident(a, sen, "camera-7", since, a.timeout)
    if check("incident for camera-7 with a gate decision", inc is not None, "" if inc else "none within timeout"):
        check("gate decision ALLOW", inc["decision"] == "ALLOW", f"{inc['decision']}, risk {inc['risk']}")
        time.sleep(5)
        q = ssh(a, gw, "sudo nft get element inet sentinel quarantine4 '{ 10.45.0.17 }'")
        check("10.45.0.17 in edge-gw quarantine set (Sentinel -> seg_helper)", q.returncode == 0,
              (q.stdout or q.stderr).strip()[-120:])

    print("== 6. live attack 2: hijacked SMF steers AMR-2 to a rogue relay")
    since = len(console_api(a, sen, "/api/status").get("incidents", []))
    r = ssh(a, five, f"sudo {DST}/.venv/bin/python {DST}/scenarios/live/drills.py s2 --mirror 127.0.0.1 "
                     f"--seconds 12 --i-own-this-lab", timeout=180)
    check("drill s2 ran (N4 FAR update on the mirror + unsigned commands)", r.returncode == 0,
          (r.stdout or r.stderr)[-200:].strip())
    inc = wait_incident(a, sen, "AMR-2", since, a.timeout)
    if check("incident for AMR-2 with a gate decision", inc is not None, "" if inc else "none within timeout"):
        check("gate decision ALLOW", inc["decision"] == "ALLOW", f"{inc['decision']}, risk {inc['risk']}")
        time.sleep(5)
        f = ssh(a, apps, "curl -fsS --max-time 5 http://10.30.0.20:8088/robots/AMR-2")
        check("fleet manager reports AMR-2 SAFE_STOP", "SAFE_STOP" in f.stdout, f.stdout.strip()[:160])

    st = console_api(a, sen, "/api/status")
    pend = sorted({p["actions"][0]["type"] for p in st.get("pending", [])})
    print(f"\n   held for a named person: {', '.join(pend) or 'none'}  (approve in the console with the TOTP)")
    n = sum(ok for _, ok in RESULTS)
    print(f"\n{n}/{len(RESULTS)} checks passed")
    print("console:  python deploy/virtual/edgelab.py console   ->  http://127.0.0.1:8443")
    return 0 if n == len(RESULTS) else 1


def cmd_console(a, t: dict) -> None:
    sen = next(n for n, v in lab_vms(a, t).items() if v["role"] == "sentinel")
    say(f"console on http://127.0.0.1:{a.port}  (Ctrl+C to close the tunnel)")
    subprocess.run(["ssh", "-F", str(a.out / "ssh_config"), "-N", "-L", f"{a.port}:127.0.0.1:8443", sen])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["seed", "netsetup", "up", "status", "e2e", "console", "ssh", "down", "destroy"])
    ap.add_argument("rest", nargs="*", help='ssh: <vm> ["command"] (quote a command that has options)')
    ap.add_argument("--topology", type=Path, default=HERE / "topology.yaml")
    ap.add_argument("--out", type=Path, default=OUT, help="secrets, seed ISOs, ssh config (default deploy/virtual/out)")
    hv0, arch0 = host_defaults()
    vmdir0 = (Path.home() / "Virtual Machines.localized" if hv0 == "fusion" else Path.home() / "Documents" / "Virtual Machines")
    ap.add_argument("--vm-dir", type=Path, default=vmdir0 / "edge-sentinel")
    ap.add_argument("--hypervisor", choices=["workstation", "fusion"], default=hv0,
                    help=f"seed: where the VMs run (default on this host: {hv0}); later commands read it from out/lab.json")
    ap.add_argument("--arch", choices=["amd64", "arm64"], default=arch0,
                    help=f"seed: guest architecture (default on this host: {arch0}; arm64 = Fusion on Apple silicon)")
    ap.add_argument("--size", default=None, help="seed: default | small (topology 'sizes', ~21 GB RAM for a 32 GB host)")
    ap.add_argument("--with-robotcell", action="store_true", help="also build edge-robotcell (ROS 2 Jazzy)")
    ap.add_argument("--uplink", default="auto", help="auto (Workstation/Fusion NAT, vmnet8) | dhcp | <ip>/<len>,<gateway>")
    ap.add_argument("--gw-host-octet", type=int, default=100, help="edge-gw address on the NAT network (auto)")
    ap.add_argument("--llm", choices=["none", "llamacpp", "ovms"], default=None, help="seed: Tier B LLM on edge-sentinel")
    ap.add_argument("--ssh-pubkey", default=None, help="authorise this key instead of generating out/id_ed25519")
    ap.add_argument("--console-password", default=None, help="also allow console login as ubuntu (lab debugging)")
    ap.add_argument("--hw-version", type=int, default=21,
                    help="virtual hardware version (AMX needs >= 20; 21 = Workstation 17.5 / Fusion 13.5 or later)")
    ap.add_argument("--gui", action="store_true", help="start VMs with a Workstation/Fusion window")
    ap.add_argument("--timeout", type=float, default=120, help="e2e: seconds to wait for each incident")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--yes", action="store_true")
    a = ap.parse_args()
    a.out, a.vm_dir = a.out.resolve(), a.vm_dir.resolve()
    t = load_topology(a.topology)
    if a.command in ("netsetup", "status", "e2e", "console", "ssh") and (a.out / "lab.json").exists():
        a.hypervisor = json.loads((a.out / "lab.json").read_text()).get("hypervisor", a.hypervisor)
    if a.command == "seed":
        apply_size(t, a.size)
        cmd_seed(a, t)
    elif a.command == "netsetup":
        cmd_netsetup(a, t)
    elif a.command == "up":
        cmd_up(a, t)
    elif a.command == "status":
        return 1 if cmd_status(a, t) else 0
    elif a.command == "e2e":
        return cmd_e2e(a, t)
    elif a.command == "console":
        cmd_console(a, t)
    elif a.command == "ssh":
        if not a.rest:
            die("ssh <vm> [command]")
        return ssh(a, a.rest[0], " ".join(a.rest[1:]) or None, capture=False, timeout=86400).returncode
    elif a.command == "down":
        cmd_down(a, t)
    elif a.command == "destroy":
        cmd_destroy(a, t)
    return 0


if __name__ == "__main__":
    sys.exit(main())
