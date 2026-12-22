# Deploy as virtual machines: VMware Workstation, VMware Fusion, or ESX/VCF without vDefend

The whole solution, end to end, as Ubuntu 24.04 VMs: private 5G core and RAN, cameras and robots on 5G, inspection
AI, fleet manager, PLC, the Sentinel, and a firewall that the Sentinel can drive. Nothing runs on the host but the
hypervisor. The same seed ISOs boot on VMware Workstation and VMware Fusion (built and run by
`deploy/virtual/edgelab.py`) and on ESX/VCF (`deploy/vcf/terraform-gateway`). These pages assume Workstation or
Fusion is already installed.

```
 host ── NAT/uplink ── edge-gw ─┬─ mgmt  10.10.0.0/24  edge-sentinel .21   Sentinel, MQTT bus, console, Tier A (+ Tier B)
                                ├─ core  10.10.4.0/24  edge-5gc      .21   Open5GS, UERANSIM gNB + 27 UEs (netns 'ran')
                                ├─ apps  10.30.0.0/24  edge-apps     .10/.11/.20  inspection AI, recorder, fleet manager
                                ├─ ot    10.20.1.0/24  edge-ot       .13 PLC-3, .10 PLC gateway
                                └─ robot 10.60.9.0/24  edge-robotcell .10  ROS 2 Jazzy (optional)
```

**edge-gw** replaces what NSX does in the VCF layout: it routes between the zones, routes the UE pools
(10.45.0.0/16 cameras, 10.60.8.0/24 robots) to the UPF on edge-5gc without NAT, enforces the plant policy in
nftables (`deploy/ubuntu/nftables-gateway.nft`, the same rules as `deploy/vcf/terraform/nsx.tf`), logs drops to the
Sentinel, and runs `seg_helper`, which lets the Sentinel add or remove one IPv4 address at a time in the
quarantine set. Requests are authenticated with HMAC, may come only from 10.10.0.21, and may never target the
gateway, the Sentinel or the 5G core. The Sentinel uses `adapters.segmentation: gateway`.

| Rule | nftables on edge-gw | NSX equivalent |
|---|---|---|
| 3001 | `@quarantine4` isolated both ways; only the Sentinel may still reach it (forensics) | Emergency policy, SG-Quarantine |
| 3103 | cameras may reach only the inspection AI and the recorder | `3103-cameras-drop-all` |
| 3104 | robots may reach only the fleet manager | `3104-robots-drop-all` |
| 3105 | nothing reaches the OT zone through the router | `ot-from-anything-else-drop` |
| 7443/7444 | the RAN helper and seg_helper answer only the Sentinel | NSX rule SG-Sentinel → edge-5gc:7443 |

## VMware Workstation (Windows or Linux host)

Requirements: VMware Workstation 17.5 or later (uses its `vmrun`, `ovftool` and `vmware-vdiskmanager`),
Python 3.10+, OpenSSH client, internet access, and about **31 GB RAM, 18 vCPU and 190 GB disk** (thin) for the five
VMs; add 8 GB / 4 vCPU / 50 GB for `--with-robotcell`. On a 32 GB host use `seed --size small` (about 21 GB RAM,
10 vCPU: the `sizes.small` block of `deploy/virtual/topology.yaml`; leave Tier B at `none`).

```bash
pip install pyyaml pycdlib
python deploy/virtual/edgelab.py seed           # out/: secrets.env, seed/<vm>.iso, ssh key, ssh_config
python deploy/virtual/edgelab.py up             # downloads the Ubuntu cloud image (checksum verified), imports 5 VMs, starts them
python deploy/virtual/edgelab.py status         # repeat until every VM says ok (15-40 min: torch, OpenVINO, Open5GS, UERANSIM)
python deploy/virtual/edgelab.py e2e            # the end-to-end acceptance run, below
python deploy/virtual/edgelab.py console        # http://127.0.0.1:8443 through an SSH tunnel
```

What `up` does: imports `noble-server-cloudimg-amd64.ova` once per VM with ovftool into
`~/Documents/Virtual Machines/edge-sentinel/<vm>` (`--vm-dir` to change), grows the disk, sets vCPU/RAM, virtual
hardware 21 (`--hw-version`), static MACs and vmxnet3 NICs, attaches the seed ISO, and starts edge-gw first.
The zones are Workstation **LAN segments** (isolated, no host adapter, no DHCP), named `edge-sentinel-<zone>` in the
UI when Workstation is closed during `up`. Only edge-gw has a NIC on the NAT network (VMnet8); its address there is
fixed (`.100` of the NAT subnet read from `vmnetnat.conf`; `--gw-host-octet` to change), and it is the SSH jump host
for every other VM (`out/ssh_config`).

On first boot each VM: waits for internet through edge-gw, unpacks the add-on from its seed ISO (scripts already
in LF), and runs `deploy/ubuntu/install.sh` for its role. Progress: `/var/lib/edge-sentinel/install.status`,
log `/var/log/edge-sentinel-install.log`.

```bash
python deploy/virtual/edgelab.py ssh edge-5gc                       # shell
python deploy/virtual/edgelab.py ssh edge-gw "sudo nft list ruleset"
python deploy/virtual/edgelab.py down                               # power off; 'up' starts them again
python deploy/virtual/edgelab.py destroy --yes                      # delete VMs; out/secrets.env is kept
```

## VMware Fusion (macOS, Intel or Apple silicon)

Requirements: VMware Fusion 13.5 or later (Pro features are free for personal use), Python 3.10+ (`brew install
python`), internet access, and the same RAM/disk as above (`--size small` on a 32 GB Mac). On Apple silicon also
`brew install qemu` (for `qemu-img`).

Fusion has no LAN segments, so each zone becomes a **custom network** with no DHCP and no host adapter
(`vmnet20`…`vmnet24` by default, `fusion_vnet_base` in `topology.yaml`). `netsetup` creates them once with
`vmnet-cfgcli` and restarts Fusion networking (it asks for your password through `sudo`):

```bash
pip3 install pyyaml pycdlib
python3 deploy/virtual/edgelab.py seed --size small      # --hypervisor fusion and --arch are detected on macOS
python3 deploy/virtual/edgelab.py netsetup               # once per Mac: vmnet20-24, isolated
python3 deploy/virtual/edgelab.py up                     # VMs in ~/Virtual Machines.localized/edge-sentinel
python3 deploy/virtual/edgelab.py status
python3 deploy/virtual/edgelab.py e2e
python3 deploy/virtual/edgelab.py console
```

If `netsetup` cannot run `vmnet-cfgcli`, create the networks by hand: Fusion › Settings › Network › **+**, one per
zone, untick *Enable DHCP* and *Connect Macs to this network*, and note their names (vmnetN); then set
`fusion_vnet_base` to the first one (they must be consecutive, in the zone order mgmt, core, apps, ot, robot).

| Mac | Guests | What changes |
|---|---|---|
| Intel | amd64, as on Workstation | the Ubuntu OVA, vmxnet3 NICs, IDE CD-ROM for the seed ISO |
| Apple silicon (M1–M4) | **arm64** | the Ubuntu arm64 cloud image is converted with `qemu-img` to an NVMe disk; e1000e NICs; SATA CD-ROM. Same Ubuntu packages (Open5GS, MongoDB, UERANSIM, OpenVINO, PyTorch CPU are all built for arm64). **No AMX** (OpenVINO uses the ARM CPU plugin) and no `--llm ovms` (x86 image only): use `--llm llamacpp` or `none` |

Everything after `up` (status, e2e, console, ssh, down, destroy) is the same as on Workstation.

### Secrets

`seed` creates `deploy/virtual/out/secrets.env` once (ignored by git) and gives each VM only what its services use:

| VM | sentinel.env | MQTT credentials |
|---|---|---|
| edge-sentinel | signing key, approver TOTP seeds, RAN and seg helper keys | all (it runs the broker) |
| edge-gw | seg helper key | collector |
| edge-5gc | RAN helper key, robot cell key | collector |
| edge-apps | robot cell key | fleet, inspection |
| edge-ot | none | plc |

Enrol `SENTINEL_TOTP_OT` and `SENTINEL_TOTP_HQ` in an authenticator app: they are the two named approvers.

## The end-to-end run (`edgelab.py e2e`)

1. Every VM reports `ok` for its first-boot install.
2. `start-lab.sh --permissive` on edge-5gc: gNB, 24 camera UEs and 3 robot UEs register over N2/N3, PDU sessions
   come up, camera and robot apps run inside the UEs. `--permissive` is the legacy robot firmware that accepts
   unsigned commands, which drill s2 needs.
3. `verify.sh <role>` on every VM (services, routes, broker ACLs, 10/10 scenarios on the Sentinel, camera-7 and
   AMR-2 reaching their servers through the UPF and edge-gw, the seg_helper handshake).
4. Console healthy; the live console starts in MONITOR, so the run restores AUTONOMOUS as the named approver
   `ot-oncall` with a TOTP code (re-attestation and model manifest are checked).
5. **Live attack 1**: drill s1 from camera-7's UE address probes the PLC gateway. Expected: edge-gw rule 3103
   drops and logs the probes, the Sentinel opens a camera-7 incident, the gate allows it, and 10.45.0.17 appears
   in edge-gw's quarantine set.
6. **Live attack 2**: drill s2 emits a hijacking N4 FAR update onto the PFCP mirror and sends unsigned velocity
   commands to AMR-2. Expected: an AMR-2 incident, the gate allows it, and the fleet manager reports AMR-2 in
   `SAFE_STOP`.
7. Actions held for a person (block_sim, smf_failover, ...) are listed: approve them in the console.

Whether the live incidents in steps 5 and 6 reach the gate's risk threshold depends on how much normal traffic
the detectors have seen. The models are trained on synthetic data at install time. For a stable demo, let the lab
run for a while and record a baseline (`sentinel record`), then retrain (docs/TRAINING.md).
`sentinel scenario run all` on edge-sentinel replays both stories deterministically.

## ESX / VCF without vDefend

Same VMs and seed ISOs, deployed by Terraform onto vSphere port groups (VDS, standard switch, or NSX segments
without DFW). Only edge-gw connects to all of them, so vSphere needs no routing between the zones.

```bash
python deploy/virtual/edgelab.py seed --uplink 172.16.10.50/24,172.16.10.1 --llm ovms   # edge-gw on your uplink port group
cd deploy/vcf/terraform-gateway
cat > terraform.tfvars <<'EOF'
vcenter = "vc01.example.local"  vcenter_user = "svc-terraform@vsphere.local"
datacenter = "edge-dc"  cluster = "edge-cl01"  datastore = "vsanDatastore"  content_library = "edge-images"
EOF
export TF_VAR_vcenter_password=...
terraform init && terraform apply           # uploads the ISOs, clones 5 VMs, static MACs from out/seed/*.macs
cd ../../.. && python deploy/virtual/edgelab.py status && python deploy/virtual/edgelab.py e2e
```

VM sizes in `terraform-gateway/variables.tf` are for a Xeon 6 edge host. AMX (virtual hardware ≥ 20) and TDX
work as in [DEPLOY-VCF](DEPLOY-VCF.md). With vDefend licensed, prefer `deploy/vcf/terraform`: the DFW then
enforces in every vNIC, not only between zones.

Standalone ESXi without vCenter: import the Ubuntu OVA per VM (ovftool or the host client), give the NICs the
port groups in the order of `out/seed/<vm>.macs` with those MAC addresses, attach `out/seed/<vm>.iso` as a CD-ROM,
and power on.

## Limits of the virtual layout

- **No TDX on Workstation or Fusion.** The Sentinel reports attestation mode `none` (not a TDX guest). On VCF with
  TDX, see DEPLOY-VCF.
- **AMX** reaches a Workstation guest only if the host CPU has it (Xeon 4th gen or later; client Core CPUs do
  not) and Hyper-V/VBS is not forcing Workstation onto the Windows hypervisor API. Intel Macs have no AMX; Apple
  silicon has none either (arm64 guests). Without AMX, OpenVINO falls back to AVX2/AVX-512 (or ARM NEON) and still
  runs, just slower. `sentinel amx-check` shows what the VM sees.
- **Segmentation stops at zone boundaries.** edge-gw sees traffic *between* zones (which is where the camera, robot
  and OT rules apply); east-west traffic inside one zone is not filtered, unlike vDefend DFW.
- `tag_vm_quarantine` becomes a quarantine of the VM's addresses (`adapters.gateway.vm_ips`). smf-01 is a process
  inside edge-5gc, so that action stays a ticket: isolating the VM would cut the whole cell.
