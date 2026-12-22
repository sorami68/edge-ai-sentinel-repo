# Deploy on VMware Cloud Foundation (VCF 9.x)

> **No vDefend on the cluster?** Use `deploy/vcf/terraform-gateway`: the same VMs plus an `edge-gw` router VM that
> enforces the plant policy in nftables. **No vCenter at all** (a PC with VMware Workstation, a Mac with VMware Fusion): see
> [DEPLOY-VIRTUAL](DEPLOY-VIRTUAL.md).

The same code and installer as Ubuntu, split over five VMs so vDefend DFW enforces between them, with the
Sentinel in a confidential (TDX) VM on AMX cores. Reference host: Cisco UCS XE9305 class edge server, Xeon 6.

| VM | Profile | Segment / IP (defaults) | Notes |
|---|---|---|---|
| edge-sentinel | `sentinel` | mgmt 10.10.0.21 | TDX, full memory reservation, MQTT broker, syslog collector, OVMS (Tier B) |
| edge-5gc | `fivegc` | core 10.10.4.21 | Open5GS + lab RAN (UERANSIM), AMF/PFCP/UPF collectors, RAN helper on TCP 7443 |
| edge-apps | `apps` | apps 10.30.0.10, .11, .20 | inspection AI (AMX) + fleet manager |
| edge-ot | `ot` | ot 10.20.1.13 | PLC-3 simulator (replace with your real PLC) |
| edge-robotcell | `robotcell` | robot 10.60.9.10 | ROS 2 Jazzy, latency sensitivity high |

## Prerequisites

- ESX hosts with Xeon 4th gen+; **VM hardware version ≥ 20** exposes AMX to guests (Terraform sets 21, which TDX needs).
- NSX segments (or VPC subnets) for the five zones, Tier-1 routing between them.
- A content library item for the Ubuntu 24.04 cloud image OVA (`ubuntu-24.04-server-cloudimg-amd64.ova`), which reads
  `user-data` from vApp properties.
- **Static routes on the Tier-1**: `10.45.0.0/16` and `10.60.8.0/24` via `10.10.4.21` (the UPF routes UE pools
  without NAT, so the DFW and the apps see real UE addresses).
- NSX syslog for DFW packet logs → `10.10.0.21:5514/udp` (System › Fabric › Profiles › Node profiles), and *log*
  enabled on rules (Terraform sets it).
- An NSX principal identity (certificate) for the Sentinel with a custom role limited to editing the
  `SG-Quarantine` group and VM tags. Put `NSX_CERT` / `NSX_KEY` paths in `/etc/edge-sentinel/sentinel.env`.

## Terraform

```bash
cd deploy/vcf/terraform
cat > terraform.tfvars <<'EOF'
vcenter = "vc01.example.local"   vcenter_user = "svc-terraform@vsphere.local"
nsx_manager = "nsx01.example.local"  nsx_user = "svc-terraform"
datacenter = "edge-dc"  cluster = "edge-cl01"  datastore = "vsanDatastore"  content_library = "edge-images"
repo_url = "https://git.example.local/plant/sentinel-addon.git"
ssh_authorized_key = "ssh-ed25519 AAAA..."
EOF
export TF_VAR_vcenter_password=... TF_VAR_nsx_password=... \
       TF_VAR_sentinel_signing_key=$(openssl rand -hex 32) TF_VAR_ran_helper_key=$(openssl rand -hex 32) \
       TF_VAR_mqtt_password=$(openssl rand -hex 16) TF_VAR_cell_key=$(openssl rand -hex 32) \
       TF_VAR_totp_ot=$(sentinel totp new | head -1) TF_VAR_totp_hq=$(sentinel totp new | head -1)
terraform init && terraform apply
```

Creates the folder, five VMs (cloud-init runs `install.sh --profile <role>`, log in `/var/log/edge-sentinel-install.log`),
and in NSX: `SG-Cameras`, `SG-Robots`, `SG-Inspection-AI`, `SG-Fleet-Manager`, `SG-OT`, `SG-Sentinel`,
`SG-Quarantine` (placeholder 192.0.2.1, membership then owned by the Sentinel), `SG-ZT-Quarantine-VMs` (tag
`ZT|ZT-Quarantine`), the **Emergency** policy that isolates both groups, and the **Plant-Zero-Trust** policy with
`3103-cameras-drop-all` and `3104-robots-drop-all`.

Then, on edge-5gc: `sudo /opt/edge-sentinel/deploy/ubuntu/start-lab.sh` (UEs and devices in netns `ran`).
Add an NSX rule allowing only `SG-Sentinel` → edge-5gc TCP 7443 (RAN helper).

### TDX

Terraform sets EFI, secure boot and HW 21. Enabling **Intel TDX** for the VM is a VM option (vSphere Client: Edit
settings › VM Options › Confidential computing) on hosts where TDX is enabled in firmware; set it on
`edge-sentinel` before first power-on, or power off and set it. In the guest, `/dev/tdx_guest` appears and the
Sentinel attests at startup; without it, it runs only with `SENTINEL_ATTESTATION=simulated` (lab) and the
console shows that.

### AMX check

```bash
ssh ubuntu@10.10.0.21 /opt/edge-sentinel/.venv/bin/sentinel amx-check     # flags, OpenVINO device caps, bench
```

If `amx_tile` is missing: HW version < 20, an EVC mode below Sapphire Rapids on the cluster, or an older host.

## VKS (vSphere Kubernetes Service) and Helm

For a containerised app tier:

```bash
kubectl apply -f deploy/vcf/vks/cluster.yaml         # adjust class/version/VM classes to `kubectl get …` output
docker build -f deploy/docker/Dockerfile -t registry.example.local/edge-sentinel:0.9 . && docker push …
kubectl create secret generic edge-sentinel-secrets --from-env-file=/etc/edge-sentinel/sentinel.env
kubectl create secret generic edge-sentinel-cellkey --from-file=cell.key=/etc/sentinel/cell.key
cp config/plant.yaml deploy/helm/edge-sentinel/files/plant.yaml   # edit first
helm install edge-sentinel deploy/helm/edge-sentinel --set image.repository=registry.example.local/edge-sentinel
```

The chart runs one Sentinel (Guaranteed QoS, pinned to AMX nodes via the NFD label
`feature.node.kubernetes.io/cpu-cpuid.AMXINT8`), syslog sidecar, Mosquitto, OPA co-signer, inspection AI and fleet
manager (LoadBalancer VIPs `.10` / `.20`), with NetworkPolicies limiting the bus and OPA. A 5G core on Kubernetes
can come from the Gradiant `open5gs` Helm charts; point the collectors at its AMF logs and an N4 mirror.

## Day-2

- Start in MONITOR; `sentinel record` on the live plant; retrain; restore autonomy with a named approver.
- Rotate `SENTINEL_SIGNING_KEY` → retrain/re-sign the manifest; rotate `RAN_HELPER_KEY` on both VMs.
- Keep the audit (`var/audit.jsonl`) on a separate datastore or ship it to your SIEM; verify with `sentinel audit verify`.
