# Edge AI Sentinel

Self-preserving, secured edge AI for a private 5G plant: vision AI, ROS 2 robots and OT, watched by an AI guard that runs on Intel Xeon with AMX and acts only through a policy gate.

> **[Animated tour: the Edge AI Sentinel event demo](https://sorami68.github.io/edge-ai-sentinel/)** · **[Project page](https://github.com/sorami68/edge-ai-sentinel-repo/blob/main/docs/index.html)** · **[Installation, deployment and testing guide (Word)](docs/Edge-AI-Sentinel-Install-Deploy-Test-Guide.docx)**

## What this is

A working, installable implementation of the two Edge AI Sentinel attack models, on open-source parts. The end-to-end solution runs as **Ubuntu 24.04 VMs**: on ESX hosts managed by **VMware Cloud Foundation
(VCF 9.x)**, or on a PC or Mac with **VMware Workstation** or **VMware Fusion**.

| Demo element | What runs here |
|---|---|
| Private 5G cell | **Open5GS** 5GC (AMF/SMF/UPF…) + **UERANSIM** gNB and 27 UEs (24 cameras, 3 robots), 2 DNNs (`internet`, `robots`) |
| Industrial camera + vision AI | `apps/camera` (synthetic parts, RTSP/HTTP over the UE tunnel) → `apps/inspection` (CNN, **OpenVINO INT8 on AMX**) |
| AMR fleet on ROS | `apps/amr` (signed command protocol, pure-pursuit, protective stop) + **ROS 2 Jazzy** package `sentinel_amr`, Gazebo TurtleBot3, SROS2 |
| Tier A detectors (small INT8 on AMX, p99 ms) | `edgesentinel/detectors.py`: 5G user-plane autoencoder, robot-telemetry autoencoder, PFCP/AMF rules, DFW/IDPS/PLC/vision signals |
| Tier B LLM (7–8B INT8 on AMX, escalations only) | `edgesentinel/llm/tierb.py` → any OpenAI-compatible server: **OpenVINO Model Server**, **llama.cpp**, vLLM-CPU; template fallback |
| Policy gate (7 checks) | `edgesentinel/gate.py` + optional **OPA/Rego** co-signer `deploy/opa/gate.rego` (fails closed) |
| Self-preservation ladder | `edgesentinel/ladder.py`: AUTONOMOUS → PROPOSALS → MONITOR → QUARANTINED; only a named approver with MFA restores |
| vDefend DFW / IDPS | VCF: **NSX Policy API** (SG-Quarantine, VM tags, Terraform `nsx.tf`). Ubuntu: **nftables** + **Suricata** |
| TDX VM, attestation | `/dev/tdx_guest` / configfs-tsm check at startup; failure → self-quarantine |
| Audit | HMAC-signed, hash-chained JSONL; `sentinel audit verify` |
| Robot learning / simulation | **LeRobot** (ACT on ALOHA sim, Diffusion on PushT): train anywhere, evaluate on CPU/AMX |

## The two live attacks, end to end

**1. Camera-7 compromised on private 5G** → probes the PLC gateway, DFW rule 3103 drops (`network`), the 5G user-plane
model flags the same session (`fiveg_up`), a new gNB 4 min earlier (cloned SIM, context), an out-of-envelope PLC-3
write (context) → **risk ≈ 80** → gate **ALLOW** `quarantine_ip` (SG-Quarantine / nftables set, TTL 30 min) +
`release_session` (5GC) → Tier B proposes `block_sim`, `hold_plc_writes` → **person approves** with TOTP.

**2. Hijacked SMF** rewrites one PFCP forwarding rule (FAR) toward a rogue relay that sends unsigned commands to
AMR-2 → PFCP sensor (`fiveg_cp`) + robot-telemetry model (`robot`) + UPF flows (`fiveg_up`) → **risk ≈ 74–82** →
gate **ALLOW** `safe_stop_robot` + `release_session` → Tier B proposes `smf_failover` (smf-02), `tag_vm_quarantine`,
`rekey_cell` → **person approves**.

Ten scenarios, including the attacks *on the guard itself*, are executable tests:

```
baseline · camera_compromise · smf_hijack · detector_tamper · alert_burst · prompt_injection
llm_overreach · single_signal · attestation_fail · ttl_expiry
```

## Quick start (any machine, 5 minutes, no 5G needed)

```bash
python -m venv .venv && . .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -e ".[serve,amx,train,test]"
export SENTINEL_ATTESTATION=simulated                   # no TDX on a laptop

python -m training.train_tier_a --quick                 # ~1 min: AE models -> ONNX -> OpenVINO IR -> NNCF INT8, signed manifest
sentinel scenario run all                               # 10/10 security scenarios
pytest -q                                               # 75 tests
sentinel serve                                          # console on http://127.0.0.1:8443, buttons replay the demo attacks
sentinel amx-check                                      # is AMX visible to this VM? (VCF: HW version >= 20)
```

## Deploy

| Target | How | Doc |
|---|---|---|
| Ubuntu, one box, simulator only | `sudo deploy/ubuntu/install.sh --profile lite` | [DEPLOY-UBUNTU](docs/DEPLOY-UBUNTU.md) |
| Ubuntu, one box, **real private 5G lab** | `sudo deploy/ubuntu/install.sh --profile lab --with-suricata [--with-ros] [--llm ovms]` then `start-lab.sh` | [DEPLOY-UBUNTU](docs/DEPLOY-UBUNTU.md) |
| VCF 9 multi-VM (NSX DFW, TDX Sentinel VM) | `deploy/vcf/terraform` → 5 Ubuntu VMs via cloud-init, NSX groups + policies | [DEPLOY-VCF](docs/DEPLOY-VCF.md) |
| VCF/ESX **without vDefend** (edge-gw router VM enforces in nftables) | `edgelab.py seed --uplink …` → `deploy/vcf/terraform-gateway` | [DEPLOY-VIRTUAL](docs/DEPLOY-VIRTUAL.md) |
| **VMware Workstation**, all VMs end to end on one PC (Windows/Linux) | `python deploy/virtual/edgelab.py seed && … up && … e2e` | [DEPLOY-VIRTUAL](docs/DEPLOY-VIRTUAL.md) |
| **VMware Fusion**, all VMs end to end on one Mac (Intel or Apple silicon) | `edgelab.py seed --size small && … netsetup && … up && … e2e` | [DEPLOY-VIRTUAL](docs/DEPLOY-VIRTUAL.md) |
| VCF VKS / any Kubernetes | `deploy/vcf/vks/cluster.yaml` + `helm install edge-sentinel deploy/helm/edge-sentinel` | [DEPLOY-VCF](docs/DEPLOY-VCF.md) |
| Containers on one VM | `docker compose -f deploy/docker/docker-compose.yml up -d` | [DEPLOY-UBUNTU](docs/DEPLOY-UBUNTU.md) |

## Docs

- **[Project page](docs/index.html)**: the landing page. To publish it on GitHub Pages: *Settings › Pages › Deploy from a branch › `main`, folder `/docs`*
- **[Step-by-step installation, deployment and testing guide (Word)](docs/Edge-AI-Sentinel-Install-Deploy-Test-Guide.docx)**: `deploy/e2e_check.py`, `deploy/ubuntu/verify.sh`
- [ARCHITECTURE](docs/ARCHITECTURE.md): data flow, scoring, gate, ladder, trust boundaries
- [TRAINING](docs/TRAINING.md): PyTorch anywhere (CPU/CUDA/XPU/MPS) → OpenVINO on AMX; LLM LoRA; LeRobot; alternatives
- [SECURITY-SCENARIOS](docs/SECURITY-SCENARIOS.md): the scenario catalogue, MITRE ATT&CK for ICS / FiGHT mapping, live drills
- [DEPLOY-UBUNTU](docs/DEPLOY-UBUNTU.md), [DEPLOY-VCF](docs/DEPLOY-VCF.md), [DEPLOY-VIRTUAL](docs/DEPLOY-VIRTUAL.md) (Workstation / Fusion / VCF without vDefend)

## What is verified and what is not

Verified on the build machine (x86-64 CPU without AMX, Windows, Python 3.13): training (torch and NumPy backends),
ONNX/OpenVINO/NNCF INT8 export, the 10 scenarios over 10 seeds, 75 unit/integration tests (gate, OPA co-sign
fail-closed path against a stub server, ladder, audit, PFCP parser, collectors, AMR protocol, PLC, Tier B screening,
API), vision model training and the inspection service.

Also verified: the multi-VM builder (`deploy/virtual/edgelab.py seed`: seed ISOs, per-role secrets, LF-only bundle, VMX
patching for Workstation LAN segments and Fusion custom vmnets, amd64 and arm64), the edge-gw quarantine helper and the `gateway` adapter, and `terraform validate` on both VCF roots.

**Not yet run** (written to the documented interfaces, to be validated on the target): booting the VMs (Workstation and Fusion `netsetup`/`up`/`e2e`, `terraform apply`), the Ubuntu installer and
5G lab (Open5GS, UERANSIM, nftables, Suricata, systemd), ROS 2 / Gazebo, LLM fine-tune and serving, LeRobot,
Terraform/NSX/VKS/Helm, `opa test deploy/opa`, TDX attestation on real hardware, and AMX performance figures. The
first install on the target runs the scenario suite as an acceptance test.
