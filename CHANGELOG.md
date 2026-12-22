# Changelog

## 0.9.1 (2026-12-21)

- **VMware Fusion** support in `deploy/virtual/edgelab.py`: macOS host detection, Fusion tool paths
  (`vmrun -T fusion`), `netsetup` command that creates one isolated custom vmnet per zone (no DHCP, no host
  adapter), Fusion NAT detection.
- **Apple silicon**: arm64 Ubuntu guests from the arm64 cloud image (converted with `qemu-img`), EFI/NVMe VM,
  SATA CD-ROM for the seed ISO, e1000e NICs. `--llm ovms` refused on arm64 (x86-only image).
- `--size small`: the five VMs in about 21 GB RAM for a 32 GB PC or Mac (`sizes` in `topology.yaml`).
- Installation guide restructured: the end-to-end solution is deployed as Ubuntu 24.04 VMs on ESX hosts (VCF 9.x,
  with or without vDefend), VMware Workstation or VMware Fusion.
- Tests: 75 (Fusion VMX patching for Intel and Apple silicon, zone networks, NAT detection, sizes).
- Repository scaffolding: license file, CI workflow, security policy.

## 0.9.0

- First release: Tier A detectors, Tier B LLM, policy gate, self-preservation ladder, audit, private 5G lab,
  Ubuntu installer, VCF Terraform, VMware Workstation builder, Docker and Helm.
