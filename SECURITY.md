# Security policy

Edge AI Sentinel is a **reference implementation for labs and proofs of concept**, not a certified product.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's *Security › Report a vulnerability*
(private advisory) rather than a public issue. Include the version (`edgesentinel.__version__`), the deployment
target (VCF, ESX without vDefend, VMware Workstation, VMware Fusion) and steps to reproduce.

## Handling secrets

- `deploy/virtual/edgelab.py seed` writes `deploy/virtual/out/secrets.env` (signing key, approver TOTP seeds,
  helper keys). It is git-ignored; keep it private and move the TOTP seeds to your identity provider.
- Never put passwords in `terraform.tfvars`; pass them as `TF_VAR_*` environment variables.
- `SENTINEL_ATTESTATION=simulated` is for laptops and labs only. Never set it on a production TDX VM.

## Live drills

`scenarios/live/drills.py` sends real probes and forged control-plane messages. It refuses to run without both
`--i-own-this-lab` and `SENTINEL_LAB=1`. Run it only in a lab you own. See `docs/SECURITY-SCENARIOS.md` and the
lab-only shortcuts listed in Appendix B of the installation guide.
