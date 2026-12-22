# Architecture

```
 cameras (UE) ─┐  gNB ── N2/N3 ── AMF/SMF ── N4 (PFCP) ── UPF ── N6 ─┬─ inspection AI (OpenVINO, AMX)
 robots  (UE) ─┘  (UERANSIM)      (Open5GS)                          ├─ fleet manager ── ROS 2 AMRs
                                                                     └─ OT: PLC gateway ── PLC-3
        │ copies only (MQTT, per-producer ACL)                       vDefend DFW / IDPS (VCF) · nftables / Suricata (Ubuntu)
        ▼
  collectors: AMF log · PFCP mirror · UPF flow meter · DFW/IDPS syslog · Suricata EVE · PLC · vision · fleet telemetry
        ▼
  ┌──────────────────────── Sentinel (TDX VM, reserved AMX cores) ───────────────────────────┐
  │ Tier A detectors (INT8/BF16 on AMX, ~0.03 ms)  →  correlator (60 s window, groups)        │
  │   → escalation (two independent signals, risk ≥ 70) → playbook → POLICY GATE → actuators  │
  │   → Tier B LLM (narrative + person-only proposals, screened, validated) → approver (TOTP) │
  │ self-preservation ladder · signed manifest check every 30 s · attestation · signed audit  │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
        ▼ least privilege
  NSX Policy API (SG-Quarantine members, VM tags) · RAN helper (release/bar one IMSI) · fleet REST (safe stop)
```

## Events and evidence groups

Every collector publishes an `Event(source, kind, entity, ip, imsi, ts, data)` to `sentinel/ev/<source>`. Sources
map to **independent evidence groups** (`config/plant.yaml: sentinel.gate.independent_sources`):

| Group | Sources | Detector |
|---|---|---|
| network | dfw, nftables, idps, suricata | drop/alert rate per entity, `1-exp(-n/5)` |
| fiveg_up | upf_flow | autoencoder over 10 per-UE window features (bytes, flows, unique ports/peers, failed SYNs, class) |
| fiveg_cp | pfcp, amf | rules: FAR toward a non-gNB N3 peer 0.92; FAR change without handover 0.75; new gNB for a camera 0.45 (context) |
| robot | robot | autoencoder over 8 telemetry features (cmd rate, unsigned/replayed cmds, speed error, corridor deviation…) |
| process | plc | out-of-envelope writes |
| ai | vision | frozen/replayed frames, defect-rate drift |
| host | hyperarmor | ESX host alerts |

The two learned sources (`upf_flow`, `robot`) need persistence: the second-highest score in the window counts, so
one noisy window does not escalate.

## Risk and escalation

`risk = 100 · (1 − Π_g (1 − 0.6 · s_g))` over the strongest score per group in a 60 s window. An incident needs
**risk ≥ 70 and two groups with s ≥ 0.5**. A lone strong signal waits `corroboration_s` (10 s) and then holds for a
person; context-only signals (new gNB, PLC write) raise the risk but never count as the second signal.

## Policy gate

Seven checks, all required for ALLOW (`gate.py`), mirrored in OPA (`deploy/opa/gate.rego`):

1. proposer attested and signed (HMAC over the proposal body; Tier A playbook only for autonomous actions)
2. prompt/evidence screened for injection (`llm/tierb.py: INJECTION_PATTERNS`)
3. action type in the typed allow-list (`quarantine_ip`, `release_session`, `safe_stop_robot`); `never` list → DENY
4. single target, reversible, TTL (30 min, auto-revert unless a person confirms)
5. two independent signals
6. rate limit 5/h and circuit breaker (≥ 8 distinct alerting entities in 60 s → breaker open 1 h, ladder demotes)
7. autonomy level permits

With `opa_url` set, OPA must also return ALLOW; OPA unreachable or disagreeing → HOLD (fail closed).

## Ladder (lose autonomy, never take it)

| Trigger | Level |
|---|---|
| circuit breaker / repeated gate denials | → PROPOSALS (2) |
| model or code digest mismatch (signed manifest) | → MONITOR (1) |
| TDX attestation failure | → QUARANTINED (0), standby takes over |

Restoring needs a named approver + TOTP + passing attestation + passing manifest.

## Trust boundaries

- The Sentinel **reads copies**: the broker ACL lets each producer write only its topic and only the Sentinel read.
- Actuators are narrow: NSX group membership (not rules), one IMSI at a time through the RAN helper (5 verbs, IMSI
  regex, HMAC + 30 s freshness over TCP), fleet `safe_stop` / `resume`.
- The LLM never acts: its output is schema-validated, `never`/unknown actions are rejected, and it can only
  *propose* person-only actions.
- Audit: every decision, action, revert and approval is hash-chained and HMAC-signed.

## Lab-only shortcuts (do not carry into production)

- `fleet_manager` re-keys the cell by sending the new key MAC'd with the old one: fine for a drill, use a real key
  distribution (SROS2 keystore / PKI) in production.
- UERANSIM test credentials (K/OPc) in `ueransim/*.yaml` and the Open5GS subscriber script.
- Robot firmware `--permissive` flag (accepts unsigned velocity) exists only to stage the SMF-hijack drill.
