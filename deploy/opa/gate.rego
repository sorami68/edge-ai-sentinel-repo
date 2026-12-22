# Edge AI Sentinel policy gate, as an independent OPA co-signer (OPA >= 1.0, Rego v1).
# The Python gate (edgesentinel/gate.py) asks OPA before every ALLOW when sentinel.gate.opa_url is
# set; OPA must answer ALLOW too, or the action is HOLD. Two implementations, one policy.
#   opa run --server --addr 127.0.0.1:8181 deploy/opa/gate.rego
#   opa test deploy/opa -v
package sentinel.gate

autonomous := {"quarantine_ip", "release_session", "safe_stop_robot"}

person_only := {
	"block_sim", "hold_plc_writes", "smf_failover", "rekey_cell",
	"tag_vm_quarantine", "ban_file_hash",
}

never := {"write_setpoint", "stop_all_vms", "publish_policy", "disable_safety", "change_firewall_rule"}

irreversible := {"rekey_cell"}

source_group := {
	"dfw": "network", "idps": "network", "suricata": "network", "nftables": "network",
	"upf_flow": "fiveg_up", "pfcp": "fiveg_cp", "amf": "fiveg_cp", "robot": "robot",
	"hyperarmor": "host", "vision": "ai", "plc": "process",
}

types := {a.type | some a in input.proposal.actions}

targets := {a.entity | some a in input.proposal.actions}

groups contains source_group[e.source] if {
	some e in input.proposal.evidence
	e.score >= 0.5
}

known(t) if t in autonomous

known(t) if t in person_only

denied if {
	some t in types
	t in never
}

denied if {
	some t in types
	not known(t)
	not t in never
}

denied if input.level <= 1

denied if not input.screened

autonomous_only if {
	count(types) > 0
	every t in types { t in autonomous }
}

single_target if count(targets) == 1

reversible if {
	every t in types { not t in irreversible }
}

two_signals if count(groups) >= 2

checks := {
	"signed_and_attested": input.signature_valid == true,
	"attested": input.attested == true,
	"allow_list": autonomous_only,
	"single_target": single_target,
	"reversible": reversible,
	"two_signals": two_signals,
	"rate_limit": input.allowed_last_hour < 5,
	"breaker": input.breaker_open == false,
	"level": input.level >= 3,
	"proposer": input.proposal.proposer == "tier-a-playbook",
} if not denied

default decision := "HOLD"

decision := "DENY" if denied

decision := "ALLOW" if {
	not denied
	every _, ok in checks { ok == true }
}
