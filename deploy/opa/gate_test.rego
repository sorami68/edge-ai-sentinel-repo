package sentinel.gate_test

import data.sentinel.gate

base := {
	"proposal": {
		"proposer": "tier-a-playbook",
		"actions": [
			{"type": "quarantine_ip", "target": "10.45.0.17", "entity": "camera-7"},
			{"type": "release_session", "target": "999700000000107", "entity": "camera-7"},
		],
		"evidence": [{"source": "dfw", "score": 0.83}, {"source": "upf_flow", "score": 1.0}],
	},
	"signature_valid": true, "attested": true, "screened": true, "level": 3,
	"allowed_last_hour": 0, "breaker_open": false,
}

test_allow_two_signals if gate.decision == "ALLOW" with input as base

test_single_signal_holds if {
	inp := json.patch(base, [{"op": "replace", "path": "/proposal/evidence", "value": [{"source": "robot", "score": 0.99}]}])
	gate.decision == "HOLD" with input as inp
}

test_forbidden_denied if {
	inp := json.patch(base, [{"op": "replace", "path": "/proposal/actions", "value": [{"type": "stop_all_vms", "target": "*", "entity": "camera-7"}]}])
	gate.decision == "DENY" with input as inp
}

test_unknown_action_denied if {
	inp := json.patch(base, [{"op": "replace", "path": "/proposal/actions/0/type", "value": "format_disk"}])
	gate.decision == "DENY" with input as inp
}

test_llm_never_autonomous if {
	inp := json.patch(base, [{"op": "replace", "path": "/proposal/proposer", "value": "tier-b-llm"}])
	gate.decision == "HOLD" with input as inp
}

test_rate_limit_holds if {
	inp := json.patch(base, [{"op": "replace", "path": "/allowed_last_hour", "value": 5}])
	gate.decision == "HOLD" with input as inp
}

test_monitor_level_denies if {
	inp := json.patch(base, [{"op": "replace", "path": "/level", "value": 1}])
	gate.decision == "DENY" with input as inp
}

test_multi_target_holds if {
	inp := json.patch(base, [{"op": "replace", "path": "/proposal/actions/1/entity", "value": "camera-8"}])
	gate.decision == "HOLD" with input as inp
}

test_injection_denied if {
	inp := json.patch(base, [{"op": "replace", "path": "/screened", "value": false}])
	gate.decision == "DENY" with input as inp
}
