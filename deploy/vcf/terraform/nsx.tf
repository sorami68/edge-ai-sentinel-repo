# vDefend DFW for the plant: groups, the camera rule the demo calls "3103", robot rule, and the Emergency
# quarantine policy the Sentinel feeds (it adds/removes IPs in SG-Quarantine through the NSX Policy API; it never
# edits rules: change_firewall_rule / publish_policy are on the gate's "never" list).
#
# UE addresses reach the DFW because the UPF (edge-5gc) routes UE pools without NAT: add static routes on the
# Tier-1 gateway for 10.45.0.0/16 and 10.60.8.0/24 via the 5GC VM N6 address (see docs/DEPLOY-VCF.md).
# NSX assigns numeric rule IDs; the collector counts drops from any rule, and log_label carries the demo's "3103".

locals { domain = "default" }

resource "nsxt_policy_group" "cameras" {
  nsx_id       = "SG-Cameras"
  display_name = "SG-Cameras"
  description  = "Private 5G camera UEs (DNN internet)"
  criteria {
    ipaddress_expression { ip_addresses = ["10.45.0.0/16"] }
  }
}

resource "nsxt_policy_group" "robots" {
  nsx_id       = "SG-Robots"
  display_name = "SG-Robots"
  description  = "Private 5G AMR UEs (DNN robots)"
  criteria {
    ipaddress_expression { ip_addresses = ["10.60.8.0/24"] }
  }
}

resource "nsxt_policy_group" "inspection" {
  nsx_id       = "SG-Inspection-AI"
  display_name = "SG-Inspection-AI"
  criteria {
    ipaddress_expression { ip_addresses = ["10.30.0.10", "10.30.0.11"] }
  }
}

resource "nsxt_policy_group" "fleet" {
  nsx_id       = "SG-Fleet-Manager"
  display_name = "SG-Fleet-Manager"
  criteria {
    ipaddress_expression { ip_addresses = ["10.30.0.20"] }
  }
}

resource "nsxt_policy_group" "ot" {
  nsx_id       = "SG-OT"
  display_name = "SG-OT"
  criteria {
    ipaddress_expression { ip_addresses = ["10.20.1.0/24"] }
  }
}

resource "nsxt_policy_group" "sentinel" {
  nsx_id       = "SG-Sentinel"
  display_name = "SG-Sentinel"
  criteria {
    ipaddress_expression { ip_addresses = [split("/", var.vms["edge-sentinel"].ip)[0]] }
  }
}

# Membership is owned by the Sentinel at run time (quarantine_ip adds, TTL expiry removes).
# Placeholder from TEST-NET-1 so the expression exists; Terraform ignores later changes.
resource "nsxt_policy_group" "quarantine" {
  nsx_id       = "SG-Quarantine"
  display_name = "SG-Quarantine"
  description  = "Managed by Edge AI Sentinel (single-target, TTL 30 min). Do not edit by hand."
  criteria {
    ipaddress_expression { ip_addresses = ["192.0.2.1"] }
  }
  lifecycle { ignore_changes = [criteria] }
}

# Person-only action tag_vm_quarantine (e.g. the hijacked SMF VM): tag ZT=ZT-Quarantine
resource "nsxt_policy_group" "zt_quarantine" {
  nsx_id       = "SG-ZT-Quarantine-VMs"
  display_name = "SG-ZT-Quarantine-VMs"
  criteria {
    condition {
      key         = "Tag"
      member_type = "VirtualMachine"
      operator    = "EQUALS"
      value       = "ZT|ZT-Quarantine"
    }
  }
}

resource "nsxt_policy_security_policy" "emergency" {
  nsx_id       = "Sentinel-Emergency-Quarantine"
  display_name = "Sentinel-Emergency-Quarantine"
  category     = "Emergency"
  sequence_number = 1
  stateful     = true
  rule {
    display_name       = "quarantine-allow-sentinel-forensics"
    source_groups      = [nsxt_policy_group.sentinel.path]
    destination_groups = [nsxt_policy_group.quarantine.path, nsxt_policy_group.zt_quarantine.path]
    action             = "ALLOW"
    logged             = true
  }
  rule {
    display_name       = "quarantine-drop-out"
    source_groups      = [nsxt_policy_group.quarantine.path, nsxt_policy_group.zt_quarantine.path]
    action             = "DROP"
    logged             = true
    log_label          = "sentinel-q"
  }
  rule {
    display_name       = "quarantine-drop-in"
    destination_groups = [nsxt_policy_group.quarantine.path, nsxt_policy_group.zt_quarantine.path]
    action             = "DROP"
    logged             = true
    log_label          = "sentinel-q"
  }
}

resource "nsxt_policy_security_policy" "plant" {
  nsx_id       = "Plant-Zero-Trust"
  display_name    = "Plant-Zero-Trust"
  category        = "Application"
  sequence_number = 10
  stateful        = true
  rule {
    display_name       = "cameras-to-inspection"
    source_groups      = [nsxt_policy_group.cameras.path]
    destination_groups = [nsxt_policy_group.inspection.path]
    action             = "ALLOW"
  }
  rule {
    display_name  = "3103-cameras-drop-all"
    source_groups = [nsxt_policy_group.cameras.path]
    action        = "DROP"
    logged        = true
    log_label     = "3103"
  }
  rule {
    display_name       = "robots-to-fleet"
    source_groups      = [nsxt_policy_group.robots.path]
    destination_groups = [nsxt_policy_group.fleet.path]
    action             = "ALLOW"
  }
  rule {
    display_name       = "fleet-to-robots"
    source_groups      = [nsxt_policy_group.fleet.path]
    destination_groups = [nsxt_policy_group.robots.path]
    action             = "ALLOW"
  }
  rule {
    display_name  = "3104-robots-drop-all"
    source_groups = [nsxt_policy_group.robots.path]
    action        = "DROP"
    logged        = true
    log_label     = "3104"
  }
  rule {
    display_name       = "ot-from-anything-else-drop"
    destination_groups = [nsxt_policy_group.ot.path]
    action             = "DROP"
    logged             = true
    log_label          = "ot"
  }
}

output "quarantine_group_path" { value = nsxt_policy_group.quarantine.path }
