variable "vcenter" { type = string }
variable "vcenter_user" { type = string }
variable "vcenter_password" {
  type      = string
  sensitive = true
}
variable "insecure" {
  type    = bool
  default = false
}

variable "datacenter" { type = string }
variable "cluster" { type = string }
variable "datastore" { type = string }
variable "content_library" {
  type        = string
  description = "Content library holding the Ubuntu 24.04 cloud image OVA (noble-server-cloudimg-amd64.ova)"
}
variable "ubuntu_template" {
  type    = string
  default = "noble-server-cloudimg-amd64"
}
variable "folder" {
  type    = string
  default = "edge-sentinel"
}

# Port groups (VDS, standard switch, or NSX segments without vDefend). Only edge-gw connects to all of them;
# no routing is needed between them in vSphere: edge-gw is the router and the firewall.
variable "port_groups" {
  type = map(string)
  default = {
    uplink = "pg-edge-uplink" # reaches the internet (or a proxy/mirror) and the operator; edge-gw address from `seed --uplink`
    mgmt   = "pg-edge-mgmt"   # 10.10.0.0/24
    core   = "pg-edge-5gc"    # 10.10.4.0/24
    apps   = "pg-plant-apps"  # 10.30.0.0/24
    ot     = "pg-ot"          # 10.20.1.0/24
    robot  = "pg-robot-cell"  # 10.60.9.0/24
  }
}

variable "seed_dir" {
  type        = string
  default     = "../../virtual/out/seed"
  description = "Output of: python deploy/virtual/edgelab.py seed --uplink <ip>/<len>,<gateway> (ISOs + MAC plans)"
}

# Sizing on a VCF edge host (Xeon 6 with AMX). NIC order and zones come from deploy/virtual/topology.yaml.
variable "vms" {
  type = map(object({ cpus = number, memory_mb = number, disk_gb = number, zones = list(string), role = string }))
  default = {
    "edge-gw"       = { cpus = 2, memory_mb = 4096, disk_gb = 20, role = "gateway", zones = ["uplink", "mgmt", "core", "apps", "ot", "robot"] }
    "edge-sentinel" = { cpus = 16, memory_mb = 65536, disk_gb = 200, role = "sentinel", zones = ["mgmt"] }
    "edge-5gc"      = { cpus = 8, memory_mb = 16384, disk_gb = 80, role = "fivegc", zones = ["core"] }
    "edge-apps"     = { cpus = 16, memory_mb = 32768, disk_gb = 100, role = "apps", zones = ["apps"] }
    "edge-ot"       = { cpus = 2, memory_mb = 4096, disk_gb = 30, role = "ot", zones = ["ot"] }
  }
}
