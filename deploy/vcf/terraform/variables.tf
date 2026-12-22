variable "vcenter" { type = string }
variable "vcenter_user" { type = string }
variable "vcenter_password" {
  type      = string
  sensitive = true
}
variable "nsx_manager" { type = string }
variable "nsx_user" { type = string }
variable "nsx_password" {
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
  description = "Content library holding the Ubuntu 24.04 cloud image OVA (ubuntu-24.04-server-cloudimg-amd64.ova)"
}
variable "ubuntu_template" {
  type    = string
  default = "ubuntu-24.04-server-cloudimg-amd64"
}
variable "folder" {
  type    = string
  default = "edge-sentinel"
}

# NSX segments (VPC subnets or overlay segments) for each zone; names as they appear in vCenter
variable "segments" {
  type = map(string)
  default = {
    mgmt  = "seg-edge-mgmt"     # Sentinel, console, management
    core  = "seg-5gc"           # 5G core (N2/N3/N4/N6)
    apps  = "seg-plant-apps"    # inspection AI, fleet manager, MES (10.30.0.0/24)
    ot    = "seg-ot"            # PLC gateway + PLCs (10.20.1.0/24)
    robot = "seg-robot-cell"    # ROS 2 robot cell
  }
}

variable "repo_url" {
  type        = string
  description = "Git URL (or https tarball) of this add-on, pulled by cloud-init"
}
variable "repo_ref" {
  type    = string
  default = "main"
}
variable "ssh_authorized_key" { type = string }

variable "sentinel_signing_key" {
  type      = string
  sensitive = true
}
variable "totp_ot" {
  type      = string
  sensitive = true
}
variable "totp_hq" {
  type      = string
  sensitive = true
}
variable "ran_helper_key" {
  type      = string
  sensitive = true
}
variable "cell_key" {
  type        = string
  sensitive   = true
  description = "Robot cell command-signing key shared by edge-5gc (robots) and edge-apps (fleet manager): openssl rand -hex 32"
}
variable "mqtt_password" {
  type        = string
  sensitive   = true
  description = "Shared lab MQTT password per producer role is derived from this (sha256(role|secret))"
}

variable "enable_tdx" {
  type        = bool
  default     = false
  description = <<EOT
Confidential VM (Intel TDX) for the Sentinel. Needs ESX 8.0U3+/9 hosts with TDX enabled in BIOS, VM hardware
version >= 21 and EFI + secure boot. Terraform sets firmware/HW version; the TDX toggle itself is a VM option set
in the vSphere Client (Edit settings > VM Options > Encryption/Confidential Computing) or via the vSphere API
(see docs/DEPLOY-VCF.md). The Sentinel then attests through /dev/tdx_guest at startup.
EOT
}

variable "vms" {
  type = map(object({ cpus = number, memory_mb = number, disk_gb = number, segment = string, ip = string, profile = string,
  extra_ips = optional(list(string), []) }))
  default = {
    "edge-sentinel" = { cpus = 16, memory_mb = 65536, disk_gb = 200, segment = "mgmt", ip = "10.10.0.21/24", profile = "sentinel" }
    "edge-5gc"      = { cpus = 8, memory_mb = 16384, disk_gb = 80, segment = "core", ip = "10.10.4.21/24", profile = "fivegc" }
    "edge-apps"     = { cpus = 16, memory_mb = 32768, disk_gb = 100, segment = "apps", ip = "10.30.0.10/24", profile = "apps",
                        extra_ips = ["10.30.0.11/24", "10.30.0.20/24"] }
    "edge-ot"       = { cpus = 2, memory_mb = 4096, disk_gb = 30, segment = "ot", ip = "10.20.1.13/24", profile = "ot",
                        extra_ips = ["10.20.1.10/24"] }
    "edge-robotcell" = { cpus = 8, memory_mb = 16384, disk_gb = 80, segment = "robot", ip = "10.60.9.10/24", profile = "robotcell" }
  }
}
variable "gateways" {
  type = map(string)
  default = { mgmt = "10.10.0.1", core = "10.10.4.1", apps = "10.30.0.1", ot = "10.20.1.1", robot = "10.60.9.1" }
}
variable "dns" {
  type    = list(string)
  default = ["10.10.0.2"]
}
