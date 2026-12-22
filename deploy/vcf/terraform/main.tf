# Edge AI Sentinel on VCF 9.x: five Ubuntu 24.04 VMs on an Edge cluster (e.g. Cisco UCS XE9305, Xeon 6 with AMX).
# Each VM runs deploy/ubuntu/install.sh --profile <role> from cloud-init. NSX: see nsx.tf.
data "vsphere_datacenter" "dc" { name = var.datacenter }
data "vsphere_compute_cluster" "c" {
  name          = var.cluster
  datacenter_id = data.vsphere_datacenter.dc.id
}
data "vsphere_datastore" "ds" {
  name          = var.datastore
  datacenter_id = data.vsphere_datacenter.dc.id
}
data "vsphere_network" "seg" {
  for_each      = var.segments
  name          = each.value
  datacenter_id = data.vsphere_datacenter.dc.id
}
data "vsphere_content_library" "lib" { name = var.content_library }
data "vsphere_content_library_item" "ubuntu" {
  name       = var.ubuntu_template
  type       = "ovf"
  library_id = data.vsphere_content_library.lib.id
}

resource "vsphere_folder" "f" {
  path          = var.folder
  type          = "vm"
  datacenter_id = data.vsphere_datacenter.dc.id
}

locals {
  env_common = {
    SENTINEL_SIGNING_KEY = var.sentinel_signing_key
    SENTINEL_TOTP_OT     = var.totp_ot
    SENTINEL_TOTP_HQ     = var.totp_hq
    RAN_HELPER_KEY       = var.ran_helper_key
    CELL_KEY             = var.cell_key # robots (edge-5gc) and fleet manager (edge-apps) share it
    RAN_HELPER           = "tcp://${split("/", var.vms["edge-5gc"].ip)[0]}:7443"
    NSX_MANAGER          = var.nsx_manager
  }
  mqtt_host = split("/", var.vms["edge-sentinel"].ip)[0]
  mqtt_env = { for r in ["sentinel", "collector", "fleet", "inspection", "plc"] :
    "MQTT_${upper(r)}_PASSWORD" => substr(sha256("${r}|${var.mqtt_password}"), 0, 24) }
}

resource "vsphere_virtual_machine" "vm" {
  for_each         = var.vms
  name             = each.key
  folder           = vsphere_folder.f.path
  resource_pool_id = data.vsphere_compute_cluster.c.resource_pool_id
  datastore_id     = data.vsphere_datastore.ds.id
  num_cpus         = each.value.cpus
  memory           = each.value.memory_mb
  guest_id         = "ubuntu64Guest"
  firmware         = "efi"
  efi_secure_boot_enabled = true
  # AMX is exposed to guests from virtual HW 20 (ESXi 8.0) on Sapphire Rapids and later; 21 is needed for TDX.
  hardware_version = 21
  # Sentinel and robot cell get reserved memory and high latency sensitivity (pinned AMX cores / RT control)
  memory_reservation = contains(["sentinel", "robotcell"], each.value.profile) ? each.value.memory_mb : 0
  latency_sensitivity = each.value.profile == "robotcell" ? "high" : "normal"
  cpu_reservation     = each.value.profile == "robotcell" ? 8000 : null

  network_interface { network_id = data.vsphere_network.seg[each.value.segment].id }
  disk {
    label            = "disk0"
    size             = each.value.disk_gb
    thin_provisioned = true
  }
  clone { template_uuid = data.vsphere_content_library_item.ubuntu.id }
  cdrom { client_device = true }

  vapp {
    properties = {
      "hostname"    = each.key
      "public-keys" = var.ssh_authorized_key
      "user-data" = base64encode(templatefile("${path.module}/../cloud-init/user-data.yaml.tftpl", {
        hostname  = each.key
        profile   = each.value.profile
        repo_url  = var.repo_url
        repo_ref  = var.repo_ref
        ssh_key   = var.ssh_authorized_key
        llm       = each.value.profile == "sentinel" ? "ovms" : "none"
        env       = merge(local.env_common, { SENTINEL_MQTT_HOST = local.mqtt_host })
        mqtt      = local.mqtt_env
        ips       = concat([each.value.ip], each.value.extra_ips)
        gateway   = var.gateways[each.value.segment]
        dns       = var.dns
      }))
    }
  }
  lifecycle { ignore_changes = [vapp[0].properties["user-data"]] }
}

output "vms" { value = { for k, v in vsphere_virtual_machine.vm : k => v.default_ip_address } }
output "console" { value = "ssh -L 8443:127.0.0.1:8443 ubuntu@${split("/", var.vms["edge-sentinel"].ip)[0]}  ->  http://127.0.0.1:8443" }
