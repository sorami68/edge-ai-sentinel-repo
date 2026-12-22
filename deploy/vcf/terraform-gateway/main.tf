# Edge AI Sentinel on VCF / vSphere WITHOUT vDefend: the same Ubuntu VMs as deploy/vcf/terraform, plus edge-gw, an
# Ubuntu router VM that enforces the plant policy in nftables (rules 3001/3103/3104/3105, see
# deploy/ubuntu/nftables-gateway.nft) and owns the quarantine set the Sentinel drives (adapters.segmentation: gateway).
#
# Cloud-init comes from NoCloud seed ISOs made by deploy/virtual/edgelab.py (one source of truth with the
# VMware Workstation lab): this root uploads them, attaches them as CD-ROMs and gives every NIC the MAC that the
# seed's netplan matches on. Then: edgelab.py status | e2e | console, exactly as on Workstation.
data "vsphere_datacenter" "dc" { name = var.datacenter }
data "vsphere_compute_cluster" "c" {
  name          = var.cluster
  datacenter_id = data.vsphere_datacenter.dc.id
}
data "vsphere_datastore" "ds" {
  name          = var.datastore
  datacenter_id = data.vsphere_datacenter.dc.id
}
data "vsphere_network" "pg" {
  for_each      = var.port_groups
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
  # "<mac> <ifname> (<zone>)" per line, in NIC order
  macs = { for n, v in var.vms : n => [for l in compact(split("\n", file("${var.seed_dir}/${n}.macs"))) : split(" ", trimspace(l))[0]] }
}

resource "vsphere_file" "seed" {
  for_each           = var.vms
  datacenter         = var.datacenter
  datastore          = var.datastore
  source_file        = "${var.seed_dir}/${each.key}.iso"
  destination_file   = "${var.folder}/seed/${each.key}.iso"
  create_directories = true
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
  # AMX reaches guests from virtual HW 20 on Sapphire Rapids and later; 21 is needed for TDX (docs/DEPLOY-VCF.md)
  hardware_version   = 21
  memory_reservation = each.value.role == "sentinel" ? each.value.memory_mb : 0

  dynamic "network_interface" {
    for_each = each.value.zones
    content {
      network_id     = data.vsphere_network.pg[network_interface.value].id
      adapter_type   = "vmxnet3"
      use_static_mac = true
      mac_address    = local.macs[each.key][network_interface.key]
    }
  }
  disk {
    label            = "disk0"
    size             = each.value.disk_gb
    thin_provisioned = true
  }
  clone { template_uuid = data.vsphere_content_library_item.ubuntu.id }
  cdrom {
    datastore_id = data.vsphere_datastore.ds.id
    path         = vsphere_file.seed[each.key].destination_file
  }
  # boot order does not matter: each VM's first-boot script waits (up to 30 min) for internet through edge-gw
  lifecycle {
    precondition {
      condition     = length(local.macs[each.key]) == length(each.value.zones)
      error_message = "NIC count differs from ${var.seed_dir}/${each.key}.macs: rerun edgelab.py seed with the same VMs"
    }
  }
}

output "next" {
  value = "python deploy/virtual/edgelab.py status ; python deploy/virtual/edgelab.py e2e ; python deploy/virtual/edgelab.py console"
}
