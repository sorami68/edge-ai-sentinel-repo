terraform {
  required_version = ">= 1.6"
  required_providers {
    vsphere = { source = "vmware/vsphere", version = "~> 2.10" }
    nsxt    = { source = "vmware/nsxt", version = "~> 3.8" }
  }
}

provider "vsphere" {
  vsphere_server       = var.vcenter
  user                 = var.vcenter_user
  password             = var.vcenter_password
  allow_unverified_ssl = var.insecure
}

provider "nsxt" {
  host                 = var.nsx_manager
  username             = var.nsx_user
  password             = var.nsx_password
  allow_unverified_ssl = var.insecure
}
