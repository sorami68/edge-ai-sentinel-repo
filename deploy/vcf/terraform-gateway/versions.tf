terraform {
  required_version = ">= 1.6"
  required_providers {
    vsphere = { source = "vmware/vsphere", version = "~> 2.10" }
  }
}

provider "vsphere" {
  vsphere_server       = var.vcenter
  user                 = var.vcenter_user
  password             = var.vcenter_password
  allow_unverified_ssl = var.insecure
}
