# ORI SIEM lab — Hetzner Cloud (plano B, por hora)
# NÃO executar apply sem aprovação de teto de custo.
terraform {
  required_version = ">= 1.6"
  required_providers {
    hcloud = { source = "hetznercloud/hcloud", version = ">= 1.44" }
  }
}

provider "hcloud" {
  token = var.hcloud_token # via TF_VAR_hcloud_token, nunca no Git
}

resource "hcloud_ssh_key" "operator" {
  name       = "ori-siem-lab-operator"
  public_key = var.ssh_public_key
}

resource "hcloud_firewall" "lab" {
  name = "ori-siem-lab-fw"
  rule {
    direction  = "in"
    protocol   = "tcp"
    port       = "22"
    source_ips = [var.ssh_source_cidr]
  }
  # Nenhuma regra web: dashboard privado via túnel SSH/VPN.
}

resource "hcloud_server" "lab" {
  name        = "ori-siem-lab"
  server_type = var.server_type # cx22/cx23 conforme disponibilidade
  image       = "ubuntu-24.04"
  location    = var.location
  ssh_keys    = [hcloud_ssh_key.operator.id]
  firewall_ids = [hcloud_firewall.lab.id]
  user_data   = file("${path.module}/../../cloud-init/user-data.yaml")
  labels      = { project = "ori-siem", env = "lab", data = "synthetic-only" }
}
