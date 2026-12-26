# ORI SIEM lab — Oracle Cloud Always Free (Ampere A1)
# NÃO executar apply sem aprovação explícita e revisão de custo/franquia.
terraform {
  required_version = ">= 1.6"
  required_providers {
    oci = { source = "oracle/oci", version = ">= 5.0" }
  }
}

provider "oci" {
  region = var.region # ex.: sa-saopaulo-1 ou sa-vinhedo-1 (região principal da conta)
}

resource "oci_core_vcn" "lab" {
  compartment_id = var.compartment_id
  cidr_block     = "10.42.0.0/16"
  display_name   = "ori-siem-lab-vcn"
  freeform_tags  = { project = "ori-siem", env = "lab", data = "synthetic-only" }
}

resource "oci_core_internet_gateway" "lab" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.lab.id
  display_name   = "ori-siem-lab-igw"
}

resource "oci_core_route_table" "lab" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.lab.id
  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_internet_gateway.lab.id
  }
}

# Somente SSH do operador. Dashboard NUNCA público (túnel SSH/VPN).
resource "oci_core_security_list" "lab" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.lab.id
  display_name   = "ori-siem-lab-sl"
  egress_security_rules {
    protocol    = "all"
    destination = "0.0.0.0/0"
  }
  ingress_security_rules {
    protocol = "6" # TCP
    source   = var.ssh_source_cidr
    tcp_options {
      min = 22
      max = 22
    }
    description = "SSH somente operador"
  }
}

resource "oci_core_subnet" "lab" {
  compartment_id    = var.compartment_id
  vcn_id            = oci_core_vcn.lab.id
  cidr_block        = "10.42.1.0/24"
  route_table_id    = oci_core_route_table.lab.id
  security_list_ids = [oci_core_security_list.lab.id]
  display_name      = "ori-siem-lab-subnet"
}

resource "oci_core_instance" "lab" {
  compartment_id      = var.compartment_id
  availability_domain = var.availability_domain
  shape               = "VM.Standard.A1.Flex"
  display_name        = "ori-siem-lab"
  freeform_tags       = { project = "ori-siem", env = "lab", data = "synthetic-only" }

  shape_config {
    ocpus         = var.ocpus         # franquia Always Free: manter <= 2
    memory_in_gbs = var.memory_in_gbs # franquia Always Free: manter <= 12
  }

  source_details {
    source_type             = "image"
    source_id               = var.ubuntu_arm64_image_id # Ubuntu 24.04 ARM64 da região
    boot_volume_size_in_gbs = var.boot_volume_gbs       # dentro dos 200 GB totais
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.lab.id
    assign_public_ip = true # apenas para SSH restrito; dashboard privado
  }

  metadata = {
    ssh_authorized_keys = var.ssh_public_key
    user_data           = base64encode(file("${path.module}/../../cloud-init/user-data.yaml"))
  }
}
