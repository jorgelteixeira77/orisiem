variable "region" {
  type        = string
  description = "Região principal da conta (ex.: sa-saopaulo-1, sa-vinhedo-1)"
}
variable "compartment_id" {
  type        = string
  description = "OCID do compartment (não commitar valor real)"
}
variable "availability_domain" {
  type = string
}
variable "ubuntu_arm64_image_id" {
  type        = string
  description = "OCID da imagem Ubuntu Server 24.04 ARM64 na região"
}
variable "ssh_public_key" {
  type        = string
  description = "Chave pública SSH do operador"
}
variable "ssh_source_cidr" {
  type        = string
  description = "CIDR do operador autorizado ao SSH. Obrigatório, sem default aberto."
  validation {
    condition     = var.ssh_source_cidr != "0.0.0.0/0"
    error_message = "SSH nunca aberto para 0.0.0.0/0."
  }
}
variable "ocpus" {
  type    = number
  default = 2
  validation {
    condition     = var.ocpus <= 2
    error_message = "Lab Always Free: no máximo 2 OCPU."
  }
}
variable "memory_in_gbs" {
  type    = number
  default = 12
  validation {
    condition     = var.memory_in_gbs <= 12
    error_message = "Lab Always Free: no máximo 12 GB."
  }
}
variable "boot_volume_gbs" {
  type    = number
  default = 80
}
