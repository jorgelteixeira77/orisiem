variable "hcloud_token" {
  type      = string
  sensitive = true
}
variable "ssh_public_key" { type = string }
variable "ssh_source_cidr" {
  type        = string
  description = "CIDR do operador. Obrigatório, sem default aberto."
  validation {
    condition     = var.ssh_source_cidr != "0.0.0.0/0"
    error_message = "SSH nunca aberto para 0.0.0.0/0."
  }
}
variable "server_type" {
  type    = string
  default = "cx22"
}
variable "location" {
  type    = string
  default = "nbg1"
}
