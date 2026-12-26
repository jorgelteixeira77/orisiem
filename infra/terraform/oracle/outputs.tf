output "public_ip" {
  value       = oci_core_instance.lab.public_ip
  description = "IP para SSH restrito. Dashboard via túnel: ssh -L 8080:127.0.0.1:8080 oriops@<ip>"
}
output "instance_id" {
  value = oci_core_instance.lab.id
}
