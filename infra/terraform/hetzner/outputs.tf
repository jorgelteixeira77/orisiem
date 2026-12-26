output "ipv4" {
  value       = hcloud_server.lab.ipv4_address
  description = "SSH restrito. Dashboard: ssh -L 8080:127.0.0.1:8080 oriops@<ip>"
}
