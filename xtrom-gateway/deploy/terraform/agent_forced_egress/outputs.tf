output "agent_security_group_id" {
  description = "Security group enforcing agent forced_egress."
  value       = aws_security_group.xtrom_forced_egress.id
}

output "agent_subnet_ids" {
  description = "Agent subnets this forced_egress module was declared for."
  value       = var.agent_subnet_ids
}

output "allowed_gateway_security_group_id" {
  description = "Only gateway security group agents may egress to on the proxy port."
  value       = var.gateway_security_group_id
}

output "gateway_proxy_port" {
  value = var.gateway_proxy_port
}
