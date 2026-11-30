variable "vpc_id" {
  description = "VPC containing the agent workloads and Xtrom gateway."
  type        = string
}

variable "agent_subnet_ids" {
  description = "Agent subnet IDs documented for attachment/association by the caller."
  type        = list(string)
}

variable "gateway_security_group_id" {
  description = "Security group attached to the Xtrom gateway/proxy."
  type        = string
}

variable "gateway_proxy_port" {
  description = "Gateway HTTP(S) proxy port agents are allowed to reach."
  type        = number
  default     = 8081
}

variable "name_prefix" {
  description = "Name prefix for forced_egress resources."
  type        = string
  default     = "xtrom"
}

variable "tags" {
  description = "Additional tags."
  type        = map(string)
  default     = {}
}
