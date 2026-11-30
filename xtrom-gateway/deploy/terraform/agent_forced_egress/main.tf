data "aws_vpc" "selected" {
  id = var.vpc_id
}

locals {
  forced_egress_tags = merge(var.tags, {
    "xtrom/control" = "forced_egress"
  })
}

resource "aws_security_group" "xtrom_forced_egress" {
  name        = "${var.name_prefix}-agent-forced-egress"
  description = "Agent workloads: no direct egress except Xtrom gateway proxy and VPC DNS"
  vpc_id      = var.vpc_id
  tags        = local.forced_egress_tags
}

resource "aws_vpc_security_group_egress_rule" "gateway_proxy" {
  security_group_id            = aws_security_group.xtrom_forced_egress.id
  description                  = "forced_egress: agents may only use the Xtrom gateway proxy"
  referenced_security_group_id = var.gateway_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = var.gateway_proxy_port
  to_port                      = var.gateway_proxy_port
}

resource "aws_vpc_security_group_egress_rule" "vpc_dns_udp" {
  security_group_id = aws_security_group.xtrom_forced_egress.id
  description       = "forced_egress: VPC resolver DNS UDP only"
  cidr_ipv4         = data.aws_vpc.selected.cidr_block
  ip_protocol       = "udp"
  from_port         = 53
  to_port           = 53
}

resource "aws_vpc_security_group_egress_rule" "vpc_dns_tcp" {
  security_group_id = aws_security_group.xtrom_forced_egress.id
  description       = "forced_egress: VPC resolver DNS TCP fallback only"
  cidr_ipv4         = data.aws_vpc.selected.cidr_block
  ip_protocol       = "tcp"
  from_port         = 53
  to_port           = 53
}

# Notes for production modules:
# - Attach aws_security_group.xtrom_forced_egress to every ENI/task/pod security group used by agents.
# - Keep agent route tables/NACLs aligned: this SG is the allow-list, not a NAT gateway replacement.
# - If agents need AWS APIs, prefer interface/gateway VPC endpoints with endpoint policies scoped to
#   the exact services/actions; do not add 0.0.0.0/0 egress here.
