# Customer-VPC data-plane module
#
# The managed in-VPC deployment: the Xtrom gateway in the customer's own AWS account.
# One `terraform apply` in a customer's AWS account brings up the Xtrom
# data-plane inside their VPC: an ECS Fargate service running the gateway
# image, an IAM role that assumes the customer's roles via JIT (no stored
# secrets), VPC endpoints for S3 + DynamoDB + KMS + CloudWatch Logs + STS
# (so no span or audit record ever traverses the public internet), and a
# security group that only allows outbound HTTPS.
#
# What this module deliberately does NOT do:
#   • Create the VPC / subnets / route tables. The customer already has these;
#     opinionated networking is a source of friction, not value.
#   • Create the ECR repository. The gateway image ships from Xtrom's ECR;
#     the customer pulls by digest via a pull-through cache.
#   • Create the audit S3 bucket. Two supported topologies:
#       (a) audit ships to a bucket in the customer's account (default) —
#           set audit_bucket_arn to a pre-existing bucket with Object Lock;
#       (b) audit ships to Xtrom's regional WORM bucket via a cross-account
#           role — leave audit_bucket_arn empty and set control_plane_url
#           to the shared-tenant endpoint. This module is opinionated
#           toward (a) for regulated customers.
#
# This module is what the customer runs, in their own AWS account. Xtrom's hosted
# gateway uses the same container image and environment-variable contract.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws    = { source = "hashicorp/aws", version = ">= 5.0" }
    random = { source = "hashicorp/random", version = ">= 3.5" }
  }
}

# ── inputs ────────────────────────────────────────────────────────────────
variable "name_prefix" {
  type        = string
  description = "Prefix for every created resource. Customers typically use their own team name (e.g. \"payments-ai\")."
}

variable "vpc_id" {
  type        = string
  description = "Customer's VPC. VPC endpoints attach here so no data-plane traffic egresses to the public internet."
}

variable "private_subnet_ids" {
  type        = list(string)
  description = "Private subnets the Fargate tasks run in. MUST be private: the gateway never needs a public IP."
}

variable "route_table_ids" {
  type        = list(string)
  default     = []
  description = "Route tables to associate with the S3 + DynamoDB gateway VPC endpoints. Empty → skip creating them (customer supplies their own)."
}

variable "gateway_image_uri" {
  type        = string
  description = "Fully-qualified ECR image URI. Pull-through-cache from Xtrom's ECR is fine but the digest MUST be pinned (…@sha256:…) so an in-flight tag re-push cannot silently swap the running bits. Empty is allowed for bootstrap."

  validation {
    condition     = length(regexall("@sha256:[0-9a-f]{64}$", var.gateway_image_uri)) > 0 || var.gateway_image_uri == ""
    error_message = "gateway_image_uri must reference a digest (…@sha256:…) — floating tags are refused as a supply-chain guardrail. Empty is allowed for bootstrap/skip."
  }
}

variable "control_plane_url" {
  type        = string
  description = "HTTPS URL of the Xtrom control plane the gateway loads policy bundles from (e.g. https://api.xtrom.ai)."
}

variable "policy_verify_key_pem" {
  type        = string
  description = "Xtrom control plane's policy-signing PUBLIC key (PEM; root output policy_signing_public_key_pem, or GET {control_plane_url}/v1/signing-keys). The gateway verifies every policy bundle against it and refuses unsigned or tampered bundles."
  validation {
    condition     = can(regex("-----BEGIN PUBLIC KEY-----", var.policy_verify_key_pem))
    error_message = "policy_verify_key_pem must be a PEM public key."
  }
}

variable "agent" {
  type        = string
  description = "The Xtrom agent whose policy this gateway enforces (XTROM_AGENT). Agents signed in through an identity provider are served their own policy (docs/design/GATEWAY-FLEET.md)."
  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$", var.agent))
    error_message = "agent must be an Xtrom agent identity (letters, digits, . _ : @ -; at most 128 characters)."
  }
}

variable "enrollment_token_secret_arn" {
  type        = string
  description = "ARN of a Secrets Manager secret (plain string value) or SSM SecureString parameter holding the gateway enrollment token (xtrom_dp_…, kind gateway, from the console Connect screen). The gateway pulls its signed policy and directive with it and reports decisions with it. ECS injects it at task start via the execution role; it never appears in the task definition."
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:(secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+|ssm:[a-z0-9-]+:[0-9]{12}:parameter/[A-Za-z0-9/_.-]+)$", var.enrollment_token_secret_arn))
    error_message = "enrollment_token_secret_arn must be a Secrets Manager secret ARN (no JSON-key suffix) or an SSM parameter ARN."
  }
}

variable "inbound_tokens_secret_arn" {
  type        = string
  default     = ""
  description = "ARN of a Secrets Manager secret or SSM SecureString holding the gateway's caller tokens: one `<agent> <sha256 hex of its token>` line per agent (only hashes; docs/design/GATEWAY-INBOUND-AUTH.md). ECS injects it as XTROM_INBOUND_TOKENS at task start; rotate by updating the secret and redeploying. Required unless allow_unauthenticated is true: without it the gateway refuses to start."
  validation {
    condition     = var.inbound_tokens_secret_arn == "" || can(regex("^arn:aws[a-z-]*:(secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+|ssm:[a-z0-9-]+:[0-9]{12}:parameter/[A-Za-z0-9/_.-]+)$", var.inbound_tokens_secret_arn))
    error_message = "inbound_tokens_secret_arn must be a Secrets Manager secret ARN (no JSON-key suffix) or an SSM parameter ARN."
  }
}

variable "inbound_idp" {
  type = object({
    issuer     = string
    audience   = string
    jwks_url   = string
    agents     = map(string)
    claim      = optional(string, "")
    public_url = optional(string, "")
  })
  default     = null
  description = "Let agents sign in with your identity provider instead of (or as well as) Xtrom tokens (docs/design/IDP-AGENT-IDENTITY.md): an access token from Okta, Entra ID or any OIDC provider, verified against the issuer's published keys. agents links each application's client ID (Entra azp/appid, Okta cid) to its Xtrom agent. The JWKS host must be reachable from the gateway (443 egress is open by default)."
  validation {
    condition = var.inbound_idp == null || (
      startswith(try(var.inbound_idp.issuer, ""), "https://") && startswith(try(var.inbound_idp.jwks_url, ""), "https://")
      && try(var.inbound_idp.audience, "") != "" && length(try(var.inbound_idp.agents, {})) > 0
    )
    error_message = "inbound_idp needs https issuer and jwks_url, an audience, and at least one agent in agents."
  }
}

variable "inbound_idp_managed" {
  type        = bool
  default     = false
  description = "Agents sign in with identity providers configured in the console (Settings → Agent sign-in); issuers, client links and keys reach the gateway in the signed directive. Use instead of inbound_idp."
  validation {
    condition     = !(var.inbound_idp_managed && var.inbound_idp != null)
    error_message = "Use inbound_idp_managed or inbound_idp, not both."
  }
}

variable "agentcore_hook" {
  type        = bool
  default     = false
  description = "Serve POST /v1/hooks/agentcore for an Amazon Bedrock AgentCore Gateway's interceptors (module agentcore_interceptor)."
}

variable "agentcore_hook_caller" {
  type        = string
  default     = ""
  description = "The identity of the AgentCore interceptor's caller token (its line in inbound_tokens_secret_arn). Only it may call the hook. Required with agentcore_hook unless allow_unauthenticated."
  validation {
    condition     = var.agentcore_hook_caller == "" || can(regex("^[A-Za-z0-9._:@/-]{1,128}$", var.agentcore_hook_caller))
    error_message = "agentcore_hook_caller is an agent identity."
  }
}

variable "allow_unauthenticated" {
  type        = bool
  default     = false
  description = "Run the gateway without caller tokens (XTROM_INBOUND_AUTH=off): any workload that can reach it can have its decisions recorded as any agent, and the console marks it unauthenticated. Only when inbound_tokens_secret_arn can't be used."
}

variable "enrollment_token_kms_key_arn" {
  type        = string
  default     = ""
  description = "Customer-managed KMS key that encrypts enrollment_token_secret_arn, if not the AWS-managed key. The execution role gets kms:Decrypt on it only."
}

variable "audit_bucket_arn" {
  type        = string
  description = "S3 bucket where WORM audit records land. MUST have Object Lock enabled in Compliance mode. Leave empty to skip the audit sink (dev / evaluation only)."
  default     = ""
}

variable "audit_bucket_kms_key_arn" {
  type        = string
  description = "Customer-managed KMS key that encrypts the audit bucket. The Fargate task role gets Encrypt + GenerateDataKey on this key only."
  default     = ""
}

variable "tenant" {
  type        = string
  description = "Xtrom tenant slug for this customer. Sets XTROM_TENANT + is the first path segment under the audit prefix."
}

variable "env" {
  type        = string
  description = "Environment tag (prod / staging / dev). Emitted as xtrom.env in the OTel span."
}

variable "desired_count" {
  type        = number
  default     = 2
  description = "Fargate task count. 2 is the smallest production-shaped number — a single AZ failure never takes enforcement offline."
}

variable "jit_roles" {
  type = list(object({
    agent          = string
    name           = string
    role_arn       = string
    session_policy = optional(string, "")
    max_ttl        = optional(number, 900)
  }))
  default     = []
  description = "Just-in-time AWS credentials the gateway may issue (docs/design/JIT-BROKER.md): per agent, a named role, an optional session policy narrowing it, and the longest lifetime (60–43200 s). Configured here, in your account, never by the control plane. Each role's trust policy must name gateway_task_role_arn. Empty → no credentials are issued and the task role may assume nothing."
  validation {
    condition     = alltrue([for r in var.jit_roles : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", r.role_arn)) && r.max_ttl >= 60 && r.max_ttl <= 43200])
    error_message = "jit_roles: role_arn must be an exact IAM role ARN (no wildcards) and max_ttl 60–43200 seconds."
  }
}

variable "max_count" {
  type        = number
  default     = 0
  description = "Autoscale the gateway between desired_count and max_count tasks on CPU (target 60 %). 0 → fixed at desired_count."
  validation {
    condition     = var.max_count == 0 || var.max_count >= 1
    error_message = "max_count is 0 (no autoscaling) or a task count."
  }
}

variable "ingest_spool" {
  type        = bool
  default     = true
  description = "Keep undelivered decisions on an encrypted EFS volume shared by the tasks, so a restart, a replaced task or a long Xtrom outage loses none. false → task storage only (lost with the task)."
}

variable "ingest_spool_kms_key_arn" {
  type        = string
  default     = ""
  description = "Customer-managed KMS key for the spool file system (empty → the AWS-managed EFS key)."
}

variable "certificate_arn" {
  type        = string
  default     = ""
  description = "ACM certificate for the gateway's internal load balancer (TLS on 443, terminated at the NLB; tasks stay private). Required unless allow_plaintext_listener is true: callers send bearer tokens."
  validation {
    condition     = var.certificate_arn == "" || can(regex("^arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:certificate/[A-Za-z0-9-]+$", var.certificate_arn))
    error_message = "certificate_arn must be an ACM certificate ARN."
  }
}

variable "allow_plaintext_listener" {
  type        = bool
  default     = false
  description = "Serve the internal load balancer on plain TCP 8080 instead of TLS 443. Callers' bearer tokens then cross the VPC unencrypted: only for evaluation."
}

variable "allowed_source_security_group_ids" {
  type        = list(string)
  default     = []
  description = "Security groups of the agents (and the AgentCore interceptor) allowed to reach the gateway's load balancer. With allowed_cidr_blocks, at least one source is required: the gateway is never open to the whole VPC by default."
}

variable "allowed_cidr_blocks" {
  type        = list(string)
  default     = []
  description = "CIDR blocks allowed to reach the gateway's load balancer (e.g. an agent subnet)."
  validation {
    condition     = alltrue([for c in var.allowed_cidr_blocks : can(cidrhost(c, 0)) && c != "0.0.0.0/0"])
    error_message = "allowed_cidr_blocks must be CIDR blocks, and never 0.0.0.0/0 (the load balancer is internal)."
  }
}

variable "lb_access_logs_bucket" {
  type        = string
  default     = ""
  description = "Optional S3 bucket (yours, with the ELB log-delivery policy) for the gateway load balancer's TLS access logs."
}

variable "private_dns" {
  type = object({
    zone_id = string
    name    = string
  })
  default     = null
  description = "Optional private Route 53 record for the gateway (e.g. {zone_id, name = \"xtrom-gw.internal.example.com\"}); name it like the certificate."
}

variable "dns_firewall" {
  type = object({
    vpc_ids         = list(string)              # the agents' VPCs (add var.vpc_id if agents run beside the gateway)
    allowed_domains = list(string)              # what agents may resolve; "example.com" also allows its subdomains
    action          = optional(string, "block") # "alert" first to see what would be blocked, then "block"
    log_retention   = optional(number, 365)
  })
  default     = null
  description = <<-EOT
    Optional Route 53 Resolver DNS Firewall for the agents' VPCs. The egress proxy denies by
    default, but an agent that keeps VPC DNS can still tunnel data out through DNS queries. Every name outside
    allowed_domains (plus what the gateway itself needs: AWS endpoints, the control plane, the gateway's own
    name) gets NXDOMAIN, the firewall fails closed, and every query is logged.
  EOT
  validation {
    condition = var.dns_firewall == null || (
      length(try(var.dns_firewall.vpc_ids, [])) > 0 &&
      contains(["block", "alert"], try(var.dns_firewall.action, "block")) &&
      alltrue([for d in try(var.dns_firewall.allowed_domains, []) : can(regex("^(\\*\\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}\\.?$", lower(d)))])
    )
    error_message = "dns_firewall needs at least one VPC, action \"block\" or \"alert\", and plain domain names (a leading \"*.\" is optional; no other wildcards)."
  }
}

variable "session_store_url_secret_arn" {
  type        = string
  default     = ""
  description = "Bring your own session store (docs/design/GATEWAY-FLEET.md §3): a Secrets Manager secret or SSM SecureString holding rediss://[user:password@]host:port[?cluster=1] of a Redis 7-compatible store. With more than one task the gateways share session state through it. Empty with desired_count > 1 → this module creates an ElastiCache Serverless for Valkey cache, TLS only, in the private subnets, reachable only from the gateway tasks."
  validation {
    condition     = var.session_store_url_secret_arn == "" || can(regex("^arn:aws[a-z-]*:(secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+|ssm:[a-z0-9-]+:[0-9]{12}:parameter/[A-Za-z0-9/_.-]+)$", var.session_store_url_secret_arn))
    error_message = "session_store_url_secret_arn must be a Secrets Manager secret ARN (no JSON-key suffix) or an SSM parameter ARN."
  }
}

variable "session_store_kms_key_arn" {
  type        = string
  default     = ""
  description = "Customer-managed KMS key for the created session store and its key secret (empty → AWS-owned keys). The store only ever holds values the gateway already encrypted."
}

variable "session_store_max_gb" {
  type        = number
  default     = 5
  description = "Storage cap of the created session store. Session logs are small and expire with the session (6 h idle)."
}

variable "cpu" {
  type    = string
  default = "512"
}

variable "memory" {
  type    = string
  default = "1024"
}

variable "otlp_endpoint" {
  type        = string
  default     = ""
  description = "Optional OTLP/HTTP collector URL. Empty → no OTLP export (stdout only). Customers typically point this at their Grafana Agent / OTel Collector inside the same VPC."
}

variable "extra_environment" {
  type        = map(string)
  default     = {}
  description = "Extra XTROM_* env vars (e.g. XTROM_POLICY_VERIFY_KID) or per-tenant overrides."
  validation {
    # XTROM_LOCAL_DEV lets a gateway accept unsigned policy and run without a verify key: never in a deployment.
    condition     = !contains(keys(var.extra_environment), "XTROM_LOCAL_DEV") && !contains(keys(var.extra_environment), "XTROM_INBOUND_AUTH")
    error_message = "extra_environment must not set XTROM_LOCAL_DEV (it turns off policy signature verification) or XTROM_INBOUND_AUTH (use allow_unauthenticated)."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}

# ── locals ────────────────────────────────────────────────────────────────
locals {
  common_tags = merge(var.tags, {
    "xtrom.module" = "data_plane_customer_vpc"
    "xtrom.tenant" = var.tenant
    "xtrom.env"    = var.env
  })

  # base_env carries the Xtrom contract; extra_environment lets the customer
  # add per-broker or per-tenant knobs without editing this module. Key
  # collisions → customer wins (their operational choices override).
  base_env = merge({
    XTROM_TENANT                = var.tenant
    XTROM_AGENT                 = var.agent
    XTROM_ENV                   = var.env
    XTROM_CONTROL_PLANE_URL     = var.control_plane_url
    XTROM_POLICY_VERIFY_KEY     = var.policy_verify_key_pem # gateway rejects unsigned/tampered bundles
    XTROM_POLICY_CACHE_FILE     = "/var/lib/xtrom/policy.json"
    XTROM_S3_SINK_ASYNC         = "1"
    XTROM_S3_SINK_BUFFER        = "1024"
    XTROM_OTEL_OTLP_ENDPOINT    = var.otlp_endpoint
    XTROM_INBOUND_AUTH          = var.allow_unauthenticated && var.inbound_tokens_secret_arn == "" && var.inbound_idp == null && !var.inbound_idp_managed ? "off" : ""
    XTROM_INBOUND_IDP           = var.inbound_idp_managed ? "managed" : ""
    XTROM_DIRECTIVE_CACHE_FILE  = "/var/lib/xtrom/directive.json"
    XTROM_INBOUND_ISSUER        = try(var.inbound_idp.issuer, "")
    XTROM_INBOUND_AUDIENCE      = try(var.inbound_idp.audience, "")
    XTROM_INBOUND_JWKS_URL      = try(var.inbound_idp.jwks_url, "")
    XTROM_INBOUND_CLAIM         = try(var.inbound_idp.claim, "")
    XTROM_INBOUND_MAP           = var.inbound_idp == null ? "" : join(",", [for c, a in var.inbound_idp.agents : "${c}=${a}"])
    XTROM_PUBLIC_URL            = try(var.inbound_idp.public_url, "")
    XTROM_AGENTCORE_HOOK        = var.agentcore_hook ? "1" : ""
    XTROM_AGENTCORE_HOOK_CALLER = var.agentcore_hook ? var.agentcore_hook_caller : ""
    XTROM_REPLICAS              = tostring(local.max_tasks)
    XTROM_INGEST_SPOOL_DIR      = "/var/lib/xtrom/spool"
    XTROM_JIT_ROLES             = length(var.jit_roles) == 0 ? "" : jsonencode(var.jit_roles)
    }, local.create_session_store ? {
    XTROM_SESSION_STORE_URL = "rediss://${aws_elasticache_serverless_cache.sessions[0].endpoint[0].address}:${aws_elasticache_serverless_cache.sessions[0].endpoint[0].port}?cluster=1"
    } : {}, var.audit_bucket_arn == "" ? {} : {
    XTROM_AUDIT_S3_BUCKET = element(split(":::", var.audit_bucket_arn), 1)
    XTROM_AUDIT_S3_PREFIX = "worm"
  }, var.extra_environment)

  create_gateway_vpc_endpoints = length(var.route_table_ids) > 0

  # DNS firewall allowlist: each name and its subdomains, plus what the gateway resolves itself.
  dns_firewall_hosts = var.dns_firewall == null ? [] : distinct(compact(concat(
    [for d in var.dns_firewall.allowed_domains : trimsuffix(trimprefix(lower(d), "*."), ".")],
    ["amazonaws.com", try(regex("^https?://([^/:]+)", var.control_plane_url)[0], ""),
      try(regex("^https?://([^/:]+)", var.otlp_endpoint)[0], ""),
      try(regex("^https?://([^/:]+)", var.inbound_idp.jwks_url)[0], ""),
    try(trimsuffix(var.private_dns.name, "."), "")],
  )))
  dns_firewall_domains = flatten([for h in local.dns_firewall_hosts : ["${h}.", "*.${h}."]])
  dns_firewall_vpcs    = var.dns_firewall == null ? toset([]) : toset(var.dns_firewall.vpc_ids)

  # More than one task shares session state (design/GATEWAY-FLEET.md §3): the customer's store, or one we create.
  max_tasks            = max(var.desired_count, var.max_count)
  shared_sessions      = local.max_tasks > 1
  create_session_store = local.shared_sessions && var.session_store_url_secret_arn == ""

  # Secrets ECS injects at task start, and the services that hold them (secretsmanager | ssm).
  task_secrets = concat(
    var.enrollment_token_secret_arn == "" ? [] : [{ name = "XTROM_ENROLLMENT_TOKEN", valueFrom = var.enrollment_token_secret_arn }],
    var.inbound_tokens_secret_arn == "" ? [] : [{ name = "XTROM_INBOUND_TOKENS", valueFrom = var.inbound_tokens_secret_arn }],
    local.shared_sessions ? [{ name = "XTROM_SESSION_STORE_KEY", valueFrom = aws_secretsmanager_secret.session_store_key[0].arn }] : [],
    var.session_store_url_secret_arn == "" || !local.shared_sessions ? [] : [{ name = "XTROM_SESSION_STORE_URL", valueFrom = var.session_store_url_secret_arn }],
  )
  secret_services    = toset([for s in local.task_secrets : split(":", s.valueFrom)[2]])
  enrollment_service = var.enrollment_token_secret_arn == "" ? "" : split(":", var.enrollment_token_secret_arn)[2]
}

data "aws_region" "current" {}

# ── DNS firewall (optional) — no DNS tunnelling out of the agents' VPCs ───
resource "aws_route53_resolver_firewall_domain_list" "allowed" {
  count   = var.dns_firewall == null ? 0 : 1
  name    = "${var.name_prefix}-xtrom-dns-allowed"
  domains = local.dns_firewall_domains
  tags    = local.common_tags
}

resource "aws_route53_resolver_firewall_domain_list" "everything" {
  count   = var.dns_firewall == null ? 0 : 1
  name    = "${var.name_prefix}-xtrom-dns-everything"
  domains = ["*"] # every name (AWS's documented match-all)
  tags    = local.common_tags
}

resource "aws_route53_resolver_firewall_rule_group" "agents" {
  count = var.dns_firewall == null ? 0 : 1
  name  = "${var.name_prefix}-xtrom-agents"
  tags  = local.common_tags
}

resource "aws_route53_resolver_firewall_rule" "allow" {
  count                   = var.dns_firewall == null ? 0 : 1
  name                    = "allow-listed"
  action                  = "ALLOW"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.allowed[0].id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.agents[0].id
  priority                = 100
}

resource "aws_route53_resolver_firewall_rule" "deny_rest" {
  count                   = var.dns_firewall == null ? 0 : 1
  name                    = "deny-everything-else"
  action                  = upper(var.dns_firewall.action)
  block_response          = var.dns_firewall.action == "block" ? "NXDOMAIN" : null
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.everything[0].id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.agents[0].id
  priority                = 200
}

resource "aws_route53_resolver_firewall_rule_group_association" "agents" {
  for_each               = local.dns_firewall_vpcs
  name                   = "${var.name_prefix}-xtrom-agents"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.agents[0].id
  vpc_id                 = each.value
  priority               = 200
  mutation_protection    = "ENABLED"
  tags                   = local.common_tags
}

resource "aws_route53_resolver_firewall_config" "fail_closed" {
  for_each           = local.dns_firewall_vpcs
  resource_id        = each.value
  firewall_fail_open = "DISABLED" # if the firewall can't evaluate a query, the query fails
}

resource "aws_cloudwatch_log_group" "dns_queries" {
  count             = var.dns_firewall == null ? 0 : 1
  name              = "/xtrom/${var.name_prefix}/dns-queries"
  retention_in_days = var.dns_firewall.log_retention
  kms_key_id        = local.log_kms_key_arn
  tags              = local.common_tags
}

resource "aws_route53_resolver_query_log_config" "agents" {
  count           = var.dns_firewall == null ? 0 : 1
  name            = "${var.name_prefix}-xtrom-agents"
  destination_arn = aws_cloudwatch_log_group.dns_queries[0].arn
  tags            = local.common_tags
}

resource "aws_route53_resolver_query_log_config_association" "agents" {
  for_each                     = local.dns_firewall_vpcs
  resolver_query_log_config_id = aws_route53_resolver_query_log_config.agents[0].id
  resource_id                  = each.value
}

# ── VPC endpoints — keep traffic on the AWS backbone ─────────────────────
# S3 + DynamoDB use GATEWAY endpoints (attached to route tables, no ENI).
# KMS + Logs + STS use INTERFACE endpoints (ENIs in the private subnets).
resource "aws_vpc_endpoint" "s3" {
  count             = local.create_gateway_vpc_endpoints ? 1 : 0
  vpc_id            = var.vpc_id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = var.route_table_ids
  tags              = merge(local.common_tags, { Name = "${var.name_prefix}-s3" })
}

resource "aws_vpc_endpoint" "dynamodb" {
  count             = local.create_gateway_vpc_endpoints ? 1 : 0
  vpc_id            = var.vpc_id
  service_name      = "com.amazonaws.${data.aws_region.current.region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = var.route_table_ids
  tags              = merge(local.common_tags, { Name = "${var.name_prefix}-ddb" })
}

resource "aws_security_group" "endpoints" {
  name        = "${var.name_prefix}-vpce"
  description = "Xtrom data-plane interface VPC endpoints (KMS, Logs, STS)."
  vpc_id      = var.vpc_id
  tags        = local.common_tags

  ingress {
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    security_groups = [aws_security_group.gateway.id]
    description     = "HTTPS from gateway tasks"
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
    description = "return traffic"
  }
}

resource "aws_vpc_endpoint" "kms" {
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.region}.kms"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.private_subnet_ids
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = merge(local.common_tags, { Name = "${var.name_prefix}-kms" })
}

resource "aws_vpc_endpoint" "logs" {
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.region}.logs"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.private_subnet_ids
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = merge(local.common_tags, { Name = "${var.name_prefix}-logs" })
}

resource "aws_vpc_endpoint" "sts" {
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.region}.sts"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.private_subnet_ids
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = merge(local.common_tags, { Name = "${var.name_prefix}-sts" })
}

# The enrollment-token fetch at task start stays private too (Secrets Manager or SSM, whichever holds it).
resource "aws_vpc_endpoint" "token_secret" {
  count               = var.enrollment_token_secret_arn == "" ? 0 : 1
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.region}.${split(":", var.enrollment_token_secret_arn)[2]}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.private_subnet_ids
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = merge(local.common_tags, { Name = "${var.name_prefix}-token-secret" })
}

# The caller-token secret, when it lives in a service the enrollment token's endpoint doesn't already cover.
resource "aws_vpc_endpoint" "inbound_tokens_secret" {
  for_each            = setsubtract(local.secret_services, local.enrollment_service == "" ? [] : [local.enrollment_service])
  vpc_id              = var.vpc_id
  service_name        = "com.amazonaws.${data.aws_region.current.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = var.private_subnet_ids
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = merge(local.common_tags, { Name = "${var.name_prefix}-inbound-tokens" })
}

# ── gateway security group ───────────────────────────────────────────────
# The gateway needs 443 outbound to:
#   • S3/DDB/KMS/Logs/STS (via VPC endpoints — allowed by the endpoints SG rule)
#   • Customer-chosen tool endpoints (opaque to us; customers add rules below)
#   • The Xtrom control plane (public HTTPS)
# Module default: permissive on 443/tcp egress, deny everything else.
# Customers who want stricter egress attach their own aws_vpc_security_group_egress_rule.
resource "aws_security_group" "gateway" {
  name        = "${var.name_prefix}-gw"
  description = "Xtrom gateway Fargate tasks."
  vpc_id      = var.vpc_id
  tags        = local.common_tags

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "HTTPS to control plane + customer tool endpoints"
  }
}

# ── session store — state shared by the gateway tasks (design/GATEWAY-FLEET.md §3) ──
# The gateway encrypts every value before it reaches the store (AES-256-GCM under this key) and names keys by
# HMAC, so the store holds ciphertext under opaque names. The key lives in Secrets Manager; ECS injects it.
resource "random_password" "session_store_key" {
  count   = local.shared_sessions ? 1 : 0
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret" "session_store_key" {
  count                   = local.shared_sessions ? 1 : 0
  name_prefix             = "${var.name_prefix}-gw-session-key-"
  description             = "Xtrom gateway session-store encryption key (read only by the ECS execution role)."
  kms_key_id              = var.session_store_kms_key_arn == "" ? null : var.session_store_kms_key_arn
  recovery_window_in_days = 7
  tags                    = local.common_tags
}

resource "aws_secretsmanager_secret_version" "session_store_key" {
  count         = local.shared_sessions ? 1 : 0
  secret_id     = aws_secretsmanager_secret.session_store_key[0].id
  secret_string = random_password.session_store_key[0].result
}

resource "aws_security_group" "session_store" {
  count       = local.create_session_store ? 1 : 0
  name        = "${var.name_prefix}-gw-sessions"
  description = "Xtrom gateway session store: reachable only from the gateway tasks."
  vpc_id      = var.vpc_id
  tags        = local.common_tags
}

resource "aws_vpc_security_group_ingress_rule" "session_store_from_gateway" {
  count                        = local.create_session_store ? 1 : 0
  security_group_id            = aws_security_group.session_store[0].id
  referenced_security_group_id = aws_security_group.gateway.id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6380
  description                  = "Gateway tasks to the session store (TLS)"
}

resource "aws_vpc_security_group_egress_rule" "gateway_to_session_store" {
  count                        = local.create_session_store ? 1 : 0
  security_group_id            = aws_security_group.gateway.id
  referenced_security_group_id = aws_security_group.session_store[0].id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6380
  description                  = "Gateway tasks to the session store (TLS)"
}

resource "aws_elasticache_serverless_cache" "sessions" {
  count                    = local.create_session_store ? 1 : 0
  name                     = "${var.name_prefix}-gw-sessions"
  description              = "Xtrom gateway session state (ciphertext; expires with the session)."
  engine                   = "valkey"
  major_engine_version     = "8"
  subnet_ids               = var.private_subnet_ids
  security_group_ids       = [aws_security_group.session_store[0].id]
  kms_key_id               = var.session_store_kms_key_arn == "" ? null : var.session_store_kms_key_arn
  snapshot_retention_limit = 0 # session state is short-lived: no backups of it
  cache_usage_limits {
    data_storage {
      maximum = var.session_store_max_gb
      unit    = "GB"
    }
  }
  tags = local.common_tags
}

# ── ingest spool: undelivered decisions on shared, encrypted EFS ──
# Written before each batch is sent and removed once the control plane takes it; a task adopts what a stopped task
# left behind. TLS in transit and IAM authorization are required (file system policy); the tasks reach it through
# an access point as their own uid, in a directory only they can read.
resource "aws_efs_file_system" "spool" {
  count            = var.ingest_spool ? 1 : 0
  encrypted        = true
  kms_key_id       = var.ingest_spool_kms_key_arn == "" ? null : var.ingest_spool_kms_key_arn
  performance_mode = "generalPurpose"
  throughput_mode  = "elastic"
  tags             = merge(local.common_tags, { Name = "${var.name_prefix}-gw-spool" })
}

resource "aws_security_group" "spool" {
  count       = var.ingest_spool ? 1 : 0
  name        = "${var.name_prefix}-gw-spool"
  description = "Xtrom gateway ingest spool (EFS): reachable only from the gateway tasks."
  vpc_id      = var.vpc_id
  tags        = local.common_tags
}

resource "aws_vpc_security_group_ingress_rule" "spool_from_gateway" {
  count                        = var.ingest_spool ? 1 : 0
  security_group_id            = aws_security_group.spool[0].id
  referenced_security_group_id = aws_security_group.gateway.id
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
  description                  = "Gateway tasks to the ingest spool (NFS over TLS)"
}

resource "aws_vpc_security_group_egress_rule" "gateway_to_spool" {
  count                        = var.ingest_spool ? 1 : 0
  security_group_id            = aws_security_group.gateway.id
  referenced_security_group_id = aws_security_group.spool[0].id
  ip_protocol                  = "tcp"
  from_port                    = 2049
  to_port                      = 2049
  description                  = "Gateway tasks to the ingest spool (NFS over TLS)"
}

resource "aws_efs_mount_target" "spool" {
  count           = var.ingest_spool ? length(var.private_subnet_ids) : 0
  file_system_id  = aws_efs_file_system.spool[0].id
  subnet_id       = var.private_subnet_ids[count.index]
  security_groups = [aws_security_group.spool[0].id]
}

resource "aws_efs_access_point" "spool" {
  count          = var.ingest_spool ? 1 : 0
  file_system_id = aws_efs_file_system.spool[0].id
  posix_user {
    uid = 65532
    gid = 65532
  }
  root_directory {
    path = "/spool"
    creation_info {
      owner_uid   = 65532
      owner_gid   = 65532
      permissions = "0700"
    }
  }
  tags = local.common_tags
}

data "aws_iam_policy_document" "spool_fs" {
  count = var.ingest_spool ? 1 : 0
  statement {
    sid     = "DenyWithoutTLS"
    effect  = "Deny"
    actions = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    resources = [aws_efs_file_system.spool[0].arn]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
  statement {
    sid     = "GatewayTasksThroughTheAccessPoint"
    actions = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.task.arn]
    }
    resources = [aws_efs_file_system.spool[0].arn]
    condition {
      test     = "StringEquals"
      variable = "elasticfilesystem:AccessPointArn"
      values   = [aws_efs_access_point.spool[0].arn]
    }
  }
}

resource "aws_efs_file_system_policy" "spool" {
  count          = var.ingest_spool ? 1 : 0
  file_system_id = aws_efs_file_system.spool[0].id
  policy         = data.aws_iam_policy_document.spool_fs[0].json
}

data "aws_iam_policy_document" "task_spool" {
  count = var.ingest_spool ? 1 : 0
  statement {
    actions   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
    resources = [aws_efs_file_system.spool[0].arn]
    condition {
      test     = "StringEquals"
      variable = "elasticfilesystem:AccessPointArn"
      values   = [aws_efs_access_point.spool[0].arn]
    }
  }
}

resource "aws_iam_role_policy" "task_spool" {
  count  = var.ingest_spool ? 1 : 0
  name   = "${var.name_prefix}-gw-spool"
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.task_spool[0].json
}

# ── ingress: an internal NLB in front of the tasks ──
# Callers (agents, the AgentCore interceptor) reach a stable private address; tasks are never addressed directly.
# TLS on 443 terminated at the NLB with the customer's ACM certificate (plain TCP only by explicit choice); only
# the listed sources may reach it; the tasks accept traffic only from the NLB; health checks use /readyz, so a
# draining task, or one whose session store is down, stops receiving calls.
locals {
  listener_port = var.allow_plaintext_listener ? 8080 : 443
  gateway_url = var.private_dns != null ? "${var.allow_plaintext_listener ? "http" : "https"}://${var.private_dns.name}${var.allow_plaintext_listener ? ":8080" : ""}" : (
  length(aws_lb.gateway) == 0 ? "" : "${var.allow_plaintext_listener ? "http" : "https"}://${aws_lb.gateway[0].dns_name}${var.allow_plaintext_listener ? ":8080" : ""}")
}

resource "aws_security_group" "lb" {
  name        = "${var.name_prefix}-gw-lb"
  description = "Xtrom gateway internal load balancer: reachable from the listed sources only."
  vpc_id      = var.vpc_id
  tags        = local.common_tags
}

resource "aws_vpc_security_group_ingress_rule" "lb_from_sources" {
  for_each                     = toset(var.allowed_source_security_group_ids)
  security_group_id            = aws_security_group.lb.id
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = local.listener_port
  to_port                      = local.listener_port
  description                  = "Agents to the Xtrom gateway"
}

resource "aws_vpc_security_group_ingress_rule" "lb_from_cidrs" {
  for_each          = toset(var.allowed_cidr_blocks)
  security_group_id = aws_security_group.lb.id
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = local.listener_port
  to_port           = local.listener_port
  description       = "Agents to the Xtrom gateway"
}

resource "aws_vpc_security_group_egress_rule" "lb_to_tasks" {
  security_group_id            = aws_security_group.lb.id
  referenced_security_group_id = aws_security_group.gateway.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  description                  = "To the gateway tasks (calls and health checks)"
}

resource "aws_vpc_security_group_ingress_rule" "tasks_from_lb" {
  security_group_id            = aws_security_group.gateway.id
  referenced_security_group_id = aws_security_group.lb.id
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
  description                  = "From the gateway load balancer only"
}

# Access logs go to a bucket the customer owns (lb_access_logs_bucket); the module can't create one in their
# logging account, and every decision through the gateway is audited regardless.
# nosemgrep: terraform.aws.security.aws-elb-access-logs-not-enabled.aws-elb-access-logs-not-enabled
resource "aws_lb" "gateway" {
  count                            = var.gateway_image_uri == "" ? 0 : 1
  name                             = substr("${var.name_prefix}-gw", 0, 32)
  internal                         = true
  load_balancer_type               = "network"
  subnets                          = var.private_subnet_ids
  security_groups                  = [aws_security_group.lb.id]
  enable_cross_zone_load_balancing = true
  enable_deletion_protection       = var.env == "prod"
  tags                             = local.common_tags
  dynamic "access_logs" {
    for_each = var.lb_access_logs_bucket == "" ? [] : [1]
    content {
      bucket  = var.lb_access_logs_bucket
      prefix  = "xtrom-gateway"
      enabled = true
    }
  }
}

resource "aws_lb_target_group" "gateway" {
  count                = var.gateway_image_uri == "" ? 0 : 1
  name                 = substr("${var.name_prefix}-gw", 0, 32)
  port                 = 8080
  protocol             = "TCP"
  target_type          = "ip"
  vpc_id               = var.vpc_id
  deregistration_delay = 30 # matches the task's drain (stopTimeout)
  health_check {
    protocol            = "HTTP"
    path                = "/readyz"
    port                = "8080"
    interval            = 10
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
  tags = local.common_tags
}

resource "aws_lb_listener" "gateway" {
  count             = var.gateway_image_uri == "" ? 0 : 1
  load_balancer_arn = aws_lb.gateway[0].arn
  port              = local.listener_port
  protocol          = var.allow_plaintext_listener ? "TCP" : "TLS"
  certificate_arn   = var.allow_plaintext_listener ? null : var.certificate_arn
  ssl_policy        = var.allow_plaintext_listener ? null : "ELBSecurityPolicy-TLS13-1-2-2021-06"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.gateway[0].arn
  }
  lifecycle {
    precondition {
      condition     = var.allow_plaintext_listener || var.certificate_arn != ""
      error_message = "Set certificate_arn (TLS on the gateway's load balancer), or allow_plaintext_listener = true for an evaluation."
    }
    precondition {
      # With the AgentCore hook, the agentcore_interceptor module adds its own ingress for the interceptor.
      condition     = length(var.allowed_source_security_group_ids) + length(var.allowed_cidr_blocks) > 0 || var.agentcore_hook
      error_message = "Set allowed_source_security_group_ids or allowed_cidr_blocks: who may call the gateway."
    }
  }
}

resource "aws_route53_record" "gateway" {
  count   = var.private_dns != null && var.gateway_image_uri != "" ? 1 : 0
  zone_id = var.private_dns.zone_id
  name    = var.private_dns.name
  type    = "A"
  alias {
    name                   = aws_lb.gateway[0].dns_name
    zone_id                = aws_lb.gateway[0].zone_id
    evaluate_target_health = true
  }
}

# ── IAM — execution role (ECR pull, CW logs) + task role (audit + JIT) ────
data "aws_iam_policy_document" "assume_ecs" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "task_exec" {
  name               = "${var.name_prefix}-gw-exec"
  assume_role_policy = data.aws_iam_policy_document.assume_ecs.json
  tags               = local.common_tags
}

resource "aws_iam_role_policy_attachment" "task_exec_managed" {
  role       = aws_iam_role.task_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# Only the execution role (ECS agent, at task start) can read the secrets — never the task role the
# gateway code runs as, and only these.
data "aws_iam_policy_document" "task_exec_secret" {
  count = length(local.task_secrets) == 0 ? 0 : 1
  dynamic "statement" {
    for_each = local.task_secrets
    content {
      actions   = startswith(split(":", statement.value.valueFrom)[2], "ssm") ? ["ssm:GetParameters"] : ["secretsmanager:GetSecretValue"]
      resources = [statement.value.valueFrom]
    }
  }
  dynamic "statement" {
    for_each = local.shared_sessions && var.session_store_kms_key_arn != "" ? [1] : []
    content {
      actions   = ["kms:Decrypt"]
      resources = [var.session_store_kms_key_arn]
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["secretsmanager.${data.aws_region.current.region}.amazonaws.com"]
      }
    }
  }
  dynamic "statement" {
    for_each = var.enrollment_token_kms_key_arn == "" ? [] : [1]
    content {
      actions   = ["kms:Decrypt"]
      resources = [var.enrollment_token_kms_key_arn]
    }
  }
}

resource "aws_iam_role_policy" "task_exec_secret" {
  count  = length(local.task_secrets) == 0 ? 0 : 1
  name   = "enrollment-token"
  role   = aws_iam_role.task_exec.id
  policy = data.aws_iam_policy_document.task_exec_secret[0].json
}

resource "aws_iam_role" "task" {
  name               = "${var.name_prefix}-gw-task"
  assume_role_policy = data.aws_iam_policy_document.assume_ecs.json
  tags               = local.common_tags
}

data "aws_iam_policy_document" "audit_put" {
  count = var.audit_bucket_arn == "" ? 0 : 1
  statement {
    sid       = "AuditPut"
    actions   = ["s3:PutObject", "s3:PutObjectLegalHold", "s3:PutObjectRetention"]
    resources = ["${var.audit_bucket_arn}/*"]
  }
  dynamic "statement" {
    for_each = var.audit_bucket_kms_key_arn == "" ? [] : [1]
    content {
      sid       = "AuditKms"
      actions   = ["kms:Encrypt", "kms:GenerateDataKey"]
      resources = [var.audit_bucket_kms_key_arn]
    }
  }
}

resource "aws_iam_role_policy" "task_audit" {
  count  = var.audit_bucket_arn == "" ? 0 : 1
  name   = "${var.name_prefix}-gw-audit"
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.audit_put[0].json
}

# JIT credentials (design/JIT-BROKER.md): the task role may assume exactly the roles in
# jit_roles, and edit exactly their inline revoke policy (a per-session deny list), nothing else. None by default.
locals {
  jit_role_arns = distinct([for r in var.jit_roles : r.role_arn])
}

data "aws_iam_policy_document" "jit_assume" {
  count = length(local.jit_role_arns) > 0 ? 1 : 0
  statement {
    sid       = "JITAssumeConfiguredRoles"
    actions   = ["sts:AssumeRole", "sts:TagSession"]
    resources = local.jit_role_arns
  }
  statement {
    sid       = "JITRevokeOneSession"
    actions   = ["iam:GetRolePolicy", "iam:PutRolePolicy"]
    resources = local.jit_role_arns
  }
}

resource "aws_iam_role_policy" "task_jit" {
  count  = length(local.jit_role_arns) > 0 ? 1 : 0
  name   = "${var.name_prefix}-gw-jit"
  role   = aws_iam_role.task.id
  policy = data.aws_iam_policy_document.jit_assume[0].json
}

# ── log encryption: the module's log groups use a KMS key you control ─────
variable "log_kms_key_arn" {
  description = "KMS key for the gateway and DNS query log groups. Empty: the module creates one (rotation on) that only CloudWatch Logs can use, for these log groups only."
  type        = string
  default     = ""
  validation {
    condition     = var.log_kms_key_arn == "" || can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$", var.log_kms_key_arn))
    error_message = "log_kms_key_arn is a KMS key ARN."
  }
}

data "aws_caller_identity" "logs" {}
data "aws_partition" "logs" {}

locals {
  log_group_arns = "arn:${data.aws_partition.logs.partition}:logs:${data.aws_region.current.name}:${data.aws_caller_identity.logs.account_id}:log-group:/xtrom/${var.name_prefix}/*"
}

data "aws_iam_policy_document" "log_key" {
  statement {
    sid       = "AccountAdministersTheKey"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.logs.partition}:iam::${data.aws_caller_identity.logs.account_id}:root"]
    }
  }
  statement {
    sid       = "CloudWatchLogsForTheseGroupsOnly"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${data.aws_region.current.name}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = [local.log_group_arns]
    }
  }
}

resource "aws_kms_key" "logs" {
  count                   = var.log_kms_key_arn == "" ? 1 : 0
  description             = "Xtrom ${var.name_prefix}: the gateway and DNS query log groups"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.log_key.json
  tags                    = local.common_tags
}

locals {
  log_kms_key_arn = var.log_kms_key_arn != "" ? var.log_kms_key_arn : aws_kms_key.logs[0].arn
}

# ── logs + cluster + task + service ──────────────────────────────────────
resource "aws_cloudwatch_log_group" "gateway" {
  name              = "/xtrom/${var.name_prefix}/gateway"
  retention_in_days = 30
  kms_key_id        = local.log_kms_key_arn
  tags              = local.common_tags
}

resource "aws_ecs_cluster" "gateway" {
  name = "${var.name_prefix}-gw"
  tags = local.common_tags
  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_ecs_task_definition" "gateway" {
  count                    = var.gateway_image_uri == "" ? 0 : 1
  family                   = "${var.name_prefix}-gateway"
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.cpu
  memory                   = var.memory
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "ARM64"
  }
  volume {
    name = "policy-state" # Fargate task storage, mounted at /var/lib/xtrom
  }
  dynamic "volume" {
    for_each = var.ingest_spool ? [1] : []
    content {
      name = "ingest-spool" # shared EFS: undelivered decisions survive a replaced task
      efs_volume_configuration {
        file_system_id     = aws_efs_file_system.spool[0].id
        transit_encryption = "ENABLED"
        authorization_config {
          access_point_id = aws_efs_access_point.spool[0].id
          iam             = "ENABLED"
        }
      }
    }
  }
  execution_role_arn = aws_iam_role.task_exec.arn
  task_role_arn      = aws_iam_role.task.arn
  container_definitions = jsonencode([{
    name                   = "gateway"
    image                  = var.gateway_image_uri
    essential              = true
    user                   = "65532:65532"
    readonlyRootFilesystem = true
    portMappings           = [{ containerPort = 8080, protocol = "tcp" }]
    # The last verified signed policy (docs/design/OUTAGE-RESILIENCE.md): a container restarted while Xtrom is
    # unreachable keeps enforcing it within its signed offline window. Task storage: lost when the task is replaced.
    mountPoints = concat([{ sourceVolume = "policy-state", containerPath = "/var/lib/xtrom", readOnly = false }],
    var.ingest_spool ? [{ sourceVolume = "ingest-spool", containerPath = "/var/lib/xtrom/spool", readOnly = false }] : [])
    environment = [
      for k, v in local.base_env : { name = k, value = v } if v != ""
    ]
    secrets = local.task_secrets
    # Distroless (no shell/curl): the binary probes its own /healthz. Failing tasks are replaced.
    healthCheck = {
      command     = ["/gateway", "-healthcheck"]
      interval    = 15
      timeout     = 5
      retries     = 3
      startPeriod = 15
    }
    # SIGTERM → fail /readyz, drain in-flight, flush evidence + the "stopped" heartbeat (≤ ~23s).
    stopTimeout = 30
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.gateway.name
        awslogs-region        = data.aws_region.current.region
        awslogs-stream-prefix = "gw"
      }
    }
  }])
  tags       = local.common_tags
  depends_on = [aws_iam_role_policy.task_exec_secret]
  lifecycle {
    precondition {
      # Without caller tokens the gateway refuses to start; say so at plan time instead of in a crash loop.
      condition     = var.inbound_tokens_secret_arn != "" || var.inbound_idp != null || var.inbound_idp_managed || var.allow_unauthenticated
      error_message = "Set inbound_tokens_secret_arn or inbound_idp (callers authenticate; docs/design/GATEWAY-INBOUND-AUTH.md), or allow_unauthenticated = true to run without it."
    }
    precondition {
      # Credentials are issued only to a signed-in agent; the gateway refuses to start otherwise.
      condition     = length(var.jit_roles) == 0 || !var.allow_unauthenticated || var.inbound_tokens_secret_arn != "" || var.inbound_idp != null || var.inbound_idp_managed
      error_message = "jit_roles needs caller authentication (inbound_tokens_secret_arn or inbound_idp): credentials are issued only to a signed-in agent."
    }
    precondition {
      # Only the interceptor may call the AgentCore hook; the gateway refuses to start without knowing which caller that is.
      condition     = !var.agentcore_hook || var.agentcore_hook_caller != "" || var.allow_unauthenticated
      error_message = "agentcore_hook needs agentcore_hook_caller: the identity of the interceptor's caller token."
    }
  }
}

resource "aws_ecs_service" "gateway" {
  count            = var.gateway_image_uri == "" ? 0 : 1
  name             = "${var.name_prefix}-gateway"
  cluster          = aws_ecs_cluster.gateway.id
  task_definition  = aws_ecs_task_definition.gateway[0].arn
  desired_count    = var.desired_count
  launch_type      = "FARGATE"
  platform_version = "LATEST"
  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.gateway.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.gateway[0].arn
    container_name   = "gateway"
    container_port   = 8080
  }
  health_check_grace_period_seconds = 30
  # Rolling deploy so agents in flight never observe enforcement go dark.
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200
  # A release that never turns healthy is rolled back automatically instead of looping forever.
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  tags       = local.common_tags
  depends_on = [aws_lb_listener.gateway]
  lifecycle {
    ignore_changes = [desired_count] # autoscaling owns it once started (max_count)
  }
}

resource "aws_appautoscaling_target" "gateway" {
  count              = var.gateway_image_uri != "" && var.max_count > var.desired_count ? 1 : 0
  service_namespace  = "ecs"
  scalable_dimension = "ecs:service:DesiredCount"
  resource_id        = "service/${aws_ecs_cluster.gateway.name}/${aws_ecs_service.gateway[0].name}"
  min_capacity       = var.desired_count
  max_capacity       = var.max_count
}

resource "aws_appautoscaling_policy" "gateway_cpu" {
  count              = length(aws_appautoscaling_target.gateway)
  name               = "${var.name_prefix}-gw-cpu"
  policy_type        = "TargetTrackingScaling"
  service_namespace  = aws_appautoscaling_target.gateway[0].service_namespace
  scalable_dimension = aws_appautoscaling_target.gateway[0].scalable_dimension
  resource_id        = aws_appautoscaling_target.gateway[0].resource_id
  target_tracking_scaling_policy_configuration {
    target_value       = 60
    scale_in_cooldown  = 300
    scale_out_cooldown = 60
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
  }
}

# ── outputs ──────────────────────────────────────────────────────────────
output "gateway_url" {
  value       = local.gateway_url
  description = "The gateway's stable private address: agents call {gateway_url}/v1/authorize and /mcp; the AgentCore interceptor's gateway_url."
}

output "gateway_lb_security_group_id" {
  value       = aws_security_group.lb.id
  description = "The load balancer's security group: what callers (and the AgentCore interceptor's gateway_security_group_id) target."
}

output "gateway_listener_port" {
  value       = local.listener_port
  description = "The load balancer's port (443 with TLS, 8080 plaintext): the AgentCore interceptor's gateway_port."
}
output "gateway_task_role_arn" {
  value       = aws_iam_role.task.arn
  description = "Add this ARN as a trusted principal in the trust policy of any customer role the gateway should broker via JIT (aws-sts AssumeRole)."
}

output "gateway_security_group_id" {
  value       = aws_security_group.gateway.id
  description = "Attach further egress rules here for customer-specific tool endpoints the gateway must reach."
}

output "endpoints_security_group_id" {
  value       = aws_security_group.endpoints.id
  description = "The interface endpoints' security group: modules that reach AWS from the VPC (agentcore_interceptor) add their ingress here."
}

output "gateway_cluster_name" {
  value = aws_ecs_cluster.gateway.name
}

output "gateway_service_name" {
  value = try(aws_ecs_service.gateway[0].name, "")
}

output "gateway_log_group" {
  value = aws_cloudwatch_log_group.gateway.name
}
