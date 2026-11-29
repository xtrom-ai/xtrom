# Offline plan-time checks (mocked AWS): `tofu init -backend=false && tofu test` in the module dir.
mock_provider "aws" {
  mock_data "aws_region" {
    defaults = { region = "eu-west-1" }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_ecs_cluster" {
    defaults = { arn = "arn:aws:ecs:eu-west-1:123456789012:cluster/mock" }
  }
  mock_resource "aws_secretsmanager_secret" {
    defaults = { arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:demo-gw-session-key-AbCdEf" }
  }
  mock_resource "aws_efs_file_system" {
    defaults = { id = "fs-0123", arn = "arn:aws:elasticfilesystem:eu-west-1:123456789012:file-system/fs-0123" }
  }
  mock_resource "aws_efs_access_point" {
    defaults = { id = "fsap-0123", arn = "arn:aws:elasticfilesystem:eu-west-1:123456789012:access-point/fsap-0123" }
  }
  mock_resource "aws_lb" {
    defaults = { arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/demo-gw/abc", dns_name = "demo-gw-abc.elb.eu-west-1.amazonaws.com", zone_id = "Z2IFOLAFXWLO4F" }
  }
  mock_resource "aws_lb_target_group" {
    defaults = { arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/demo-gw/abc" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:eu-west-1:123456789012:log-group:/xtrom/demo/dns-queries" }
  }
  mock_resource "aws_elasticache_serverless_cache" {
    defaults = { endpoint = [{ address = "demo-gw-sessions-abc.serverless.euw1.cache.amazonaws.com", port = 6379 }] }
  }
}

mock_provider "random" {}

variables {
  name_prefix                       = "demo"
  tenant                            = "demo"
  env                               = "prod"
  vpc_id                            = "vpc-123"
  private_subnet_ids                = ["subnet-1", "subnet-2"]
  control_plane_url                 = "https://api.xtrom.ai"
  policy_verify_key_pem             = "-----BEGIN PUBLIC KEY-----\nMFk=\n-----END PUBLIC KEY-----"
  gateway_image_uri                 = "123456789012.dkr.ecr.eu-west-1.amazonaws.com/xtrom-gateway@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  inbound_tokens_secret_arn         = "arn:aws:ssm:eu-west-1:123456789012:parameter/xtrom/gw-tokens"
  agent                             = "payments-agent"
  certificate_arn                   = "arn:aws:acm:eu-west-1:123456789012:certificate/0f0e0d0c-0b0a-0908-0706-050403020100"
  allowed_source_security_group_ids = ["sg-agents"]
  enrollment_token_secret_arn       = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:xtrom/dp-AbCdEf"
}

run "token_from_secret_never_lands_in_the_task_definition" {
  command = plan
  variables {
    enrollment_token_secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:xtrom/dp-AbCdEf"
  }
  assert {
    condition     = jsondecode(aws_ecs_task_definition.gateway[0].container_definitions)[0].secrets[0].valueFrom == var.enrollment_token_secret_arn
    error_message = "token must be injected from the secret"
  }
  assert {
    condition     = !strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "\"XTROM_ENROLLMENT_TOKEN\",\"value\"")
    error_message = "token must not be a plaintext environment value"
  }
  assert {
    condition     = length(aws_iam_role_policy.task_exec_secret) == 1
    error_message = "execution role must be granted read on the secrets"
  }
  assert {
    condition     = aws_vpc_endpoint.token_secret[0].service_name == "com.amazonaws.eu-west-1.secretsmanager"
    error_message = "the secret fetch must stay on a private endpoint"
  }
}

run "tasks_self_heal_and_releases_roll_back" {
  command = plan
  variables {
    inbound_tokens_secret_arn = ""
    allow_unauthenticated     = true
  }
  assert {
    condition     = jsondecode(aws_ecs_task_definition.gateway[0].container_definitions)[0].healthCheck.command == ["/gateway", "-healthcheck"]
    error_message = "distroless container needs the binary's own health probe"
  }
  assert {
    condition     = jsondecode(aws_ecs_task_definition.gateway[0].container_definitions)[0].stopTimeout == 30
    error_message = "stopTimeout must cover drain + evidence flush"
  }
  assert {
    condition     = aws_ecs_service.gateway[0].deployment_circuit_breaker[0].rollback
    error_message = "a release that never turns healthy must roll back"
  }
  assert {
    condition     = toset([for x in local.task_secrets : x.name]) == toset(["XTROM_ENROLLMENT_TOKEN", "XTROM_SESSION_STORE_KEY"])
    error_message = "without caller tokens, the execution role reads only the enrollment token and the session-store key"
  }
}

run "local_dev_in_extra_environment_is_refused" {
  command = plan
  variables {
    extra_environment = { XTROM_LOCAL_DEV = "1" }
  }
  expect_failures = [var.extra_environment]
}

run "secret_arn_with_json_key_suffix_is_refused" {
  command = plan
  variables {
    enrollment_token_secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:xtrom/dp-AbCdEf:token::"
  }
  expect_failures = [var.enrollment_token_secret_arn]
}

run "caller_tokens_come_from_a_secret_on_a_private_endpoint" {
  command = plan
  variables {
    enrollment_token_secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:xtrom/dp-AbCdEf"
  }
  assert {
    condition     = contains([for s in jsondecode(aws_ecs_task_definition.gateway[0].container_definitions)[0].secrets : s.name if s.valueFrom == var.inbound_tokens_secret_arn], "XTROM_INBOUND_TOKENS")
    error_message = "caller tokens must be injected from their secret"
  }
  assert {
    condition     = !strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "XTROM_INBOUND_AUTH")
    error_message = "a gateway with tokens must not opt out"
  }
  assert {
    condition     = keys(aws_vpc_endpoint.inbound_tokens_secret) == ["ssm"]
    error_message = "the SSM fetch needs its own private endpoint (Secrets Manager already has one)"
  }
}

run "no_caller_tokens_is_refused_at_plan_time" {
  command = plan
  variables {
    inbound_tokens_secret_arn = ""
  }
  expect_failures = [aws_ecs_task_definition.gateway]
}

run "running_unauthenticated_is_an_explicit_choice" {
  command = plan
  variables {
    inbound_tokens_secret_arn = ""
    allow_unauthenticated     = true
  }
  assert {
    condition     = strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "{\"name\":\"XTROM_INBOUND_AUTH\",\"value\":\"off\"}")
    error_message = "allow_unauthenticated must set XTROM_INBOUND_AUTH=off"
  }
}

run "inbound_auth_in_extra_environment_is_refused" {
  command = plan
  variables {
    extra_environment = { XTROM_INBOUND_AUTH = "off" }
  }
  expect_failures = [var.extra_environment]
}

run "agents_can_sign_in_with_the_identity_provider" {
  command = plan
  variables {
    inbound_tokens_secret_arn = ""
    inbound_idp = {
      issuer   = "https://login.microsoftonline.com/t/v2.0"
      audience = "https://gw.payments.example"
      jwks_url = "https://login.microsoftonline.com/t/discovery/v2.0/keys"
      agents   = { "app-1" = "payments-agent" }
    }
  }
  assert {
    condition     = strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "{\"name\":\"XTROM_INBOUND_MAP\",\"value\":\"app-1=payments-agent\"}")
    error_message = "the client-to-agent map must reach the gateway"
  }
  assert {
    condition     = !strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "XTROM_INBOUND_AUTH")
    error_message = "a gateway with identity-provider sign-in must not opt out"
  }
}

run "an_incomplete_identity_provider_is_refused" {
  command = plan
  variables {
    inbound_idp = { issuer = "http://login.example", audience = "", jwks_url = "https://x", agents = {} }
  }
  expect_failures = [var.inbound_idp]
}

run "the_gateway_enforces_its_agent" {
  command = plan
  assert {
    condition     = strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "\"XTROM_AGENT\",\"value\":\"payments-agent\"") || strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "\"name\":\"XTROM_AGENT\"")
    error_message = "a connected gateway needs XTROM_AGENT"
  }
}

run "the_gateway_needs_its_enrollment_token" {
  command = plan
  variables {
    enrollment_token_secret_arn = ""
  }
  expect_failures = [var.enrollment_token_secret_arn]
}

run "several_tasks_share_sessions_through_a_private_tls_store" {
  command = plan
  assert {
    condition     = length(aws_elasticache_serverless_cache.sessions) == 1 && aws_elasticache_serverless_cache.sessions[0].engine == "valkey"
    error_message = "two tasks need a shared session store"
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.session_store_from_gateway[0].referenced_security_group_id == aws_security_group.gateway.id
    error_message = "the store is reachable only from the gateway tasks"
  }
  assert {
    condition     = aws_elasticache_serverless_cache.sessions[0].snapshot_retention_limit == 0
    error_message = "no backups of session state"
  }
  assert {
    condition     = strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "XTROM_SESSION_STORE_KEY") && !strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "\"XTROM_SESSION_STORE_KEY\",\"value\"")
    error_message = "the store key is injected from Secrets Manager, never a plain environment value"
  }
}

run "one_task_keeps_sessions_in_memory" {
  command = plan
  variables {
    desired_count = 1
  }
  assert {
    condition     = length(aws_elasticache_serverless_cache.sessions) == 0 && length(aws_secretsmanager_secret.session_store_key) == 0
    error_message = "a single task needs no store"
  }
}

run "a_customer_store_is_used_instead_of_creating_one" {
  command = plan
  variables {
    session_store_url_secret_arn = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:xtrom/sessions-AbCdEf"
  }
  assert {
    condition     = length(aws_elasticache_serverless_cache.sessions) == 0 && strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "xtrom/sessions-AbCdEf")
    error_message = "the customer's store URL comes from their secret"
  }
}

run "callers_reach_a_private_tls_load_balancer_and_only_it_reaches_the_tasks" {
  command = plan
  assert {
    condition     = aws_lb.gateway[0].internal && aws_lb.gateway[0].load_balancer_type == "network"
    error_message = "an internal NLB fronts the gateway"
  }
  assert {
    condition     = aws_lb_listener.gateway[0].port == 443 && aws_lb_listener.gateway[0].protocol == "TLS" && startswith(aws_lb_listener.gateway[0].ssl_policy, "ELBSecurityPolicy-TLS13")
    error_message = "TLS 1.3-capable listener on 443"
  }
  assert {
    condition     = aws_lb_target_group.gateway[0].health_check[0].path == "/readyz"
    error_message = "a draining task, or one whose session store is down, stops receiving calls"
  }
  assert {
    condition     = aws_vpc_security_group_ingress_rule.tasks_from_lb.referenced_security_group_id == aws_security_group.lb.id
    error_message = "the tasks accept traffic from the load balancer only"
  }
  assert {
    condition     = length(aws_vpc_security_group_ingress_rule.lb_from_sources) == 1 && length(aws_vpc_security_group_ingress_rule.lb_from_cidrs) == 0
    error_message = "only the listed sources reach the load balancer"
  }
  assert {
    condition     = output.gateway_url == "https://demo-gw-abc.elb.eu-west-1.amazonaws.com" && output.gateway_listener_port == 443
    error_message = "a stable https address"
  }
}

run "no_certificate_means_no_listener" {
  command = plan
  variables {
    certificate_arn = ""
  }
  expect_failures = [aws_lb_listener.gateway]
}

run "no_caller_sources_means_no_listener" {
  command = plan
  variables {
    allowed_source_security_group_ids = []
  }
  expect_failures = [aws_lb_listener.gateway]
}

run "plaintext_is_an_explicit_choice" {
  command = plan
  variables {
    certificate_arn          = ""
    allow_plaintext_listener = true
    private_dns              = { zone_id = "Z123", name = "xtrom-gw.internal.example.com" }
  }
  assert {
    condition     = aws_lb_listener.gateway[0].port == 8080 && aws_lb_listener.gateway[0].protocol == "TCP" && output.gateway_url == "http://xtrom-gw.internal.example.com:8080"
    error_message = "plaintext on 8080 only when asked, named by the private record"
  }
}

run "the_load_balancer_is_never_open_to_the_internet" {
  command = plan
  variables {
    allowed_cidr_blocks = ["0.0.0.0/0"]
  }
  expect_failures = [var.allowed_cidr_blocks]
}

run "autoscaling_needs_the_shared_session_store" {
  command = plan
  variables {
    desired_count = 1
    max_count     = 4
  }
  assert {
    condition     = aws_appautoscaling_target.gateway[0].max_capacity == 4 && length(aws_elasticache_serverless_cache.sessions) == 1
    error_message = "scaling past one task shares session state"
  }
}

run "the_task_role_assumes_no_role_by_default" {
  command = plan
  assert {
    condition     = length(aws_iam_role_policy.task_jit) == 0
    error_message = "no wildcard sts:AssumeRole: nothing to assume unless listed"
  }
}

run "jit_roles_configure_the_broker_and_scope_the_task_role" {
  command = plan
  variables {
    jit_roles = [{ agent = "payments-agent", name = "reader", role_arn = "arn:aws:iam::123456789012:role/xtrom-jit-reader", max_ttl = 3600 }]
  }
  assert {
    condition     = length(aws_iam_role_policy.task_jit) == 1 && strcontains(aws_ecs_task_definition.gateway[0].container_definitions, "XTROM_JIT_ROLES")
    error_message = "configured roles are assumable and the gateway knows them"
  }
}

run "a_wildcard_jit_role_is_refused" {
  command = plan
  variables {
    jit_roles = [{ agent = "a", name = "r", role_arn = "arn:aws:iam::123456789012:role/*" }]
  }
  expect_failures = [var.jit_roles]
}

run "the_spool_can_stay_on_task_storage" {
  command = plan
  variables {
    ingest_spool = false
  }
  assert {
    condition     = length(aws_efs_file_system.spool) == 0 && length(aws_iam_role_policy.task_spool) == 0
    error_message = "no EFS when the spool is off"
  }
}

run "no_dns_firewall_unless_asked" {
  command = plan
  assert {
    condition     = length(aws_route53_resolver_firewall_rule_group.agents) == 0 && length(aws_route53_resolver_firewall_config.fail_closed) == 0
    error_message = "the DNS firewall is opt-in"
  }
}

run "dns_firewall_allows_the_list_and_what_the_gateway_needs_then_blocks_the_rest" {
  command = plan
  variables {
    dns_firewall = { vpc_ids = ["vpc-agents"], allowed_domains = ["api.github.com", "*.pypi.org"] }
    private_dns  = { zone_id = "Z123", name = "xtrom-gw.internal.example.com" }
  }
  assert {
    condition = alltrue([for d in ["api.github.com.", "*.api.github.com.", "pypi.org.", "*.pypi.org.", "api.xtrom.ai.", "*.amazonaws.com.", "xtrom-gw.internal.example.com."] :
    contains(aws_route53_resolver_firewall_domain_list.allowed[0].domains, d)])
    error_message = "listed names, their subdomains, AWS, the control plane and the gateway's own name are allowed"
  }
  assert {
    condition     = aws_route53_resolver_firewall_rule.allow[0].priority < aws_route53_resolver_firewall_rule.deny_rest[0].priority
    error_message = "allow is evaluated before the catch-all"
  }
  assert {
    condition     = aws_route53_resolver_firewall_rule.deny_rest[0].action == "BLOCK" && aws_route53_resolver_firewall_rule.deny_rest[0].block_response == "NXDOMAIN"
    error_message = "everything else is blocked"
  }
  assert {
    condition     = aws_route53_resolver_firewall_config.fail_closed["vpc-agents"].firewall_fail_open == "DISABLED"
    error_message = "the firewall fails closed"
  }
  assert {
    condition     = length(aws_route53_resolver_query_log_config_association.agents) == 1
    error_message = "every query is logged"
  }
}

run "dns_firewall_can_observe_before_blocking" {
  command = plan
  variables {
    dns_firewall = { vpc_ids = ["vpc-agents"], allowed_domains = [], action = "alert" }
  }
  assert {
    condition     = aws_route53_resolver_firewall_rule.deny_rest[0].action == "ALERT" && aws_route53_resolver_firewall_rule.deny_rest[0].block_response == null
    error_message = "alert mode logs without blocking"
  }
}

run "dns_firewall_refuses_inner_wildcards" {
  command = plan
  variables {
    dns_firewall = { vpc_ids = ["vpc-agents"], allowed_domains = ["api.*.example.com"] }
  }
  expect_failures = [var.dns_firewall]
}

run "log_groups_are_encrypted_with_a_module_key_by_default" {
  command = plan
  assert {
    condition     = length(aws_kms_key.logs) == 1 && aws_kms_key.logs[0].enable_key_rotation
    error_message = "the module creates a rotating key for its logs when none is given"
  }
  assert {
    condition     = [for c in data.aws_iam_policy_document.log_key.statement[1].condition : c.variable] == ["kms:EncryptionContext:aws:logs:arn"] && strcontains([for c in data.aws_iam_policy_document.log_key.statement[1].condition : c.values][0][0], ":log-group:/xtrom/")
    error_message = "only CloudWatch Logs, for this module's log groups, may use the key"
  }
}

run "a_customer_log_key_replaces_the_module_key" {
  command = plan
  variables {
    log_kms_key_arn = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }
  assert {
    condition     = length(aws_kms_key.logs) == 0 && aws_cloudwatch_log_group.gateway.kms_key_id == var.log_kms_key_arn
    error_message = "the customer's key encrypts the logs and no module key is created"
  }
}

run "the_log_key_must_be_a_key_arn" {
  command = plan
  variables {
    log_kms_key_arn = "alias/logs"
  }
  expect_failures = [var.log_kms_key_arn]
}
