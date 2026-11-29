# data_plane_customer_vpc

**Managed in-VPC** data-plane for Xtrom. One `terraform apply` in a
customer's AWS account brings up the ECS Fargate service that runs the
`xtrom-gateway` image, wired to VPC endpoints so nothing leaves the AWS
backbone, using JIT/secretless for tool credentials.

This module is what the **customer** runs, in their own AWS account. Xtrom's
hosted gateway uses the same container image and environment-variable
contract.

## Minimal wiring

```hcl
module "xtrom" {
  source = "github.com/xtrom-ai/xtrom//xtrom-gateway/deploy/terraform/data_plane_customer_vpc?ref=v<version>"

  name_prefix        = "payments-ai"
  tenant             = "payments-ai"
  env                = "prod"

  vpc_id             = data.aws_vpc.main.id
  private_subnet_ids = [aws_subnet.private_a.id, aws_subnet.private_b.id]
  route_table_ids    = [aws_route_table.private_a.id, aws_route_table.private_b.id]

  gateway_image_uri  = "111111111111.dkr.ecr.us-east-1.amazonaws.com/xtrom-gateway@sha256:…"
  control_plane_url  = "https://api.xtrom.ai"
  # Callers reach an internal NLB: TLS on 443 with your ACM certificate, from the sources you list only.
  certificate_arn                   = aws_acm_certificate.xtrom_gw.arn
  allowed_source_security_group_ids = [aws_security_group.agents.id]
  private_dns                       = { zone_id = aws_route53_zone.internal.zone_id, name = "xtrom-gw.internal.example.com" }
  agent              = "payments-agent"   # the agent whose policy this gateway enforces (XTROM_AGENT)
  # Policy bundles are signed by the control plane (KMS, ES256); the gateway refuses unsigned or
  # tampered bundles. Public key: GET https://api.xtrom.ai/v1/signing-keys
  policy_verify_key_pem = file("xtrom-policy-signing.pem")

  # Audit lands in the customer's account by default. Bucket must have
  # Object Lock enabled in Compliance mode.
  audit_bucket_arn         = aws_s3_bucket.xtrom_audit.arn
  audit_bucket_kms_key_arn = aws_kms_key.xtrom_audit.arn

  otlp_endpoint = "http://otel-collector.svc:4318"   # optional

  # Gateway enrollment token (console → Connect, kind "gateway"), stored as a plain-string Secrets Manager
  # secret or SSM SecureString. Required: the gateway pulls its signed policy and directive with it and
  # reports decisions with it. ECS injects it at task start; it never appears in the task definition.
  enrollment_token_secret_arn = aws_secretsmanager_secret.xtrom_dp_token.arn
  # Callers authenticate: one "<agent> <sha256 of its token>" line per agent (hashes only). Required, or
  # allow_unauthenticated = true to run without it (the console then marks the gateway unauthenticated).
  inbound_tokens_secret_arn   = aws_secretsmanager_secret.xtrom_gw_tokens.arn
}
```

## What it creates

| Resource | Why |
|---|---|
| **VPC Gateway endpoints** for S3 + DynamoDB (if `route_table_ids` non-empty) | Audit + policy-cache traffic never leaves the AWS backbone. |
| **VPC Interface endpoints** for KMS + CloudWatch Logs + STS | Audit encryption, task logs, JIT `AssumeRole` — all private. |
| **`aws_security_group.gateway`** | Fargate task SG. Egress 443/tcp only. Attach more egress rules for customer tool endpoints outside this module. |
| **`aws_security_group.endpoints`** | Interface-endpoint SG. Ingress from `gateway` SG only. |
| **VPC Interface endpoint** for Secrets Manager or SSM (for `enrollment_token_secret_arn` and `inbound_tokens_secret_arn`) | The secret fetches at task start stay private. |
| **`aws_iam_role.task_exec`** | ECS execution role — ECR pull, log push, and (if set) read on the one enrollment-token secret (+ `kms:Decrypt` on `enrollment_token_kms_key_arn`). The task role never gets it. |
| **`aws_iam_role.task`** | Task role — this is the ARN customers add to their target-role trust policies. |
| **`aws_iam_role_policy.task_audit`** (conditional) | `s3:PutObject{,LegalHold,Retention}` on the audit bucket + KMS encrypt on the key. Only created when `audit_bucket_arn != ""`. |
| **`aws_iam_role_policy.task_jit`** (only with `jit_roles`) | `sts:AssumeRole` + `sts:TagSession`, and `iam:GetRolePolicy` + `iam:PutRolePolicy` (the per-session revoke list), on exactly the configured role ARNs. Each role's trust policy must name `gateway_task_role_arn`. Agents get credentials from `POST {gateway_url}/v1/credentials` (docs/design/JIT-BROKER.md). None by default: no wildcard. |
| **`aws_kms_key.logs`** (unless `log_kms_key_arn` names your own) | Encrypts the gateway and DNS-query log groups. Rotation on; only CloudWatch Logs may use it, and only for this module's log groups. |
| **`aws_ecs_cluster.gateway`** | Container Insights enabled. |
| **`aws_ecs_task_definition.gateway`** | ARM64, distroless-nonroot (UID 65532), readonly root FS, `XTROM_S3_SINK_ASYNC=1`. Container health check (`/gateway -healthcheck` — no shell needed) and `stopTimeout=30` so a stopping task drains, flushes evidence and sends its final `stopped` heartbeat. |
| **`aws_elasticache_serverless_cache.sessions`** (with `desired_count > 1`, unless `session_store_url_secret_arn` names your own) | ElastiCache Serverless for Valkey: the tasks share session taint, AgentCore calls awaiting their result, replay answers, rate limits and first-seen tool pins (docs/design/GATEWAY-FLEET.md). TLS only, private subnets, reachable only from the gateway SG, no snapshots. The gateway encrypts every value under a key the module generates into Secrets Manager (`XTROM_SESSION_STORE_KEY`, injected by the execution role); the cache holds ciphertext only. |
| **`aws_lb.gateway`** + TLS listener + target group | Internal NLB in the private subnets: TLS 1.3 policy on 443 with your certificate (plain TCP 8080 only with `allow_plaintext_listener`), reachable only from `allowed_source_security_group_ids` / `allowed_cidr_blocks`; tasks accept traffic only from it; health checks on `/readyz`, so a draining task stops receiving calls. Output `gateway_url` is the stable address (optionally a private Route 53 name). |
| **`aws_efs_file_system.spool`** (with `ingest_spool`, default on) | Encrypted EFS shared by the tasks, through an access point (uid 65532, `0700`), TLS and IAM required by its file-system policy, reachable only from the gateway SG. Undelivered decisions are written to it before they are sent and removed once the control plane takes them, so a restart, a replaced task or a long Xtrom outage loses none (1 GB cap by default); a task delivers what a stopped task left behind. |
| **`aws_ecs_service.gateway`** | Rolling deploy `min=100 max=200` so enforcement never goes dark; deployment circuit breaker rolls back a release that never turns healthy. |
| **Route 53 Resolver DNS Firewall** (only with `dns_firewall`) | On the agents' VPCs: names in `allowed_domains` (and their subdomains) plus what the gateway itself resolves (AWS endpoints, the control plane, the gateway's name) are allowed; everything else gets NXDOMAIN. Fails closed; every query is logged to CloudWatch. Start with `action = "alert"` to see what would be blocked. Closes DNS tunnelling, which the egress proxy alone can't (agents keep VPC DNS). |
| **Load balancer access logs** (only with `lb_access_logs_bucket`) | The gateway NLB's TLS connection logs to a bucket you own (with the ELB log-delivery bucket policy). Every decision is audited by the gateway either way. |

## What it deliberately does NOT create

- **The VPC / subnets / route tables.** Customers already have these.
- **The ECR repository.** The gateway image ships from Xtrom's ECR; the customer pulls by digest via a pull-through cache.
- **The audit S3 bucket.** Customers control retention, KMS key, and legal-hold policies; we do not want to be in the way of their compliance controls.

## Hardening surfaces exercised

- **Digest-pinned images.** `gateway_image_uri` validates it ends in `@sha256:<64 hex>` — a floating tag is refused. Prevents an in-flight tag re-push from silently swapping the running bits.
- **Distroless nonroot + readonly root FS.** Same posture as `../engine_gateway` Fargate; matches the `product/README.md § "The honest guarantee"` operational claims.
- **Async audit sink.** Long-lived Fargate → `XTROM_S3_SINK_ASYNC=1` is on by default. Under backpressure the sink drops rather than blocks (invariant #1).
- **JIT / secretless.** `XTROM_JIT_BACKEND=aws-sts` by default. The task role holds no long-lived credentials — every tool call brokers a scoped, short-lived credential via `sts:AssumeRole` on the customer's target roles.
- **No plaintext secrets in the task definition.** The enrollment token comes only from `enrollment_token_secret_arn`, injected by ECS at task start. Caller tokens come only from `inbound_tokens_secret_arn` (as `XTROM_INBOUND_TOKENS`). `extra_environment` cannot set `XTROM_LOCAL_DEV`, so a deployed gateway always verifies its policy signature, nor `XTROM_INBOUND_AUTH`: running without caller tokens takes `allow_unauthenticated = true`, and a plan with neither fails.
- **Graceful, observable lifecycle.** A stopping task fails readiness, drains, flushes queued decisions and reports `stopped`, so rolling deploys never trip the token's instance cap or lose evidence. Telemetry delivery retries with backoff (honouring `Retry-After`), keeps a bounded backlog, and never follows a redirect with the token.
- **Zero-internet data-plane.** Every AWS service the gateway needs is on a private VPC endpoint. The only public 443 egress is to the Xtrom control plane URL and to whatever tool endpoints the customer's agents call.

## Cost profile (rough, for a 2-task deployment in `us-east-1`)

| Item | Rate | 2-task |
|---|---|---|
| 3 × interface VPC endpoints (KMS, Logs, STS) | ~$7.30/mo per AZ per endpoint | ~$44/mo across 2 AZs |
| Fargate 512 CPU / 1024 MB | ~$10.50/mo per task | ~$21/mo |
| EFS ingest spool (elastic throughput) | ~$0.30/GB-month stored + per-GB transfer | under $1/mo when Xtrom is reachable (it stays near empty) |
| Internal NLB | ~$16/mo + ~$4.40/mo per NLCU | ~$20/mo |
| ElastiCache Serverless (Valkey) session store | ~$0.084/GB-hour stored (100 MB minimum) + ~$0.0023 per million ECPUs | ~$6/mo minimum + requests |
| CloudWatch Logs (30-day retention) | ~$0.50/GB | usage-dependent |
| **Audit S3** (Object-Lock Compliance, customer-managed) | customer-controlled | — |

Cheapest reasonable production shape lands around **$100/mo** before audit
storage. That's the wire, not the ceiling — bigger traffic = more Fargate.
