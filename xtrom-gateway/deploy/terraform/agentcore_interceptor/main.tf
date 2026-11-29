# Xtrom inside Amazon Bedrock AgentCore (product/docs/design/AGENTCORE-INTERCEPTOR.md)
#
# The Lambda an AgentCore Gateway calls as its REQUEST and RESPONSE interceptor. It forwards each payload to the
# customer's Xtrom gateway (deployed with ../data_plane_customer_vpc or the Helm chart, with
# XTROM_AGENTCORE_HOOK=1) and returns its answer; it decides nothing itself and fails closed.
#
# This module creates the function, its role and its network boundary, and outputs the policy the AgentCore
# gateway's execution role needs to invoke it (this one function only, as AWS recommends). Attaching the
# function to the AgentCore gateway is one step in the console or CLI (see README.md): REQUEST and RESPONSE
# interceptors, both this function, passRequestHeaders = true.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40" }
  }
}

variable "name_prefix" {
  type = string
}

variable "lambda_zip_path" {
  type        = string
  description = "Zip containing the `bootstrap` binary: GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bootstrap ./cmd/agentcore-hook (xtrom-gateway), then zip it."
}

variable "gateway_url" {
  type        = string
  description = "The Xtrom gateway's base URL inside the VPC, e.g. https://xtrom-gw.internal.example:8080."
  validation {
    condition     = can(regex("^https?://[^/]+$", var.gateway_url))
    error_message = "gateway_url is a base URL (scheme and host[:port], no path)."
  }
}

variable "gateway_port" {
  type    = number
  default = 8080
}

variable "gateway_security_group_id" {
  type        = string
  description = "The Xtrom gateway's security group: the function may reach it and nothing else."
}

variable "hook_token_secret_arn" {
  type        = string
  description = "Secrets Manager secret holding this function's caller token for the gateway (its line in the gateway's caller tokens is agentcore_hook_caller). Read at cold start; never put in the function's configuration."
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+$", var.hook_token_secret_arn))
    error_message = "hook_token_secret_arn is a Secrets Manager secret ARN."
  }
}

variable "hook_token_kms_key_arn" {
  type        = string
  default     = ""
  description = "The KMS key encrypting hook_token_secret_arn, when it is a customer-managed key: the function may decrypt with it (for this secret only). Empty: the secret uses the AWS-managed key."
  validation {
    condition     = var.hook_token_kms_key_arn == "" || can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$", var.hook_token_kms_key_arn))
    error_message = "hook_token_kms_key_arn is a KMS key ARN."
  }
}

variable "endpoints_security_group_id" {
  type        = string
  description = "Security group of the VPC's interface endpoints (data_plane_customer_vpc output endpoints_security_group_id): the function reaches Secrets Manager through them, on 443 only."
}

variable "kms_key_arn" {
  type    = string
  default = ""
}

variable "vpc_id" {
  type = string
}

variable "private_subnet_ids" {
  type = list(string)
}

variable "timeout_ms" {
  type    = number
  default = 2000
  validation {
    condition     = var.timeout_ms >= 200 && var.timeout_ms <= 5000
    error_message = "timeout_ms must be between 200 and 5000."
  }
}

variable "tags" {
  type    = map(string)
  default = {}
}

data "aws_iam_policy_document" "assume_lambda" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "hook" {
  name               = "${var.name_prefix}-agentcore-hook"
  assume_role_policy = data.aws_iam_policy_document.assume_lambda.json
  tags               = var.tags
}

# Logs and the VPC network interface, and reading its own credential: nothing else.
resource "aws_iam_role_policy_attachment" "vpc" {
  role       = aws_iam_role.hook.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

data "aws_iam_policy_document" "read_token" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.hook_token_secret_arn]
  }
  dynamic "statement" {
    for_each = var.hook_token_kms_key_arn == "" ? [] : [1]
    content {
      actions   = ["kms:Decrypt"]
      resources = [var.hook_token_kms_key_arn]
      condition { # only to read this secret, through Secrets Manager
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["secretsmanager.${data.aws_region.current.name}.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "kms:EncryptionContext:SecretARN"
        values   = [var.hook_token_secret_arn]
      }
    }
  }
}

data "aws_region" "current" {}

resource "aws_iam_role_policy" "read_token" {
  name   = "read-hook-token"
  role   = aws_iam_role.hook.id
  policy = data.aws_iam_policy_document.read_token.json
}

resource "aws_security_group" "hook" {
  name        = "${var.name_prefix}-agentcore-hook"
  description = "Xtrom AgentCore interceptor: reaches the Xtrom gateway only."
  vpc_id      = var.vpc_id
  tags        = var.tags
}

resource "aws_vpc_security_group_egress_rule" "to_gateway" {
  security_group_id            = aws_security_group.hook.id
  referenced_security_group_id = var.gateway_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = var.gateway_port
  to_port                      = var.gateway_port
  description                  = "Xtrom gateway hook endpoint /v1/hooks/agentcore"
}

resource "aws_vpc_security_group_egress_rule" "to_endpoints" {
  security_group_id            = aws_security_group.hook.id
  referenced_security_group_id = var.endpoints_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  description                  = "Secrets Manager via the VPC endpoint (hook credential)"
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_hook" {
  security_group_id            = var.endpoints_security_group_id
  referenced_security_group_id = aws_security_group.hook.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  description                  = "Xtrom AgentCore interceptor"
}

resource "aws_vpc_security_group_ingress_rule" "gateway_from_hook" {
  security_group_id            = var.gateway_security_group_id
  referenced_security_group_id = aws_security_group.hook.id
  ip_protocol                  = "tcp"
  from_port                    = var.gateway_port
  to_port                      = var.gateway_port
  description                  = "Xtrom AgentCore interceptor"
}

resource "aws_lambda_function" "hook" {
  function_name    = "${var.name_prefix}-agentcore-hook"
  role             = aws_iam_role.hook.arn
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  handler          = "bootstrap"
  filename         = var.lambda_zip_path
  source_code_hash = filebase64sha256(var.lambda_zip_path)
  memory_size      = 128
  # The function's own timeout covers the gateway call plus a margin; the gateway call is bounded by timeout_ms.
  timeout     = 5
  kms_key_arn = var.kms_key_arn == "" ? null : var.kms_key_arn
  environment {
    variables = {
      XTROM_GATEWAY_URL       = var.gateway_url
      XTROM_HOOK_TOKEN_SECRET = var.hook_token_secret_arn
      XTROM_HOOK_TIMEOUT_MS   = tostring(var.timeout_ms)
    }
  }
  vpc_config {
    subnet_ids         = var.private_subnet_ids
    security_group_ids = [aws_security_group.hook.id]
  }
  tags = var.tags
}

# Attach to the AgentCore gateway's execution role: invoke this function and nothing else.
data "aws_iam_policy_document" "invoke" {
  statement {
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.hook.arn]
  }
}

output "function_arn" {
  value       = aws_lambda_function.hook.arn
  description = "Configure as both the REQUEST and the RESPONSE interceptor of the AgentCore gateway, with passRequestHeaders = true."
}

output "gateway_role_policy_json" {
  value       = data.aws_iam_policy_document.invoke.json
  description = "Add to the AgentCore gateway's execution role (no wildcard invoke)."
}

output "security_group_id" {
  value = aws_security_group.hook.id
}
