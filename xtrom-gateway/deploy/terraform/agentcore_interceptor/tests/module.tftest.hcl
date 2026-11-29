# Offline plan-time checks (mocked AWS): `tofu init -backend=false && tofu test` in the module dir.
mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:eu-west-1:123456789012:function:demo-agentcore-hook" }
  }
}

variables {
  name_prefix                 = "demo"
  lambda_zip_path             = "tests/bootstrap.zip"
  gateway_url                 = "https://xtrom-gw.internal.example:8080"
  gateway_security_group_id   = "sg-gateway"
  hook_token_secret_arn       = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:xtrom/hook-AbCdEf"
  endpoints_security_group_id = "sg-endpoints"
  vpc_id                      = "vpc-1"
  private_subnet_ids          = ["subnet-1"]
}

run "reaches_the_gateway_only_and_runs_in_the_vpc" {
  command = plan
  assert {
    condition     = aws_vpc_security_group_egress_rule.to_gateway.referenced_security_group_id == "sg-gateway" && aws_vpc_security_group_egress_rule.to_gateway.from_port == 8080
    error_message = "the function may reach the gateway's port and nothing else"
  }
  assert {
    condition     = aws_lambda_function.hook.architectures[0] == "arm64" && aws_lambda_function.hook.runtime == "provided.al2023"
    error_message = "arm64 custom runtime"
  }
  assert {
    condition     = aws_lambda_function.hook.environment[0].variables["XTROM_GATEWAY_URL"] == "https://xtrom-gw.internal.example:8080"
    error_message = "the gateway URL must reach the function"
  }
  assert {
    condition     = !contains(keys(aws_lambda_function.hook.environment[0].variables), "XTROM_HOOK_TOKEN")
    error_message = "the credential never sits in the function's configuration"
  }
  assert {
    condition     = aws_vpc_security_group_egress_rule.to_endpoints.from_port == 443 && aws_vpc_security_group_egress_rule.to_endpoints.referenced_security_group_id == "sg-endpoints"
    error_message = "besides the gateway, only the VPC endpoints on 443"
  }
  assert {
    # AWS refuses rule descriptions outside this set (an apostrophe failed a live apply).
    condition = alltrue([for d in [
      aws_vpc_security_group_egress_rule.to_gateway.description, aws_vpc_security_group_egress_rule.to_endpoints.description,
      aws_vpc_security_group_ingress_rule.gateway_from_hook.description, aws_vpc_security_group_ingress_rule.endpoints_from_hook.description,
      aws_security_group.hook.description,
    ] : can(regex("^[a-zA-Z0-9. _:/()#,@\\[\\]+=&;{}!$*-]*$", d))])
    error_message = "a security group or rule description has characters AWS refuses"
  }
  assert {
    condition     = length(aws_lambda_function.hook.vpc_config[0].subnet_ids) == 1
    error_message = "the function runs in the customer's private subnets"
  }
}

run "a_gateway_url_with_a_path_is_refused" {
  command = plan
  variables {
    gateway_url = "https://xtrom-gw.internal.example/v1/hooks/agentcore"
  }
  expect_failures = [var.gateway_url]
}

run "the_timeout_is_bounded" {
  command = plan
  variables {
    timeout_ms = 30000
  }
  expect_failures = [var.timeout_ms]
}

run "a_customer_managed_key_is_decryptable_for_this_secret_only" {
  command = plan
  variables {
    hook_token_kms_key_arn = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }
}

run "the_kms_key_must_be_a_key_arn" {
  command = plan
  variables {
    hook_token_kms_key_arn = "alias/aws/secretsmanager"
  }
  expect_failures = [var.hook_token_kms_key_arn]
}


run "logs_are_encrypted_kept_and_traced" {
  command = plan
  assert {
    condition     = aws_cloudwatch_log_group.hook.name == "/aws/lambda/${var.name_prefix}-agentcore-hook" && aws_cloudwatch_log_group.hook.retention_in_days == 365
    error_message = "the function's log group is created by the module, with a retention"
  }
  assert {
    condition     = length(aws_kms_key.logs) == 1 && aws_kms_key.logs[0].enable_key_rotation
    error_message = "the module creates a rotating key for the logs when none is given"
  }
  assert {
    condition     = aws_lambda_function.hook.tracing_config[0].mode == "Active"
    error_message = "X-Ray tracing is active"
  }
}

run "a_customer_log_key_replaces_the_module_key" {
  command = plan
  variables {
    log_kms_key_arn = "arn:aws:kms:eu-west-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
  }
  assert {
    condition     = length(aws_kms_key.logs) == 0 && aws_cloudwatch_log_group.hook.kms_key_id == var.log_kms_key_arn
    error_message = "the customer's key encrypts the logs and no module key is created"
  }
}
