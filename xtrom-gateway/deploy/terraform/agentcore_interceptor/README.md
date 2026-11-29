# agentcore_interceptor

The Lambda an Amazon Bedrock AgentCore Gateway calls as its REQUEST and RESPONSE interceptor. It forwards each
payload to your Xtrom gateway and returns its answer, so tool calls get Xtrom's decision before Cedar policy and
the target. It decides nothing itself, and refuses the call if Xtrom doesn't answer within `timeout_ms`.
Design: `product/docs/design/AGENTCORE-INTERCEPTOR.md`.

## Steps

1. Run the Xtrom gateway with the hook on: Terraform `agentcore_hook = true` (`data_plane_customer_vpc`) or
   Helm `agentcoreHook: true`.
2. Give the Lambda a caller token on the gateway: a line in the gateway's caller tokens, whose identity you
   set as `agentcore_hook_caller` (only that caller may use the hook). Store the token itself in Secrets
   Manager and pass its ARN as `hook_token_secret_arn`; the function reads it at cold start and refuses every
   call until it can. If the secret is encrypted with a customer-managed KMS key, pass it as
   `hook_token_kms_key_arn`: the function may then decrypt with it, through Secrets Manager and for this secret
   only.
3. Build the function:

   ```sh
   cd product/xtrom-gateway
   GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bootstrap ./cmd/agentcore-hook && zip hook.zip bootstrap
   ```

4. Apply this module with `lambda_zip_path`, `gateway_url`, the gateway's security group, the endpoints'
   security group (`endpoints_security_group_id`), the VPC and private subnets.
5. Add `gateway_role_policy_json` to the AgentCore gateway's execution role.
6. In AgentCore, set `function_arn` as both the REQUEST and the RESPONSE interceptor, with
   `passRequestHeaders = true` so Xtrom sees which agent is calling.

The function reaches Secrets Manager through the VPC's interface endpoint, which `data_plane_customer_vpc`
creates when the gateway's own tokens are in Secrets Manager; otherwise add a `secretsmanager` endpoint.

Without `passRequestHeaders`, a gateway that authenticates callers refuses every call: Xtrom never guesses the
agent.

## Tests

`tofu init -backend=false && tofu test` (needs `tests/bootstrap.zip`; CI creates a placeholder).
