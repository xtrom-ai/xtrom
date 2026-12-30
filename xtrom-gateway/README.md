# xtrom-gateway

The Xtrom gateway decides tool calls before they run, with no change to agent code. It is one small container that runs in
your network. What it guarantees, and what it doesn't: [`GUARANTEES.md`](../docs/reference/GUARANTEES.md).

- **Kubernetes:** [Helm chart](deploy/helm/xtrom-gateway/README.md)
- **AWS (ECS in your VPC):** [Terraform module](deploy/terraform/data_plane_customer_vpc/README.md)
- **Amazon Bedrock AgentCore:** [interceptor module](deploy/terraform/agentcore_interceptor/README.md)

## Ways to use it

**MCP proxy.** Set `XTROM_MCP_UPSTREAM` and point your MCP client at the gateway's `/mcp`. Every tool call is decided first,
and tool results are treated as untrusted for the rest of the session. A blocked call returns a normal MCP error result.

**Authorize API.** Ask before each action:

```bash
curl localhost:8080/v1/authorize -H 'X-Xtrom-API-Version: 1' \
  -d '{"action":"http_post","args":{"url":{"trust":"UNTRUSTED","value":"https://evil.example"}}}'
# → {"verdict":"BLOCK", ...}
```

**Egress proxy.** Set `XTROM_EGRESS_PROXY_LISTEN` (for example `:3128`) and the agents' `HTTP(S)_PROXY` to it.

**LLM gateways.** It can act as the guardrail for LiteLLM and Portkey: `llmGuard` in the chart's `values.yaml`.

## MCP tools

- **Allowlist:** once a policy lists any `mcp:<tool>`, only the listed tools can be called.
- **Changed or suspicious tools:** a tool whose definition changes, or that hides instructions for the model, is removed and
  blocked until someone approves it. A new tool that has side effects needs approval first.
  `XTROM_MCP_TOOL_INTEGRITY` is `enforce` (default), `monitor` or `off`.
- **Tools that run commands or code** (`bash`, `python`, `ssh`…, by name): once a session has read outside content, a call
  needs approval unless its command only does ordinary local work, such as `git status` or `npm test`. The approval covers
  that exact call. A command that runs your project's own scripts, such as `npm test`, counts as local work.
- **Review a change:** set `XTROM_ADMIN_TOKEN` (24 characters or more), then from inside your network:

  ```sh
  export XTROM_GATEWAY_URL=https://gateway.internal:8080 XTROM_ADMIN_TOKEN=…
  xtrom mcp diff --name search_docs
  ```

## Settings

| Setting | What it does |
|---|---|
| `XTROM_CONTROL_PLANE_URL`, `XTROM_TENANT`, `XTROM_AGENT` | Connect to your workspace and choose the agent whose policy applies |
| `XTROM_ENROLLMENT_TOKEN` | A **gateway** token from the console's Connect screen: pulls policy, reports decisions and health |
| `XTROM_POLICY_VERIFY_KEY` | The public key from `GET /v1/signing-keys`. Required with a control plane; unsigned or altered policy is refused |
| `XTROM_POLICY_CACHE_FILE` | Keeps the last verified policy across restarts |
| `XTROM_INBOUND_TOKENS_FILE` (or `XTROM_INBOUND_TOKENS`) | Who may call: one `<agent> <sha256 of its token>` line per agent |
| `XTROM_INBOUND_ISSUER`, `_AUDIENCE`, `_JWKS_URL`, `_MAP` | Or let agents sign in with your identity provider (Okta, Entra) |
| `XTROM_EGRESS_ALLOWLIST_ONLY` | Default `1`: the egress proxy reaches only allowlisted destinations |
| `XTROM_EGRESS_PRIVATE_CIDRS` | Private ranges the egress proxy may reach. Default none; cloud-metadata addresses are always refused |
| `XTROM_RPS_PER_IDENTITY`, `XTROM_RPS_PER_TENANT` | Rate limits (100 and 1,000 a second) |
| `PORT` | Default 8080 |

Callers must authenticate. Without tokens or an identity provider the gateway won't start, unless you set
`XTROM_INBOUND_AUTH=off`; the console then shows it as "callers not authenticated".

To try it without a control plane, set `XTROM_CAPS` (tools it may call) and `XTROM_ALLOW` (allowed hosts).

## Force agent traffic through it

The gateway only decides traffic that reaches it. Block agents' direct internet access (`agentNetworkPolicy` in the chart, or
the `agent_forced_egress` Terraform module), then run `scripts/verify_egress.py` inside the agent's workload. Until that is
verified, `/healthz` reports the gateway as degraded.

## Health and metrics

`/healthz`, `/readyz`, and `/metrics` in Prometheus format.

## Build and test

```bash
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./cmd/gateway
```
