# Xtrom inside Amazon Bedrock AgentCore

Status: built and verified against a real AgentCore gateway, 2026-11-18. Measured: an injected result is refused
before Cedar and the target; the gateway down → every call refused; interceptor p95 ≈ 3 ms warm per interception,
cold start ≈ 1.3 s once per instance. Session scoping: below, "AgentCore sends no session ID".

## The problem

AgentCore is AWS's default way to run agents and expose tools over MCP. Its **Policy** feature (GA March 2026)
evaluates Cedar rules on every tool call at the AgentCore Gateway: free, deterministic, built in. A buyer on
AWS will ask why they need Xtrom.

The honest answer: Cedar decides on **who is calling, which tool, which arguments**. It cannot know that the
argument was copied out of a web page or an email the agent read two calls ago. Xtrom decides on **where the
data came from** (taint), plus approvals, signed policy and replayable evidence. The two are complementary,
and the product should be sold that way: "AgentCore Policy, plus provenance."

Today a customer would have to put our MCP proxy in front of their AgentCore Gateway, a second gateway in the
path. AgentCore offers a cleaner seam: Lambda **interceptors**.

## The AgentCore contract (from the AgentCore developer guide)

- One **REQUEST** and one **RESPONSE** interceptor per gateway, each a Lambda function.
- The REQUEST interceptor runs **before** Cedar policy and before the target is called. It receives
  `mcp.gatewayRequest` (path, method, JSON-RPC `body`, and `headers` including `Authorization` and
  `Mcp-Session-Id` when `passRequestHeaders` is true). If it returns `mcp.transformedGatewayResponse`, the
  gateway answers with that immediately: that is how a call is refused.
- The RESPONSE interceptor receives the original request **and** `mcp.gatewayResponse` (the tool result). With
  streaming on, it runs once per JSON-RPC event that carries an `id`.
- The gateway may **retry** an interceptor; interceptors must be idempotent.
- Lambda payloads are limited to 6 MB.

## Design

### Shape: a thin Lambda in front of the customer's Xtrom gateway

```
agent ──MCP──▶ AgentCore Gateway ──REQUEST──▶ xtrom-agentcore Lambda ──▶ Xtrom gateway  /v1/hooks/agentcore
                     │                                                      (in the customer's VPC)
                     ├──Cedar policy──▶ target (MCP server, Lambda, API)
                     └──RESPONSE──▶ xtrom-agentcore Lambda ──▶ Xtrom gateway  (records the result's provenance)
```

Why not put the engine in the Lambda: decisions depend on **session taint**, which must survive across calls
handled by different, concurrent Lambda instances. The Xtrom gateway already holds per-session taint, signed
policy, allowances, tool pins, the audit sink and the kill switch. The Lambda stays stateless: it forwards the
interceptor payload and maps the answer back. One decision code path, no second engine to keep in parity.

### New gateway endpoint: `POST /v1/hooks/agentcore`

Accepts the interceptor input unchanged (`interceptorInputVersion: "1.0"`, `mcp` object) and returns the
interceptor output. It reuses the MCP proxy's logic, minus the forwarding:

| Interceptor | JSON-RPC method | Gateway does | Returns |
|---|---|---|---|
| REQUEST | `tools/call` | Same decision as the MCP proxy: tool integrity, MCP capabilities, taint/IFC against the session, the advisory ML score on untrusted argument text (raise-only), allowances, monitor mode | ALLOW: the request unchanged. BLOCK / STEP_UP: `transformedGatewayResponse` with the same JSON-RPC error the proxy sends (`writeBlocked`), including the approval ID for a hold |
| REQUEST | other | Nothing | request unchanged |
| RESPONSE | `tools/call` | Records the result into the session (untrusted by default, as the proxy does), runs result inspection | response unchanged (or redacted, if result inspection redacts) |
| RESPONSE | `tools/list` | Tool integrity: pins first-seen tools, flags changed descriptions (rug pull), quarantines poisoned tools | the list with quarantined tools removed |

**Identity**: the interceptor is configured with `passRequestHeaders: true`. The gateway verifies the
caller's `Authorization` token as in IDP-AGENT-IDENTITY.md; the issuer is whatever AgentCore Gateway's inbound
auth uses (Cognito, Okta, Entra). The session key is `(agent, Mcp-Session-Id)`. The Lambda never logs headers
(they carry tokens).

**Only the interceptor calls the hook.** `XTROM_AGENTCORE_HOOK_CALLER` names the interceptor's caller token;
any other caller (an agent with its own token) gets 403, so nobody can post forged tool lists (pinning or
quarantining tools) or results directly. The gateway refuses to start the hook without it when callers
authenticate. The Lambda reads its token from Secrets Manager at cold start, never from its configuration,
and refuses every call until it can.

**Idempotency**: a retried REQUEST must not create a second approval or double-count. The hook keys its work on
`(phase, session, method, JSON-RPC id, hash of the request and response bodies)` for 10 minutes: a repeat
returns the stored answer; a different call that reuses an id is decided afresh.

**Recorded once, with its result**: as through the proxy, an allowed call is recorded when its result comes
back, with what the result carried (result flags, size); one whose RESPONSE never comes is recorded without it
after 2 minutes. Blocks and holds are recorded at once.

**Determinism**: the hook is transport. The verdict is the same pure function the proxy uses; a recorded
interceptor payload replays to the same verdict (tested).

### Failure behaviour (fail closed, explicit)

- Lambda can't reach the gateway, times out (budget 2 s), or gets a non-2xx: the Lambda returns
  `transformedGatewayResponse` with a JSON-RPC error "Xtrom unavailable: call refused". The tool never runs.
- Workspace in monitor mode: the gateway still decides and records; the Lambda forwards the call. If the
  gateway itself is unreachable in monitor, the call is refused anyway: monitor never turns "no answer" into
  "allow".
- RESPONSE side: if the gateway can't record the result, the Lambda withholds it (a JSON-RPC error) rather
  than let untrusted text reach the agent unrecorded, which would let it flow on untainted. (Changed from the
  first draft, which passed the result and tainted the next call: the gateway can't know a result it never
  saw.)

AgentCore's own behaviour when a Lambda errors is not documented; the Lambda therefore never throws, it always
returns a well-formed refusal. To verify in the live test.

### Latency

One Lambda invocation plus one in-VPC HTTPS call per tool call (and per result). Target p95 under 30 ms added
with a warm, arm64 Go Lambda in the same VPC as the gateway; provisioned concurrency is optional and
documented. Measured and published in the live test.

### Deployment

- The interceptor is a small Go Lambda (`xtrom-gateway/cmd/agentcore-hook`, arm64) in the gateway's VPC subnets,
  calling the gateway with an inbound Xtrom token or IdP client (it is a caller like any other).
- Its execution role invokes nothing else and has no internet egress (a security group that allows only the
  gateway). The AgentCore gateway's permission to invoke it is scoped to this one function (AWS's own guidance:
  no wildcard invoke).
- Attach it as the AgentCore gateway's REQUEST and RESPONSE interceptor (`passRequestHeaders: true`) in the
  AgentCore console or CLI.

The Xtrom gateway runs as usual (container or Helm); the hook endpoint is enabled with `XTROM_AGENTCORE_HOOK=1`.

### What the customer sees

- **Enforcement → Data plane fleet**: the gateway row shows "AgentCore hook" with calls in the last hour.
- **Decisions**: mediator `agentcore`, with the AgentCore gateway as `<region>/<gateway-id>` (`agentcore_gateway`).
  The interceptor payload carries no ARN (recorded live: `gatewayRequest.context` is null), so it is read from
  the `Host` header, the gateway's own hostname `<gateway-id>.gateway.bedrock-agentcore.<region>.amazonaws.com`,
  validated strictly on both ends.
- **Install**: a new "Amazon Bedrock AgentCore" tile on **Add an agent**: the Terraform snippet, then a "Send a
  test call" check that shows the first recorded decision.

### Coexistence with Cedar

Our REQUEST interceptor runs first. Xtrom's block short-circuits before Cedar; Xtrom's allow goes on to Cedar,
which can still deny. Strictest wins, by construction. We do not translate our policy to Cedar: Cedar can't
express provenance, and two sources of truth for the same rule drift.

## Not in this change

HTTP (non-MCP) targets and AgentCore Runtime invocations (base64 payloads; follow-up), elicitation-based
in-band approval (the hold returns an approval ID, as the proxy does today).
