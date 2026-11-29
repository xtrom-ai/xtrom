# The gateway knows who is calling (audit finding G)

Status: design and build, 2026-11-06.

## The problem

`/v1/authorize` and `/mcp` trust network placement and take the agent's `identity` from the request body.
Any workload that can reach the gateway can ask it for decisions and have them recorded as another agent;
rotating the claimed identity also slips past the per-identity rate limit. Policy is per deployment, so this
can't widen what is allowed, but it pollutes the evidence the control plane builds on (risk, approvals,
detections). Buyers now expect every agent call to carry a verifiable identity that the gateway checks.

## Design

**1. Per-agent inbound tokens (opt-in).** `XTROM_INBOUND_TOKENS_FILE` names a file of
`<identity> <sha256 hex of the token>` lines, mounted from a Secret: the gateway never holds plaintext.
When it is set, `/v1/authorize` and `/mcp` require `Authorization: Bearer <token>`:
- no or unknown token → 401, counted, nothing decided;
- the decision's identity is the token's agent. A request body naming a different agent is refused
  (403, audited as a BLOCK with `inbound.identity_mismatch`), so one agent's token can't speak for another.
- tokens compare by hash in constant time; the file is re-read when it changes (rotation without restart).
- an empty or unreadable file at start → the gateway refuses to start (fail closed, like signed policy).

**2. Without inbound tokens**, behaviour is unchanged: the body's identity is recorded. (An earlier draft
recorded `XTROM_AGENT` instead; review dropped it, because one gateway serves many agents, as its heartbeat's
identity list shows, and that would have merged them all into one.) A caller rotating names is bounded by the
per-tenant rate limit, and the gateway logs a startup warning that callers aren't authenticated (network
placement and the chart's NetworkPolicy are the only boundary). Inbound tokens are the fix.

**Follow-up:** MCP sessions are keyed by session id alone. With inbound tokens on, sessions should also be
scoped to the token's agent so one agent can't address another's session.

MCP decisions keep the session as their identity (unchanged); inbound tokens gate who may open them.

## Operator journey

Helm: `inboundAuth.existingSecret` names a Secret with a `tokens` key (the file above); the chart mounts it
and sets the variable. The chart README shows minting a token (`openssl rand -hex 32`), hashing it
(`sha256sum`) and rotating it. The SDKs enforce in-process and don't call the gateway, so its callers are
custom integrations and MCP clients, which set the `Authorization` header in their configuration.

## Secure by default (2026-11-16)

Running without inbound tokens is now an explicit choice, not the default:

- **Gateway:** without `XTROM_INBOUND_TOKENS_FILE` it refuses to start unless `XTROM_INBOUND_AUTH=off`
  (or `XTROM_LOCAL_DEV=1`). Local compose files, the demo and the parity test set it; production installs
  don't.
- **Helm:** the chart refuses to render without `inboundAuth.existingSecret`, unless
  `inboundAuth.allowUnauthenticated=true`, which sets `XTROM_INBOUND_AUTH=off`.
- **Terraform (ECS, `data_plane_customer_vpc`):** `inbound_tokens_secret_arn` names a secret ECS injects as
  `XTROM_INBOUND_TOKENS` (same lines; ECS hands secrets over as environment variables, not files). A plan
  with neither it nor `allow_unauthenticated = true` fails.
- **Heartbeat:** each gateway reports `inbound_auth` (`token` or `off`); the control plane keeps it per
  instance.
- **Console, Enforcement → Data plane fleet:** a gateway reporting `off` shows **callers not authenticated**
  (warning tone) next to its forced-egress state, with a tooltip: "Any workload that can reach this gateway
  can call it as any agent." When any gateway shows it, a disclosure **Authenticate callers** (count of
  gateways) lists the steps: mint a token per agent, put the hashes in a Secret, set
  `inboundAuth.existingSecret`. Gateways that don't report it (older versions) show nothing new. Nothing
  that was visible before moves or disappears.

## Done when

- Unauthenticated, unknown-token and wrong-agent requests are refused, with tests on the real handler.
- With tokens on, a decision is recorded as the token's agent and a request naming another agent is refused.
- Existing deployments without the new settings behave exactly as before (existing gateway tests unchanged).
