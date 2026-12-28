# A gateway that connects, serves many agents, and scales out

Status: design, 2026-11-18.

## The problems

| ID | What happens today | Evidence |
|---|---|---|
| C4 | A deployed gateway can't connect to its control plane. It pulls its policy (`GET /v1/policies/{agent}`) and its settings directive (`GET /v1/settings`: kill switch, monitor mode, agent sign-in) from the console API, whose edge authorizer accepts only a person's Cognito token. The gateway's only credential is its enrollment token, so both pulls are refused, the first policy fetch fails, and the gateway refuses to start. The ECS module also never sets `XTROM_AGENT`, which a connected gateway requires. `XTROM_CONTROL_PLANE_AUTH` (a person's token, expiring hourly) is the only way in, and nothing provisions it. | `control_api` `$default` route → `lambda_dual` authorizer (JWT only); `data_plane_customer_vpc` env has no `XTROM_AGENT` |
| H1 | One policy per gateway. An agent signed in through an identity provider, or named in an unauthenticated request, is decided under the gateway agent's capabilities, allowlist and version. | `authzDeps.policyGet` has no agent argument |
| C2 | Session state lives in each task's memory. With two replicas and no affinity, a session's taint recorded on task A is unknown to task B, so injected content read through A can be sent through B. AgentCore's REQUEST and RESPONSE for one call can reach different tasks. | `taint.go` `sessions`; Helm `replicaCount: 2`, ECS `desired_count = 2` |

## 1. Machine routes for gateways (C4)

Gateways get their own data-plane routes, authenticated like ingest (the enrollment token, verified in the
Lambda; the edge route has no authorizer, exactly like `POST /v1/ingest`):

- `GET /v1/gateway/policy?agent=<id>` → the agent's signed policy bundle, byte-identical to what
  `GET /v1/policies/{agent}` returns (fleet layers composed, then signed), so the gateway's verification is
  unchanged: signature, pinned key, tenant, agent, rollback guard, validity window.
- `GET /v1/gateway/directive` → the signed settings directive (`app/directive.py`), the only part of settings a
  gateway needs.

Rules:

- **Gateway tokens only.** An agent-host or browser token gets 403. The tenant comes from the token, never the
  request.
- **Unknown agent → 404**, never an empty or default policy: the gateway fails closed for that agent.
- **Conditional requests.** Each response carries an `ETag` (hash of the signed envelope); the gateway sends
  `If-None-Match` and gets `304` while nothing changed, so a fleet polling every 30 s costs one cheap read.
- **Admission.** The same per-token data-plane quota as ingest.
- **Why not let the console API accept enrollment tokens:** the human and machine surfaces stay separate; a
  gateway token can never reach a console route, and a person's token never configures a gateway.

The gateway uses `XTROM_ENROLLMENT_TOKEN` (already required for ingest and allowances) for both pulls.
`XTROM_CONTROL_PLANE_AUTH` is removed. The ECS module and Helm chart take a required `agent` and set
`XTROM_AGENT`.

## 2. Policy per agent (H1)

A gateway serves a known, signed set of agents:

- its own agent (`XTROM_AGENT`);
- agents linked to an identity provider in the signed directive (`agent_signin`);
- agents in the static caller-token list (`XTROM_INBOUND_TOKENS`).

An authenticated caller is always one of these. For each one the gateway keeps its own policy cache and its
own allowance cache:

- **Created on first use.** The first call waits up to 2 s for the agent's bundle; if it can't be fetched and
  verified, that agent's calls fail closed (`fail_closed`); other agents are unaffected.
- **Bounded.** At most `XTROM_MAX_AGENTS` (default 256) caches; one idle for an hour stops polling and is
  dropped.
- **Kept across restarts.** Each verified bundle is written to `/var/lib/xtrom/policy/<sha256(agent)[:16]>.json`
  and reloaded under the existing rules (re-verified, within its signed window).
- **Never borrowed.** A decision, its allowances and its policy version all come from the same agent's caches.

Unauthenticated callers (`XTROM_INBOUND_AUTH=off`, an exception the console already flags) can't prove who
they are. The gateway then serves exactly one agent: every decision is the gateway agent's, under its policy;
the name in the request body is kept as `claimed_identity` in the local audit only. Several agents behind one
gateway need caller authentication.

## 3. Shared session state (C2)

### What is per task today

| State | Security effect when split across tasks | Disposition |
|---|---|---|
| MCP / AgentCore session taint | injected content read on A, sent on B, goes through | **shared store** |
| AgentCore calls awaiting their RESPONSE | result recorded without taint / audited without result | **shared store** |
| AgentCore hook replay answers | a replayed payload is decided again on another task | **shared store** |
| Rate-limit buckets | the limit multiplies by the replica count | **shared store** |
| First-seen MCP tool pins (provisional) | a rug-pull is "first seen" again on each task | **shared store** (control-plane pins stay authoritative) |
| Single-use approval spends | an approval used once per task | H9: spent at the control plane |
| Policy, directive, allowance, IdP key caches | none (each is a verified copy of signed data) | stays per task |

### The store

A Redis-protocol store (Valkey 7+/Redis 7+) inside the customer's network: ElastiCache Serverless for Valkey
on ECS (the module creates it when `desired_count > 1`), any Redis 7-compatible service in Kubernetes. TLS is
required and the store's credential comes from Secrets Manager or a Kubernetes secret.

**Session taint as an encrypted, append-only log.** Each relayed tool result the session ingests is already
reduced to what `Tracker.recordFrom` needs (canonical text, origin, result flags). Instead of replicating the
tracker's internal indexes, a task appends that record to the session's log, and any task rebuilds the tracker
by replaying the log into its local `Tracker`:

- **Same semantics by construction.** Every task runs the existing `Tracker` code on the same inputs, so
  shared and single-task verdicts are identical (tested: one session driven through two gateways).
- **One round trip per decision.** Before deciding, a task sends `LLEN` + `PEXPIRE` (pipelined) for the
  session's log and replays only the entries it hasn't seen (usually none). Recording a result is one `RPUSH`.
- **Encrypted.** Entries are AES-256-GCM with a key from `XTROM_SESSION_STORE_KEY` (Secrets Manager); the
  store holds ciphertext. Keys are `HMAC(key, tenant|agent|session)`, so the store sees no agent, session or
  tool names. The session key binds the ciphertext (associated data), so an entry can't be moved to another
  session.
- **Bounded.** The log is capped at the tracker's own limits (`taintMaxTombs`, the fingerprint ring). Past the
  cap the session is marked lost: everything it sends afterwards is treated as untrusted (the tracker's
  existing capacity rule), never forgotten.
- **Idle TTL** as today (`sessionIdleTTL`), refreshed on every read and write.

**AgentCore pending calls.** At REQUEST the deciding task writes the allowed decision (encrypted) under the
call's key with a 2-minute TTL and remembers the key locally. At RESPONSE any task takes it with `GETDEL` and
audits it with the result. The local sweep also `GETDEL`s its own keys: if the entry is still there, the
response never came and it audits it without a result; if it is gone, another task already recorded it.
Exactly one record either way.

**Replay answers.** `SET key value NX PX` (first decision wins); a replay returns the stored answer.

**Rate limits.** A token bucket per identity and per tenant evaluated in the store (GCRA in one Lua script, one
round trip), so the configured rate is the fleet's rate.

**Provisional tool pins.** `HSETNX` per server and tool: the first definition any task saw is the one every
task compares against. Each control-plane pin carries `state`. A pin recorded from a first sight is `provisional`, and
it keeps side-effecting calls behind approval on every task until an operator approves that definition (`approved`). The
pull sends `x-xtrom-pin-state: 1`: the first such pull for a server is when the control plane keeps the tools that server
already had (unchanged, unflagged, never reviewed) as approved, once, so upgrading the gateway doesn't start holding
them.

### Failure: fail closed, visibly

- Store unreachable or an error on a read: the session's tracker is **lost**, exactly as after a capacity
  eviction: sinks fed by the session are held or blocked, reads still work. Replay and pending fall back to
  per-task behaviour; the rate limit falls back to the per-task limit divided by the configured replica count.
- `/readyz` reports not ready while the store is unreachable, so the load balancer drains the task; metrics
  `xtrom_session_store_errors_total` and the heartbeat carry the condition to the Enforcement page.
- Configuration is validated at start: a store URL without TLS or without a key → refuse to start.
- **More than one replica requires the store.** The Helm chart fails to render with `replicaCount > 1` and no
  store; the ECS module refuses `desired_count > 1` without one. A single replica keeps the in-memory store.

### Cost

One in-VPC round trip (~0.3–0.5 ms) per MCP or AgentCore decision and one per recorded result; measured
before and after with `product/loadtest`. ElastiCache Serverless bills per GB-hour and request: logs are small
and expire with the session.

### Alternatives rejected

- **Load-balancer affinity.** AWS load balancers can't hash on `Mcp-Session-Id`; AgentCore's REQUEST and
  RESPONSE come from a Lambda; and a scale-in or task replacement still loses the session. Affinity would only
  make the split rarer.
- **DynamoDB.** No cluster to run, but 5–10 ms per call and a per-request cost on every MCP decision.
- **State carried by the client.** MCP clients and AgentCore don't carry server state between calls.

## 4. Proof

- Contract: the control plane's signed policy and directive, served on the new routes, verify in the gateway
  (a fixture generated by the control plane, checked by the gateway), alongside the ingest contracts.
- Two gateways in one test process sharing a store: taint recorded through one blocks the send through the
  other; AgentCore REQUEST on one, RESPONSE on the other, audited once with its result; a replay through the
  other returns the first answer; the rate limit holds across both.
- Store down: the session fails closed and `/readyz` goes not ready.

## Order of work

1. C4: machine routes, gateway uses its enrollment token, `agent` required in ECS and Helm.
2. H1: policy and allowances per agent; unauthenticated gateways serve one agent.
3. C2: the shared store, its deployment in ECS and Helm, and the replica guard.
