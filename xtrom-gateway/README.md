# xtrom-gateway

The inline data-plane enforcer — a single **distroless arm64 Go binary** (no Python, no deps).
Scoped parity with the enforcement engine for gateway-enforced calls: deterministic taint/IFC, scope, secret-egress, destructive/step-up, transfer thresholds, advisory risk fusion, and per-decision audit logging. See docs/reference/GUARANTEES.md for the parity matrix and limits.

## Two modes
### 1. Authorize API (`POST /v1/authorize`)
Agents/SDKs call it per tool action; returns `ALLOW / STEP_UP / BLOCK` + reason.
```bash
curl localhost:8080/v1/authorize -d '{"action":"http_post","args":{"url":{"trust":"UNTRUSTED","value":"https://evil.io"}}}'
# → {"verdict":"BLOCK","layer":"L3:taint/IFC",...}
```

### 2. MCP proxy (drop-in, **zero agent code changes**)
Set `XTROM_MCP_UPSTREAM` and point your MCP client at the gateway's `/mcp`. It transparently:
- forwards `initialize` / `tools/list` / … unchanged,
- adjudicates every `tools/call` **before** forwarding (taint/IFC + secret-egress + risk),
- **taints tool results** as UNTRUSTED per session, so a later call that pipes fetched/poisoned
  content into a sink tool is blocked — cross-call provenance, automatically.

**Evasion-resistant taint matching.** Matching is not exact-substring. Each value is first
canonicalised: fullwidth, mathematical and Cyrillic/Greek look-alikes are folded to Latin,
everything is lowercased, and zero-width and punctuation characters are dropped. It is also
checked through URL-, base64- and hex-decoded views, up to two levels deep. Outputs and
arguments are compared with winnowing fingerprints. Any shared run of **≥ 23 canonical
characters** is guaranteed to match, even when the attacker wraps it in their own text. Short
outputs, short excerpts, and a destination host first seen in tool output (e.g.
`attacker.io`) also taint; allowlisted hosts don't. A golden bypass corpus in `taint_test.go`
gates CI.

Sink tools are recognised by name: the legacy keyword screen, plus whole-word verbs split on
separators and camelCase (`github.createIssue`, `runQuery`, `slack_chat_postMessage`, …).

**Bounded memory, fail-closed eviction.** Each session keeps at most 16k fingerprints, 64 KB of
canonical text, 256 short outputs and 1,024 hosts, evicting oldest first. A large result uses a
wider winnowing window, so it costs at most ≈ 1/8 of the budget. That keeps the 8 most recent
results indexed; a 1 MB result is still matched on any shared run of about 1 KB. Only the
first 1 MB of each result is indexed, and only 4 KB at each end of it feeds the short-excerpt
text store. Values too short to fingerprint (an amount, an id, a name) are matched exactly against
the last 128 KB of output as written, 8 KB at each end of each result; one argument's lookups are
capped, and past the cap the value counts as copied (origin `mcp:scan-limit`, counted in
`xtrom_taint_scan_limit_total`: a result built to make lookups costly).

Session state is created only when a relayed result is recorded, so a request with an invented
`Mcp-Session-Id` allocates nothing. Sessions live in an LRU (`XTROM_MCP_MAX_SESSIONS`, default
256) with a 6-hour idle TTL. A session evicted because the cap was reached is tombstoned. If it
comes back, every argument to a sink tool is treated as untrusted (`mcp:session-evicted`) until
a new session starts. Evictions are counted in `xtrom_mcp_taint_session_evictions_total`, and the
worst case is about 0.85 MB per session.

Tools whose names start with a read verb (`get_`, `list_`, `read_`, `search_`, …) are not
treated as sinks by the verb set.

Blocked calls return a clean MCP `isError` tool result ("⛔ Blocked by Xtrom [layer]: reason")
and never reach the upstream server.

**MCP tool allowlist (least privilege).** Once an agent's policy lists any `mcp:<tool>` capability (e.g.
`mcp:search_docs`), only the tools it lists are callable; anything else is refused at `L4:scope` before the
MCP server sees it. A policy that lists none leaves MCP calls to tool integrity below.

**MCP tool integrity (rug-pull + tool-poisoning defence).** Every tool definition in a
`tools/list` response is fingerprinted (SHA-256 of its canonical JSON). In `enforce` mode, a
first-seen pin is **provisional**: read-only tools can run, but sensitive/side-effecting tools
return `STEP_UP` until an operator approves the fingerprint (control-plane pin or local admin
approval). In `monitor` mode the provisional state is reported but does not block.
A tool whose definition later changes (rug-pull), or whose description carries hidden
instructions for the model (instruction-override phrasing, sensitive file paths, invisible
Unicode, cross-tool coercion), is **quarantined**: stripped from `tools/list` and blocked on
`tools/call` until an operator approves the new fingerprint in the console. Approved pins are
pulled from `GET /v1/mcp-tool-pins` and supersede local pins. Only names, hashes and finding
codes leave the network — never descriptions. `XTROM_MCP_TOOL_INTEGRITY` = `enforce` (default) ·
`monitor` (audit, don't strip/block) · `off`.

Integrity fails **closed** in `enforce` mode:
- **JSON and SSE (`text/event-stream`)** responses are both inspected. A `tools/list` response
  the proxy can't parse is replaced with a JSON-RPC error (`-32001`), so it never reaches the agent.
- **Unseen tools:** a `tools/call` to a tool that never appeared in a `tools/list` through Xtrom
  triggers a refresh (throttled to 5s, follows `nextCursor`). If the tool is still unknown, the
  call is blocked with `tool.unverified`.
- **Shadowing:** a server that advertises two definitions under one name is blocked with
  `tool.duplicate_name`. It can never be approved; fix it on the server.
- **Bounds:** up to 2,000 tracked tools per proxy, and definitions are capped at 64 KB. Beyond the
  cap, untracked tools are stripped.
- **Inventory resend:** the inventory is re-sent every 10 heartbeats, so a dropped upload heals itself.

**Reviewing a change without exporting it.** Set `XTROM_ADMIN_TOKEN` (≥ 24 chars) to enable
`GET /v1/admin/mcp-tools?name=TOOL` on the gateway. It requires a Bearer token, is checked in
constant time and responds with `no-store`. The response holds the pinned and current
definitions plus findings (field path and excerpt, with invisible characters made visible). From
an operator machine inside the network, run:

```sh
export XTROM_GATEWAY_URL=https://gateway.internal:8080 XTROM_ADMIN_TOKEN=…
xtrom mcp diff --name search_docs     # line diff pinned → current + findings
```
The console's **Review** panel shows this exact command with a copy button.

## Config (env)
In production the gateway takes its policy from the control plane (below). Without
`XTROM_CONTROL_PLANE_URL` it runs standalone, for local runs and tests, on `XTROM_CAPS` (tools it may call;
unset allows none) · `XTROM_ALLOW` (allowlisted egress hosts) · `XTROM_ENV` (prod/…) ·
`XTROM_MCP_UPSTREAM` (enable MCP proxy) · `XTROM_MCP_MAX_SESSIONS` (taint LRU, default 256) ·
`PORT` (default 8080).

**Egress proxy:** `XTROM_EGRESS_PROXY_LISTEN` (e.g. `:3128`; agents set `HTTP(S)_PROXY` to it) ·
`XTROM_EGRESS_ALLOWLIST_ONLY` (default `1`: only allowlisted `host` / `host:port` destinations) ·
`XTROM_EGRESS_PRIVATE_CIDRS` (default empty). The proxy refuses, at the socket and after DNS resolution,
cloud-metadata and link-local addresses always, and loopback, private, CGNAT and multicast addresses unless
they fall in a range listed here (e.g. `10.20.0.0/16` for an internal API). An allowlisted name that resolves
into your network is refused too.

**Control plane:** `XTROM_CONTROL_PLANE_URL` + `XTROM_TENANT` (your workspace ID, shown in the console; the Helm
chart's `controlPlane.tenant`) + `XTROM_AGENT` enable the
**policy cache** (poll `/v1/policies/{tenant}/{agent}` on `XTROM_POLICY_TTL_SECONDS`, default 30s,
fails **closed** past `XTROM_POLICY_MAX_STALE_SECONDS`, default 300s, except that a **verified signed**
bundle stays in force for the offline window the workspace signed into it, 24 h by default, kept across
restarts in `XTROM_POLICY_CACHE_FILE`; see docs/design/OUTAGE-RESILIENCE.md) AND the **kill-switch
cache** (poll `/v1/settings`, fail-**safe** on partition — a partition cannot flip enforcement
off). The kill switch and monitor mode are honoured only from the **signed directive** in that response,
verified with `XTROM_POLICY_VERIFY_KEY` and never older than the last one accepted; without a valid one the
gateway enforces. The kill-switch covers `/v1/authorize` **and** the MCP proxy: every call is allowed + audited
as `enforcement.disabled`, and MCP tool integrity drops to monitor (pins still recorded). Rate limit: `XTROM_RPS_PER_IDENTITY` (100) + `XTROM_RPS_PER_TENANT` (1000), disable with
`XTROM_RATE_LIMIT_DISABLED=1`. Every `/v1/*` client must send `X-Xtrom-API-Version`.

**Signed policy:** set `XTROM_POLICY_VERIFY_KEY` to the control plane's ES256 public key (PEM inline or a
file path; `GET /v1/signing-keys`, optional `XTROM_POLICY_VERIFY_KID` pin). The cache then verifies every
bundle and enforces only the signed payload — unsigned, tampered, wrong tenant/agent or older (`signed_at`)
bundles are rejected (without `XTROM_TENANT` the gateway takes itself for workspace `default`, so it refuses your
workspace's bundle and won't start) (`xtrom_policy_cache_refresh_total{outcome="bad_signature"}`), the last good policy
stays in force, and the gateway fails closed past max-stale. With a control plane configured the key is
mandatory — the gateway refuses to start without it unless `XTROM_LOCAL_DEV=1`, which the Helm chart
and the Terraform module never set. Bundles may carry per-tool `sensitivity_overrides` (LOW|MEDIUM|HIGH); built-in sinks
stay gated on untrusted input whatever their override.

**Inbound authentication:** set `XTROM_INBOUND_TOKENS_FILE` to a file of `<agent> <sha256 hex of its token>`
lines and `/v1/authorize` and `/mcp` require `Authorization: Bearer <token>` (401 without one); the decision
is recorded as the token's agent, and a body naming another agent is refused (403, audited as
`inbound.identity_mismatch`, with the claimed name in the local audit only). The file is re-read when it
changes; an unusable file at start stops the gateway. Where secrets arrive as environment variables (ECS),
put the same lines in `XTROM_INBOUND_TOKENS` instead (rotate by redeploying). Agents can instead **sign in with
the company's identity provider** (`XTROM_INBOUND_ISSUER`, `_AUDIENCE`, `_JWKS_URL`, `_MAP` of client ID to agent,
optional `_CLAIM` and `XTROM_PUBLIC_URL`): an Okta or Entra access token, verified against the issuer's keys, with
strict issuer, audience, algorithm and lifetime checks; a JWT that fails is never tried as an Xtrom token
(docs/design/IDP-AGENT-IDENTITY.md). One of them is required: without it the gateway refuses to
start unless `XTROM_INBOUND_AUTH=off` says to run unauthenticated (then the request's identity is recorded
as given, and the console shows the gateway as "callers not authenticated"). See `docs/design/GATEWAY-INBOUND-AUTH.md` and the chart's `inboundAuth`.

**Decision ingest + heartbeat:** `XTROM_ENROLLMENT_TOKEN` (+ `XTROM_CONTROL_PLANE_URL`) ships
decisions to `POST /v1/ingest`, plus a liveness heartbeat every `XTROM_HEARTBEAT_SECONDS`
(default 60, clamped 10–3600) with verdict counts, latency percentiles, mode, policy version,
events dropped since the previous beat, and up to 200 agent identities (`identities_truncated`
when there are more; MCP session ids are never reported). The control plane uses it to flag
stale and offline enforcement points. Every decision also carries the gateway's random per-process
`stream` and a `seq` counted from 1, and the heartbeat carries `last_seq` and `dropped_total`; the
control plane flags an instance whose numbered decisions never arrived and weren't reported as
dropped. Use a **gateway**-kind enrollment token: agent-kind tokens
can't send gateway or MCP-proxy heartbeats, tool inventories or pin pulls.

## Observability
`GET /metrics` — hand-rolled Prometheus text-format 0.0.4 (zero third-party deps).
`xtrom_authorize_total{verdict}`, `xtrom_authorize_duration_seconds` (ms-scale histogram),
`xtrom_rate_limit_rejections_total`, `xtrom_kill_switch_bypass_total`, `xtrom_fail_closed_total`,
`xtrom_policy_cache_refresh_total{outcome}`. Scrape it from Prometheus/OpenTelemetry Collector.

## Forced egress posture
The gateway only enforces traffic routed through it. Set up network controls (Kubernetes
`agentNetworkPolicy` or Terraform `deploy/terraform/agent_forced_egress`) so agents cannot reach the
Internet directly, then run `scripts/verify_egress.py` (stdlib-only Python) inside the agent workload. The
report can be POSTed to `POST /v1/admin/forced-egress-attestation` with the admin bearer token, or
loaded with `XTROM_FORCED_EGRESS=verified` / `XTROM_FORCED_EGRESS_ATTESTATION_FILE`.

`/healthz`, heartbeats, and `/metrics` expose `forced_egress`. If mode is `enforce` but posture is
not `verified`, health is `degraded` with reason `enforce mode without verified forced egress:
bypass possible`; the gateway still starts but never claims full enforcement.

## Test / build
```bash
go test ./cmd/gateway/...   # includes limiter, settings_cache, policy_cache, metrics
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./cmd/gateway
```

## Status
✅ built & tested; verified live over HTTP. Post-hardening: policy cache + fail-closed staleness,
two-tier rate limit (429 + `Retry-After` + audit), Prometheus `/metrics`, kill-switch fail-safe
`SettingsCache`. Next: streaming HTTP/SSE MCP transport, stdio bridge.
