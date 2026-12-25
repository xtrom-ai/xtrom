# The MCP gateway on stateless MCP (2026-07-28)

MCP 2026-07-28 removed the `initialize` handshake and the `Mcp-Session-Id` header, mirrors parts of each request's
body into HTTP headers (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`), requires `MCP-Protocol-Version` on every request,
and lets a tool call ask for input mid-call (multi round-trip requests). Each of these meets something the gateway
relies on. This document says what the gateway does about each, and why.

Code: `xtrom-gateway/cmd/gateway/conversation.go`, `mcpheaders.go`, `continuation.go`, `mcp.go`.

## 1. Which conversation a call belongs to

The gateway keeps two things per conversation, and they fail in opposite directions:

| Kept per conversation | Two conversations merged | One conversation split |
|---|---|---|
| Untrusted data seen (taint) | More holds (safe) | Forgets what it read (**fail open**) |
| "This agent session" approvals | One approval covers the others (**widened**) | Approval doesn't follow (safe) |

A 2025 client names its conversation with `Mcp-Session-Id`; a 2026 client names none. So:

- **Conversation key.** The first well-formed key among `Mcp-Session-Id` (2025 revisions), AgentCore Runtime's
  session id, and `X-Xtrom-Session` (a key the agent's client may pass). A key is visible ASCII (MCP's rule for
  session IDs: UUIDs, JWTs, base64) of at most 1,024 characters, kept as its SHA-256 past 128; anything else is ignored. A key only ever narrows: it is scoped under the authenticated agent
  ([IDP-AGENT-IDENTITY.md](IDP-AGENT-IDENTITY.md) §5), so it never reaches another agent's sessions.
- **No key: the agent's keyless session.** Every keyless call of one agent shares its taint (merged, never split),
  and carries **no session tag**. With no tag the control plane offers no "this agent session" approval for the hold
  and the gateway matches none, so the approver chooses "this exact call" or a standing approval. Before this change
  a keyless call was tagged like any session, so a session approval for one conversation covered every later keyless
  one of that agent; without inbound authentication, every caller's.
- **Cost.** A busy agent whose client names no conversation is held more often, since what one conversation read
  holds its others. That is the price of never splitting taint. The remedy is a conversation key: clients that can
  send `X-Xtrom-Session` per conversation get per-conversation taint and session approvals back.

The LLM guard's sessions (one per `call_id`) follow the same rule: an empty `call_id` is keyless.

## 2. Headers that disagree with the body

Servers, load balancers and WAFs may route or act on `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` without parsing
the body. The gateway decides on the body. A request whose headers name another call would be checked as one call
and run as another. The spec makes servers reject a mismatch; the gateway does not rely on that.

- Before deciding, the gateway compares every MCP header present with the body: `Mcp-Method` with the method,
  `Mcp-Name` with the tool, prompt or resource, and each `Mcp-Param-{name}` with the argument it mirrors (exactly one
  argument of that name, case-insensitive; string as-is, integer in decimal, boolean `true`/`false`; base64-encoded
  values decoded first). A header repeated with two values is a mismatch.
- A mismatch is refused with HTTP 400 and JSON-RPC error `-32020` (HeaderMismatch), never forwarded; a tool call is
  audited as a block, `mcp.header_mismatch`.
- A missing header is the server's to refuse: nothing acts on a header that isn't there.

## 3. What the upstream receives

The gateway relays with a fresh request. It now sends:

- `MCP-Protocol-Version`, `traceparent`, `tracestate` and `baggage` from the client;
- `Mcp-Method` and `Mcp-Name` **derived from the body it checked** (encoded when not safe header text), whatever
  the client sent;
- the client's `Mcp-Param-*` headers, only on the tools/call they were checked against;
- `Mcp-Session-Id` only when the client sent one (the server issued it).

It never sends the caller's credentials or `X-Xtrom-Session`. Its own re-list of tools (a tool it hasn't seen listed)
carries the client's revision and session, never the gateway's internal session key. Without these headers a server
on 2026-07-28 refuses every request the gateway relays.

## 4. Tool calls that ask for input

A server that needs input mid-call answers `resultType: "input_required"` with `inputRequests` and an opaque
`requestState`; the client sends the same tools/call again, with a new JSON-RPC id, its `inputResponses` and the
`requestState` echoed back. Decided afresh, that retry can be held although its first round was allowed: a single-use
"this exact call" approval was spent on the first round, and the server's input request entered the session as
untrusted text.

A round the gateway allowed and the server answered with `input_required` arms one **continuation**, bound to:

- the same session (agent and conversation key) and the same call fingerprint (tool and exact arguments, keyed HMAC):
  changed arguments are a different call;
- the server's `requestState` (its SHA-256), echoed exactly; when the server returned none, a retry carrying
  `inputResponses`;
- 10 minutes, single use (a retry that fails the proof spends it), at most 8 rounds per call.

A continuation only turns a hold into an allow, audited as `approval.continuation` with the original approval's id.
Blocks, the kill switch, quarantines, tool integrity and every hard rule still decide each round. With a shared store
([GATEWAY-FLEET.md](GATEWAY-FLEET.md)) the continuation lives there, sealed like session state, so the retry may reach
any replica and only one retry takes it; with the store down the retry is decided afresh.

Why this is safe although the server's input request may carry steering text: the retry's arguments are pinned to the
round that was already allowed, so nothing the server wrote can change what the call does.

## 5. Not covered here

- **What the client sends back.** `inputResponses` (and, on 2025 revisions, elicitation and sampling responses) go to
  the server uninspected. A sampling response is model-written text, so it is an egress channel; inspecting it for
  secrets and personal data like an argument is the next step.
- **AgentCore.** The interceptor sees each call's request and response separately and has no retry continuation yet;
  an `input_required` retry through AgentCore is decided afresh.
- **Removed methods.** `server/discover` and `subscriptions/listen` pass through like other non-tool requests; the GET
  stream is gone from the revision and the proxy never served one.
