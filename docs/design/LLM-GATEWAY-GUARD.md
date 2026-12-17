# Xtrom as the guardrail inside LLM gateways

Status: LiteLLM built (gateway, this change); Portkey next; Kong after a spike. Proof against the real gateways in CI
is part of the same sprint (below, "Proof").

## The problem

Most teams that run agents already route model traffic through an LLM gateway: LiteLLM, Portkey or Kong. Until now
Xtrom needed one of its own doors in the path (the SDK, the MCP proxy, `/v1/authorize`, or the AgentCore
interceptor). A buyer asks "can you sit in front of our LLM traffic?", and the honest answer was "add something
else first".

Every one of those gateways can call an external HTTP guardrail before a request reaches the model and after the
model answers. The model's answer carries the tool calls the agent is about to run. So the Xtrom gateway can be
that guardrail: it decides each tool call before the agent sees it, with the same engine, signed policy, approvals,
holds and evidence as every other path, and no plugin code to maintain per gateway.

## What is decided, and what is not

- **Each tool call in the model's answer** (`tool_calls`) is decided exactly as `/v1/authorize` decides it
  (`authorizeOne` in `main.go`, now shared by both): the agent's capabilities, sinks, secret egress, personal data
  leaving, money rules, destructive-on-prod, intel, holds, risk, approvals, monitor mode.
- **Provenance comes from the conversation.** The request half carries the whole conversation; every tool result in
  it (`role: "tool"`) is untrusted, recorded in the MCP proxy's taint tracker (fingerprints, decoded views, short
  values, hosts). An argument of a later tool call that carries that content is tainted, and the tracker names its
  origin (`llm:<function>`).
- **Rule 2b (context taint).** A tool result flagged as steering, hidden text, a secret or truncated (the result
  inspection the MCP proxy uses) means a paraphrase may steer the next call even without a verbatim match: a sink, or
  egress off the allowlist, waits for a person. `/v1/authorize` gains the rule behind a flag only the guard sets, so
  its own behaviour is unchanged.
- **A blocked or held call blocks the whole answer**, with the reason and the decision id. A hold says how to release
  it: approve it in Xtrom, then retry. The approval is the existing exact-call allowance (`call_fp`), so the same
  call passes on retry and a different one doesn't.
- **Not here:** scanning prompts for secrets and personal data on their way to the model provider (that is the DLP
  work, next sprint), and rewriting answers (the guard allows or blocks; it never edits a tool call).

## LiteLLM

LiteLLM's "Generic Guardrail API" (beta; read 2026-12-17):

| | |
|---|---|
| Call | `POST {api_base}/beta/litellm_basic_guardrail_api`; set `api_base` to `https://<gateway>/v1/guard/litellm` |
| Request half | `input_type: "request"`, `structured_messages` (the conversation, OpenAI format), `tools`, `litellm_call_id`, `request_data.user_api_key_alias` / `user_api_key_team_alias` |
| Response half | `input_type: "response"`, `tool_calls` (OpenAI `function.name`, `function.arguments` as a JSON string), the same `litellm_call_id` |
| Answer | `{"action": "NONE"}` or `{"action": "BLOCKED", "blocked_reason": "…"}`, always HTTP 200 |
| Failure | fails closed by default: `unreachable_fallback: fail_closed`, `fail_on_error: true` (a non-2xx, a timeout, a malformed answer all block) |

LiteLLM configuration (the console will hand this out with the values filled in; the proof below pins the exact
keys against a real LiteLLM, including how the token is best kept out of the file):

```yaml
guardrails:
  - guardrail_name: xtrom
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      api_base: https://xtrom-gateway.internal:8080/v1/guard/litellm
      headers:
        Authorization: "Bearer <the LiteLLM proxy's Xtrom caller token>"
      unreachable_fallback: fail_closed
      fail_on_error: true
      default_on: true
```

### Pairing the two halves

The request half records the conversation's tool results under the session `agent + "llm:" + litellm_call_id`; the
response half reads them. With several gateway replicas the session store shares them (`GATEWAY-FLEET.md` §3);
values there are ciphertext under keys that are HMACs. A response whose request half never arrived (only
`post_call` configured, a different call id, the record expired, the store unreachable) is decided as if every
argument were untrusted: provenance unknown is never clean. A request half also leaves a mark in the session, so
"we saw the conversation and it had no tool results" is told apart from "we never saw it".

### Which agent is this?

LiteLLM authenticates its own callers and reports which key made the call. The gateway maps that to an Xtrom agent
(`XTROM_LLM_GUARD_AGENTS`): by key alias, then team alias, then a default only if the operator names one. An
unmapped caller is refused, never decided under some other agent's policy. Only LiteLLM itself may post to the
guard: its caller token is named by `XTROM_LLM_GUARD_CALLER`, and the gateway refuses to start the guard without
caller authentication (a local run may skip it). Each mapped agent is decided under its own signed policy and its
own approvals, fetched as for any authenticated agent; an agent without a verified policy fails closed.

## Portkey (next)

The "bring your own guardrail" webhook sends the OpenAI request on both hooks and the response on the after hook,
so it needs no pairing state. It answers `verdict` (and optional `transformedData`). **Portkey's default on timeout
is to pass the request**: setup must set `deny: true` and `failOnError: true`, and the console's snippet does.

## Kong (spike)

`ai-custom-guardrail` needs AI Gateway Enterprise 3.14+, calls a templated HTTP service, and only allows or blocks.
Whether tool calls reach the guardrail is not documented (vendors report they don't). Built only if a trial shows
they do.

## Threat model

- **A forged caller.** Only the LLM gateway's token may call the guard, and caller authentication is mandatory. A
  compromised LiteLLM could pick any mapped agent's policy, never an unmapped one.
- **A forged or reused call id.** Sessions are keyed by agent and call id, so one agent's calls never read another's
  conversation. A reused id within one agent can only add recorded untrusted content (tainting more), never remove
  it.
- **Oversized or hostile payloads.** Bodies are capped at the MCP proxy's limit; at most 64 tool calls per answer
  (more is refused); a malformed body is a 400, which LiteLLM treats as a guardrail error and blocks.
- **A panic** is an audited block answered as `BLOCKED` in LiteLLM's own terms (the generic fail-closed answer is
  `/v1/authorize`-shaped and LiteLLM would read its fields as an unknown action).
- **Monitor mode and the kill switch** behave as on `/v1/authorize`: recorded with the real verdict, the call goes
  through.

## Known limits

- **Content an application pastes into user or system messages** (retrieved documents, a web page, an email body)
  is read as the user's own words: only tool results are untrusted. Retrieval sent as a tool result is covered. The
  follow-up is a per-agent setting that treats every user message after the first, or marked parts of it, as
  untrusted.
- **Answers are allowed or blocked, never edited**: one blocked call blocks the whole answer, and the other calls in
  it are recorded as decided but never ran.
- **The calling key picks the policy**: the guard trusts the LLM gateway's report of which key called, as it trusts
  that gateway's own authentication.

## Streaming

Not documented by any of the three. If a streamed answer's tool calls don't reach the guard, guarded routes must
turn streaming off, and the setup will say so. Settled by the proof below before this is offered to customers.

## Proof

CI runs the real LiteLLM proxy (and, next, the open-source Portkey gateway) in containers with a scripted model: a
poisoned tool result followed by a send-it-out tool call is blocked; the hold is approved and the retry passes; the
gateway down makes the call fail; streaming is measured. The unit tests (`guard_test.go`) cover the decisions, the
pairing, the refusals and the fail-closed answers.

## Configuration

| Setting | |
|---|---|
| `XTROM_LLM_GUARD=litellm` | serve `/v1/guard/litellm/beta/litellm_basic_guardrail_api` |
| `XTROM_LLM_GUARD_CALLER` | the identity of the LLM gateway's caller token (required with caller authentication) |
| `XTROM_LLM_GUARD_AGENTS` | `{"keys": {alias: agent}, "teams": {alias: agent}, "default": agent}` |
| Helm | `llmGuard.litellm`, `llmGuard.caller`, `llmGuard.agents` |

Decisions carry `integration: "litellm"`, so Decisions and Connections can show which gateway a call came through.
