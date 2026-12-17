# Xtrom as the guardrail inside LLM gateways

Status: LiteLLM and Portkey built and proven against the real gateways in CI (`xtrom-gateway/e2e/llm-gateways`,
2026-12-17: LiteLLM 1.114.0, Portkey gateway OSS). Kong after a spike.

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
  it: approve it in Xtrom, then retry. An exact-call approval (`call_fp`) covers only the same arguments, and a
  retried model call may word them differently, so the message says to approve the destination for a while where
  Xtrom offers that scope.
- **An answer runs only if every call in it may.** The guard decides the answer's calls dry first (nothing recorded,
  no approval spent). If any would still be refused, every call is recorded without spending an approval, so a
  one-time approval is never used up on a call that didn't run because its neighbour was blocked.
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
  # LiteLLM can't stop a streamed answer (below, "Streaming"): refuse streamed calls before the model runs.
  - guardrail_name: xtrom-no-streaming
    litellm_params:
      guardrail: generic_guardrail_api
      mode: pre_call
      stream_scope: streaming
      api_base: https://xtrom-gateway.internal:8080/v1/guard/litellm
      headers:
        Authorization: "Bearer <the LiteLLM proxy's Xtrom caller token>"
      additional_provider_specific_params:
        xtrom_scope: refuse_streaming
      unreachable_fallback: fail_closed
      fail_on_error: true
      default_on: true
```

Measured against LiteLLM 1.114.0: both halves of a call carry the same `litellm_call_id`; the static `headers` map is
sent as configured; the request half carries `texts`, `structured_messages`, `tools`, the previous `tool_calls`,
`request_data` and `request_headers`, but nothing that says whether the client asked for a stream. A blocked answer
reaches the client as an HTTP 400 whose message is Xtrom's reason.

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

## Portkey

`POST /v1/guard/portkey/<agent>`, the "bring your own guardrail" webhook on both hooks. The after hook carries the
request (the conversation) and the response (the tool calls) together, so it is decided with no state between calls.
The answer is `{"verdict": bool}`. The agent is named in the URL and must be listed in `XTROM_LLM_GUARD_AGENTS`
`paths`: a Portkey config picks its guardrail, so whoever may choose a config may choose among those agents, and no
other.

**Portkey's default on a timeout is to pass the request**: every hook must set `deny: true` and `failOnError: true`.

```json
{"before_request_hooks": [{"type": "guardrail", "id": "xtrom-in", "deny": true, "checks": [{"id": "default.webhook",
   "parameters": {"webhookURL": "https://xtrom-gateway.internal:8080/v1/guard/portkey/svc-support",
                  "headers": {"Authorization": "Bearer <Portkey's Xtrom caller token>"},
                  "timeout": 3000, "failOnError": true}}]}],
 "after_request_hooks":  [{"type": "guardrail", "id": "xtrom-out", "deny": true, "checks": ["…the same check…"]}]}
```

Measured against the Portkey gateway: a refused answer reaches the client as HTTP 446 `hooks_failed`, with Portkey's
generic message; Xtrom's reason is in the decision (Decisions), not in the client's error. A self-hosted Portkey must
list the Xtrom gateway in `TRUSTED_CUSTOM_HOSTS`.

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
- **An answer shape the guard can't read.** Through Portkey only chat completions are decided (legacy
  `function_call` included); completions and embeddings, which can't call a tool, pass; any other kind of request
  (the Responses API, Anthropic messages, a raw proxied request) is refused in the before hook. LiteLLM extracts tool
  calls itself for chat completions, the Responses API and Anthropic messages.
- **A panic** is an audited block answered as `BLOCKED` in LiteLLM's own terms (the generic fail-closed answer is
  `/v1/authorize`-shaped and LiteLLM would read its fields as an unknown action).
- **Monitor mode and the kill switch** behave as on `/v1/authorize`: recorded with the real verdict, the call goes
  through.

## Known limits

- **Content an application pastes into user or system messages** (retrieved documents, a web page, an email body)
  is read as the user's own words: only tool results are untrusted. Retrieval sent as a tool result is covered. The
  follow-up is a per-agent setting that treats every user message after the first, or marked parts of it, as
  untrusted.
- **Answers are allowed or blocked, never edited**: one blocked call blocks the whole answer. The other calls in it
  are recorded with their own verdicts (an allowed one as allowed) though none of them ran.
- **Session-scoped approvals don't apply**: each model call is its own session here, so approve the exact call or
  the destination for a while.
- **The calling key picks the policy**: the guard trusts the LLM gateway's report of which key called, as it trusts
  that gateway's own authentication.

## Streaming

Measured, not assumed: **neither gateway can stop a streamed answer after the model has produced it.**

- LiteLLM runs a post-call guardrail on a stream once every chunk has reached the client (its documentation calls
  this audit-only). The guard did decide BLOCK; the agent had the tool call already.
- Portkey runs the after hook on a stream after delivering it, answering 246 ("a check failed") with the full stream
  in the body.

So a guarded route refuses streamed calls before the model runs, and says why ("turn streaming off for routes this
guardrail protects"): LiteLLM through the second, streaming-only guardrail above; Portkey in the before hook, which
sees `stream: true`. A stream is never passed unchecked. Agents behind a guarded route call the model without
streaming; a later version can buffer streams if the gateways add a hook that runs before delivery.

## Proof

`xtrom-gateway/e2e/llm-gateways/run.sh` (CI job `llm-gateways`) runs the real LiteLLM proxy and the open-source
Portkey gateway, both digest-pinned, with a scripted OpenAI-compatible model and this repository's gateway built from
source. Through each: a poisoned tool result followed by a send-it-out tool call never reaches the client; a clean
tool call does; a streamed answer carrying the exfiltration never does; a streamed call is refused; every decision
names the gateway it came through; and with the Xtrom gateway stopped the call fails closed. Every check reads what
reached the client, not the status code (Portkey's 246 carries a delivered stream). The approval-then-retry path needs
a control plane and is covered by the allowance tests; the unit tests (`guard_test.go`) cover the decisions, the
pairing, the refusals and the fail-closed answers.

## Configuration

| Setting | |
|---|---|
| `XTROM_LLM_GUARD=litellm,portkey` | serve `/v1/guard/litellm/beta/litellm_basic_guardrail_api` and/or `/v1/guard/portkey/<agent>` |
| `XTROM_LLM_GUARD_CALLER` | the identity of the LLM gateway's caller token (required with caller authentication) |
| `XTROM_LLM_GUARD_AGENTS` | `{"keys": {alias: agent}, "teams": {alias: agent}, "default": agent, "paths": [agent]}` |
| Helm | `llmGuard.litellm`, `llmGuard.portkey`, `llmGuard.caller`, `llmGuard.agents` |

Decisions carry `integration: "litellm"` or `"portkey"`, so Decisions and Connections can show which gateway a call came through.
