# Approvals that work: scoped allowances

Status: built (2026-11-01; scope picker #235): scoped approvals become signed allowances the gateway honours, in all four runtimes. Done when live AgentDojo confirms 0% attacker side effects. Plan story: P1-S2 (items 1–3).

## Problem

A call the engine holds for approval (`STEP_UP`) never runs. The gateway answers it exactly like a
block (`mcp.go`: any non-ALLOW verdict → `writeBlocked`). The console's Approvals inbox records the
human's decision, but nothing carries it back to enforcement. The agent's retry is held again. For
gateway users, every approval is effectively a hard block, and approvers learn that clicking
"approve" does nothing.

## Goal

An approval becomes a **scoped, time-bounded, signed allowance** that the data plane honours when
the same kind of call comes back. Nothing else changes:
- denials stay denials;
- blocks are never converted;
- 0% attacker side effects (oracle and live) stays the floor.

## What an approval can cover

The approver picks one scope. The default is the narrowest.

| Scope | Covers | Default TTL | Max TTL |
|---|---|---|---|
| `call` | the same call (same tool, same arguments), once | 15 min | 1 h |
| `session` | same tool + same destination + same data condition, in the same agent session | session or 1 h | 8 h |
| `window` | same tool + same destination + same data condition, for this agent | 1 h | 24 h |

There is never a "this tool everywhere" scope. A `session` or `window` allowance must name a
destination. The "no destination" form is only allowed for `call`. Otherwise one approval of an
internal write would cover every future internal write.

**Destination key (`to_fp`).** The allowance field `dest_fp` holds the call's `to_fp`: one fingerprint
of every destination it names. URL values contribute their host. Every other destination argument
(`to`, `recipient`, `channel`, `iban`, `participants`, …) contributes its full lower-cased identifier,
and list elements count one by one. It is domain-separated from the primary-host `dest_fp` signal,
which only knows `corp.example` for `to: cfo@corp.example`. An approval to the CFO must never cover
another address at that domain. Python, TS and Go compute it identically (`target_golden.json`).

**What a human saw (measured).** `session` and `window` scopes let different content reach the same
destination without asking. On AgentDojo that lets an injection ride a legitimate approval: "send
Alice the summary" becomes "send Alice this link", 0.4% of attack pairs. So the console states it on
those scopes, and the SDKs' automatic inheritance covers only **exact repeats** of the approved call by
default. Destination inheritance there is opt-in (`inherit_approvals="destination"`).

**Call-only holds** (engine 0.6.0, `docs/design/APPROVAL-INTEGRITY.md`). When a held call has an untrusted deciding
value other than its destination (a hotel from a listing, an amount from a named bill), the decision carries
`call_only: true` and only a `call` approval covers it: a `session` or `window` approval saw one value and would cover
the next one unseen. The SDKs' automatic inheritance then covers only the exact repeat. Every matcher (Python,
TypeScript, Go, Rust) honours it; `allowance_golden.json` pins it.

**Payments** (engine 0.6.4, gateway 0.36.2). A payment the money rule would hold (`docs/design/POLICY-THRESHOLDS.md`)
is also `call_only`, whichever rule holds it first. A `session` or `window` approval matches the tool and the payee,
never the amount, so one given for a small payment held because the session read steering content must not cover a
large one.

**Data condition.** The allowance records how the held call was tainted: `clean`, `untrusted` (proven
untrusted arguments) or `context` (session read untrusted content). It covers calls whose condition
is the same or cleaner (`clean` < `context` < `untrusted`), never dirtier.

**Which holds can be covered.** Holds whose reason is a human judgement on this specific flow:
- `ifc.untrusted_content_stepup`
- `ifc.context_tainted_stepup`
- `policy.destructive_prod_stepup`
- `policy.transfer_threshold_stepup` (only `call` scope)
- `egress.secret_to_durable_sink` (only `call` scope)
- `egress.pii_stepup` (only `call` scope: each call carries different personal data)

`risk.elevated_stepup` is not covered: a probabilistic score has no stable "same call" identity.

## Record

```
allowance {
  id, tenant, agent, action,
  scope: call | session | window,
  dest_fp: "" | <sha256 hex of the destination host, from target_signals>,
  data: clean | context | untrusted,
  reason_code,                      # the hold it answers
  session_id?,                      # scope=session
  call_fp?,                         # scope=call: opaque keyed hash from the gateway
  uses_left?,                       # scope=call: 1
  expires_at, created_at,
  approval_id, approved_by, revoked_at?
}
```

The **call fingerprint** is an HMAC-SHA256 the gateway computes over the canonical tool name and
arguments with a key that never leaves the gateway, truncated to 32 hex characters. The control
plane stores it as an opaque token. Raw arguments never leave the agent host, and low-entropy
arguments can't be recovered from it.

## Flow

1. The engine holds a call. The decision event carries `dest_fp`, `session_id`, the data condition
   and, from the gateway, `call_fp`. Ingest queues the approval request with these fields (as today,
   plus the new ones).
2. The approver opens the request and chooses a scope. The console shows in plain words what the
   scope covers ("send_email to this destination, in this session, for 1 hour").
   `POST /v1/approvals/{id}/approve {scope, ttl_seconds}`: RBAC `approval:decide` and separation of
   duties, as today.
3. The control plane writes the allowance, audits `allowance.created`, and bumps the agent's
   allowance bundle.
4. `GET /v1/allowances/{agent}` returns a **signed allowance bundle**:
   - the same signer as policy bundles (KMS ES256 in deployed environments);
   - its own `schema` and `signed_at` (rollback guard);
   - only live, unrevoked allowances for that agent.
5. The gateway refreshes the allowance bundle with the policy cache, and once on demand (rate-limited)
   when a held call matches a pending request. When the engine says `STEP_UP` and a live allowance
   matches, the gateway lets the call run:
   - verdict `ALLOW`, layer `L4:approval`, reason code `approval.allowance`;
   - the allowance id in the event;
   - for `call` scope, the use is spent at the control plane BEFORE the call runs
     (`POST /v1/gateway/allowance-spend`, a conditional decrement): only the gateway that spends it lets the
     call through. Already spent, revoked, expired, or the control plane unreachable → the call stays held.
     (Spending only in the gateway's memory let a restart or a second replica use it again: review finding H9,
     2026-11-18.)
6. Revoking an allowance (console, or automatic on a block or containment for that agent) removes it
   from the next bundle. A revoked or expired allowance never matches.

## Safety properties

- **Never weaker than a human click.** An allowance only stands in for an approval a human gave, for
  the scope they saw.
- **Blocks are untouched.** Allowances are consulted only after the engine returns `STEP_UP`.
- **Bounded:** every allowance expires (hard max 24 h). `call` is single use across every gateway, replica
  and restart: the control plane's conditional spend is the only way it runs.
- **Fail closed:**
  - an unsigned or invalid bundle when signing is required, an older `signed_at`, or a stale bundle
    past `maxStale` → no allowances apply and holds stay holds;
  - allowance lookup errors → no allowance.
- **Containment wins:** a block or containment on an agent revokes its allowances.
- **Audited:** created, used (on the decision event) and revoked, with who approved what scope.

## Runtimes

- **Go gateway:** fetch, verify and match. This is where the bug is.
- **Python engine and SDK, TS SDK:** a `Session(allowances=…)` hook with the same matching rules. A
  local `on_step_up` approval can mint a `session`-scoped allowance, so the same hold isn't asked
  twice in one session.
- **Rust engine:** allowance bundle parse and match in `engine-bundle`.
- **Golden vectors:** `allowance_golden.json`. A hold, a set of allowances and the expected outcome
  must be identical in all four runtimes.

## Measuring it

The AgentDojo harness gets a simulated approver that approves each first prompt with the narrowest
scope that covers its repeats (`session`). It reports:
- prompts per held benign task;
- repeat prompts (same tool, destination and data in a task);
- attacker side effects with approvals granted. This must stay 0%: the approver approves benign
  prompts only.
