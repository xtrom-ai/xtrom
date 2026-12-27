# What a person approves is what runs

Status: built 2026-12-19 in the engines, SDKs and gateway (engine 0.6.0, Python SDK 0.8.0, TypeScript SDK 0.10.0, the
gateway). The console's link to the held-call page and passkeys for high-tier approvals are the platform half. Sprint 6
story 5 of the product plan.

## The problem

An approval is only as strong as what the approver saw and what then runs. 2026 research names the failures:

- **Approve A, run B** (Loopjacking, arXiv 2609.21081). A person approves what they understand as A, and the system
  runs B: B was left out of what they were shown, or mutable state swapped B in after approval. Reproduced in
  LangGraph Agent Server and Agno.
- **The approval channel is forgeable** (consent integrity, arXiv 2606.02668). If the agent writes the summary a
  person approves, the summary can lie. The action must be rendered from the real boundary event.
- **Agents approve themselves** (I-HITL, arXiv 2610.35835). Given a mailbox, frontier agents harvest the one-time code
  and raise their own limits. An approval must come from a channel the agent can't reach.

What Xtrom had: exact-call approvals keyed by a fingerprint of the call, and an approver who saw categories ("a
destination off the allowlist"), never the values, because values never leave the customer's environment.

## What is decided

**1. A call that changes while it waits does not run** (SDKs). The call's identity (tool and arguments) is taken
before the person is asked and checked again before the tool runs. If an argument object was mutated in between (the
approval callback, another thread, an `await`), the call is blocked (`approval.changed`) and the approval covers
nothing. The gateway decides on request bytes that can't change.

**2. A wider approval never covers an unseen deciding value** (engines, every allowance matcher). A hold whose untrusted
deciding value is not its destination (a hotel from a listing, an amount from a named bill) carries `call_only: true`.
Only an approval of that exact call covers it; a `session` or `window` approval saw one value and would cover the next
one unseen. A payment above the threshold, or whose amount is missing or unreadable, carries it too, whatever rule holds
it. SDK inheritance then covers only the exact repeat. Pinned in `allowance_golden.json`.

**3. The approver sees the exact values, in the customer's environment** (founder decision A, 2026-12-19). The
gateway keeps each held call's arguments (memory, or the encrypted shared store with several replicas; bounded; 24
hours; never logged; never sent to the control plane) and serves `GET /v1/held/<decision id>?t=<link>`:

- The link is minted by the control plane for one approver, one decision and at most 15 minutes, signed with the
  policy-bundle key (`kind: held_view`, tenant, agent, decision id, approver, iat, exp). The gateway verifies it with
  the key it already pins; without a key there is no page. The agent never holds such a link.
- The page renders the call from what the engine decided on, never from the agent's narration: the tool, the agent,
  the reason, and each argument with its value and where it came from ("from the user's request", "chosen from a
  list a tool returned", "copied from untrusted text"…). Values are escaped by `html/template`; controls, invisible
  format characters (zero-width, direction overrides) and line breaks show as markers, so a value can't hide part of
  itself or reorder what the approver reads; long values are cut with the count shown.
- It shows the **call code** (the first 8 characters of the call fingerprint, `0A1B-2C3D`); Xtrom shows the same code on
  the approval, and an exact-call approval covers exactly that fingerprint.
- No scripts, no forms (`default-src 'none'`, the one stylesheet by hash, `frame-ancestors 'none'`, `no-store`,
  `no-referrer`): the decision is made in Xtrom, where roles, separation of duties and passkeys apply.
- `XTROM_PUBLIC_URL` (https; http only for localhost) is where approvers' browsers reach the gateway; the heartbeat
  reports `held_view_url` so the console can link there.

**4. High-tier approvals need a passkey** (platform). Destructive actions, money above the threshold, credential use and
holds whose deciding value came from a tool (`call_only`) are approved with a WebAuthn assertion on the approver's
device: an agent holding a mailbox, chat or one-time code can't produce one.

## What an approver sees, end to end

1. The agent's call is held. The decision carries `call_fp` and, for a call-only hold, `call_only`.
2. In Xtrom the approval shows the reason, where each value came from (categories), the call code, and a button
   **View the exact values on your gateway** (a fresh 15-minute link).
3. The gateway page shows the values and the same call code.
4. The approver decides in Xtrom; a high-tier hold asks for their passkey. A call-only hold offers only "this call".

## Residual risk

- **The SDK path has no page yet.** Held calls in an SDK-only deployment are approved in the developer's own
  `on_step_up` callback (which has the values) or, from the console, by category and call code. A local page served by
  the SDK follows.
- **Replicas without a shared store.** A link opens on whichever replica the load balancer picks; without the shared
  store the values are only on the replica that held the call. Configure the shared store (`XTROM_SESSION_STORE_URL`, `XTROM_SESSION_STORE_KEY`) for
  more than one replica.
- **The approver's browser must reach the gateway.** The page is on the customer's network by design.
