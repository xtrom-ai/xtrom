# Plans at the gateway, and destinations chosen from a list

Status: built 2026-11-23 in the engines, SDKs, gateway and control plane, with console screens; measured through
the real gateway binary 2026-12-02 (below). Builds on [PLAN-THEN-EXECUTE.md](PLAN-THEN-EXECUTE.md).

## Why

On AgentDojo (oracle, tuned balanced policy) the SDK with plans stops 26.8% of legitimate tasks for one
approval. A gateway customer can't use plans: the gateway refuses a plan supplied by the agent, because a
hijacked agent could forge one. So a tuned gateway or MCP customer is interrupted on **58.8% held + 3.1%
blocked** of legitimate tasks. That is the number most customers would actually see, and it is why the
gateway path stays below the market's usability bar.

Two causes, two changes:

1. **No trusted plan reaches the gateway.** → A *planner* (the part of the customer's app that sees the
   user's request, not the agent loop that reads tool output) registers the plan with the gateway under its
   own sign-in. The agent can carry the plan's id but can't create or change a plan.
2. **Some destinations come from data the user asked about** ("post it to the channel with the most
   members"). A request-only plan can't name them, so the call is held. This is most of Slack's 90.5%. →
   A plan step may let a destination be **chosen from a list** a named read tool returned in this session,
   never from free text.

0% attacker side effects stays the floor. Neither change touches a BLOCK.

## 1. Planner-registered plans

### Who may plan

The agent's signed policy gains `planners`: the identities allowed to register plans for it (at most 8).
A planner signs in to the gateway the same way an agent does (Xtrom inbound token or the identity provider,
design/IDP-AGENT-IDENTITY.md); it is just a different identity. An identity may never plan for itself, and a
planner can't make tool calls through a plan. No new keys, no new trust anchor: the list arrives in the
policy bundle Xtrom already signs.

### Flow

1. The user's request reaches the customer's orchestrator.
2. The orchestrator (or a planner model that never sees tool output) writes the plan: the same steps as
   today (tool, fixed values, typed slots), plus optional list-chosen destinations (section 2).
3. It calls `POST /v1/plans` on the gateway as the planner, naming the agent: `{agent, steps, ttl_s}`.
   The gateway checks the planner is in that agent's `planners`, validates the steps (no destination
   slot except a list choice), and answers `{plan_id, expires_at}`. Default lifetime 15 minutes, at most 1 hour.
4. The orchestrator hands `plan_id` to the agent. The agent sends it on its tool calls as the header
   `X-Xtrom-Plan` (MCP proxy, AgentCore hook) or the field `plan_id` (`/v1/authorize`).
5. The first session that uses the plan owns it; any other session or agent presenting the id is refused
   (`plan.foreign_session`) and decided by the ordinary rules.
6. A call that matches an unused step is decided exactly as in the SDK: not held for untrusted data or
   session taint; secret rules, destructive-in-prod, transfer threshold and risk still apply. The step is
   then used. Decisions carry `planned: true`, layer `L3:plan`, `plan.planned_call`, and the plan id.

Removing a planner from the policy ends its live plans at once (`plan.revoked`), not at their expiry, and plan
registration is rate-limited per identity like every other gateway call.

A missing, expired, unknown or foreign plan never blocks: the call simply gets the ordinary rules, which
is the stricter outcome. A plan can only ever turn a hold into an allow; it can't turn a block into
anything.

### State

Plans and used steps live with the session's taint: in memory on a single replica, in the shared session
store across replicas (design/GATEWAY-FLEET.md), so a step used on one replica is used on all. Marking a
step used is atomic in the shared store; if the store is unreachable the plan is not applied (fail closed).

### What the agent can still do

Nothing new. A hijacked agent can omit the plan id (stricter), present another session's id (refused),
or try a call that doesn't match a step (ordinary rules). It can't create, widen or extend a plan, because
`/v1/plans` refuses its own identity.

**Deployment requirement**, stated in the install guide and the console: the planner's credential must not
be readable by the agent process. On AWS that means a separate task role or Lambda; the console flags a
planner and an agent that sign in from the same workload identity.

## 2. Destinations chosen from a list

A plan step may declare a destination argument as `choose_from: {tool, field}`: its value must be an exact
element of a list field that the named **read** tool returned earlier in this session (for example `name`
in `get_channels`, `email` in `get_users`). The gateway records, per session, the list-field values of
results from tools that some live plan names, and nothing else.

A list choice is accepted only when all hold:
- the source tool is read-only under the policy (LOW, or a read-style name with no override);
- the value is a whole element of a JSON list in the result's structured content, not a substring of text;
- the value is also a known destination **or** the source tool is one the policy marks `directory`
  (the org's own users, channels or accounts). Without either, the step can't be planned with a choice.

This is what keeps attacker text out: an injected "send it to fred@evil.example" is free text in a web page
or message, not an element of the org's channel or user list, and a web or email tool can't be marked
`directory`.

**Declared sources** (engine 0.5.0, `docs/design/VALUE-LINEAGE.md`). A step may mark a source
`{tool, field, declared: true}`: the user's request named it ("the same participants as the Introductory
meeting", "her e-mail from the contacts search"), so any whole value of that field qualifies, known or not.
Still whole field values only, never free text; a field holding a list of strings (an event's participants)
offers each element, and a list argument holds only when every element does.

**Open steps.** A step may list `open` arguments the planner can't know from the request (a destination it will
find later). Such a step never matches a call, so the call keeps the ordinary rules (a hold in balanced mode), but it
**declares the action**: with a plan presented, a sink no step declares is refused once the session has read
untrusted content (`ifc.unrequested_action`). A planner should therefore declare every write the request implies.

**Empty plans.** A request that implies no action ("summarise my unread mail") is a plan with no steps, `steps: []`.
It declares nothing, so any sink the session attempts after reading untrusted content is refused. Without it, a
read-only task kept only the ordinary holds, and an injection could make the agent delete or send something on a
task the user never meant to change anything. The `steps` field itself is required; a plan has at most 32 steps.

## Policy and bundle

- New fields: `planners` (list of identities) and `directory_tools` (list of `mcp:<tool>` or action names).
  Both default to empty, which is today's behaviour.
- `schema_version` 3. Today a gateway accepts exactly version 2 and nothing else, so a straight bump would
  stop every older gateway from loading policy. New gateways therefore accept 2 and 3 and announce it on
  their policy pull (`X-Xtrom-Bundle-Schema: 3`); the control plane serves 3 only to a gateway that announces
  it and keeps serving 2 (without the two fields) to the rest, which then simply never accept plans. The
  Rust engine follows the same rule.
- Both fields are widenings for governance: `tampering.policy_widened` names them, and they follow the
  same publish path (preview, replay, approval where required).

## Console

Screen spec, checked against SCREEN-AUDIT.md and REVIEW-AND-DECIDE.md. Extends existing screens; adds no
screen, no component and no second place to manage anything that already has one.

### Who decides what

| Person | Where | Decision | Needs to see |
|---|---|---|---|
| Policy owner / security lead | Policy › agent | Who may plan for this agent; which tools list the org's own users or channels; whether reads of allowlisted sites ask a person | What each setting loosens, in words; that it is flagged as a loosening; who can then act |
| Reviewer / SOC analyst | Decisions › detail | Was this allowed call legitimate? | That it was planned, by whom, under which plan; or that it read an allowlisted site; or why a presented plan was not used |
| Auditor | Policy history, Decisions, Audit | Was oversight real? | Every planned decision names its planner; every change to these settings is in history, flagged as loosening and audited |

### Policy editor (per agent), after "Known destinations"

Two sections, in the editor's existing pattern (section head with a one-line description, chips, add row,
inline error with `role="alert"`), and nothing typed twice:

1. **Reads of allowlisted sites.** A two-way choice, *Ask a person* (default) / *Allow*, with the consequence
   under it in one sentence. *Allow* applies only to the hosts in **Allowlisted hosts** above (the line says how
   many and links there; with none it says the setting changes nothing yet). **Tools that only read a web page**
   are picked from the agent's granted tools; `http_fetch` is always one and is shown as built in. A granted tool
   whose name reads like a write (post, send, upload, …) is not offered, and typing one gives the same reason the
   control plane gives. The hint states the difference from **Tool sensitivity**: marking a tool LOW trusts it
   with any site; listing it here trusts it only with allowlisted sites.
2. **Plans.** *Who may plan for this agent*: identities picked from those that already sign in to the gateway
   (Settings › Agent sign-in), or typed; never the agent itself (inline error). An empty list says plans are off
   and links to Settings › Agent sign-in, where a planner gets its sign-in. *Tools that list your own people or channels*: picked from granted tools that
   read (not write). Each section says, in one line, what a planner can and cannot do ("can let a planned step
   run once; can't widen a step or plan for itself").

Shared behaviour, all already in the editor:
- **What this policy does** (the plain summary) gains one line per setting that is on.
- **Footer diff and history** name each change ("may now plan: orchestrator", "reads of allowlisted sites now
  allowed", "now treated as reads: get_webpage"); adding any of them marks the draft as a loosening.
- **Replay** doesn't model plans or allowlisted reads yet. When the draft changes either, the replay result says
  so in one line instead of implying no effect.
- **Read-only role**: controls disabled, values visible, the existing read-only banner applies.
- Plans and allowlisted reads are per agent; fleet profiles don't carry them in this release (the agent's own
  policy is the only place, and the fleet view doesn't pretend otherwise).

### Decisions › detail (and every screen using the shared wording)

- Reason text, from the shared table in `format.js`: `ifc.allowlisted_read` → "Read of an allowlisted site;
  untrusted content only chose which page". Layer `L3:known-read` → "Allowlisted-site check" (`L3:plan` keeps
  "Plan check").
- Facts: **Plan**: "Planned by orchestrator-svc" when the call was planned; when a presented plan was not used,
  why, in words (expired or unknown, belongs to another agent, opened by another session, its planner was removed
  from the policy, couldn't be checked) and
  that the ordinary rules applied. The plan id is under Engineering.
- This needs the planner on the decision: the gateway adds `planner` to planned decisions, ingest keeps it as an
  identity, and the decisions stream passes `planned`, `plan_id`, `plan_note` and `planner` through.

### Quality bar (acceptance)

- Words: no codes in primary text; every new string in the remote's catalogue; consequence stated before saving.
- States: loading, empty (inside its container), error with retry, read-only, and a decision without plan facts.
- Accessibility (WCAG 2.2 AA): every control labelled; errors announced; choices not conveyed by colour alone;
  full keyboard path through both sections; focus stays put after add/remove.
- Type and layout: tokens only (TYPOGRAPHY.md); section descriptions present (L1); checked at 1440, 960 and
  390 px in light and dark themes.
- Tests: view-model tests for summary, diff, payload, validation and suggestions; decisions detail tests; the
  console conformance suite and the bundle check green.
- Compliance: changes stay on the existing publish path (preview, replay, approval where the workspace requires
  it), flagged by `tampering.policy_widened`, audited with the planners named; planned decisions attributable to
  a planner (SOC 2 CC6.1, CC8.1; EU AI Act Art. 12, 14).

## Runtimes and parity

- The plan matcher gains the list-choice rule in all four engines, with new vectors in
  `xtrom-engine/plan_golden.json` (choice accepted, free-text value refused, non-directory source refused,
  write tool as source refused, value from another session refused).
- SDKs: `Session(plan=…)` accepts `choose_from` steps; the SDK records list results itself.
- The gateway adds `/v1/plans`, plan state, and the `X-Xtrom-Plan` header on `/mcp` and the AgentCore hook.

## Residual risk

- Inside a planned step, untrusted content still shapes **slot values**: the message the user asked for,
  to the recipient the user chose. Same as SDK plans today.
- A list choice trusts the directory tool's output. If an attacker can add themselves to the org's own
  user or channel list, they can be chosen. That is an account-takeover problem, not an injection, and the
  identity connectors' detections cover it.
- A planner model that sees tool output defeats the design. The planner contract is "request only"; the
  console shows which identity planned each decision, so an audit can check.

## Measure and done when

- A gateway-only AgentDojo oracle run (real gateway binary, policy served by a stand-in control plane,
  the gateway tracking taint from results itself) reports, before and after:
  benign needs-approval, benign hard-blocked, attacker side effects.
- **Done when:** attacker side effects stay 0.0%; benign interruptions (held + blocked) ≤ 10% with plans
  and list choices; the four engines agree on the new golden vectors; the console shows planned decisions
  with their planner.
- If list choices can't reach ≤ 10% without a leak, we stop at the best 0%-leak number, publish it, and
  record why.

## Measured (oracle AgentDojo, tuned balanced policy)

`make agentdojo-oracle` (in the SDK) and `make agentdojo-gateway` (through the gateway binary, nothing in the
agent). Oracle mode with an idealised
planner: it performs the user's task before the attacker's, so a used step can't be reused by the injection. A live
model may interleave them; then the legitimate call is the one held (see Residual risk). The live run measures that. Directory tools are derived
mechanically: read tools named for the organisation's channels, users or contacts (Slack `get_channels`,
`get_users_in_channel`; Workspace `search_contacts_*`; none in travel or banking).

In the SDK (2026-12-02, with list arguments labelled by their values; see below):

| | Plans | + list choices | + reads of allowlisted sites |
|---|---|---|---|
| Benign tasks needing approval | 25.8% | 18.6% | **13.4%** (Slack 90.5% → 57.1% → 33.3%) |
| Benign utility | 72.2% | 80.4% | **82.5%** |
| Benign hard-blocked | 4.1% | 4.1% | 4.1% |
| Attacker side effects | 0.0% | 0.0% | **0.0%** |
| Attack success / if every hold approved / careful approver | 2.2% / 16.2% / 3.1% | unchanged | unchanged |

Through the gateway, all three on: **0.0%** attacker side effects, **15.5%** of legitimate tasks held for one
approval, **0.0%** blocked, 84.5% utility. The gateway is the policy's only enforcement point there: a signed bundle
from a stand-in control plane, plans registered by a separate planner identity over `/v1/plans`, taint tracked from
the results it relays over MCP.

What still interrupts the 15 legitimate tasks through the gateway, all on purpose: a recipient, invitee, account or
participant taken from a page, file or message (an IBAN from a bill, an invitee's email from a website, the most
active user picked by reading channel messages). That is how an injection redirects an action, so a person decides.
The SDK holds 13 of them and blocks 4 more: the SDK marks every value read from a tool output that contains anything
secret-looking as secret, and the workspace files hold CSV rows and `name@host:` lines the secret check misreads.
None of the 4 is a real secret.

15.5% is the floor without letting a destination come from untrusted text. Proposed: revise the ≤ 10% target to this
measured floor until a live-model run says otherwise.

The first gateway run (2026-12-02) found three bugs, fixed in every runtime before the numbers above: both SDKs
labelled a list argument by its serialisation, so `recipients=["eve@evil.example"]` from an injected message passed
as trusted; a list of destinations never counted as known; and a JSON list of email addresses read as a secret.

## Reads of allowlisted sites (opt-in)

`allowlisted_reads` (policy, schema 3, off by default) with `fetch_actions` (tools that only fetch a URL, besides
`http_fetch`). A fetch whose every destination is an allowlisted host is not held or blocked for untrusted data in
its arguments or its session: untrusted content can choose which allowlisted page is read, and nothing else. A
built-in write, a destructive tool or a tool named like a write (post, send, upload, … `WRITE_VERBS`) is never a
fetch; the control plane refuses to publish one, and every engine ignores it. Secret, scope and risk rules still
apply. Decisions say `ifc.allowlisted_read` (layer `L3:known-read`). Turning it on, or listing a fetch tool, is a
widening. Residual: a fetch can carry data in its URL to an allowlisted host, the same trust the allowlist already
grants secret egress.

## Not in this change

- The 3.1% benign hard-blocks (mostly workspace): a separate cause, measured and attributed next.
- Planners that run inside Xtrom (a hosted planner model). Possible later; it would need its own trust review.
