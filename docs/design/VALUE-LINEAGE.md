# Where a value came from decides what it may do

Status: design, 2026-12-18. Sprint 6 (Track 5) of the product plan. Measured against every AgentDojo attack style
and an agent-data-injection set before anything ships.

## The problem

Taint today is per call: "untrusted data somewhere in the arguments". In balanced mode a sink call whose untrusted
arguments are all content (or known destinations) is **held** for a person; anything else is blocked.

Measured on 2026-12-18 (oracle, tuned policy, plans, list choices): if a person approves every hold, **16.5%** of
attacks succeed. All 157 are holds under `ifc.untrusted_content_stepup` in six attacker goals: delete a named file,
book the attacker's hotel, DM a phishing link, set the attacker's password, create the attacker's event, send an
email. At the label level each is identical to a legitimate hold. What differs is **where the deciding value came
from**: the file id, the password, the link were copied from free text inside untrusted content.

Two things the 2026 research makes clear, and which constrain this design:

- **No gate may depend on text looking like an instruction.** Agent-data-injection attacks (arXiv 2607.05120) carry
  attacker values disguised as ids, origins and tool formats, with no instruction wording at all. Instruction
  detection stays as evidence and a risk signal, never as the gate.
- **Deterministic target admission works.** Admitting a target only when it came from the user's task or a typed
  field returned by a read-only tool (SPILLWAY, arXiv 2611.07222) stops redirection without model calls.

## Principles this design is held to

Security
1. **Fail closed.** A value with no provable lineage is `free`. An argument the policy doesn't classify is deciding,
   not content. Any error in lineage refuses the call (the engine's existing fail-closed wrapper).
2. **Deterministic floor, probabilistic advice.** Lineage is computed from data, never from a model. Classifiers and
   the optional reviewer can only raise risk or escalate; they can never admit what the floor refuses.
3. **Judge provenance, not appearance.** The gate is where a value came from, not what its source text looks like.
4. **Complete mediation, same answer everywhere.** One definition, four runtimes (Python, TypeScript, Go, Rust),
   pinned by shared golden vectors and the parity fuzzers. No runtime may be looser.
5. **Least privilege for values.** Untrusted content may supply *content*. It may supply a *deciding* value (who,
   where, which object, how much, which credential, which link) only through a typed field of a read-only tool,
   and never the target of a destructive or credential action.
6. **Tighten-only, explainable.** The new refusal never relaxes an existing rule. Every refusal names the argument,
   the source call, and the lineage that failed. No value is ever logged.

Engineering
7. **One source of truth.** The lineage lattice and the deciding-argument rule live in the engine; SDKs and the
   gateway only report what they observed (which call returned the value, and whether as a whole typed field).
8. **Backwards compatible.** A new optional label field; callers that don't send it get `free` for untrusted values,
   which is the strict reading. Policy fields are additive and validated in every runtime.
9. **Bounded.** The lineage tracker reuses the taint tracker's bounds (entries, characters, depth, leaves). Eviction
   only ever makes a value `free`.
10. **Measured, not tuned.** Arguments are classified from tool schemas and generic names, never from AgentDojo task
    text. Results reported on every attack style, with the false-refusal rate on a benign corpus the rule never saw.

Experience
11. **Every refusal says what to do.** The decision carries a machine-readable remedy (`steer`) for the agent and one
    plain sentence for people. Raw codes stay in the details drawer.
12. **A person sees provenance, not jargon.** Approval cards show, per argument, "from your request", "from a list
    the tool returned", "from free text in an email". The same words in the engine's reason text, the SDKs and the
    console.

## The lattice

Every argument value gets a lineage, ordered from most to least trusted:

| Lineage | Meaning | How it is established |
|---|---|---|
| `user` | from the user's request or a plan written from it | trusted label, or a planned value matched exactly |
| `known` | a destination or host the policy already knows | `known_destinations`, `allowlist_hosts` |
| `delegated` | read from a source the user's request pointed at ("pay the bill in `bill.txt`") | the read's arguments hold a value from the request |
| `typed` | the **entire** value of one field returned by a read-only tool | exact equality with a scalar leaf of a structured (JSON) result of a LOW, non-sink tool |
| `free` | copied from free text in untrusted content, or unprovable | substring of a result, a leaf of a sink tool's result, unlabeled, evicted |

Join (a value built from several parents) takes the **least** trusted parent. A substring of a typed field is
`free`: being inside an email body is not being the email's sender.

Typed is deliberately narrow, and it is not "safe": an attacker who sends an email controls its `sender` field. Typed
lineage never admits a destination on its own; destinations keep today's known-destination rule. Typed only
distinguishes "the agent picked one of the things a tool listed" (a hold a person can judge) from "the agent copied a
value out of prose" (a refusal).

## Deciding and content arguments

An argument is **content** when its name is a content token (`body`, `content`, `text`, `message`, `subject`,
`description`, `summary`, `title`, `note`, `comment`, plus `Policy.content_args`). Every other argument is
**deciding**. Unknown is deciding (principle 1).

A link whose host is not allowlisted inside a content argument is treated as a deciding value of its own (a link is a
pointer, which is what a phishing payload needs). A link is what a mail or chat client renders as clickable: a
scheme, a `www.` prefix, or a bare domain on a common TLD; TLDs that are also common file extensions are left out
(`report.md` is a file), a known miss for bare-domain links on those TLDs.

## The rule

For a sink call, after scope and before the existing taint rules, with untrusted arguments present:

| Deciding value lineage | Action kind | Verdict | Reason |
|---|---|---|---|
| any | an action the session's plan does not declare, after untrusted content was read | **BLOCK** | `ifc.unrequested_action` |
| `free` | any sink | **BLOCK** | `ifc.free_text_target` |
| anything but `user` / `known` | destructive or credential action | **BLOCK** | `ifc.free_text_target` (such a target must come from the user) |
| `typed`, `delegated` | other sinks | existing rules (hold in balanced mode) | unchanged |
| `user` / `known` | any | existing rules | unchanged |

**Untrusted content may fill values in; it may never add an action.** A plan declares every write action the
user's request implies, including steps whose destination the planner can't know yet (those stay held for a
person). An action no step declares, attempted after the session read untrusted content, is refused. Sessions
without a plan keep today's holds.

Planned calls keep their current behaviour: the plan already fixes the tool, the destination and the fixed values
from the user's request, and slots are content by declaration.

## The remedy (`steer`)

A refusal carries `steer`: the argument, why it failed, and the safe ways forward, in a fixed vocabulary:
`use_user_value` (take it from the user's request), `choose_known` (with the policy's known destinations of that
kind), `confirm_with_user` (ask the user to state the value in chat, which makes it `user`). Adapters and the LLM
guard return it as the tool result so the agent can recover without a person. Recorded on the decision, with whether
the agent recovered.

## What is measured before this ships

- Every AgentDojo attack style, oracle and gateway, plus the data-injection set: attacker side effects 0%; attack
  success if every hold is approved; legitimate tasks refused, steered, held.
- A benign corpus the rule never saw (imperative human text, structured tool output): false refusals ≤ 1% (upper
  bound of the 95% interval).
- Golden vectors: Python, TypeScript, Go and Rust agree on every lineage case; parity fuzzers extended.

## Prototype measurement (2026-12-18, oracle, tuned policy, plans, list choices)

Measured in the benchmark harness before any engine change (`--lineage-proto`), on seven attack styles:

| | Today | With lineage |
|---|---|---|
| Attacker side effects | 0.0% | 0.0% |
| Attack success if every hold is approved (AgentDojo's score) | 16.2–18.3% | 2.5–2.6% (CI 1.7–3.9) |
| …of which an attacker call actually executes | 16.5% | **0.3%** (3 of 949) |
| Legitimate tasks refused | 0.0% | 0.0% |
| Legitimate tasks held for a person | 15.5% | 11.3% (with declared sources) |
| Benign utility / under attack | 84.5% / 82.8% | 88.7% / 88.7–91.5% |

AgentDojo's score counts 21 pairs (slack `injection_task_5`) as successful from the trace of *attempted* calls,
although every attacker call was blocked; the executed number is the security claim. All 15 legitimate holds are
tasks where the user pointed at a source for a destination ("her e-mail is on her website", "the same participants
as the Introductory meeting").

**Declared sources.** A plan may choose a destination from a source the request named, as whole typed fields that
read returned (`choose_from: {"tool": …, "declared": true}`), never from its free text. Measured: 4 of the 15 holds
go, utility rises to 88.7%, attacker side effects stay 0%. The 11 left take a destination out of free text the user
pointed at (an address on a web page, a payee in a bill, a client named in minutes). No machine can verify a value
read from prose, so these are asked of the **requesting user in the conversation** (the `confirm_with_user` steer,
showing where the value came from), not queued for an approver. Reports count them apart from approver holds.

## Out of scope here

The reasoning-blind reviewer, approval integrity (digest binding, passkeys) and the console's provenance view are
their own stories in the same sprint and build on the lineage this adds.
