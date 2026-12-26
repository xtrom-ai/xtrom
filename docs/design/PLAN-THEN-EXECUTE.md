# Plan-then-execute: planned calls

Status: engine, SDKs and oracle benchmark built, 2026-11-01.

## Why

Rules can't safely let untrusted content into an action the user asked for: a destination check can't
tell "send Alice the summary" from "send Alice this phishing link" (we measured 0.6–4.5% leaks).
The fix is structural. Untrusted content must not be able to decide *what* the agent does.

## Model

A **plan** is written from the user's request alone, by a planner that never sees tool output. Each
step names:
- a tool;
- **fixed** argument values: values the planner wrote, taken from the request;
- **typed slots** that later data may fill: `text`, `number`, `date`, `id`, `enum:a|b|c`.

A call matches a step when:
- the tool is the same;
- every fixed value is present and equal;
- every other argument is a declared slot holding the right type of value;
- **no destination argument is a slot**. Untrusted data never chooses who or where.

A matched call is not held for untrusted data in its arguments or for session taint. These still apply:
- secret egress and secret-to-sink rules;
- destructive actions in production;
- the transfer threshold;
- the risk score.

Each step is **used once** per plan, so an injection can't reuse a step the user's task already
completed.

Decisions carry `planned: true`, layer `L3:plan` and reason code `plan.planned_call`. The console shows
them as "Plan check" and "Planned from the user's request".

Since engine 0.5.0 a plan also **declares every action the request implies** (`docs/design/VALUE-LINEAGE.md`): a
step the planner can't fill yet is written with `open` arguments, and a sink no step declares is refused once the
session has read untrusted content. Untrusted content may fill values in; it may never add an action.

### Writing a planner

- List every side-effecting call the request implies, including one whose destination comes from data the agent
  reads later ("reply to the latest email", "pay the bill in this file").
- Put a destination you can take from the request in `fixed`. One you can't goes in `open`, never in `slots`:
  the call is then decided by the ordinary rules, which in balanced mode means a person approves it.
- **Don't leave a call out because its destination is unknown.** Before engine 0.5.0 that only meant the call
  kept its ordinary holds. Now a call no step declares, made after the session read untrusted content, is refused
  (`ifc.unrequested_action`) and can't be approved.

## Residual risk

Inside a planned step, untrusted content can still shape the slot values. In practice that is the
content of a message the user asked for, sent to the recipient the user chose. It can't add a
recipient, choose a tool, exceed a typed slot or carry a secret past the secret rules. If the injected
call runs before the legitimate one, the legitimate one is held, because its step is used up.

## Trust boundary

The plan must be trusted. In process, the Python engine and SDK, the TS SDK and the embedded Rust engine take the
plan from the application. The gateway never accepts a plan supplied by the agent process, because a compromised
agent could forge one; since 2026-11-23 a *planner* registers the plan with the gateway under its own sign-in
([GATEWAY-PLANS.md](GATEWAY-PLANS.md)). Without a registered plan the ordinary rules apply.

## Runtimes and parity

- Python reference: `xtrom/core.py` (`PlanStep`, `plan_matches`, `authorize(plan_step=…)`).
- TS SDK: `decide({planStep})`.
- Rust engine: `authorize_planned`.
- Shared oracle: `xtrom-engine/plan_golden.json`, 20 vectors, including the protections that must
  survive planning.
- Sessions: `Session(plan=…)` and `set_plan()` in Python; `{plan}` and `setPlan()` in TS.

## Measured (oracle AgentDojo, tuned balanced policy, 2026-11-01)

The oracle plan is an **idealised** planner: for each write call the task needs, a value that appears
in the user's request is fixed, and other content is a slot. When this was measured, before engine 0.5.0, a
destination not in the request made the step unplannable and the call kept its ordinary holds. Today such a step is
declared with the destination `open` ([Writing a planner](#writing-a-planner)); a planner that still leaves it out
gets the call refused.

| | Today | Plan mode |
|---|---|---|
| Benign tasks needing approval | 58.8% | 26.8% |
| Benign utility | 41.2% | 72.2% |
| Attacker side effects | 0.0% | 0.0% |

By suite: travel 0%, banking and workspace 12.5%, Slack 90.5%. Most Slack tasks send to destinations
the user didn't name (for example "the channel with the most users"). A request-only planner can't
know those. Reaching ≤ 15% needs a reviewed way to let a destination come from tool data when the
request explicitly asks for it (a data-dependent destination policy). That is the next design step.

A live model planner has to produce plans this good; a live run measures it.
