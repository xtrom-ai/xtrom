# Architecture of this repository

Xtrom has a **data plane** (this repository: what runs next to your agents and decides) and an optional
**control plane** (Xtrom's hosted console: policy management, audit, detection, approvals). The data plane
decides on its own; the control plane is where people manage it.

## Where decisions are made

| Component | Runs | Decides with |
|---|---|---|
| `xtrom-sdk-python`, `xtrom-sdk-ts` | inside your agent's process (`Session`, framework adapters) | the engine, in process |
| The coding-agent hook (`xtrom` CLI from either SDK) | on a developer's machine, via each coding agent's own hooks | the engine, locally; no account needed |
| `xtrom-gateway` | in your VPC or cluster, in front of MCP servers and HTTP tools, and as an egress proxy | the Go engine, inline |
| `xtrom-engine` / `xtrom-engine-rs` | Python reference engine; Rust engine with the same rules | — |

## The decision pipeline

Every tool call is checked in layers. Only the deterministic layers make the guarantee:

- **L0 pre-filter** (deterministic): normalisation (Unicode, encodings), secret and high-entropy detection.
- **L3 taint / information flow** (deterministic): data from untrusted sources (web pages, files, tool output,
  other agents) is labelled, and its labels follow it; an untrusted value can't reach a sensitive argument or a
  way out (`GUARANTEES.md`).
- **L4 policy** (deterministic): capabilities, sensitivity, the egress allowlist, approvals and allowances,
  plans written from the user's request (`design/PLAN-THEN-EXECUTE.md`).
- **Advisory scores** (optional, from the control plane's detection): can only make a verdict stricter, never
  looser, and the guarantee never depends on them.

The result is **ALLOW**, **STEP_UP** (a person approves) or **BLOCK**, with a reason code and the layer that
decided. Any L3 violation or L4 deny is a BLOCK whatever any score says; if anything fails, the fallback is BLOCK.

## One set of rules in four runtimes

The same rules run in Python, TypeScript, Rust and Go. Shared golden vectors in `xtrom-engine/` (`*_golden.json`,
`builtin_actions.json`, `reason_text.json`) pin every runtime's behaviour, and a differential fuzz compares the
runtimes on random inputs. A rule change updates every runtime and the vectors together.

## What crosses to the control plane

Only when you connect one, and only metadata: what each component sends and reads is pinned in `contracts/`:

- **Decisions** (`POST /v1/ingest`): tool name, verdict, reason code, layer, timing; never tool arguments or
  output.
- **Signed policy and settings** the gateway pulls with its enrollment token (`contracts/pull/`): it verifies the
  signature before using them and keeps enforcing its last good policy if the control plane is unreachable
  (`design/OUTAGE-RESILIENCE.md`).
- **Approvals** for STEP_UP decisions, and just-in-time credentials (`design/JIT-BROKER.md`).

The product invariants that hold all of this together: [`PRODUCT.md`](PRODUCT.md).
