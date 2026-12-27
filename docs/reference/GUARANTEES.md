# Xtrom scoped guarantees

This document is the public, scoped wording for what Xtrom promises deterministically today. It is intentionally narrower than marketing shorthand.

## Deterministic layers

Xtrom's deterministic promise applies to the enforcement data plane: L0 interface validation, L3 taint/information-flow control, L4 policy/capability scope, signed-policy loading where implemented, and fail-closed error handling.

**Determinism statement:** with the same policy bundle, normalized event, prior taint state, and engine version, Xtrom returns the same verdict (`ALLOW`, `STEP_UP`, or `BLOCK`) with the same deterministic reason. Inputs are canonicalized before evaluation: schema/version checks run first, tool/action names are normalized to the engine contract, hosts are parsed before allowlist checks, and taint labels/fingerprints are reduced to stable forms.

**Boundaries where this applies:**

- SDK-wrapped tool calls in the Python SDK and TypeScript SDK.
- MCP and HTTP calls routed through the Go gateway/proxy before execution.
- Egress-proxy-mediated traffic where direct egress is physically denied and the request traverses the gateway.

**Value lineage** (`docs/design/VALUE-LINEAGE.md`, engine 0.5.0): where an untrusted value came from (`user`, `known`,
`delegated`, `typed`, `free`; unreported reads as `free`) decides what it may do. A deciding argument (anything but
content such as a body or subject) taken from free text in untrusted content is refused, not held; the target of a
destructive or credential action must come from the user; a link copied from free text may not leave unless its host
is allowlisted; and with a plan, an action no step declares is refused once the session has read untrusted content.
These are computed from data, never a model, and are pinned in all four runtimes by `lineage_golden.json`.

**Advisory signals:** L1/L2 detectors, behavior scoring, and control-plane SOC detections may only tighten a verdict (for example `ALLOW` → `STEP_UP` or `BLOCK`). They cannot loosen deterministic enforcement.

**Fail-closed and designed exceptions:**

- Malformed input, wrong schema, unsigned/invalid signed policy where signing is required, stale policy beyond max-stale, and engine errors fail closed.
- Exception, in the safe direction for availability only: a **verified signed** policy bundle stays in force while the control plane is unreachable, for the offline window the workspace signed into it (1 hour to 7 days, default 24 hours, counted from the gateway's last successful refresh); past it, every call fails closed. The window can't be lengthened on the gateway, decisions made in it carry `policy_offline: true`, and monitor mode and the kill switch still end at their own expiry (`docs/design/OUTAGE-RESILIENCE.md`).
- Cloud instance-metadata and link-local destinations (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `100.100.100.200`, `metadata.google.internal`, `metadata.goog`, `instance-data.ec2.internal`, in any spelling of the address) are refused in every runtime before any allowlist, plan or approval is consulted (`egress.cloud_metadata`).
- The kill-switch is an audited, time-limited allow-all designed for emergency operations; it is not the normal enforcement posture.
- **Stop all agents** (`docs/design/STOP-ALL-AGENTS.md`) is the opposite: once an enforcement point has accepted a stop, it refuses every call until it accepts a newer answer that releases it. The stop outranks the kill-switch, monitor and approvals, and doesn't lapse when the control plane is unreachable. It doesn't undo or interrupt calls that already started.
- The workspace mode (`docs/design/WORKSPACE-MODE.md`): in monitor, every agent that reports to Xtrom computes and records each decision with its real verdict and lets the call through. Monitor needs an admin or owner, a reason and an expiry (at most 30 days), and applies only while an agent has a current, unexpired instruction: gateways within their settings max-stale (5 min), SDK hooks and sessions if heard in the last 15 min. Anything stale, expired, malformed or absent is enforce. Fail-closed refusals, the gateway's cloud-metadata dial guard, the engine's refusal of cloud metadata and link-local destinations (`egress.cloud_metadata`) and MCP tool integrity (quarantined tools) never loosen in monitor.
- Detector failure degrades to deterministic-only enforcement.
- Reporting, heartbeats, and telemetry export are best-effort. Loss of reporting does not decide the live verdict.

## Out of scope

- Direct egress not forced through the gateway, egress proxy, or SDK wrapper.
- Unlabelled, transformed, or split secrets beyond registered fingerprint matching and implemented encoding matching.
- Unproxied MCP servers and tools.
- Human approval rubber-stamping. A `STEP_UP` is only as strong as the approver's review. Value lineage narrows what
  reaches a person (values copied from free text and actions the user never asked for are refused, not held), but a
  value from a list a tool returned, or from a source the user named, is still held for the approver to judge.
- Browser surfaces beyond the implemented catalog in the local hook/SDK.
- Third-party sandboxes, operating-system permissions, and agent-native permission prompts that Xtrom does not control.

## Known limitations

- Rust covers the core deterministic rules, context taint (Rule 2b), tool-result inspection and truncation taint (`engine-inspect`, gated on the shared result golden file), strict-ingress fingerprints (`Ingress`), and bundle parsing. It does not yet match registered secrets in encoded form; secret egress there is label-based.
- The secret backstop judges the parts of URLs and addresses: user-info, path segments, query values, fragment and the host labels before the registrable name (DNS exfiltration), never the scheme or registrable name. Cloud hostnames that embed random ids (AWS VPC endpoints, Lambda function URLs) are judged like data, so allowlist them as destinations.
- Encoded-secret matching covers common whole-secret transforms. Split/chunked secrets and arbitrary semantic transformations remain out of scope unless separately fingerprinted/labeled.
- Forced egress must be deployed and verified before claiming gateway coverage for arbitrary network traffic.
- Lineage is only as good as what reports it. The SDKs report every lineage when given the user's request
  (`Session(request=…)`); the gateway's MCP proxy never sees the request, so it reports `typed` or `free` only; the LLM
  guard reports all of them from the conversation. A caller that reports nothing gets `free` (the strict reading).
- Link detection reads ASCII: a scheme, a `www.` prefix, or a bare domain on a common TLD. An internationalised domain
  is seen only by its ASCII tail, and a bare-domain link on a TLD that is also a file extension (`.md`, `.zip`) is
  missed (with a scheme or `www.` it is caught).
- Detection metrics come from a 1,317-scenario held-out set kept private (so it stays unseen), not from customer traffic. Signals under 80% measured precision are labelled experimental and never open an incident on their own.

## Parity matrix including Rust

| Runtime | Core rules | Result inspection | Context taint (Rule 2b) | Strict-ingress fingerprints | Encoded-secret matching | Truncation taint | Signed policy verify | Approval allowances | Value lineage |
|---|---|---|---|---|---|---|---|---|---|
| Python engine | Shipped | Shipped | Shipped | Shipped | Shipped | Shipped | Via policy/control-plane load path | Reference (`xtrom/allowances.py`); SDK `Session(allowances=…)` + in-session inheritance | Reference rules; SDK reports all five |
| TS SDK | Shipped | Shipped | Shipped | Shipped (`Ingress`) | Shipped | Shipped | Not in SDK | `Session({allowances})` + in-session inheritance | Shipped; session reports all five |
| Go gateway | Shipped | Shipped | Shipped | Shipped | Shipped | Shipped | Shipped (ES256) | Signed bundle fetch + verify, `/v1/authorize` and MCP | Shipped; MCP reports typed/free, LLM guard all five |
| Rust engine | Shipped | Shipped (`engine-inspect`) | Shipped (`authorize_with_context`) | Shipped (`Ingress`) | Label-based secret egress only | Shipped (`result_taints_context`) | ES256 verify (`load_verified`) + bundle parse/load | `load_verified_allowances` + `match_allowance` | Shipped (`authorize_full`); callers report |

Planned calls (`docs/design/PLAN-THEN-EXECUTE.md`): a call matching a step of a plan written from the user's request may carry untrusted data in its typed slots without being held. A destination is never a slot, secret, destructive, transfer and risk rules still apply, and each step runs once. In-process only: Python engine and SDK, TS SDK, Rust engine (`authorize_planned`), all gated on `xtrom-engine/plan_golden.json`. The Go gateway does not accept agent-supplied plans (a compromised agent could forge one); ordinary rules apply there.

Approval allowances (`docs/design/APPROVAL-ALLOWANCES.md`): a human approval for a held call becomes a scoped, expiring allowance. It is consulted only after `STEP_UP` (never for a block) and covers the same tool, the same destination and the same or cleaner data. All runtimes and the control plane are gated on `xtrom-engine/allowance_golden.json`.

See also: `web/docs/guarantees.html`, `xtrom-engine/README.md`, `xtrom-sdk-ts/README.md`, `xtrom-gateway/README.md`, and `xtrom-engine-rs/README.md`.
