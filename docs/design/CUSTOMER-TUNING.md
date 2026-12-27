# Tuning every customer can deploy

Status: design and build, 2026-11-06.

## The problem

The published AgentDojo friction numbers use two settings that exist only in the Python and TypeScript SDKs,
set in code: **balanced mode** (untrusted data that only reaches a call's content, such as a body or an
amount, asks a person instead of blocking) and **known destinations** (recipients, accounts, channels and
hosts the organisation already trusts, so untrusted data naming one of them isn't treated as an attacker's
destination). A gateway or console customer can't turn either on and gets the default, which blocks 49.5%
of legitimate AgentDojo tasks. Usable runtime enforcement is the lowest-rated core capability (2 of 5).

## Behaviour (unchanged from the SDKs, now in all four engines)

At a sink, when an argument carries untrusted data:
- **strict (default):** BLOCK, as today.
- **balanced:** STEP_UP (`ifc.untrusted_content_stepup`) when every tainted argument has explicit
  provenance (labelled UNTRUSTED, not unlabelled) and every tainted *destination* argument (`to`, `iban`,
  `channel`, `url`, … the shared token list) is a known destination or a URL to an allowlisted host.
  Anything else still BLOCKs. Secret-egress and high-risk BLOCKs still win over the hold.
- Known destinations match exactly (the control plane normalises emails and hosts to lower case when the
  list is saved), so a near-miss spelling is not known and stays blocked.

## Every gateway path (2026-11-23)

The gateway's MCP proxy and the AgentCore hook read the same signed policy as `/v1/authorize`: balanced
mode, known destinations, per-tool sensitivity and added destructive tools. Until 2026-11-23 they ignored
all four, so a tuned customer still got the strict default on MCP traffic. Policy keys name an MCP tool as
`mcp:<tool>`, like its capability; an unprefixed key names a `/v1/authorize` action and doesn't apply to MCP.
Money tools are the exception, since a missed one lets a payment through: `wire_transfer`, and a tool listed in
`financial_actions` with or without the prefix, get the transfer hold on MCP (gateway 0.36.2; before that the proxy
and the AgentCore hook didn't apply it).
A sensitivity override replaces the tool-name guess (LOW means read-only); a tool added to the destructive
set is always treated as a sink and needs a person on prod, whatever its sensitivity says. As in the engine,
a session that read untrusted content holds a sink for a person only below high risk; at high risk it blocks.

## The policy bundle

- Two fields, always present: `untrusted_content_stepup` (bool) and `known_destinations` (sorted list of strings,
  at most 5,000, each at most 256 characters). The console stores each destination with its type (email,
  account, channel, host) for display and import; the wire carries the values.
- Every bundle has one shape (`schemas/policy/bundle.json`, `schema_version` 2); untuned is `false` and `[]`.
  The gateway and the Rust engine accept exactly that version, so nothing is negotiated per reader.
  SDK-only agents are unaffected (SDKs don't read bundles).
- Fleet layers: balanced mode is the exception's setting, else the profile's; a workspace guardrail
  (`strict_untrusted_content`) forces strict for every agent. Known destinations are (exception, else
  profile) ∪ the workspace's list, each labelled with where it came from.

## Governance

Turning balanced mode on and adding known destinations loosen enforcement, so they are widenings: the
`tampering.policy_widened` detection lists them, and they follow the same publish path (preview, replay,
approval where the workspace requires it) as adding a capability or a host. Turning balanced off or removing
a destination is a tightening.

## Console

Policy and profile editors gain:
- **When untrusted content reaches a write:** Block (default) · Ask a person.
- **Known destinations:** a list with type, add one, import a CSV (`type,value`), remove.
Replay shows which recent decisions would change before the policy ships.

## Done when

- Python, TypeScript, Go and Rust agree on golden vectors that exercise both settings.
- The gateway enforces both from the signed bundle; the widening detection names the changes.
- A gateway-only AgentDojo oracle run reproduces the tuned numbers; the website drops "SDK only". Done 2026-12-02:
  through the gateway, 0.0% attacker side effects, 15.5% of legitimate tasks held, none blocked
  ([GATEWAY-PLANS.md](GATEWAY-PLANS.md), "Measured").
