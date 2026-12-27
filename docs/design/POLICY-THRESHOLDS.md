# Approval thresholds every customer can set

Status: design, 2026-11-16.

## The problem

Two of the engine's holds are fixed in code, identically in Python, TypeScript, Go and Rust: a `wire_transfer`
above **10,000** asks a person (`policy.transfer_threshold_stepup`), and four **destructive** tools (`rds_delete`,
`kubectl_delete`, `terraform_apply`, `execute_shell`) ask a person in a `prod` policy
(`policy.destructive_prod_stepup`). A customer whose finance team approves anything over 1,000, or whose own
`drop_table` / `delete_bucket` tools are as destructive as `rds_delete`, can't say so. Every other policy setting
is per policy and signed; these two should be too.

## Rule: tighten only

A policy may make these holds stricter, never looser than the built-in default:

- **Transfer threshold:** a number above 0 and at most 10,000. A transfer whose `amount` is above it asks a person.
  The default, and the most a policy may set, is 10,000.
- **Extra destructive tools:** tool names added to the built-in four. In a `prod` policy, a call to any of them asks
  a person, and each is a sink (untrusted data reaching it is gated like any other write). The built-in four
  can't be removed.
- **Extra money tools** (`financial_actions`): tool names added to the built-in `wire_transfer`. Each gets the transfer
  hold below and is a sink. `wire_transfer` can't be removed. The hold applies on every path: the SDKs, the gateway's
  `/v1/authorize`, its LLM guards, and (since gateway 0.36.2) its MCP proxy and AgentCore hook, where a tool may be
  listed as `mcp:<tool>` or by its plain name.
- **Amount arguments** (`amount_args`): argument names, matched exactly in any case, that carry an amount besides
  those named by the token `amount`. This is the one setting here that can let a call through that would otherwise be
  held: without it, a money tool whose amount is named `value` has no amount and always asks.
- **Threshold currency** (`threshold_currency`): the ISO 4217 currency of `transfer_stepup_threshold`.

Loosening the built-ins stays a code change: it would make the published guarantees depend on configuration.

## Behaviour (all four engines)

Unchanged order of checks. Where the engines test `action in DESTRUCTIVE` they test
`action in DESTRUCTIVE ∪ policy.destructive_actions`, and where they test `amount > 10000` they test
`amount > policy.transfer_stepup_threshold`. Sink classification includes the policy's destructive and money tools.
Reason codes and layers are unchanged, so dashboards, allowances and replays need no new vocabulary.

### Reading an amount (GHSA-m6mv-vw65-x5h7)

A money action is `wire_transfer` or a tool in `financial_actions`. Its amounts are the arguments named by the token
`amount` (`amount`, `payment_amount`, `fee-amount`); the largest decides. Each is read by one rule, the same in every
engine (`parse_amount`):

1. A number (where the runtime has one) is read if it is finite and not negative. A boolean is not a number.
2. Text is trimmed of spaces, tabs and line breaks. Empty, or longer than 64 characters: not read.
3. At most one three-letter upper-case currency code is dropped, first from the front (with one following space),
   else from the back (with one preceding space). Then at most one leading `$ € £ ¥ ₹`.
4. What is left must be digits, or thousands groups (`1,000,000`: one to three digits, then groups of exactly
   three), with an optional `.` and digits. A dot then exactly three digits without comma grouping (`10.500`) is
   not read: locales disagree on whether it means 10.5 or 10,500.

Everything else is not read: signs, exponents, `inf`, `NaN`, hex, underscores, words. Numbers are read in every
numeric form the runtime has (Python `int`, `float`, `Decimal`, `Fraction`, numpy; TypeScript `number`, `bigint`).

**Currency.** The code dropped in step 3, else the currency a sign names (`$` USD, `€` EUR, `£` GBP, `₹` INR; `¥` is
the yen and the yuan, so it names none), is the amount's currency. A `currency` argument (named by that token) names
one too, in any case. With `threshold_currency` set, an amount or currency argument in another currency, or an
unclear one, asks a person. Unset, currencies are ignored and amounts compare as plain numbers: a limitation, so set
it wherever agents move money in more than one currency. `$` is read as USD even though other currencies use it.

**Fail-closed:** a money action
with no amount argument, or with an amount that is not read, asks a person (`STEP_UP`,
`policy.transfer_threshold_stepup`), exactly as one above the threshold does. Before 0.4.6 an unreadable amount was
treated as no amount and the call was allowed.

### Amounts inside the call (GHSA-g7p6-73hv-wv2c)

Since engine 0.6.4, amounts below the top level count too, so a small `amount` can't stand in for a large batch:

- Lists, objects and text with a `[` or `{` in it are searched at every level. Text is scanned from there for
  `name: value` pairs, not parsed: a Markdown code block, JSON inside quotes, repeated names, a second document, single
  quotes and bare names are all seen.
- Nested amounts are added together. The larger of that sum and the largest top-level amount is compared with the
  threshold. A payment of 10,000 with lines of 4,000 and 6,000 is worth 10,000.
- Below the top level, and for an extra top-level argument, a name counts when it contains `amount` anywhere
  (`totalAmount`, `amounts`), unless it contains `currency`, or when it is in `amount_args`. A name that doesn't end
  in `amount` (`amountType`, `amount_due`) is skipped when its value is words with no digit, true, false or null.
- A nested amount that can't be read, a structure nested more than 32 deep, or (with `threshold_currency` set) a
  nested currency that differs, asks a person.
- A call whose only amounts are nested still has no amount argument, and asks. Nested amounts only ever make a call
  wait.
- An argument whose name contains `currency` (`currencyCode`) is a currency, at the top level too.
- The reason names the top-level argument an unreadable amount is in, and says when nested amounts were added together.
- `amount_band` is the band of the amount the rule compares, so an approver never sees a small `amount` in place of a
  batch. It is left out when part of it can't be read, and when a call with no amount argument is within 10,000.

A payment that carries its own invoice counts the invoice's total, tax and lines, so it can add up to more than it
moves. That is deliberate: the rule asks when it isn't sure.

Not seen: a nested amount under any other name (`value`, `total`) unless `amount_args` lists it, text in other formats
(YAML, XML, CSV), and Python objects that aren't data (anything but mappings, lists, tuples, sets, bytes, dataclasses,
Pydantic and attrs models). List such a tool in `destructive_actions` so that it always asks.

### Personal data leaving (`pii_egress`, 0.4.7)

A call that sends data out can carry personal data to somewhere it shouldn't go. `pii_egress` says what happens,
per class of personal data found in the call's arguments:

| Class | What counts |
|---|---|
| `card` | A card number: 13 to 19 digits (spaces or dashes allowed), not all the same digit, Luhn-valid |
| `ssn` | A US Social Security number `ddd-dd-dddd`, area not 000, 666 or 9xx, group not 00, serial not 0000 |
| `emails` | Five or more distinct email addresses (one address is normal; a list of people is a data exposure) |

Each class maps to `allow`, `step_up` (asks a person, `egress.pii_stepup`) or `block` (`egress.pii_block`). A class
with no entry allows, so the default changes nothing.

- **Which calls.** The same calls as secret egress: `http_post`, `send_email`, `http_fetch`, and any sensitive tool
  that names a network destination. A call that names no destination isn't outbound, so writing personal data to a
  file or a database isn't affected.
- **Allowlisted destinations are exempt**, with the secret rule's test: the primary destination and every other
  one the call names must be on the allowlist. That's how card data still reaches a payment provider.
- **What's scanned.** Every argument except destination arguments (`to`, `cc`, `recipients`, `url`…): an address
  there is where the call goes, not data it carries. At most 16 KiB of argument text is read.
- **Strictest wins.** With several classes present, the strictest setting applies. A value other than `allow`,
  `step_up` or `block` blocks (fail closed).
- **Ordering.** It runs right after secret egress and before the softer holds, so balanced mode or session taint
  never turns a block into a hold.
- **Privacy.** The reason names the classes ("card, ssn in 'http_post' to a destination not on the allowlist"),
  never the values.
- **Approvals.** A `step_up` hold can be approved for that exact call only (`call` scope): each call carries
  different data.
- **Parity.** The same in all four engines; the Rust decision crate matches the patterns by hand (no dependencies)
  and is checked against the regex detector in tests. Shared vectors in `fuzz_golden.json` and
  `allowance_golden.json`; both differential fuzzers send `pii_egress` on a quarter of their random cases.

## The policy bundle

Two fields, always present, in bundle `schema_version` 2, and one optional:

- `transfer_stepup_threshold`: number, `0 < n ≤ 10000`, default `10000`.
- `destructive_actions`: sorted list of unique tool names (the policy capability name shape), at most 200,
  default `[]`.
- `financial_actions` (optional, 0.4.6): the same shape, default `[]`.
- `amount_args` (optional, 0.4.6): argument names, at most 50, default `[]`.
- `threshold_currency` (optional, 0.4.6): an ISO 4217 code, default `""` (currencies ignored).
- `pii_egress` (optional, 0.4.7): an object mapping `card`, `ssn` and `emails` to `allow`, `step_up` or `block`,
  default `{}` (nothing held).

No schema bump: both fields only tighten, so a gateway that predates them and ignores them stays exactly as safe
as before; it just doesn't apply the stricter setting until it is upgraded. `schemas/policy/bundle.json` lists
them; the examples validate in CI.

## Fleet layers

The effective setting is the strictest of the agent's exception, its profile and the workspace:
threshold = the lowest set; destructive and money tools = the union, each labelled with where it came from.

## Governance

Lowering the threshold or adding a destructive tool is a tightening. Raising the threshold or removing an added
tool loosens, so it is a widening: `tampering.policy_widened` names it, and it follows the publish path of any
other widening (preview, replay, approval where the workspace requires it). Break-glass may only tighten.

## Console journey

Policy Studio, in the policy editor and the profile editor, a section **Approvals** under the capabilities:

- **Ask a person for transfers above** `[ 10,000 ]` — a number field. Help text: "Wire transfers above this amount
  wait for approval. 10,000 is the most this can be." A value above 10,000 or at most 0 shows an inline error and
  can't be saved.
- **Also ask before these tools run in production** — chips of added tool names, each removable, and an input
  with **Add** (same pattern as known destinations). Help text: "Added to the built-in destructive tools
  (rds_delete, kubectl_delete, terraform_apply, execute_shell), which always ask in production." The built-ins
  are listed as fixed, not removable, so the screen never implies they can be turned off.

Saving shows the same preview and replay as any policy change: which recent decisions would now ask a person.
Nothing that was visible before moves or disappears.

## Replaying a lower threshold (2026-11-16)

Decisions don't carry the amount. Every engine records `amount_band` instead (target signals, pinned by
`xtrom-engine/target_golden.json`): `lt_100 | lt_500 | lt_1k | lt_2500 | lt_5k | le_10k | gt_10k`. Replay
settles a transfer from its band when the whole band is above or within the limit, and counts the rest
(a band the limit falls inside, or an event from an engine that predates bands) in `totals.amount_unknown`
with the `amount_at_most_threshold` assumption, rather than guessing.

## Argument names in decisions (0.4.8)

Decisions also record `arg_names`: the sorted names of the call's arguments, never their values (target signals,
pinned by `xtrom-engine/target_golden.json`). All or nothing: only when there are at most 32 and every name is
identifier-shaped and not data-shaped (six digits or sixteen hex characters in a row), so a list is always complete
and a key that holds data is never sent. A control plane uses them to
check that an `amount_args` name it is about to add is one the tool's calls actually pass, and replay uses them to
tell a call that had no amount argument at all (held as unreadable) from one whose amount it can't see.

## Done when

- Python, TypeScript, Go and Rust agree on golden vectors that set both fields; the gateway enforces both from
  the signed bundle; an older gateway ignoring them still verifies the bundle.
- The control plane validates both (tighten-only), composes them across fleet layers, flags loosening as a
  widening, and replays a change.
- Policy Studio edits both in the policy and profile editors.
