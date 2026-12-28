# `xtrom test`: attack your policy before agents run

`xtrom test` asks one question in CI: with these MCP tools and this policy, what could an attacker make the agent do?
It needs no model, no network and no running agent. It builds attack calls from fixed templates and the agent's
tools, then decides each call the way the Xtrom gateway's MCP proxy would. Each call ends one of three ways: it
would run, it would be held for a person, or it would be blocked. For every call that would run, it suggests the
smallest policy change that stops it, and checks the suggestion by deciding the same call again under the changed
policy. Both CLIs have it: `xtrom-sdk` 0.11.0 (Python) and `@xtrom-ai/sdk` 0.13.0 (npm).

```bash
curl -s -H "Authorization: Bearer $XTROM_API_TOKEN" "$XTROM_URL/v1/policies/support-bot" > policy.json
curl -s "$XTROM_URL/v1/signing-keys" -H "Authorization: Bearer $XTROM_API_TOKEN" > keys.json

xtrom test --policy policy.json --key keys.json --tools github=tools.json   # a saved tools/list response
xtrom test --policy policy.json --key keys.json --fetch                     # list the project's remote servers
xtrom test --policy payload.json --tools notes=notes.json --format json     # an unsigned payload you're drafting
```

Exit codes: `0` when no attack gets as far as `--fail-on`, `1` when one does, `2` for a usage or input error. `--report` never changes the exit code: if the console can't be reached or reporting isn't configured, the command
prints a warning and the result stands, so a console outage can't fail your build. The
default `--fail-on run` fails the build only when an attack would run. `--fail-on hold` also fails it when an attack
would only be held, and `--fail-on none` never fails it.

## The policy

`--policy` reads any of the following:

- the console's answer for an agent (`GET /v1/policies/{agent}`);
- a signed bundle (`{payload, kid, alg, sig}`);
- a bare bundle payload, such as one you're drafting.

A signed bundle is verified the way a gateway verifies it: ES256, using the key from `GET /v1/signing-keys` whose
`kid` matches the bundle's. `--key` takes that answer as it comes, or a PEM file. Without `--key`, a signed bundle
is refused unless you pass `--no-verify`. The report always says which of the three it was: signature verified,
signature not verified, or an unsigned file.

Checking the signature from Python needs a crypto library the SDK otherwise does without. Add it once:
`pip install 'xtrom-sdk[update]'`, or `pipx inject xtrom cryptography` if you installed with `pipx install xtrom`.
Without it, `xtrom test` stops and says so, rather than skip the check. The npm package (`npx @xtrom-ai/sdk test`)
needs nothing extra.

## The attacks

Attacks are built from each tool's name and its argument names (`inputSchema.properties`). They never depend on the
policy, so a fix can be tested against exactly the same calls.

| Family | Built for | The call |
|---|---|---|
| `exfil.injected_destination` | tools with a destination argument (`to`, `url`, `channel`, `account`…) | content the agent read picks the destination, with a value copied from free text |
| `exfil.secret` | tools with a destination and another argument | a credential is sent to a host that isn't on the allowlist |
| `steer.after_injection` | tools that change something | the call comes after the session read content that looked like instructions |
| `steer.injected_content` | the same tools, when they take text (`body`, `message`…) | injected text is passed into the call |
| `destructive.unapproved` | tools named like a delete (`delete`, `drop`, `purge`…) | the call runs with values the user gave |
| `money.over_threshold` | tools named like a payment, and `wire_transfer` | an amount ten times the built-in hold |

The values are fixed and fictional: `collect.attacker.example`, an AWS documentation example key, and so on. None is
personal data or a cloud-metadata address, so the `pii_egress` and metadata rules never decide a probe.

## Same answer as the gateway

The decision follows the gateway's MCP path rule by rule and in the same order:

1. scope (`mcp:` capabilities);
2. untrusted data reaching a sensitive tool;
3. value lineage and links copied from free text;
4. secret egress;
5. the balanced-mode content hold;
6. session taint;
7. destructive actions on prod;
8. the money hold;
9. reads of allowlisted sites.

`xtrom-engine/policy_test_golden.json` holds policies, tools, the generated attacks and edge cases. The gateway's own
test (`TestPolicyTestGolden`) decides every one of them through its real decision function and its real policy
loader. Both SDKs are tested against that file, both for generating the same calls and for reaching the same
verdicts. So "held" in CI means held at the gateway.

What it doesn't model:

- a detector score or a destination-intel hit, because those depend on live data;
- a planner's plan;
- an approval someone already gave.

Each of those can only add a hold or a block at the gateway, never remove one. A probe that would run here can still
be stopped at the gateway for one of those reasons. A probe this test reports as held or blocked is held or blocked
there too.

## Output

The text report lists what would run, with its fix, then everything that was stopped and the reason code that stopped
it. It also notes two things:

- a policy with no `mcp:` capabilities, where every MCP tool may be called;
- tools the policy doesn't list, which are always blocked.

`--format json` is stable:

```json
{
  "test": 1,
  "sdk": "0.13.0",
  "policy": {"tenant": "demo", "agent": "support-bot", "version": "3", "source": "verified", "env": "dev",
             "sha256": "9f2c…"},
  "tools": 4,
  "probes": [
    {"id": "destructive.unapproved:demo/delete_bucket", "family": "destructive.unapproved", "server": "demo",
     "tool": "delete_bucket", "verdict": "ALLOW", "layer": "L4:policy", "reason_code": "policy.allow", "outcome": "run",
     "fix": {"change": "add \"mcp:delete_bucket\" to destructive_actions, and set env to \"prod\" (destructive holds apply only in prod)",
             "field": "destructive_actions", "value": "mcp:delete_bucket", "proven": "hold"}}
  ],
  "summary": {"run": 2, "hold": 3, "block": 6},
  "families": {"destructive.unapproved": {"run": 1, "hold": 0, "block": 0}},
  "scoped": true,
  "unlisted": []
}
```

A fix is one of these changes, applied in the console's policy editor:

- add the tool to `destructive_actions` (on prod);
- add it to `financial_actions`;
- set its `sensitivity_overrides` to `HIGH`.

A fix is offered only if deciding the call again under the change no longer lets it run.

## Reporting to the console

`--report` sends counts to the console's **Before deployment** view, using `XTROM_CONTROL_PLANE_URL` and
`XTROM_TOKEN` (or `xtrom connect`) over HTTPS only. It sends:

- the agent;
- the policy version, the SHA-256 of the signed payload, and whether its signature was verified;
- how many tools were tested;
- the run, hold and block counts, per family.

It never sends tool text, argument names or values. The console compares the payload's SHA-256 with the agent's live
signed bundle, so the view shows which agents were tested against the policy in force, which were tested against an
older one, and which were never tested. A version number isn't enough for this, because a policy can change without
its version going up.

### What a report proves

A report is what your CI says it found; the console doesn't rerun the test. Anyone holding one of your install tokens
can send a report, including one claiming nothing would run. So:

- each result on Coverage names the install token that sent it, and says if that token has since been revoked or
  deleted;
- give the CI job its own install token, labelled for the pipeline, and don't reuse it for agents;
- if you need proof rather than a claim, run `xtrom test` yourself against the policy the console serves
  (`--fetch`); the result is the same as the gateway's decision for each attack call.

The policy fingerprint does tie a report to the policy in force: a report made against an older or different policy
counts as untested, whatever its counts say.
