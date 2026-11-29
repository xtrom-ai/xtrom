# Destination intel, enforced inline

Status: design, 2026-11-18. Built in two phases.

## The problem

Destination intel was a fixed list of about 50 exfiltration domains plus each workspace's own indicators,
matched **after the fact** at ingest: an agent sending secrets to a known paste site or callback domain was
allowed, and the match only appeared later as a detection. The threat-feed module was built and unused.
Premium vendors enforce intel inline, from continuously updated feeds, with categories and newly-registered
and generated-domain signals.

For agents, the primary control stays **default-deny egress per agent** (the egress proxy and the policy
allowlist): an agent's legitimate destinations are few and known. Intel is the second layer, for what an
allowlist that is too broad, or a tool that reaches anywhere, lets through.

## Phase 1 (this change): a signed intel bundle the gateway enforces

The control plane builds, per workspace, an intel bundle, signs it like a policy bundle (schema
`xtrom.intel/1`, tenant, `signed_at`, rollback guard), and serves it to gateway tokens on
`GET /v1/gateway/intel` (`ETag` / `304`). It contains destination fingerprints only (the first 32 hex of
sha256 of the lowercased host, the same fingerprint decisions already carry), never hostnames, so the
bundle reveals nothing about a workspace's own indicators beyond what a guess could confirm.

| Source | Category | Action at the gateway |
|---|---|---|
| The workspace's own indicators (console / API) | `tenant_indicator` | **block** |
| Curated: paste sites and anonymous file drops | `file_drop` | **hold** for a person |
| Curated: request catchers, out-of-band callback domains | `callback` | **hold** |
| Curated: public tunnels | `tunnel` | **hold** |
| Feeds (phase 2): malware, phishing, C2 | `malware`, `phishing`, `c2` | **block** |

The gateway checks **every destination host** a call names (not only the first), and each host's registrable
root (so `abc123.oast.fun` matches `oast.fun`), on `/v1/authorize`, MCP and AgentCore calls and the egress
proxy:

- `block` → `BLOCK`, layer `L2:intel`, reason `intel.known_bad_destination`. No approval can turn it into an
  allow.
- `hold` → an allowed call becomes `STEP_UP`, reason `intel.risky_destination`, approvable like any hold
  (one call, the session, or a time window to that destination). A destination the agent's policy explicitly
  allowlists is not held: the customer already decided.
- Monitor mode records them as would-blocks, like every policy decision.

Freshness and failure: the gateway refreshes every 10 minutes and keeps the last verified bundle on disk
(`XTROM_INTEL_CACHE_FILE`). Intel only tightens, so an unreachable control plane or an invalid bundle keeps the
last one; a bundle older than the one in force is refused.

Ingest-time matching stays: it stamps `intel` on decisions from SDKs and older gateways for detections.

## Phase 2 (needs a decision): feeds

Superseded by `THREAT-INTEL-FEEDS.md` (licensed, bring-your-own and custom feeds); kept for history.

Every candidate feed needs an account or a licence, so each is chosen before we connect it:

| Feed | What it adds | Access |
|---|---|---|
| abuse.ch URLhaus / ThreatFox | malware distribution, C2 (updated every few minutes) | free Auth-Key under fair use; commercial use may need their paid API |
| Spamhaus DBL / ZRD | spam, phishing, malware domains; zero-reputation (newly observed) domains | commercial licence |
| A newly-registered-domain feed | domains registered in the last days | commercial |
| Agent-specific categories we maintain | unapproved AI services, personal cloud storage | ours |

The design for each: a scheduled control-plane job pulls the feed with a key from Secrets Manager, normalises
to fingerprints with a category and expiry, and writes a compiled global set (S3, versioned) that the bundle
builder merges in; feed health (age, count, last error) is shown on the Enforcement page, and a feed older than
its freshness target raises an alert. False positives go through the existing dispute flow. Cross-customer
learning (the threat-feed module) comes after there are customers to learn from.
