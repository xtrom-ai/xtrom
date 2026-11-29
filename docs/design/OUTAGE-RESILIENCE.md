# Enforcement that keeps working when Xtrom is down

Status: design, 2026-11-17. Makes one of our proof points (PROOF-POINTS.md) true for gateways, not only SDKs.

## The problem

We want to say "works when we're down". Today that is true for the SDKs and coding-agent hooks (policy is
local), and only for **five minutes** for gateways:

- a gateway refreshes its signed policy bundle from the control plane; if it can't for longer than
  `XTROM_POLICY_MAX_STALE_SECONDS` (default 300), `/v1/authorize` and `/mcp` refuse every call (`fail_closed`);
- so a control-plane outage longer than five minutes stops every agent behind every gateway.

Failing closed is the right default for an **unverified** policy. It is the wrong default for a policy that is
**signed, verified and merely old**: nothing about it became less trustworthy because our API is unreachable.
The customer's availability should not depend on ours, and a security buyer will test exactly this.

## Design: last-known-good signed policy, with an explicit validity window

1. **Two clocks, not one.**
   - *Freshness* (`max_stale`, 5 min): how long a gateway trusts its cache without trying to refresh. After it,
     the gateway keeps retrying in the background and reports "policy stale" in its heartbeat and metrics.
   - *Validity* (new, `max_offline`): how long a **signed, verified** bundle may keep being enforced while the
     control plane is unreachable. Default **24 hours**; the workspace can set 1 h to 7 days. After it: fail
     closed, as today.
2. **The validity window is signed.** The control plane puts `valid_until` (signed_at + the workspace's
   `max_offline`) into the bundle payload. A gateway can't be configured locally to trust a bundle longer than
   the workspace allowed, and a replayed old bundle is still refused by the existing rollback guard.
3. **The same for everything enforcement reads.** Allowances, the settings directive (kill switch, monitor
   mode) and agent sign-in keys (IDP-AGENT-IDENTITY.md) follow the same rule. One exception, in the safe
   direction: **monitor mode and the kill switch expire at their own `expires_at`** whatever the outage, so
   being offline can only end a loosening early, never extend it.
4. **Restart while offline.** Today a gateway that restarts during an outage has no policy and refuses
   everything. The gateway writes the last verified bundle (and directive) to a local file (a mounted volume in
   Helm, ECS ephemeral storage) and, on start, loads it **only after re-verifying its signature and validity
   window**. No file, invalid signature, or expired → fail closed, as today. The window counts from no later
   than the bundle's signature (the file's fetch time is not signed), and Xtrom re-signs every active bundle
   within a quarter of its window, same content and version, so the signing time means "still in force then".
   A genuine but old, looser bundle written back into the file is past its window and refused. (Security
   review, 2026-11-18.)
5. **Visible.** Heartbeats report `policy_offline: offline | expired` with `policy_offline_until` (absent when
   fresh). The fleet
   view shows "Running on last-known-good policy, valid until 14:00". Decisions made offline carry
   `policy_offline: true` so evidence shows they were made on the cached version (they stay replayable: same
   bundle, same verdict).

**Who may lengthen it.** A longer window is a loosening: a gateway cut off from Xtrom keeps enforcing its last
policy longer, and a tightening or the kill switch can't reach it meanwhile. Lengthening needs admin or owner
and a reason, and is audited (`settings.offline_window_lengthened`, before and after); shortening is free, and
break-glass may only shorten.

## What does not change

- Unsigned, invalid or rolled-back policy still fails closed, immediately.
- Audit events buffer locally (bounded) and ship when the control plane returns; the S3 audit sink, when
  configured, keeps writing directly in the customer's account.
- Approvals can't be granted while offline (they need the control plane); holds stay holds.

## Done when

- Gateway tests: control plane down for longer than `max_stale` keeps enforcing the cached signed bundle;
  past `valid_until` fails closed; a restart loads the cached file only with a valid signature and window;
  monitor mode expires on time while offline.
- Chaos test (`chaos/`): kill the control plane for 30 minutes under load; zero calls refused for staleness,
  every verdict identical to the online run.
- Fleet view and heartbeats show the offline state.
