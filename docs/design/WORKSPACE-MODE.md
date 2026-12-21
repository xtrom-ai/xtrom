# Workspace mode: one switch that every agent obeys

Status: design, 2026-11-11. Decisions on 2026-11-11 (below).

## The problem

Settings → Enforcement mode and the 7-day risk assessment both promise "monitor: every verdict is
recorded, every call goes through". Nothing in the data plane reads the setting:

- the gateway polls `GET /v1/settings` every 30 s but honours only the kill switch (`enforcement_enabled`);
- local SDK hooks take their mode from the install config (`xtrom install --monitor`);
- library sessions take it from code (`Session(mode=…)`).

So switching to monitor changes reports and labels, and blocks continue. A customer rolling out, or
running an assessment, is told nothing is blocked while agents are being blocked; one switching back
to enforce believes protection resumed when it never stopped (or never started, for a host installed
in monitor).

## Decisions (2026-11-11)

1. **The Settings switch is real** for every agent that reports to Xtrom.
2. **Monitor expires.** The admin chooses 1, 7 or 30 days (default 7); it reverts to Enforce on its own.
3. **The workspace wins**, over the install config and over a host's `XTROM_MODE`, in both directions.

## Behaviour

**Switching to Monitor** (Settings, or starting an assessment) needs admin or owner, a reason and a
duration. It is audited (`settings.workspace_mode`), raises a high-severity alert, and stores
`enforcement_mode: "monitor"` with `enforcement_mode_expires_at` and `enforcement_mode_reason`.
Break-glass can never select it (already tighten-only). Switching to Enforce is open to anyone who can
change settings, takes effect at once, and is audited.

**Expiry.** Every reader treats a monitor whose `enforcement_mode_expires_at` has passed as enforce.
The upkeep job also writes the revert back (audited as `settings.workspace_mode_expired`) so Settings
shows the truth. An assessment sets the expiry to its own end.

**How each agent learns it, and when it applies:**

| Agent | Channel | Applies within |
|---|---|---|
| Gateway (`/v1/authorize`, MCP proxy, egress proxy) | its existing settings poll | 30 s |
| Local SDK hooks (Python, TS) | the ingest/heartbeat response the shipper already receives | the next report (≤ 60 s while active) |
| Library sessions (Python, TS) | the reporter's ingest/heartbeat response | the next report (≤ 60 s) |

The control plane returns `workspace_mode: {mode, expires_at}` on every ingest response (one settings
read, no new endpoint, no new polling).

**What monitor does in an agent:** the full decision is still computed and recorded with
`mode: "monitor"` and its real verdict; the call goes through. It is not the kill switch (which skips
the decision entirely and stays a separate 24-hour emergency control).

**What monitor never relaxes** (security review, 2026-11-12): fail-closed refusals (a stale policy), the
gateway's cloud-metadata dial guard and the engine's refusal of cloud metadata and link-local destinations
(`egress.cloud_metadata`), and MCP tool integrity (a rug-pulled or poisoned tool stays
quarantined). Monitor is for policy rollout; those are attack controls, and only the kill switch relaxes
tool integrity.

**Upgrade:** the workspace defaults to Enforce, and it wins, so a host installed with `--monitor` starts
enforcing once its SDK is updated, unless the workspace is switched to Monitor first.

**Fail-safe rules** (an agent may only loosen on fresh, explicit instruction):

- Monitor applies only while it is fresh (gateway: settings max-stale, 5 min; SDKs: received in the
  last 15 min) and unexpired. Stale or expired monitor → enforce.
- Enforce, once received, sticks until the workspace says otherwise.
- An agent that has never heard from the workspace (offline install, first run) uses its local config.
- `XTROM_DEV_OVERRIDES` keeps working only when the workspace is unknown.

**Visibility.** Heartbeats already carry `mode` and `mode_source`; `mode_source` gains `workspace`.
Coverage shows each enforcement point's effective mode and its source, so an admin sees the switch
land, and which agents haven't reported since.

**Copy that changes:** Settings (duration, reason, "applies to gateways within 30 s and SDK agents on their
next report"), the assessment confirmation, the monitor banner (with the revert date), Overview's next
action.

## Signed for agents (2026-11-16)

The ingest response also carries `directive`, the same signed enforcement directive gateways read from
`/v1/settings` (app/directive.py; cached in settings, so KMS signs once per change). An SDK with
`XTROM_POLICY_VERIFY_KEY` and `XTROM_TENANT` takes the mode only from a directive that verifies, names its
tenant and is no older than the last one accepted, and enforces otherwise; without the key it reads
`workspace_mode` over TLS as before (no install breaks). The local hook reads the mode its shipper already
checked from a file only the user can write.

## Out of scope

Per-agent or per-profile mode (profiles already have their own kill switch); the browser extension and
the standalone Rust engine (not connected to workspace settings; documented as such).

## Done when

- Switching to monitor in Settings makes a gateway allow a call it blocks in enforce, within 30 s, with
  the decision recorded as monitor; same for the Python and TS hooks and sessions on their next report.
- Expiry reverts every agent without anyone acting, and Settings shows it.
- Stale or tampered-absent instruction never loosens: tests cut the control plane off mid-monitor.
- `enforcement_posture` then reflects what agents did, and every surface agrees.
