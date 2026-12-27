# Containment that stops the agent

Status: design, 2026-11-18.

## The problem

Every automated or manual containment action recorded intent and changed nothing an agent runs into:

| Action | What it did | What the agent saw |
|---|---|---|
| Quarantine (console, SOC playbook) | identity status `quarantined`, revoke JIT grants | nothing: no gateway, SDK or extension reads the status, and no grants exist in a deployment (H7) |
| Contain-on-block (active) | revoke JIT grants | nothing, for the same reason ("no live credentials to revoke") |
| SOC step-up | a held-call record with no timeout, "next sensitive action" | nothing: the gateway never consults it; it sat in Approvals forever |

The console offered "Quarantine the agent (reversible)" and then showed it contained.

## Design: held agents in the signed directive

The signed settings directive (`app/directive.py`), which every gateway already pulls and verifies and every
SDK already receives on each ingest response, carries the workspace's held agents:

```json
"held_agents": [{"agent": "svc-billing", "mode": "block"}, {"agent": "svc-ops", "mode": "hold", "until": 1795000000}]
```

- **`block`** (quarantine): every call by the agent is refused, `L0:quarantine` / `agent.quarantined`.
- **`hold`** (SOC step-up): every call by the agent waits for a person (`STEP_UP`, `agent.held`) until `until`.
  Each held call becomes an ordinary approval, so a responder lets the legitimate work through one call at a
  time while the incident is open.

Rules:

- **Signed, never loosened by a replay.** The list is part of the signed payload; the gateway's rollback guard
  refuses an older directive, so a captured directive from before the quarantine can't release it. Release is
  a new signed directive.
- **Tightening wins over loosening, except break-glass.** A held agent is held in monitor mode too (monitor
  rolls out policy; a quarantine is a deliberate stop). The kill switch still lets everything through: it is the
  documented way to take Xtrom out of the path, and it is audited. To stop every agent at once, kill switch or not, see
  [STOP-ALL-AGENTS.md](STOP-ALL-AGENTS.md).
- **Kept offline.** The kept directive carries the list, so a restart during an outage keeps the agent held.
- **Fast enough.** The directive is re-signed when the list changes; gateways pull every 30 s (`304` when
  unchanged) and SDKs see it on their next ingest response. The control plane caches the list per workspace
  for 5 s.
- **Bounded.** At most 5,000 held agents per workspace in the directive.

## What sets and clears it

| Action | Status | Directive |
|---|---|---|
| Quarantine (console or playbook) | `quarantined` | `block` until released |
| Contain-on-block, active | `quarantined` (in the same commit as any grant revocation; the per-hour breaker still caps it) | `block` |
| SOC step-up | `held` with `until` (1 h) | `hold` until then; no more held-call record without a timeout |
| Release (console, containment rollback) | `active` | removed |

Containment rollback now checks that the action it rolls back is a containment of that agent.

## Enforced by

- Gateway: `/v1/authorize`, the MCP proxy and the AgentCore hook, right after the kill-switch check.
- Python and TypeScript SDKs: a guarded call by a held agent is refused (`BlockedError`) or needs approval
  (`StepUpRequired`), with the directive verified when the SDK is pinned to the policy key.

## Proof

- Control plane: quarantine, contain-on-block and step-up put the agent in the signed directive; release
  removes it; the directive is re-signed.
- Contract: the control plane's signed directive with held agents verifies and is enforced by the gateway.
- Gateway and SDKs: a quarantined agent is refused even in monitor mode, others are unaffected; an older
  directive can't release it; a held agent's calls become STEP_UP until `until`.
