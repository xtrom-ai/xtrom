# Just-in-time credentials, shipped

Status: built, 2026-11-19. We decided to ship the broker rather than withdraw the claim.

## The problem

`xtrom-jit` is a tested Python library (policy check, STS mint, revoke, token-free events, a revoke-command
consumer), but nothing runs it: no package, no deployment, and the gateway never brokered a credential. The
console's grants, standing-secrets and revoke-now features and the connectors' `via=jit` attribution all work on
grant events that no deployment produced. Its AWS revoke denied every session of the role issued before a time,
so revoking one agent's credential cut off every other agent on that role (M4).

## Design

**Where it runs: in the gateway**, as a Go broker for AWS STS. The gateway already runs in the customer's VPC
with a task role, authenticates each agent, and reports to the control plane; a separate broker service would be
one more thing to deploy, patch and secure. The Python library stays the reference implementation (other
backends, tests).

**What an agent may get is configured in the customer's account** (`jit_roles` in the ECS module, `jit.roles` in
the Helm chart; `XTROM_JIT_ROLES` in the gateway), never by the control plane: a compromised control plane can't
hand an agent a role. Each entry: the agent, a name, the role ARN, an optional session policy (narrowing the
role further), and a maximum lifetime (≤ 12 h). The gateway's task role may assume exactly these roles and edit
exactly their inline revoke policy.

**Issue.** A signed-in agent calls `POST /v1/credentials {"role": "<name>", "ttl": <s>}` on the gateway:

- caller authentication is required (an unauthenticated gateway refuses: no caller, no credential);
- the agent must have an entry with that name; `ttl` within its maximum;
- a quarantined agent gets nothing; an agent on a SOC hold gets nothing (it may ask a person for the calls
  themselves);
- the gateway calls `sts:AssumeRole` with session name `xtrom-<grant id>` (unique per grant), the session
  policy, `DurationSeconds = max(900, ttl)` (the STS floor), and session tags naming the agent and grant;
- it returns the credentials to the caller once and never logs, stores or reports them;
- it reports a grant event (`issue`: grant, agent, role, the assumed-role session id, the access-key
  fingerprint, expiry), the control plane's existing grant ledger.

**Revoke one session, not the role (M4).** STS credentials can't be deleted. The gateway adds the session's
assumed-role id (`AROA…:xtrom-<grant>`) to a deny-all inline policy on the role, conditioned on `aws:userid`:
only that session stops working. Entries are pruned once their credential would have expired anyway, keeping the
policy small; past the inline-policy size limit the gateway falls back to the old deny-by-issue-time (whole
role), loudly. Every write is read back and retried until the entry is present (replicas edit the same policy).

**Where revocations come from.**
- The control plane's grant ledger already marks a grant `revoking` (console revoke-now, contain-on-block,
  quarantine). Gateways pull `GET /v1/gateway/revocations` (gateway token) every 15 s and apply those whose role
  they hold, then report `revoke`; the ledger flips to `revoked`. The existing reconciler re-drives stuck ones.
- A grant whose requested lifetime is shorter than the STS floor is revoked by the gateway when it ends.

**Unchanged and compatible.**
- Grant events keep their schema; `session_id` (the assumed-role id) is added. The connectors' CloudTrail
  attribution still requires the grant's role, key fingerprint and time window; it also recognises the new
  per-grant session names.
- Contain-on-block stays dry-run by default; armed, it now also revokes real credentials (one session each).
- Off-path detection: broker sessions now count as mediated (`via=jit`), as designed.

**SDKs.** `xtrom_sdk.credentials(...)` and `credentials(...)` in TypeScript fetch from the gateway with the
agent's own caller token.

## Proof

- Gateway: policy checks, quarantine/hold refusal, mint parameters, events without secrets, per-session revoke
  policy (add, prune, size fallback, read-back), revocation pull, proactive revoke for short lifetimes.
- Control plane: revocations route; ledger convergence; connector attribution for per-grant sessions.
- Contract: the gateway's real grant events are stored by the control plane.
