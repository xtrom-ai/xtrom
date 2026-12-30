# What Xtrom guarantees

## Guaranteed

For every tool call that goes through an Xtrom SDK, hook or gateway:

- **Untrusted data can't steer a sensitive action.** Data from web pages, files, tool output or other agents is tracked.
  When it reaches a sensitive action, the call is refused or held for a person, unless your policy or an approval
  already allows it.
- **Secrets Xtrom recognises can't leave** for a destination your policy doesn't allow.
- **An agent can only use the tools its policy grants.**
- **The decision is deterministic.** The same policy, call and session state give the same answer. No model makes the
  decision, and a risk score can only make it stricter.
- **Errors refuse the call.** A malformed request, an invalid policy signature or an engine error is a block.

## Exceptions by design

- **Control plane unreachable:** a gateway keeps enforcing its last verified signed policy for the offline window your
  workspace sets (1 hour to 7 days, 24 hours by default). After that it refuses every call.
- **Monitor mode** records each decision and lets the call run. It needs a reason and an end time. Quarantines, tool
  integrity and the block on cloud-metadata addresses still apply.
- **Enforcement bypass** (called the kill switch in the API) lets every call run. It is for emergencies, is audited and ends
  on its own.
- **Stop all agents** is the opposite: once an SDK, hook or gateway has the stop, it refuses every call until a person
  releases it. It doesn't undo or interrupt a call that already started.

## Not covered

- Traffic that doesn't go through an SDK, hook or gateway. Force agent traffic through the gateway, and check it with
  `xtrom-gateway/scripts/verify_egress.py`.
- Secrets that have been split up or rewritten, or that Xtrom doesn't recognise. Keep the destination allowlist short.
- What an approver decides. A held call is only as safe as the person's review.
- What a script or program does after an agent is allowed to run it. Pair the coding-agent hook with your agent's sandbox.
- The project's own code, including its `node_modules` packages and any git repository checked into it. After outside
  content the hook asks before writes outside the project and to the files that decide what trusted tools run (git's
  files, shell startup files, PATH folders, virtual environments, agent and editor settings), but code the project
  already holds runs as the project's.
- Quarantining one agent doesn't reach the coding-agent hook. Use Stop all agents for those.
- Policies written in OPA or Rego.

Detection is advisory and is not a guarantee. Rely on policy to stop a call.

The Rust engine is a library with the core rules only. For the full set, use an SDK or the gateway.
