# Stop all agents

One switch, in the console, that refuses every call by every agent in a workspace until a person releases it. It works
without the agent's cooperation, and without knowing which agent is the problem.

| Control | What it does |
|---|---|
| **Stop all agents** | Refuses every call by every agent |
| Quarantine ([CONTAINMENT-ENFORCEMENT.md](CONTAINMENT-ENFORCEMENT.md)) | Refuses every call by one agent |
| Kill switch (`enforcement_enabled: false`; the console calls it the enforcement bypass) | The opposite: takes Xtrom out of the path, and every call runs |

## How it travels

The signed settings directive carries `"stop_all": true` while the stop is on, and no such field otherwise. It is
verified and protected against replay like the rest of the directive.

A refused call is a `BLOCK` with layer `L0:stopped` and reason code `workspace.stopped`.

## Order

A stop is checked before everything that could let a call through. It outranks the kill switch, monitor mode, approvals
and plans.

In the SDKs, a stop or a quarantine that arrives while a call waits for a person's approval refuses that call too, even if
the person approves it.

It never goes stale. An SDK or gateway that loses the control plane stays stopped, and only a newer accepted answer
releases it. A gateway that keeps its last directive (`XTROM_DIRECTIVE_CACHE_FILE`) stays stopped through a restart.

## What it reaches

| Path | While stopped |
|---|---|
| `/v1/authorize`, MCP proxy, AgentCore hook | Every tool call is refused |
| MCP requests that aren't tool calls | Refused, except those that open, keep or list a session, so agents recover on release |
| LiteLLM and Portkey guards | Prompts and tool calls are refused |
| Egress proxy | New requests and tunnels are refused, except to the control plane, which is how a release is heard |
| Credential broker | No credentials are issued |
| Python and TypeScript SDKs | Every guarded call raises `BlockedError` |
| Coding-agent hooks | Every tool call is denied |

## How fast

- **Gateway:** at its next settings refresh, every 30 seconds by default (`XTROM_SETTINGS_TTL_SECONDS`).
- **SDK:** at its next report, which carries decisions within seconds and a heartbeat every 60 seconds.
- **A new process:** an SDK first hears of the stop in the answer to its first report, so a process that starts during a
  stop can run its first calls. A gateway asks before it serves. Put short-lived agents behind a gateway.
- **Coding-agent hook:** at its next report, seconds after a tool call. An idle agent hears of the stop when it next
  works, so its first calls can still run.

Every heartbeat sent while stopped carries `agents_stopped: true`, so the console can show which have confirmed.

Disconnecting a coding-agent hook from its workspace also drops the stop there, because nothing could release it later.

## What it doesn't do

- It doesn't reach a gateway or SDK that is already cut off from the control plane when the stop is made. The console
  lists these as not reporting.
- It doesn't undo or interrupt a call that already started, or close a tunnel that is already open.
- It doesn't reach an agent that isn't behind Xtrom.
- It doesn't revoke credentials issued earlier. Revoke those separately.

## Versions

Gateway 0.37.0, `xtrom-sdk` 0.10.0 and `@xtrom-ai/sdk` 0.12.0. Older ones ignore `stop_all`. For them the control plane
also ends the kill switch and lists known agents as quarantined, which older gateways and SDK sessions enforce. Older
coding-agent hooks enforce neither and must be upgraded.
