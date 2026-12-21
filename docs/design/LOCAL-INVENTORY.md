# Local inventory: what developer machines have set up reaches the console

Status: built, 2026-11-13. The base for endpoint agent control.

## The problem

`xtrom discover` lists the MCP servers configured on a machine, and the hook knows which coding agents are
installed there. Neither reaches the console. A security lead can see what hooked agents *did*, but not:

- which coding agents are installed on developer machines but not hooked (they act with no oversight);
- which MCP servers those agents can call, and which of them run outside every hook;
- which servers carry risk in their setup: a remote endpoint, credentials in the config, an unpinned
  package pulled at launch.

A security team needs this view before it can decide what to protect first. It is also the inventory that a
later "which agents may run here" control needs.

## The journey

1. A developer runs `xtrom install` (already the case for every hooked machine). Nothing new to do.
2. On its next run the hook's shipper reports the machine's inventory, then again only when it changes or
   once a day, so a machine that goes away ages out.
3. The security lead opens **Agents → Discovered**. Under the identity list, a new section **On developer
   machines** answers two questions:
   - **Coding agents**: each agent, how many machines have it, how many are hooked. "Cursor: 12 machines,
     9 hooked, 3 not hooked", with the command that fixes it (`xtrom install --agent cursor`).
   - **MCP servers**: each server (grouped by name and what it runs), where it runs (local command or
     remote host), on how many machines, how many of those are covered by a hook, and its risk notes.
     Uncovered and risky servers sort first.
4. The scope is stated plainly: "Reported by N machines with the Xtrom hook. Machines without it can't
   report and aren't shown." Counts are never presented as the whole estate.

The identity list, its views and its KPI band are unchanged: machines and servers are not identities, so
they get their own section and counts, and the existing totals stay true.

## What leaves the machine (minimum, by design)

| Field | Sent | Never sent |
|---|---|---|
| Machine | the short host label the hook already uses in attribution, and the install's stable id | user name, full hostname, IP |
| Coding agent | adapter id (claude, cursor, codex, gemini, windsurf, copilot) and whether an Xtrom hook from either SDK is installed for it | config contents |
| MCP server | name; which agent's config and scope (user or project); transport; for a remote server its scheme and host only (hosted MCP URLs often carry the credential in the path); for a local one the launcher name only (`npx`, `uvx`, `node`, `docker`…) and, for package launchers, the package name; risk notes as fixed codes | URL paths, arguments, env values, env key names, headers, query strings, userinfo, file paths |

Risk notes are codes, not free text: `remote` (network endpoint), `plain_http` (remote over http to a
non-loopback host), `secret_env` (an env key that looks like a credential), `static_auth` (static auth
headers in the config), `unpinned_package` (a package launcher with no version, so whatever is published
next runs).

A hook only covers MCP calls made by the agent it is installed in, so a server counts as **covered** on a
machine only when every agent whose config holds it there is hooked: one unhooked agent with the same server
reaches it with nothing in the way. VS Code's MCP servers have no hook and are
always uncovered.

## Mechanics

- **Both SDKs** (Python and TS local hooks) build the same inventory from the same configs, held to a shared
  golden fixture (a fake home directory → identical JSON). Config sources: Claude Code (`~/.claude.json`,
  its per-project entries included), Cursor, Codex, Gemini CLI, Windsurf, Copilot CLI and VS Code.
- **Wire:** a new record kind `local_inventory` on the existing ingest path, sent with the install token
  like heartbeats. Validated strictly and bounded (agents ≤ 16, servers ≤ 300, every field by pattern
  and length); an unknown code is rejected, not stored.
- **Cadence:** the shipper sends it when its fingerprint changed since the last send, or 24 hours passed.
  Building it reads a handful of small files; it never blocks or fails the hook.
- **Storage:** the latest inventory per install replaces the previous one (no history). Installs that have
  not reported for 30 days are left out of every count.
- **API:** `GET /v1/discovery/local` (read permission): totals, coding agents, MCP servers aggregated across
  machines (up to 3 machine labels each, plus a count).

## Done when

- A machine with the hook reports its inventory and it appears in the console within one shipper run.
- Python and TS produce identical inventories for the golden home directory.
- Nothing from the "never sent" column leaves the machine (a test feeds configs full of secrets and checks
  the wire record).
- Counts stay true: a machine that stops reporting ages out after 30 days, and the identity list's totals
  are unchanged.

Self-reported: an install token can describe any machine, as it can for heartbeats. The inventory is evidence
for Discovery and never an input to enforcement. A hook installed only at project scope is reported as not
hooked (the machine-wide answer); the agent's own decisions still show it acting through Xtrom.

## Not in scope

Blocking agents or servers, MCP servers' tool definitions on machines (the gateway already pins
those it proxies), machines without the hook (MDM-based collection is a later option).
