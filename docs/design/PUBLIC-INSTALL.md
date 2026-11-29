# Public install and local mode with no account

Status: built, 2026-11-26.

## Why

A developer who hears about Xtrom today can't try it: the SDKs and the coding-agent hook install only from a
workspace console (`/pkgs`), so the first step is an account. Every tool developers adopt installs in one
command and works before any sign-up. Rival MCP gateways are free.

What already works (checked 2026-11-26, sandboxed home, no account): `xtrom install --agent claude` wires the
hook into Claude Code; decisions are made locally by the engine (a harmless `ls` runs, a command sending an AWS
key to an unknown host is denied with the reason); every decision is written to `~/.xtrom/local/audit.jsonl`
(metadata only: time, coding agent, tool name, verdict, reason code, and the hostnames of untrusted sources the session read; never arguments, commands or output). Nothing is sent anywhere. Connected, only coarse source tags (`web`, `mcp:jira`) leave the machine, never a host.

What doesn't:
1. The packages aren't on PyPI or npm.
2. There's no way to see what Xtrom did locally: the audit log has no reader.
3. `xtrom status` prints raw JSON; `xtrom install` prints one line and says nothing about what is protected,
   that it runs locally, or what to do next.
4. `--agent claude-code` is refused (only `claude`), though Claude Code's own name is the one people type.
5. Connecting later is hidden inside `install --url --token`.

## The journey

1. `pipx install xtrom` (or `uvx xtrom install`) or `npx @xtrom-ai/sdk install`.
2. `xtrom install` finds the coding agents on the machine and says, in a few lines: which agents are protected,
   that decisions are made on this machine and nothing is sent, and the next commands (`xtrom log`,
   `xtrom status`, `xtrom connect`).
3. The developer works as usual. A risky call is denied inside the coding agent with the reason.
4. `xtrom log` shows what was stopped or allowed, newest first, in words (`--all`, `--since 1h`, `--json`).
5. `xtrom status` says per agent: protected or not, enforcing or monitoring, local only or reporting.
6. When the team wants the console: `xtrom connect --url … --token-stdin` turns reporting on; nothing else
   changes on the machine. `xtrom connect --off` turns it off again.

## Rules

- **No account, no network.** Local mode makes no outbound call: no telemetry, no update check, no analytics.
  The only network use is what the developer turns on (`connect`, self-update from the console).
- **Same enforcement.** Local mode is the same engine and the same hook as a connected install; connecting only
  adds reporting and the workspace's policy.
- **Metadata only, also locally.** `xtrom log` shows what the audit log holds; arguments, command text and tool
  output are never written there, so they can't be shown.
- **Machine output stays stable.** `--json` on `status` and `log` is the contract for scripts; the default
  becomes words. (`status` printed JSON before: the change is in the changelog, and `--json` restores it.)
- **Both CLIs alike.** Python and TypeScript accept the same commands, flags, agent names and aliases, pinned by
  the existing agent-parity test plus new tests for `log`, `status` and `connect`.

## Install commands, per place

Until the packages are on PyPI and npm, every command installs from an environment's own `/pkgs/` (served with
checksums). Python goes into its own venv at `~/.xtrom/venv`: a bare `pip install` is refused by Homebrew and
recent Linux Pythons (PEP 668), the hook runs that venv's interpreter by absolute path, and the hook's tamper
guard keeps agents out of `~/.xtrom`. The install summary prints the command path that works on that machine.

| Place | Shows | Environment |
|---|---|---|
| Website `install.html` | no-account install from the public registries (`pip install xtrom` in a venv, Windows PowerShell, `npx -y @xtrom-ai/sdk install`), then `log`, `status`, `connect`; the console's `/pkgs/` named for air-gapped or pinned installs (since 2026-11-27, when the packages went public) | written with production hosts; on `alpha.xtrom.ai` `site.js` rewrites them to the alpha console and API |
| Console › Connect | the same install with `--url <this console's API> --token-stdin`; "already installed? use `connect`" | production (`console.xtrom.ai`) installs from PyPI/npm (`pip install xtrom-sdk`, `npx -y @xtrom-ai/sdk`); any other console (alpha, local) installs from its own `/pkgs/`, because it serves unreleased builds from main |
| Console › Discovery (no machine yet) | a button to Connect, and `xtrom connect` for machines already running locally | n/a |

The website must deploy after the production release that ships `xtrom log` and `xtrom connect` (production
`/pkgs/` serves the released SDK). Once the packages are public, the website and Connect switch to
`npx @xtrom-ai/sdk install` and `pipx install xtrom`; Connect keeps the `/pkgs/` path for air-gapped installs.

## Packages and publishing

| Registry | Package | Holds |
|---|---|---|
| PyPI | `xtrom-engine` | the decision engine (the SDK depends on it) |
| PyPI | `xtrom-sdk` | SDK, adapters and the `xtrom` CLI |
| npm | `@xtrom-ai/sdk` | TypeScript SDK and the `xtrom` CLI (engine built in) |
| PyPI | `xtrom` | the short name: no code, installs `xtrom-sdk` at the same version (`xtrom-alias/pypi`). npm has none: it refuses `xtrom` as too close to `xterm` (2026-11-27), so npm uses `npx @xtrom-ai/sdk install` |

- **Trusted publishing, no long-lived tokens.** `publish.yml` (dispatched by the Release workflow on the tag)
  already had PyPI/npm jobs, off behind the `PUBLISH_SDK` variable since an earlier self-hosted-only stance.
  They now: build once and run `scripts/check_packages.py` (`packages-check`), upload exactly those files via
  PyPI Trusted Publishing with PEP 740 attestations and npm trusted publishing, staged for approval (npm provenance
  needs a public source repository, so it is off while this one is private; the old
  `NPM_TOKEN` is no longer used), and upload only for a Release run by someone in `SDK_PUBLISHERS`, from the `registries` environment (`v*` tags
  only). The free plan has no approval rule for private repos, so that allowlist is the gate (`SUPPLY-CHAIN.md`). CI runs the
  same check on every change (`packages` job, `make test-packages`). xtrom-jit and xtrom-benchmark are no
  longer in the public upload: they aren't part of the developer install and aren't checked.
- **Typosquatting.** Publishing under the names the website gives, with provenance, is the defence; the
  console's `/pkgs` path stays for air-gapped and enterprise installs that pin hashes.
- **Verification** is documented in `SUPPLY-CHAIN.md` next to the existing image signatures.
