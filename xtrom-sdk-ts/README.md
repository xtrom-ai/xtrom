# @xtrom-ai/sdk (TypeScript)

Deterministic runtime enforcement for **JS/TS and MCP** AI agents, plus a one-command
hook for **coding agents**: Claude Code, GitHub Copilot CLI, Cursor, OpenAI Codex CLI, Gemini CLI,
Devin Desktop and Windsurf. The SDK implements the scoped TypeScript enforcement surface documented in docs/reference/GUARANTEES.md, including known parity limits.
Every guarded tool call is adjudicated by taint/IFC and policy, with optional fused detection
risk, and fails closed. Zero runtime dependencies.

## Protect your local coding agent

No account needed: decisions are made on this machine and nothing is sent anywhere.

```bash
npx @xtrom-ai/sdk install              # every coding agent found on this machine, user scope
npx @xtrom-ai/sdk install --agent cursor,codex   # or pick: claude (claude-code), copilot, cursor, codex, gemini, devin, windsurf, all
npx @xtrom-ai/sdk install --project    # this repo only
npx @xtrom-ai/sdk install --monitor    # observe first: audit only, never prompt
npx @xtrom-ai/sdk log                  # what Xtrom stopped (--all for everything, --since 2h, --json)
npx @xtrom-ai/sdk status               # what's protected (--json for scripts)
npx @xtrom-ai/sdk connect --url https://api.xtrom.ai --token-stdin   # optional: report to your team's console (--off stops)
npx @xtrom-ai/sdk discover | uninstall
```

Air-gapped or pinned installs use the tarball
your console serves (**Govern › Connect**, `/pkgs/npm/`, verified with `SHA256SUMS`; see `SUPPLY-CHAIN.md`).

| Agent | `--agent` | Hook config (user · `--project`) | "ask" verdict |
|---|---|---|---|
| Claude Code | `claude` | `~/.claude/settings.json` · `.claude/settings.json` | asks you |
| GitHub Copilot CLI | `copilot` | `~/.copilot/hooks/xtrom.json` · `.github/hooks/xtrom.json` | asks you |
| Cursor | `cursor` | `~/.cursor/hooks.json` · `.cursor/hooks.json` | blocked¹ |
| OpenAI Codex CLI | `codex` | `~/.codex/hooks.json` · `.codex/hooks.json` | blocked¹ |
| Gemini CLI | `gemini` | `~/.gemini/settings.json` · `.gemini/settings.json` | blocked¹ |
| Devin Desktop | `devin` | `~/.config/devin/config.json` · `.devin/config.json` | blocked¹ |
| Windsurf (before Devin Desktop) | `windsurf` | `~/.codeium/windsurf/hooks.json` · `.windsurf/hooks.json` | blocked¹ |

¹ These agents' hooks can't pause for a human, so Xtrom fails closed: the call is blocked and the
reason tells you to run it yourself in a terminal if you meant it. Codex asks you to trust new
hooks once: open Codex and approve Xtrom in `/hooks`. Windsurf has no web-fetch hook, so its
untrusted-input signal comes from MCP tools and `curl`/`gh` output.

`install` copies the runtime to `~/.xtrom/local/runtime/` and checks that it starts before
touching any agent's config. A hook that can't start would make most agents fail open, so a broken
copy is never installed. Each agent points at a small `/bin/sh` launcher. If node later
disappears (for example after an nvm upgrade) or the hook crashes, the launcher exits 2, which
every supported agent treats as a block: the call is stopped with the reason, never run unchecked.
To fix it, re-run `install` from a terminal, or run `uninstall`. `status` says "broken" (`status --json`: `runtime_ok`) per
agent.

| Situation | Verdict |
|---|---|
| Sending `~/.ssh/id_rsa`, `~/.aws/credentials` or an API key off the machine | **deny** |
| Writing to `~/.xtrom` (Xtrom's own config, state, runtime) | **deny** |
| Changing any coding agent's hook or permission settings | **ask** |
| After untrusted input (WebFetch, WebSearch, any MCP tool, `curl`/`gh` output): `git push`, `rm -rf`, MCP writes, and any shell command that isn't recognised local dev work (`python -c`, `aws`, `npm publish`, `/usr/bin/curl`, `$(…)`) | **ask** |
| Deleting a lot at once, even in a clean session: `rm -rf ~`, `DROP TABLE`, a force-push to main, `terraform destroy`, a cloud or database CLI's delete, an HTTP `DELETE` or GraphQL delete mutation to a remote API | **ask** |
| Edits, tests, builds, `git status`/`diff`/`commit`, `ls`, reads | allowed silently |

How it behaves:
- **Fails safe.** Unreadable state or a hook crash on a sink tool → ask.
- **Audit stays local.** The log is `~/.xtrom/local/audit.jsonl` (mode 0600). It records the
  verdict, reason code, matching rule and owner, never tool input.
- **Optional reporting.** `install --url … --token …` stores the credentials in
  `~/.xtrom/local/config.json` (mode 0600). The agent is denied access to that directory. Don't
  export the token in your shell profile: every command the agent runs can read it there. Only
  `https://` is accepted, except for `localhost`. The events sent to your console are
  metadata only.
- **Delivery is decoupled from the short-lived hook.** Each event is written to a local spool, and a
  single **detached background shipper** process delivers it with retry/backoff — so a tool call is
  never slowed or blocked by the network, and an undelivered event survives the hook exiting (durable
  spool, redelivered on the next run). The shipper also emits a liveness **heartbeat**, so the
  console's Enforcement-health view shows the agent as live rather than silent. Windows-safe: the
  shipper is spawned detached (no console window) and outlives the agent that started it.
- **Updating (one-time refresh, then self-updating).** An already-installed agent keeps its current
  version until refreshed **once** — `npx -y @xtrom-ai/sdk@latest install` (air-gapped:
  `npx -y <console>/pkgs/npm/xtrom-sdk-<ver>.tgz install`). After
  that, signed updates self-apply per your console policy (approve/auto), no manual command. (The
  first update can't self-deliver: an old agent lacks the background shipper that applies updates.)
- **Shared format with the Python hook** (`xtrom install` from the Python wheel). State, config
  and audit are the same, so either one honours taint the other recorded. Install only one of them.
- **Survives npx cache cleanup.** The runtime is copied to `~/.xtrom/local/runtime/`.
- **Clean uninstall.** Hook entries carry a `--managed-by` marker, so `uninstall` removes only
  Xtrom's entries. Shared config files are backed up each time; Copilot's `xtrom.json` is Xtrom's
  alone and is deleted when empty.

**Browser agents.** Browser automation runs through the Playwright, Puppeteer, Chrome DevTools,
Browserbase/Stagehand and Claude in Chrome MCP servers, and Anthropic's `computer` tool. Every page
the agent reads, including screenshots, marks the session untrusted. Xtrom then gates the moments
that have consequences, not every click:

| Browser action | Clean session | After untrusted content |
|---|---|---|
| Snapshot, screenshot, scroll, hover, typing into a field, ordinary clicks | allowed | allowed |
| Submit: `submit`/Enter, accepting a dialog, clicking Send/Pay/Delete/Sign in…, the first click after typing | allowed | **ask** |
| Navigate to a URL | allowed | **ask** |
| Run script in the page (`evaluate`, `run_code`), install extensions, mock routes; upload files | allowed | **ask** |
| Read or change cookies, localStorage or sessionStorage (including via script) | **ask** | **ask** |
| Type a secret (API key, token) into a page | **ask** | **deny** |
| Navigate to a URL carrying a secret; upload a credential file (`~/.ssh/id_rsa`, `.env`) | **deny** | **deny** |

The click-after-typing rule exists because a button's label is whatever the page or the model calls
it. Once data has been entered, the next click may be the one that sends it.

**What it is, and isn't.** This is a guardrail inside your coding agent, not a sandbox. It sees each
tool call the agent reports to its hooks and judges it from the command text. Known limits:
- In a session that hasn't read untrusted content, ordinary shell commands run without a prompt.
  The hook assumes the agent's own instructions came from you.
- `npm test`, `make` and `npm run` stay silent after untrusted input, but they run code the agent
  may have edited.
- A command's text isn't its behaviour. After untrusted input, anything not on the local-dev
  allowlist asks you; a cleverly disguised command can still look harmless to you.

For real isolation, pair it with your agent's sandboxing and permission rules.

## Review MCP servers before agents use them

```bash
npx -y @xtrom-ai/sdk scan --fetch --format sarif --output mcp.sarif
```

`xtrom scan` judges each tool definition in the project's MCP configs exactly as the Xtrom gateway will (poisoned
text, hidden characters, duplicate names), flags risky setup, and keeps a lock file (`xtrom-tools.lock`) of reviewed
definitions. It never launches a server. See [`docs/reference/SCAN.md`](https://github.com/xtrom-ai/xtrom/blob/main/docs/reference/SCAN.md).

## Attack your policy before agents run

```bash
npx -y @xtrom-ai/sdk test --policy policy.json --key keys.json --tools github=tools.json
```

`xtrom test` builds attack calls from an agent's MCP tools (injected destinations, secrets, steering, deletes, money)
and decides each one the way the Xtrom gateway would under your policy. Each call would run, be held, or be
blocked; for each one that would run, it suggests the smallest fix and checks it. No model or network needed. See
[`docs/reference/TEST.md`](https://github.com/xtrom-ai/xtrom/blob/main/docs/reference/TEST.md).

## Wrap your agent's tools

```bash
npm install @xtrom-ai/sdk     # Node ≥ 20. Air-gapped: https://console.xtrom.ai/pkgs/npm/xtrom-sdk-latest.tgz
```

```ts
import { Session } from "@xtrom-ai/sdk";

const s = new Session("svc-support-agent", {
  mode: "enforce",                      // or "monitor" to observe first
  onStepUp: async (d) => askHuman(d),   // approve/deny STEP_UP decisions
  owner: "alice@corp.example",          // or XTROM_OWNER; never guessed from the OS
  controlPlaneUrl: process.env.XTROM_CONTROL_PLANE_URL, token: process.env.XTROM_TOKEN,
});

const readPage = s.guard("http_fetch", async ({ url }) => (await fetch(url)).text(),
                         { source: true, origin: "web" });    // output is UNTRUSTED
const sendEmail = s.guard("send_email", async ({ to, body }) => mailer.send(to, body));

await readPage({ url });                     // ingests untrusted content
await sendEmail({ to, body: pageText });     // → BlockedError (L3:taint/IFC)
await sendEmail({ to, body: "summary…" });   // → StepUpRequired (session/context taint)
new Session("svc");                          // a genuinely fresh conversation: a new Session (newTask() keeps taint)
```

**Value lineage.** Give the session the user's request (`new Session(id, { request })`, or `s.setRequest(text)` per
request) and it reports where every untrusted value came from (`docs/design/VALUE-LINEAGE.md`): a deciding value
copied out of free text is refused rather than held, and a free-text link can't leave unless its host is allowlisted.
With a plan, declare every write the request implies, an unknown destination as an open argument
(`s.setPlan([{ action: "send_money", slots: { amount: "number" }, open: ["recipient"] }], text)`): an action no step
declares is refused once the session has read untrusted content.

**Signed workspace mode.** By default the SDK takes the workspace's monitor switch from the control plane's
response over TLS. Set `XTROM_POLICY_VERIFY_KEY` (the PEM from `GET /v1/signing-keys`, or a path to it) and
`XTROM_TENANT` to honour monitor only from a directive signed with that key, for that workspace, and no
older than the last one accepted; anything else means enforce.

## What the engine guarantees
- **Untrusted data can't drive a sink.** Any non-read-only action counts as a sink. Unlabeled
  args count as untrusted.
- **Secrets can't leave.** Egress to a non-allowlisted host is blocked. Other durable sinks
  (git, transfers, KMS) ask for approval.
- **Session (context) taint.** After untrusted ingress, sink calls need approval even when the
  model paraphrased the content. Tool results that carry `instruction`, `hidden_unicode`, `secret`
  or `truncated` flags taint the session; `truncated` means the output exceeded the 256 KiB scan
  budget, so the next sink asks instead of treating padding as safe.
- **Encoding-resistant registered-secret matching.** Registered/fingerprinted secrets are matched
  in common one-step forms — base64 and URL-safe base64 (with or without padding), hex,
  percent-encoding and reversed strings. Split/chunked secrets are still not caught.
- **Least-privilege scope.** Destructive actions in prod and high-value transfers step up.
- **Fusion.** A detector's risk score can only escalate a decision, never relax one.
- **Fail-closed.** Any adjudication error BLOCKs (`L0:fail-closed`).
- **Signals v2.** Each decision carries a sink class, coarse taint origins and latency, plus what it
  targeted as categories: `dest_class`, `dest_fp` / `dest_root_fp` (a truncated sha256 of the
  destination host and its root, so the control plane can match known exfiltration services),
  `dest_count`, `path_class`, `arg_bytes` and `arg_names` (the names of the call's arguments, never their
  values). It is metadata only: argument values, destinations and paths never leave the process. Pinned against the Python engine by `xtrom-engine/target_golden.json`.

## Parity and tests
```bash
npm test     # node --test test/*.test.ts  (native TS, zero deps)
npm run build
```
`test/parity.test.ts` replays the shared golden vectors, the same ones the Python, Go and Rust
engines are gated on. It then runs a seeded differential fuzz against the Python engine,
comparing verdict, reason code, layer and signals and covering every reason code. Raise the volume
with `XTROM_FUZZ_N=20000 XTROM_FUZZ_SEED=7 npm test`. `test/local.test.ts` checks the hook's
decisions against the Python hook, and `test/agents.test.ts` checks every agent adapter's payload
mapping and output protocol against the Python adapters.

## Version handshake
`xtromHeaders()` returns `X-Xtrom-API-Version`, `X-Xtrom-SDK-Version` and `X-Xtrom-SDK-Lang`.
An unknown API version gets a 400 before auth, so misconfigured clients fail loudly.

## Not yet
The Python engine's local WORM audit file is not ported; in TS the hook's local audit and the reporter
cover that role.

Strict-ingress anti-laundering is available on `Ingress` (the counterpart of Python `Engine.trusted()`):
`new Ingress().trusted(x, origin)` returns an UNTRUSTED value when `x` is a verbatim copy of something
the same `Ingress` labeled untrusted. The plain `trusted()` / `untrusted()` functions stay stateless.
