# Changelog

Notable changes to what this repository publishes: the Python and TypeScript SDKs and engine (PyPI, npm), the gateway
image and the Helm chart (GHCR). Each release is a `vX.Y.Z` tag; packages keep their own versions, listed per
release. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security
- **After untrusted input, the coding-agent hook could run a command it should have asked about.** `xtrom-sdk` and
  `xtrom` 0.11.3, `@xtrom-ai/sdk` 0.13.4. A redirect to `/dev/tcp` spelled with quotes or a variable, options that make
  a listed tool run another program (`git rebase -x`, `rg --pre`, `sort --compress-program`, `make SHELL=`), and
  variables such as `PATH` set in front of a command counted as local work. In the Python SDK, a malformed web address
  also stopped a session from being marked as having read untrusted content. Every command in a line is now read the way
  a shell reads it, and all of them must be recognised. Also counted as local before: an option or file name the shell
  works out (`rg $X`, braces, `*`), an array index holding a command, a test runner or checker loading a config, plugin
  or interpreter from outside the project, variables such as `XDG_CONFIG_HOME`, `SSH_ASKPASS` or `GOPROXY`, a write to
  git's own files, shell startup files, `~/.ssh`, a virtual environment or a folder on `PATH`, and a line built to take
  the hook longer than the agent waits for it. After untrusted input, the agent's own file edits to those files now ask
  too. The hook now has a time budget: a call it can't finish checking in 6 seconds asks (or is blocked in strict mode),
  and its output counts as untrusted, instead of running out the agent's own time limit. A command line over 64 KB is
  never judged local. A shell call that names its folder (`cwd`, `directory`, `workdir`) is judged as run in that
  folder, so a write in `.git/hooks` is a protected write. The gateway has the same rules: after outside content, a file
  tool's write to one of these files (including the files a patch names) waits for a person, and its shell judge reads
  the folder argument the same way. An independent review then found more ways around these checks, all now closed in
  the SDKs and the gateway: a writer called by path or through `time`, `nohup` or `timeout`; programs that write through
  an option (`sort -o`, `go build -o`, `--output=`, `find -fprint`, awk's `print >`); `uniq` and `xxd` output files; a
  destination the shell works out (a glob, a substitution, a variable the line doesn't set); paths in another case on
  macOS and Windows; relative writes after `cd`, and in the folder the agent's shell is already in; a repository's
  `HEAD` outside `.git`, and `git init --bare`; `git rebase -rx`; version-manager shims, `go env`,
  `rust-toolchain.toml`, `.tool-versions`, `.bash_aliases` and Oh My Zsh; file tools with other names or nested
  arguments; and a very long `time time …` chain, which made the hook give no answer at all. When the hook can't judge a
  shell call it now asks. A second review led to a stricter rule: after untrusted input, a command may write only files
  it names in writing, inside the folder the agent's shell is in or a temp folder. A write to the home folder, outside
  the project, or to a path the line works out now asks, and so does inline Python that writes a file whose name it
  builds. Also closed: a redirect inside `$(…)` or backticks; `sed -i` on several files, and GNU sed's reading of
  `sed -i .bak FILE`; `ln` to a protected folder; `cp --target-directory DIR`, and copying into a folder where a name
  becomes protected (`mv fish ~/.config/`); bare `cd`, `cd -` and `popd`; `git -C . mv`; a variable used before it is
  set, or set only for one command; `export TMPDIR=…`; the report and output options of eslint, ruff, vitest, pytest,
  mypy and go; `git apply`; `git init` with a shortened option; `declare -n`; `set -k`; Windows names (`.git.`, `GIT~1`,
  `::$INDEX_ALLOCATION`, backslashes) and names with letters outside ASCII; and launch agents, systemd and autostart
  units, editor, agent and Docker settings, Gradle init scripts, `.envrc` and more startup files. Fetching someone
  else's change (`git fetch origin pull/1/head`) now counts as reading untrusted content, and so does output whose
  check failed. Fewer false alarms: a folder named `config`, a file ending in `.pth` and a quoted `app/[slug]` folder
  are no longer protected writes, the text of a file edit is no longer read as a path, and the shell's folder no longer
  trips the secret check. In the gateway, a planned shell call that writes one of these files now waits for a person
  too. A third review closed the rest: a link to a folder that holds protected files (`ln -s ~/.config cfg`), a move
  or copy whose contents create one (`mv d .claude`, `cp -R tmpl/ node_modules`), redirects past many or deeply
  nested substitutions, writes after `cd ..` from inline Python, `git -C DIR worktree add`, typed report paths
  (`--cov-report=xml:PATH`, `--outputFile.junit=`), an assignment hidden in quotes, and Bitbucket and Gerrit change
  refs. The project's folder no longer moves when the agent's shell does: it is `CLAUDE_PROJECT_DIR`, or the first
  folder the session was seen in. A crafted line that took the judge minutes now takes a millisecond, and past a
  budget a line is not judged local.
- **After outside content, the gateway could run a command nobody asked about** (gateway image and Helm chart). A tool that
  runs commands or code was held only when the content looked like instructions, or the command was copied from it. On
  the MCP proxy, the AgentCore hook and the LLM guard such a call now waits for approval once the session has read
  anything but the output of its own local commands. Ordinary local commands (`ls`, `git status`, `npm test`) still run.
- **MCP tools named like an interpreter count as sensitive**: `python`, `ipython`, `jupyter`, `javascript`, `nodejs`, `repl`,
  `interpreter`, `script`, `command`, `ssh`, `kubectl`, `sql` (gateway, and `xtrom scan` in both SDKs). The rules for untrusted
  data skipped them. A gateway that pins tools on first use asks you to approve such a tool. If one of yours only reads, set
  `mcp:<tool>` to `LOW` in your policy's `sensitivity_overrides`.

### Changed
- **The coding-agent hook interrupts ordinary work far less.** Quoted text, loops, `sed`, `awk`, read-only `git` and `gh`
  commands, and inline Python that only computes or edits files run without asking after untrusted input. So do web
  searches and the agent's own task lists. Code and file paths in a command are no longer mistaken for keys. A password
  of mixed symbols, or an unlabelled hex or letters-only key, inside a command is less likely to be noticed than before.
- **Commands and scripts given to a tool are no longer mistaken for keys** in the SDKs and the gateway (`xtrom-engine` 0.6.8).
  The `command`, `script` or `code` argument of a tool that runs code gets the coding-agent hook's key check, with the same
  limit. Other arguments and tools are checked as before.

## [0.39.0] - 2026-12-28

### Changed

- **Shorter documentation.** The READMEs and [`GUARANTEES.md`](docs/reference/GUARANTEES.md) focus on how to use Xtrom and
  what it does and doesn't guarantee. `xtrom-engine` 0.6.7, `xtrom-sdk` and `xtrom` 0.11.2, `@xtrom-ai/sdk` 0.13.3: comments
  and READMEs only, no change to any decision.

### Fixed

- **The gateway image reports its release version** (gateway image and Helm chart). Images were built without it,
  so every gateway said `0.0.0-dev`: the console showed that, and could not flag a gateway too old to obey a stop
  or to apply its policy's money and personal-data settings. The image now carries the tag's version, `gateway
  -version` prints it, and the publish workflow refuses an image that doesn't report the version it is released as.
- **`xtrom test` docs say how to add signature checking to the Python CLI** (`docs/reference/TEST.md`): `pip install
  'xtrom-sdk[update]'`, or `pipx inject xtrom cryptography` for a `pipx` install.

## [0.38.1] - 2026-12-28

### Fixed

- **The SDK pages on PyPI and npm link to the `xtrom scan` and `xtrom test` guides again** (`xtrom-sdk` and `xtrom`
  0.11.1, `@xtrom-ai/sdk` 0.13.2). The READMEs linked to them by relative paths, which lead nowhere on PyPI and npm.
  The package check now refuses a relative link in any package README, before anything is built or uploaded.

## [0.38.0] - 2026-12-28

### Added

- **`xtrom scan` reviews MCP servers before agents use them** (`xtrom-sdk` and `xtrom` 0.11.0, `@xtrom-ai/sdk` 0.13.1;
  `docs/reference/SCAN.md`).
  - **Checks:** each tool definition is judged exactly as the gateway will judge it, plus risky setup (plain HTTP,
    credentials in the config, unpinned packages). Rules, hash and side-effect verdict are shared with the gateway
    through `xtrom-engine/tool_integrity_golden.json`, so CI and the gateway agree.
  - **Lock file:** `xtrom-tools.lock` records the definitions you reviewed, and later scans flag any change.
  - **Output:** text, JSON or SARIF for GitHub code scanning. `--report` sends counts and hashes, never tool text,
    to the console.
  - **Safety:** it never launches a local server, and `--fetch` lists remote servers over HTTPS only.
- **`xtrom test` attacks your policy before agents run** (same versions; `docs/reference/TEST.md`).
  - **What it does:** builds attack calls from an agent's MCP tools (injected destinations, secrets, steering after
    injected content, destructive calls, money over the hold) and decides each one as the gateway's MCP proxy would,
    under the agent's signed policy. Each call would run, be held for a person, or be blocked. No model, network or
    agent is needed.
  - **Fixes:** for each call that would run, it suggests the smallest policy change, and checks it by deciding the
    same call again.
  - **Same answer as the gateway:** `xtrom-engine/policy_test_golden.json` records the gateway's verdict on every
    generated call and edge case. Both SDKs reproduce all of them.
  - **Trust:** a signed bundle is verified against `GET /v1/signing-keys` by `kid`, or the test refuses it.
    `--report` sends counts and the policy version, never tool text or values.

### Security

- **A tool definition the gateway can't analyse no longer reaches the model** (gateway). The MCP proxy and the
  AgentCore interceptor passed through any `tools/list` entry they couldn't decode unchecked: a number beyond what
  JSON decoding represents (such as `1e400`), a missing name, or an entry that isn't an object. A server could add
  one such value to a poisoned tool to skip the scan; the tool itself stayed uncallable, but its text still reached
  the model and could steer other tools. In enforce mode such entries are now removed and reported once, as
  `tool.unreadable_definition`. Monitor mode reports them.
- **A tool nobody reviewed stays provisional after the control plane syncs** (gateway). A pin the control plane served
  back was always treated as approved, so a first-seen tool's side-effecting calls stopped needing approval at the
  first sync. Pins now carry `state` (`approved` or `provisional`), and only an operator's approval lifts the gate.
  A pin without `state`, from an older control plane, is still treated as approved. Upgrading doesn't start holding
  the tools a server already had: the gateway says on its pin pull that it enforces `state`, and the hosted control
  plane then keeps that server's tools as approved once (unchanged, unflagged, first seen before its release), shown as
  "kept as approved at the upgrade" and audited.

## [0.37.0] - 2026-12-27

### Added

- **Stop all agents** (gateway, `xtrom-sdk` 0.10.0, `@xtrom-ai/sdk` 0.12.0). A
  signed, workspace-wide stop refuses every call by every agent: `/v1/authorize`, the MCP proxy, the AgentCore hook, the
  LLM guards, the egress proxy, the credential broker, both SDKs and the coding-agent hooks. It outranks the kill
  switch, monitor mode and approvals, never goes stale, and is released only by a newer accepted answer. The reason
  code is `workspace.stopped`, and heartbeats carry `agents_stopped`.

### Fixed

- **An approval no longer outruns a quarantine** (`xtrom-sdk` 0.10.0, `@xtrom-ai/sdk` 0.12.0). An agent quarantined
  while one of its calls waited for `on_step_up` still ran that call once the person approved it. The SDKs now check
  again after the approval.
- **A long list of quarantined agents no longer hides itself from the SDKs** (`xtrom-sdk` 0.10.0, `@xtrom-ai/sdk`
  0.12.0). The SDKs read only the first 16 KB of the control plane's answer, so with roughly a hundred or more held
  agents they couldn't parse it and kept their previous state. They now read up to 1 MB.

### Security

- **An approval for clean data no longer covers a steered conversation in the LLM guards** (gateway). Through LiteLLM
  or Portkey, a `window` approval given while the data was clean also covered the same tool and destination after the
  conversation had read steering content. It now asks again, as the MCP proxy already did.

## [0.36.2] - 2026-12-27

### Security

- **A payment is held for the amounts inside it, not only its top-level `amount`** (GHSA-g7p6-73hv-wv2c; `xtrom-engine`
  0.6.4, `xtrom-sdk` and `xtrom` 0.9.1, `@xtrom-ai/sdk` 0.11.2, the gateway). `wire_transfer`, or a
  tool in `financial_actions`, called with a small `amount` beside a list, object or JSON text of larger amounts was
  allowed; so was one with a large `totalAmount` beside a small `amount`. Amounts in lists, objects and JSON text
  (code blocks and quoted JSON included) are now read, nested ones are added together, and the larger of that sum and
  the largest top-level amount is compared with the threshold. A nested amount that can't be read, or in a currency
  other than `threshold_currency`, asks a person, and so does a top-level `currencyCode` that differs.
  - The reason says when nested amounts were added together, and names the argument an unreadable amount is in.
  - `amount_band` is now the band of the amount the rule compares, for any amount argument (`payment_amount`,
    `amount_args`), so the approval page shows what the whole call moves.
  - **Upgrading:** payments that carry nested amounts above your threshold used to run and will now ask. A nested
    amount whose name doesn't contain `amount` is read only when `amount_args` lists it. The Python fix is in
    `xtrom-engine`, which `xtrom-sdk` 0.9.1 requires, so upgrade with pip: a hook's self-update delivers only the SDK
    and refuses it.
- **The gateway's MCP proxy and AgentCore hook hold payments** (GHSA-g7p6-73hv-wv2c; gateway). The transfer threshold
  was applied on `/v1/authorize` and in the LLM guards but not to MCP tool calls, so a payment of any size ran there
  unless another rule stopped it. `wire_transfer`, and tools in `financial_actions` (listed as `mcp:<tool>` or by plain
  name), now ask a person above the threshold, with no amount, or with one that can't be read. A plan doesn't lift the
  hold. These tools are also always sinks on MCP, whatever their name or sensitivity says, so untrusted data in one is
  refused, or held under a balanced policy.
  **Upgrading:** agents that pay through the proxy will start to see holds. Check that `financial_actions` lists your
  payment tools, and `amount_args` the names of their amounts: a payment tool with no amount argument always asks.
- **A standing approval no longer covers a payment above the threshold** (GHSA-g7p6-73hv-wv2c; same versions, and the
  gateway). When a session had read steering or untrusted content, that rule held a payment before the threshold was
  checked. A `session` or `window` approval given for a small payment then covered any later amount to the same payee,
  as did the SDKs' opt-in `inherit_approvals="destination"`. A payment the threshold rule would hold is now marked
  `call_only` whichever rule holds it, so only an approval of that exact call covers it.
- **A deeply nested argument no longer stalls the Python engine** (GHSA-g7p6-73hv-wv2c; `xtrom-engine` 0.6.4). The
  cloud-metadata check quoted a list or object again at every level, so each level doubled the work: a call whose
  argument was nested a few dozen levels deep could hang the agent. Each value is now quoted once. The TypeScript SDK
  and the gateway were not affected.

## [0.36.1] - 2026-12-27

### Fixed

- **The npm page for `@xtrom-ai/sdk` shows its README again** (`@xtrom-ai/sdk` 0.11.1). npm's site didn't render the
  README for 0.11.0, although the package and the registry carry it; 0.11.1 is the same code, published again so the
  page has it.

## [0.36.0] - 2026-12-27

### Added

- **Coding-agent hooks can update themselves** (`xtrom-sdk` and `xtrom` 0.9.0, `@xtrom-ai/sdk` 0.11.0). These builds
  pin Xtrom's production update-signing key, so when your workspace sets a target version (and, under the default
  "approval required" policy, approves it), the hook downloads that exact release, checks its signature and hash, and
  installs it. Releases before these don't update themselves: upgrade once by hand. The Python SDK needs the `update`
  extra to check signatures: `pip install "xtrom-sdk[update]"`. Each heartbeat now says whether the install can
  update itself (`self_update`: `ready`, `no_key`, `no_crypto`, or `failed` when a newer release was refused there).
- **`xtrom selftest`** (and `python -m xtrom_sdk.local.selftest`) proves the installed hook still blocks: it replays
  a tainted read followed by an attempt to send `~/.ssh/id_rsa` out, in a fresh home directory, and exits 0 only if
  that is denied.

### Security

- **Self-update installs only what the operator chose, over https, and never leaves a hook that doesn't enforce.**
  - The exact target version is installed, never simply the newest in the manifest, so pinning a known-good release
    holds under "automatic" too.
  - Every update URL must be https on the client, including the manifest address the control plane sends and every
    redirect. Downloads are capped in size.
  - A new release must pass the enforcement self-test before it replaces the working one, not just import or start.
  - If the Python install fails or the self-test fails afterwards, the previous version is put back. A hook that
    couldn't put it back doesn't install at all, and if the restored version fails its self-test too, the package
    is removed so the hook blocks every call rather than run unchecked.
  - A release that is downloaded and refused isn't tried again on that machine for a day.
  - A Python release that needs a newer `xtrom-engine` than the one installed is refused: the update delivers the
    SDK only, so it would otherwise run against an engine it wasn't built for. Upgrade by hand in that case.
  - The TypeScript runtime swap keeps the working runtime until the new one is in place.
  - The TypeScript SDK refuses a release key that isn't P-256, as Python does.

  None of this could be reached in an earlier release: self-update was off in every one.

## [0.35.0] - 2026-12-26

### Security

- **The gateway traces short values and refuses undeclared actions after any read** (gateway image and chart). On the
  MCP proxy and the LLM guard, a short value copied from a tool's output (an amount, an id, a name) is now treated as
  untrusted, as the SDKs treat it, however the output writes it ("500usd", "2,200", "98,70"), and a list or object is
  untrusted when a value inside it is. On the MCP proxy, with a plan presented, an action no step declares is refused
  once the session has read any tool output, not only output that looked like instructions. Update the gateway you
  run yourself. Without plans, expect more calls held for approval.
- **Exact matching is capped per argument.** A result built to make lookups costly makes the value count as copied
  (origin `mcp:scan-limit`, counted in `xtrom_taint_scan_limit_total`) rather than slowing the gateway. Each session
  keeps up to 128 KB more output (worst case about 0.85 MB per session).

### Changed

- **Plans may have no steps.** A request that implies no action registers `steps: []`: it declares nothing, so any
  sink after untrusted content is refused. The `steps` field is required.

### Fixed

- **A field copied from a structured tool result is "typed" in the gateway** (held for approval in balanced mode), as
  in the SDKs. The gateway recorded `structuredContent` field by field as text and rated such values free text,
  refusing some legitimate calls.

## [0.34.0] - 2026-12-26

### Security

- **A local "ask" no longer replaces a refusal** (Python and TypeScript hooks; `xtrom-sdk` and `xtrom` 0.8.5,
  `@xtrom-ai/sdk` 0.10.5). A command that both sent a secret out and did something the hook asks about by itself, such
  as `rm -rf ~` or a change to an agent's settings, was asked about instead of blocked. The remote-delete check in
  0.33.0 (0.8.4 and 0.10.4) made this easier to reach: adding `-X DELETE` was enough. The stricter answer now stands.

### Changed

- The delete check looks only at a request's real destination to tell whether it is local, and now covers `gh api`.
  Agents that can't ask let HTTP deletes to private addresses and `.test` hosts through. A delete made by an
  interpreter's code (`python -c`) isn't covered.
- The local audit log names the rule that matched (`rule`: `http_delete`, `infra_cli`, `sql`…), so a noisy one can be
  found. It stays on the machine.

### Fixed

- **Commands that only mention a delete no longer ask** (Python and TypeScript hooks). The check reads quotes, heredocs
  and comments as a shell does, so a commit message, a search or a README containing `rm -rf ~` is left alone. It also
  sees through `sudo -u`, `timeout`, `( … )`, `bash -lc`, `$(…)` and package runners such as `pnpm dlx`.

## [0.33.0] - 2026-12-26

### Added

- **Coding agents ask before deleting infrastructure or data through an API or a cloud CLI, even in a clean session**
  (Python and TypeScript hooks). An HTTP `DELETE` or a GraphQL delete mutation sent to a remote host with `curl`,
  `wget`, HTTPie or PowerShell now needs a person, as do `terraform destroy` and the delete commands of common cloud,
  hosting and database CLIs (`railway volume delete`, `aws rds delete-db-instance`, `kubectl delete namespace`,
  `dropdb`…). Before, these ran without a prompt unless the session had read untrusted content. Agents that can't ask
  (Cursor, Codex, Gemini CLI, Windsurf, Devin Desktop) block them with the reason. Requests to localhost, `--dry-run`
  and `terraform plan -destroy` are left alone. Not covered: a request body read from a file, or a delete made inside
  a script or by an MCP tool.

### Changed

- **Gateway dependencies updated:** AWS SDK for Go v2 1.49.1 (config 1.33.30, IAM 1.71.0, S3 1.118.1, Secrets
  Manager 1.52.1, STS 1.56.1) and smithy-go 1.29.0. Minor and patch releases; no behavior change for the gateway.

## [0.32.2] - 2026-12-25

### Security

- **A "this agent session" approval no longer covers calls that name no conversation** (gateway, MCP and AgentCore).
  MCP 2026-07-28 removed `Mcp-Session-Id`, so its clients name no conversation; such calls were tagged like one
  session, and a session approval given for one conversation covered the agent's later ones (without inbound
  authentication, every caller's). They now share their agent's taint, as before, but carry no session tag, so only
  "this exact call" or a standing approval applies. Clients can pass `X-Xtrom-Session` per conversation.
- **The MCP gateway refuses requests whose headers name a different call than their body.** `Mcp-Method`, `Mcp-Name`
  and `Mcp-Param-*` that disagree with the JSON-RPC body are refused with HTTP 400 and error `-32020` before any
  decision, and audited (`mcp.header_mismatch`). `Mcp-Param-*` are checked against the argument each tool's
  `x-mcp-header` annotation names, and the gateway writes the headers it relays from the checked body rather than
  copying the client's, so a hop that acts on headers can't run a call other than the one checked.

### Fixed

- **The MCP gateway works with servers on MCP 2026-07-28**. It relays
  `MCP-Protocol-Version` and trace context, sets `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` from the body it checked, and no longer sends its internal session key when re-listing tools. A tool call the server
  asks to finish with input (`input_required`) continues when the client retries it with the same arguments and the
  server's `requestState` (`approval.continuation`), instead of being held again. Engine 0.6.3, `xtrom-sdk` and
  `xtrom` 0.8.3, `@xtrom-ai/sdk` 0.10.3 carry the two new reason texts.

## [0.32.1] - 2026-12-21

### Security

- **Cloud metadata and link-local destinations are found wherever a call names them** (engine 0.6.2, `xtrom-sdk` and
  `xtrom` 0.8.2, `@xtrom-ai/sdk` 0.10.2, gateway including MCP). The check from 0.32.0 read only destination-named
  and URL-valued arguments; it now reads every argument that can carry a destination, in all four engines, and
  prose that only mentions an address is still allowed. Please update.

## [0.32.0] - 2026-12-21

### Changed

- **The READMEs and package descriptions say what Xtrom is, and what has shipped.** Xtrom is AI detection and response
  (AIDR) for AI agents; this repository is its deterministic firewall. The engine README listed the MCP gateway and the
  SDKs as future work long after they shipped. Text only: package descriptions change with each package's next release.

### Security

- **Cloud metadata and link-local destinations are always refused** (engine, SDKs, gateway). A tool call that names
  an instance-metadata service or a link-local address (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`,
  `100.100.100.200`, `metadata.google.internal`, `metadata.goog`, `instance-data.ec2.internal`) in its destination
  or in any URL-valued argument is a BLOCK (`L2:egress-deny`, `egress.cloud_metadata`), whatever the allowlist, a
  known destination, a plan or an approval, the same rule as the gateway's dial guard. It is read however the
  address is written: decimal, hex or octal IPv4 (`2852039166`, `0xa9fea9fe`, `0251.0376.0251.0376`, `169.254.43518`),
  IPv4-mapped, NAT64, 6to4 and Teredo IPv6, a zone index, a trailing dot. Monitor mode never loosens it, like the
  dial guard and quarantine. Previously the SDKs, and the gateway's MCP proxy for servers that fetch for themselves,
  allowed a trusted call to the metadata address.
- **Private-address classification reads every IPv4 form** (Python engine, TypeScript SDK, gateway): `127.1`,
  `0x7f.0.0.1`, `2130706433` and private IPv4 inside mapped, NAT64, 6to4 and Teredo IPv6 now count as internal
  destinations, identically in each runtime. All four engines share hand-written address readers, pinned by new
  `fuzz_golden.json` and `target_golden.json` vectors; no earlier vector changed.
- `xtrom-engine` 0.6.1, `xtrom-sdk` and `xtrom` 0.8.1, `@xtrom-ai/sdk` 0.10.1.

## [0.31.0] - 2026-12-21

### Added

- **Approvers see the exact values, without them leaving your environment** (gateway). The gateway keeps each held
  call's arguments (memory, or the encrypted shared store with several replicas; at most 24 hours; never logged or sent
  to Xtrom) and serves them at `/v1/held/<decision id>` to an approver holding a link Xtrom signed for them, that call
  and at most 15 minutes, verified with the gateway's policy key. The page shows each value, where it came from, and
  the call code Xtrom shows on the approval. Invisible and direction-changing characters are made visible. The page
  has no scripts or forms; the decision is made in Xtrom. Set `publicUrl` (Helm) / `XTROM_PUBLIC_URL` to the address
  approvers' browsers use; the heartbeat reports it so the console can link there.
 

### Security

- **A call that changes while it waits for approval does not run** (SDKs). The call is fingerprinted before the person
  is asked and checked again before the tool runs. If an argument object was changed in between, the call is blocked
  (`approval.changed`) instead of running under the approval: the "approve A, run B" substitution researchers
  reproduced in other agent frameworks.
- **A wider approval never covers a value nobody saw** (engines, SDKs, gateway). A hold whose untrusted deciding value
  is not its destination (a hotel picked from a listing, an amount read from a bill) is marked `call_only`. Only an
  approval of that exact call covers it, never a session or window approval, and SDK inheritance covers only its
  exact repeat. Identical in every allowance matcher (`allowance_golden.json`).
- Plain wording, in the one source, for reason codes that had none: agent holds and quarantine, threat-intelligence
  destinations, destinations off the allowlist, and the five MCP tool-integrity checks.

`xtrom-engine` 0.6.0, `xtrom-sdk` 0.8.0 (needs engine 0.6.0), `@xtrom-ai/sdk` 0.10.0.


## [0.30.0] - 2026-12-18

### Added

- **Value lineage: where a value came from decides what it may do** (engines, SDKs, gateway). Untrusted data used to
  be judged per call; now every untrusted argument carries where it came from: the user's request (`user`), a known
  destination (`known`), a source the user named (`delegated`), a whole field a read-only tool returned (`typed`), or
  free text in untrusted content (`free`, also the reading for anything unreported). In balanced mode:
  - a **deciding** argument (anything but content such as a body, subject or summary) copied from free text is
    **refused** (`ifc.free_text_value`), not held, so a person can't approve it into running;
  - the target of a **destructive or credential** action must come from the user;
  - a **link copied from free text** may not leave in any sink unless its host is allowlisted;
  - with a plan, an action **no step declares** is refused once the session has read untrusted content
    (`ifc.unrequested_action`). Plans gain `open` steps (declare an action whose destination isn't known yet) and
    **declared sources** (`choose_from: {…, "declared": true}`: a source the user's request named).

  The SDKs report lineage when
  given the user's request (`Session(request=…)` / `new Session(id, {request})`, or `set_request`); the gateway's MCP
  proxy reports `typed` or `free`; the LLM guard reports all of them from the conversation. Identical in all four
  runtimes (`lineage_golden.json`; the differential fuzzers carry lineage and links). Engine `xtrom-engine` 0.5.0,
  `xtrom-sdk` 0.7.0, `@xtrom-ai/sdk` 0.9.0.

- **A refusal tells the agent what to do next** (SDKs, gateway). A value-lineage refusal carries fixed remedies
  (`use_user_value`, `choose_known`, `confirm_with_user`, `remove_link`) and one instruction naming the argument, never
  its value: `BlockedError.next_step` / `.nextStep` and `.steer` in the SDKs, `next_step` in the framework adapters'
  tool result, the MCP proxy's and the LLM guard's refusal text, and `remedies` / `next_step` in `/v1/authorize`'s
  answer. The agent can recover (use the user's value, or ask the user) without waiting for a person.

### Changed

- **Balanced mode is stricter for callers that report no lineage.** An untrusted deciding argument with no reported
  lineage reads as free text and is refused where it used to be held. The SDKs and the gateway in this release report
  lineage; a direct engine caller labelling values itself should pass `lineage=` (`Engine.untrusted(…, lineage=)`).

## [0.29.0] - 2026-12-17

### Added

- **Data protection on the way to the model** (gateway). Before LiteLLM or Portkey sends a prompt to the model
  provider, the LLM guard scans it for secrets, card numbers, SSNs, email addresses, phone numbers, IBANs and the
  customer's own dictionary terms, and per class the agent's policy chooses allow, mask (a stable placeholder such as
  `[CARD-1]` replaces each value) or block. **Secrets are blocked by default.** Values never leave the gateway:
  decisions (`llm:prompt`, `prompt.dlp_masked` / `prompt.dlp_block`) record classes and counts. Dictionaries are
  literal terms (any case, whole words), never patterns, bounded in size. New policy fields `prompt_dlp`,
  `dlp_dictionaries` (schema and example `08-prompt-dlp.json`; a bundle with an invalid dictionary is refused), and
  for a gateway without a control plane `XTROM_PROMPT_DLP`, `XTROM_DLP_DICTIONARIES`. Proven against the real LiteLLM
  (rewritten texts) and Portkey (replacement body) in CI.
  Reason wording for `prompt.dlp_block` and `prompt.dlp_masked` in the one source (`xtrom-engine` 0.4.9,
  `@xtrom-ai/sdk` 0.8.11), so the local CLI and consoles read the same words.
- **Retrieved content as untrusted** (gateway). `untrusted_user_content` per agent: `after_first` treats every user
  message after the first (single-turn retrieval apps) as untrusted, `marked` only a message named `retrieval` or text
  from the first `<untrusted>` to the last `</untrusted>` (so retrieved text can't close the region early; an unclosed
  tag runs to the end); such content taints tool calls exactly like a tool result. Off by default
  (`XTROM_UNTRUSTED_USER_CONTENT` without a control plane). Multi-turn chat apps should use `marked`: with
  `after_first` the user's own follow-ups would count as untrusted.

## [0.28.0] - 2026-12-17

### Added

- **Xtrom as the guardrail inside LiteLLM and Portkey** (gateway). With `XTROM_LLM_GUARD=litellm,portkey` the
  gateway serves LiteLLM's Generic Guardrail API (`api_base` `https://<gateway>/v1/guard/litellm`, `mode: [pre_call,
  post_call]`) and Portkey's webhook guardrail (`/v1/guard/portkey/<agent>`, before and after hooks with `deny: true`
  and `failOnError: true`). Every tool call in a model's answer is decided exactly as `/v1/authorize` decides it,
  under the caller's Xtrom agent and its signed policy, with the conversation as provenance: tool results the agent
  read are untrusted, an argument that carries their content is blocked at a sink, and a conversation that read
  steering or secret content asks a person before a sink or off-allowlist egress. A blocked or held call blocks the
  answer; a hold is approvable once and the retry passes. Neither gateway can stop a streamed answer once the model
  has produced it (measured), so guarded routes refuse streamed calls before the model runs. Only the LLM gateway's
  own caller token may call the guard, caller authentication is required, an unmapped key or unlisted agent is
  refused, and a response whose conversation was never seen is decided as untrusted. Decisions carry
  `integration`. Proven against the real LiteLLM and Portkey in CI (`xtrom-gateway/e2e/llm-gateways`). Helm:
  `llmGuard.*`.

## [0.27.0] - 2026-12-17

### Added

- **Decisions record the names of a call's arguments** (`xtrom-engine` 0.4.8, `xtrom-sdk` and `xtrom` 0.6.4,
  `@xtrom-ai/sdk` 0.8.10, gateway). Each decision carries `arg_names`: the sorted names of the arguments the call
  passed, never their values. All or nothing: the list is sent only when the call has at most 32 arguments and every
  name is identifier-shaped (a letter or underscore, then letters, digits, `_`, `.` or `-`, up to 64 characters) and
  not data-shaped (six digits or sixteen hex characters in a row, as in a dictionary keyed by account number or
  token). So a key that holds data is never sent, and a list that is sent is complete. A control plane can check that an amount argument it is about to name in a policy is one the tool's calls actually
  pass, and replay can tell a call with no amount argument from one whose amount it can't see. The same in the Python
  engine, the TypeScript SDK and both gateway decision paths, pinned by `target_golden.json`; the egress proxy, which
  sees no arguments, records none.

## [0.26.0] - 2026-12-17

### Added

- **SDK heartbeats say which policy the instance enforces** (`xtrom-sdk` and `xtrom` 0.6.3, `@xtrom-ai/sdk` 0.8.9).
  An SDK's policy lives in code and usually has no version, so a control plane couldn't tell which policy an
  instance ran, or that two instances of one agent ran different ones. Each heartbeat now carries
  `policy_fingerprint`: `pf_` and 16 hex digits of a SHA-256 over the policy's decision settings, canonicalised so
  the same policy always gives the same value. It's read at every beat, so a policy changed at runtime shows up.
  Secret material (`secret_fingerprints`) and the `version` label are never part of it. Fingerprints compare between
  instances of the same SDK.

### Fixed

- **Gateway decisions say which kinds of personal data a call carried** (gateway). The gateway worked out the classes
  of personal data in a call's arguments (`card`, `ssn`, `emails`; never the values) but dropped them from the
  decision it reported, on both the authorize/proxy and MCP paths, so gateway traffic looked as if it carried none.
  Decisions now carry `arg_data` as the SDKs' do, which the control plane uses for approval briefs, its
  data-exfiltration detection and policy replay.

## [0.25.0] - 2026-12-16

### Added

- **Personal data leaving can be held or blocked by policy** (`xtrom-engine` 0.4.7, `xtrom-sdk` and `xtrom` 0.6.2,
  `@xtrom-ai/sdk` 0.8.8, gateway). A new tighten-only policy setting, `pii_egress`, says what happens when a call
  that sends data out carries personal data in its arguments to a destination that isn't on the allowlist:
  `{"card": "block", "ssn": "block", "emails": "step_up"}`.
  - `card` is a Luhn-valid card number, `ssn` a valid US Social Security number, and `emails` five or more distinct
    email addresses. Addresses in destination arguments (`to`, `cc`, `recipients`…) are where the call goes, so
    they don't count.
  - It covers the same calls as secret egress: `http_post`, `send_email`, `http_fetch`, and any sensitive tool that
    names a network destination. A destination on the allowlist, such as your payment provider, is exempt.
  - New reason codes: `egress.pii_block` (BLOCK) and `egress.pii_stepup` (STEP_UP). The reason names the classes,
    never the values.
  - When several classes are present the strictest setting wins, and a value other than `allow`, `step_up` or
    `block` blocks. It runs before the softer holds, so balanced mode never turns a block into a hold.
  - Without the setting, nothing changes. It's in the signed bundle schema; older gateways ignore it.

## [0.24.0] - 2026-12-16

### Security

- **A transfer above the approval threshold is held whatever way its amount is written** (GHSA-m6mv-vw65-x5h7;
  `xtrom-engine` 0.4.6, `xtrom-sdk` and `xtrom` 0.6.1, `@xtrom-ai/sdk` 0.8.7, gateway). The hold on a `wire_transfer`
  above `transfer_stepup_threshold` only ran when `amount` was a plain number. `"1,000,000"`, `"$50000"`, `"NaN"`, a
  negative amount or no `amount` at all skipped it, and the call was allowed. The runtimes also read amounts
  differently from each other.
  - Every runtime now reads an amount by one strict rule: digits, or thousands groups such as `1,000,000`, with
    optional decimals. Around that it allows at most one leading currency sign and at most one leading or trailing
    ISO 4217 code.
  - A money action whose amount is missing, can't be read or is negative now asks a person (STEP_UP,
    `policy.transfer_threshold_stepup`).
  - A dot followed by exactly three digits and no comma grouping, such as `10.500`, also asks a person, because
    locales read it as either 10.5 or 10,500.
  - The data-flow rules were not affected: a transfer whose amount or session touched untrusted content was still
    held or blocked.

### Changed

- **Upgrade note: a money action without a recognisable amount is now held on every call.** Amounts are read from
  arguments named by the token `amount` (`amount`, `payment_amount`). A `wire_transfer` (or a tool in
  `financial_actions`) whose amount argument is named otherwise, such as `value` or `total`, now asks a person every
  time instead of being allowed. Rename the argument, or list it in the new `amount_args`.
- Numbers are read as amounts in every numeric form the runtime has: Python `int`, `float`, `Decimal`, `Fraction` and
  numpy scalars, and TypeScript `number` and `bigint`. Booleans are not amounts.

### Added

- **`amount_args` and `threshold_currency` in policy.** `amount_args` names extra amount arguments (exact, any case).
  `threshold_currency` (ISO 4217, e.g. `USD`) is the currency the threshold is in: when set, an amount marked in
  another currency asks a person. A currency counts as marked by a code in the amount (`GBP 9,000`), a sign (`£`, or `€`;
  `¥` is the yen or the yuan, so it marks no currency on its own) or a `currency` argument (any case).
  **When it is unset, amounts compare as plain numbers whatever their currency:** "GBP 9,000" passes a 10,000 hold.
  Set it if your agents move money in more than one currency.
- **`financial_actions` in policy** (tighten-only). Name your own money-moving tools (`create_payment`,
  `issue_refund`) and each gets the transfer hold and is a sink for the taint rules, like the built-in
  `wire_transfer`. Every argument named by the token `amount` (`amount`, `payment_amount`) is read, and the largest
  decides. Supported in the signed bundle (`schemas/policy/bundle.json`), the Python and TypeScript `Policy`, the
  gateway and the Rust engine.

## [0.23.0] - 2026-12-11

### Security

- **Gateway image built with Go 1.27.5** (was 1.27.4): fixes four Go standard-library vulnerabilities reachable from
  the gateway: GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` and `net/http/httputil` (HTTP/2 and request
  handling), and GO-2026-7038 (memory use when decoding JSON). The minimum Go for building from source is 1.26.12.
  Upgrade gateways running the v0.22.0 image or earlier.

### Changed

- **Gateway dependencies updated:** AWS SDK for Go v2 1.49.0 (config, IAM, S3, Secrets Manager, STS), go-redis
  9.24.1 and miniredis 2.41.0 (tests). Minor and patch releases; no behavior change for the gateway.

- **Breaking: a guarded Python tool that takes only `*args` is refused where it is defined** (`xtrom-sdk` and `xtrom`
  0.6.0). Its values reached the engine as `args_0`, `args_1`, …, so rules that read arguments by name (the transfer
  hold on `amount`, destination checks on `to`, `iban`, `url`) could never apply; 0.5.10 warned, 0.6.0 raises
  `TypeError` at definition, the same as a payment tool already did. To upgrade, give the tool named parameters
  (`def http_post(url, body)`) or `**kwargs`. A tool with named parameters and extra `*args` still only warns.

## [0.22.0] - 2026-12-10

### Security

- **A guarded Python tool's arguments reach the engine by name, however the tool is written** (`xtrom-sdk` and
  `xtrom` 0.5.10). A tool declared with `**kwargs` was judged on one argument holding a dict, so rules that read
  arguments by name (the transfer hold on `amount`, destination and allowlist checks) did not apply: a transfer above
  the hold ran without a person. A LangChain or CrewAI tool wrapped with `wrap_langchain_tool`/`wrap_crewai_tool` and
  called with a plain string (`tool.invoke("...")`) was judged with no arguments, so a secret in that string was not
  caught; called with a string and keywords (`tool.invoke("...", config=...)`), the string was skipped. All now see
  every value by name (`**kwargs` keys as themselves, positional input as `input`), so a `**params` tool whose keys
  include `url`, `to` or `amount` now gets the destination and threshold checks it missed. A tool that takes
  `*args` gets a warning at definition: its values are checked for secrets, taint and hosts, but name-based rules
  can't find them, and a tool that moves money (`wire_transfer` and other financial actions), takes `*args` and has
  neither a named `amount` parameter nor `**kwargs` is refused where it is defined, since its transfer hold could
  never read the amount. The TypeScript SDK and the gateway were not affected.

- **Rust engine dependencies** (`xtrom-engine-rs`, built from source; not in the published packages): `serde_json`
  1.0.157 (RUSTSEC-2026-0649: a `RawValue` read from a map skipped JSON validation; -0650: deeply nested untrusted
  input could overflow the stack; -0659: a `bool` map key could produce a non-UTF-8 error message), and `serde`
  1.0.230 and `ecdsa` 0.17.1 in place of yanked releases.

### Added

- **Decisions report personal data carried in a call's arguments** (`xtrom-engine` 0.4.5, `xtrom-sdk` 0.5.10,
  `@xtrom-ai/sdk` 0.8.6, gateway): a new target signal `arg_data` lists the classes found in non-destination
  arguments: `card` (a Luhn-valid number), `ssn` (a valid SSN) and `emails` (five or more distinct addresses). These
  are the rules the result `pii` flag already uses. Only the class leaves your environment, never the value.
  Addresses in destination arguments (`to`, `recipients`, `cc` …) are where the call goes, not data it carries, so
  they don't count. Only text is scanned: a number argument is not read as a card, in every runtime. The first 16 KiB
  of argument text is scanned, which keeps the cost on every decision small
  (about 2 µs for a typical call, about 1 ms at worst). It is reporting only: no verdict changes in any runtime, and
  the Rust engine is unaffected. The shared vectors are in `target_golden.json`.

### Changed

- **`git_push` is reported as data leaving the machine** (`xtrom-engine` 0.4.5, `@xtrom-ai/sdk` 0.8.6): its
  `sink_class` is `egress`, not `write`, so reports, case stories and detections count a push as outbound. Decisions
  are unchanged in every runtime.

## [0.21.3] - 2026-12-05

### Security

- **Devin Desktop (formerly Windsurf) is protected again, and so is Devin running Claude Code's hooks**
  (`xtrom-sdk` and `xtrom` 0.5.8, `@xtrom-ai/sdk` 0.8.5). Devin Desktop moved its hooks to
  `~/.config/devin/config.json` / `.devin/config.json` with Claude-style events and lowercase tool names; the
  Windsurf adapter wrote files it no longer reads, so `xtrom install` left it unprotected. New `--agent devin`. Devin
  also runs the hooks in Claude Code's settings, and the Claude hook let its `exec` through as an unknown tool; it now
  judges it as the shell command it is. The tamper guard covers Devin's hook files.
- **Catastrophic shell commands need a person even in a clean session**: `rm -r` on `/`, `~`, `.`, `..` or `*`,
  `--no-preserve-root`, `dd` onto a device, `mkfs`, a recursive `chmod`/`chown` on `/` or home, a force-push to
  `main`/`master`, and `DROP`/`TRUNCATE` through a database client. Before, they ran unless untrusted content had
  been read first. Routine clean-ups such as `rm -rf node_modules` are untouched.

### Fixed

- The secret check no longer reads a CSV row, an address followed by a colon or a quoted file name as a random token
  (`xtrom-engine` 0.4.4, `@xtrom-ai/sdk` 0.8.5, the gateway). On AgentDojo this removes the SDK's last blocked
  legitimate tasks (4.1% to 0%). Credentials in the same punctuation are still caught.
- Windsurf's project-level hook file is `.windsurf/hooks.json`.

## [0.21.2] - 2026-12-05

### Fixed

- The Helm chart is published again. v0.21.1 published the PyPI and npm packages and the gateway image, but not
  chart 0.21.1: the release step that checks the chart differs from the tested candidate only in its version line
  failed on every chart (`diff` exits 1 when files differ, which failed the check under `pipefail`). Use chart 0.21.2
  or later with the 0.21.1 packages and image; nothing else changed.

## [0.21.1] - 2026-12-05

### Security

- **A list or object argument is labelled by the values inside it** (`xtrom-sdk` and `xtrom` 0.5.7,
  `@xtrom-ai/sdk` 0.8.4). Both SDKs judged a structured argument by its serialisation as a whole, which never
  appears in a tool's output, so `recipients=["eve@evil.example"]` taken from an injected message passed as
  trusted where the same address as a string was blocked. With session taint on (the default) the call was held for
  approval instead of blocked; with it off, it ran. It is now blocked like the string. The gateway was not affected.

### Fixed

- A list of destinations (`participants`, `recipients`) counts as known when every one of them is a known destination
  or on an allowlisted host (`xtrom-engine` 0.4.3, both SDKs, the gateway). Before, a list never matched, so balanced
  mode blocked legitimate calls to known people instead of asking.
- The secret check reads a JSON list or object value by its strings, so a list of email addresses is no longer taken
  for a secret (`xtrom-engine` 0.4.3, `@xtrom-ai/sdk` 0.8.4, the gateway). Credentials inside one are still caught.

## [0.21.0] - 2026-12-01

### Security

- **Strict mode now blocks every call the coding-agent hook can't read** (`xtrom-sdk` and `xtrom` 0.5.6,
  `@xtrom-ai/sdk` 0.8.3). In the Python SDK, text that wasn't JSON or an empty payload passed even in strict mode
  when the agent gave no event hint. The TypeScript SDK had no strict mode at all, so it ignored `strict` in the
  shared `~/.xtrom/local/config.json` that `xtrom install --strict` writes; it now honours it and
  `XTROM_HOOK_STRICT=1`, has `install --strict`, and keeps the setting on re-install. Default (non-strict)
  behaviour is unchanged: an unreadable payload is never denied, so a broken hook can't break the agent.

### Fixed

- Packages: `xtrom-engine` 0.4.2, `xtrom-sdk` and `xtrom` 0.5.5, `@xtrom-ai/sdk` 0.8.2 (metadata links to this repository).
- The egress conformance check offers only TLS 1.2 or newer when probing a direct connection.
- The Python packages link to this repository (Source, Issues, Changelog) on PyPI.
- The chart publish step prints Helm's error when a push fails.

### Changed

- The forced-egress Terraform module (`xtrom-gateway/deploy/terraform/agent_forced_egress`) and the egress
  conformance check (`xtrom-gateway/scripts/verify_egress.py`) are published here, with the gateway.
- Every `LICENSE` is the verbatim Apache-2.0 text.

## [0.20.0] - 2026-11-30

The first release from this repository.

Packages: `xtrom-engine` 0.4.1, `xtrom-sdk` and `xtrom` 0.5.4 (PyPI), `@xtrom-ai/sdk` 0.8.1 (npm), gateway image and
Helm chart 0.20.0 (GHCR), ML detector 0.20.0 (pinned in the chart).

### Security

- The gateway refuses weak RSA keys in an identity provider's key set: a 256-byte modulus with leading zeros could
  be as small as 1 bit. Found by fuzzing; the parsers of untrusted input are fuzzed.
- TypeScript SDK: the token config is written as a fresh `0600` file renamed into place; a workspace mode from the
  control plane is written only if valid; Windows hook command lines quote exactly as `subprocess.list2cmdline`;
  trailing-character trims are linear.
- The gateway escapes newlines in logged names, so a request can't forge a log line.
- The Python SDK verifies signed directives and update manifests only with a P-256 key.

### Changed

- Releases are built and signed from this repository: PyPI attestations, npm provenance, and cosign signatures, SBOMs
  and SLSA-3 provenance for the gateway image and chart (`SUPPLY-CHAIN.md`).
- The customer Terraform modules live with the gateway (`xtrom-gateway/deploy/terraform`).

[Unreleased]: https://github.com/xtrom-ai/xtrom/compare/v0.20.0...HEAD
[0.20.0]: https://github.com/xtrom-ai/xtrom/releases/tag/v0.20.0
