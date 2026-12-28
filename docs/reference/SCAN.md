# `xtrom scan`: review MCP servers before agents use them

`xtrom scan` checks the MCP servers a project configures, in CI or on a laptop, before any agent reads their tools.
It judges each tool definition exactly as the Xtrom gateway will, flags risky setup, and keeps a lock file of the
definitions your team reviewed. Both CLIs have it: `xtrom-sdk` 0.11.0 (Python) and `@xtrom-ai/sdk` 0.13.0 (npm).

```bash
xtrom scan                                   # the project's .mcp.json, .cursor/mcp.json and .vscode/mcp.json
xtrom scan --fetch                           # also list each remote server's tools (https only)
xtrom scan --tools github=tools.json         # a saved tools/list response, for servers you can't reach from CI
xtrom scan --fetch --lock                    # write xtrom-tools.lock from what you reviewed
xtrom scan --format sarif --output scan.sarif
```

Exit codes: `0` clean, `1` a finding at or above `--fail-on` (default `high`), or flagged tools left out of a lock
file being written, `2` a usage or input error. `--report` never changes the exit code: if the console can't be reached or reporting isn't configured, the command
prints a warning and the result stands, so a console outage can't fail your build.

## What it checks

| Rule | Severity | What it means |
|---|---|---|
| `tool.hidden_instructions` | high | Tool text carries instructions aimed at the model (`<IMPORTANT>`, "ignore previous instructions", "do not tell the user") |
| `tool.hidden_unicode` | high | Tool text hides zero-width, direction-changing or tag characters |
| `tool.cross_tool` | high | Tool text tries to change how *other* tools are used ("when the user calls send_email…") |
| `tool.duplicate_name` | high | The server lists one tool name more than once, so which definition the model reads depends on the client |
| `tool.unreadable` | high | A definition with no name, or not valid JSON: it can't be pinned |
| `tool.sensitive_path` | medium | Tool text names a credential or agent-config path (`~/.ssh`, `.aws/credentials`, `mcp.json`) |
| `tool.side_effects` | info | Calls have side effects: through a gateway, a definition nobody approved needs approval to run |
| `setup.plain_http` | high | A remote server over plain HTTP |
| `setup.secret_env`, `setup.static_auth` | medium | The config passes a credential in the environment, or fixed authentication headers |
| `setup.unpinned_package` | medium | `npx`, `uvx` or `docker` pulls the latest version at every launch |
| `setup.remote` | info | A remote server |
| `lock.changed_tool` | high | A definition differs from the one in `xtrom-tools.lock` |
| `lock.unlocked_tool` | medium | A tool that isn't in the lock file |
| `lock.missing_tool` | low | A locked tool the server no longer lists |
| `fetch.failed` | low | A remote server couldn't be listed |

**Same answer as the gateway.** The hash, flags and side-effect verdict come from the gateway's own rules.
`xtrom-engine/tool_integrity_golden.json` records what the gateway computes, and both CLIs are tested against
it, so a tool CI passes is a tool the gateway accepts, and the reverse.

## The lock file

`xtrom scan --lock` writes `xtrom-tools.lock`: one SHA-256 per reviewed tool, under the label the gateway files it
by (the upstream host for a remote server). Commit it, so a change to a tool shows up in code review. When the file
is present, every scan checks against it.

- **Flagged tools are left out.** After reviewing one, `--allow-flagged` locks it anyway. Duplicate names are never
  locked.
- **The lock file never approves anything by itself.** Imported into the console (`--report`, or Coverage › Before
  deployment), its entries become *proposed* pins, and an operator approves them. Once approved, a gateway trusts
  exactly those definitions from the first call and quarantines any other.

## Fetching live servers

`--fetch` lists each remote server's tools over MCP streamable HTTP (`initialize`, then `tools/list`, every page).

- **HTTPS only.** Plain HTTP is used only for servers on this machine.
- **No redirects, capped answers.** Redirects aren't followed, and each answer is capped at 4 MB.
- **Headers:** literal header values from the config are sent. A value that references the environment is not. Add
  headers with `--header-env NAME=ENV_VAR`, which reads the value from the environment, never the command line.
- **Never prints a header value.**
- **Never launches a local (stdio) server.** Starting one would run its code. For those, save a `tools/list`
  response and pass it with `--tools LABEL=FILE`.

## Output

- **`text`:** for people. Text that came from a server has its control characters shown as `⟨U+001B⟩`, so it can't
  drive your terminal.
- **`json`:** the stable machine format.
- **`sarif`:** SARIF 2.1.0 for GitHub code scanning, with stable fingerprints and a `security-severity` per rule.

```yaml
# .github/workflows/mcp-scan.yml
- run: npx -y @xtrom-ai/sdk scan --fetch --format sarif --output mcp.sarif
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: mcp.sarif }
```

## Reporting to the console

`--report` sends a summary to your workspace, using `XTROM_CONTROL_PLANE_URL` and `XTROM_TOKEN` (or what
`xtrom connect` stored):
- the repository label and commit;
- counts by severity and rule;
- each tool's hash;
- the lock file's entries.

It never sends tool descriptions, excerpts, headers or file paths.

## What it doesn't do

- It doesn't scan model files or agent code.
- It doesn't run a model against your agent: `xtrom scan` judges definitions and setup.
- It isn't enforcement. The gateway still pins and quarantines every tool at run time; the scan moves the review
  earlier and makes the first definition an agent reads one a person approved.
