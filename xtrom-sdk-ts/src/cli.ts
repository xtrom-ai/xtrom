#!/usr/bin/env node
// xtrom — local coding-agent protection. `npx -y <console>/pkgs/npm/xtrom-sdk-<ver>.tgz install`
// wires the hook into every supported coding agent found on the machine (see local/agents.ts).
import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { createInterface } from "node:readline";
import { discover } from "./local/discover.ts";
import { main as hookMain } from "./local/hook.ts";
import { AGENTS, AGENT_IDS, detected, resolveAgents } from "./local/agents.ts";
import { install, setReporting, settingsPath, status, uninstall, type Scope } from "./local/install.ts";
import { installSummary, logLines, parseSince, readAudit, statusLines } from "./local/view.ts";
import { paths, readConfig } from "./local/hook.ts";
import { SDK_VERSION } from "./version.ts";

const HELP = `xtrom ${SDK_VERSION} — deterministic runtime firewall for AI coding agents

Usage:
  xtrom install [--agent A] [--project] [--monitor] [--strict] [--url URL (--token TOKEN | --token-stdin)]
                                          Add Xtrom hooks to your coding agents (user scope by
                                          default); --url/--token store reporting creds 0600.
                                          --token-stdin reads the token from XTROM_INSTALL_TOKEN,
                                          piped stdin, or a hidden prompt — never from argv.
  xtrom uninstall [--agent A] [--project] Remove only Xtrom's hook entries
  xtrom status [--agent A] [--project] [--json]
                                          What's protected on this machine (--json: the stable
                                          machine format)
  xtrom log [--all] [--since 2h] [--limit N] [--json]
                                          What Xtrom stopped (--all: allowed calls too), newest first
  xtrom connect --url URL (--token-stdin | --token T)  |  xtrom connect --off
                                          Report decision metadata to your team's console, or stop
  xtrom discover [--json]                 List MCP servers in Claude/Cursor/Codex/VS Code configs
  xtrom scan [--config FILE]... [--tools LABEL=FILE]... [--fetch] [--header-env NAME=VAR]...
             [--format text|json|sarif] [--output FILE] [--fail-on high|medium|low|none]
             [--lock [--allow-flagged]] [--lock-file FILE] [--report [--repo R] [--commit C]]
                                          Review MCP servers before agents use them: poisoned tool
                                          text, risky setup, drift from xtrom-tools.lock (checked
                                          when present). --lock writes it. Never launches a server.
  xtrom test --policy FILE [--key KEYS | --no-verify] [--config FILE]... [--tools LABEL=FILE]... [--fetch]
             [--format text|json] [--output FILE] [--fail-on run|hold|none] [--report [--repo R] [--commit C]]
                                          Attack your policy before agents run: injected
                                          destinations, secrets, steering, deletes, money. Decides
                                          each call as the gateway would; proposes the smallest fix.
  xtrom hook                              Hook entrypoint (invoked by the coding agent)
  xtrom selftest                          Prove the hook still blocks (exit 0) or not (exit 1)
  xtrom version

Agents (--agent): auto (agents found on this machine; install default), all (uninstall/status
default), or a comma list of: ${AGENT_IDS.join(", ")}

Env: XTROM_MODE=monitor|enforce, XTROM_CONTROL_PLANE_URL + XTROM_TOKEN (optional reporting),
     XTROM_LOCAL_HOME (state dir, default ~/.xtrom/local)`;

function readAllStdin(): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (c) => (data += c));
    process.stdin.on("end", () => resolve(data));
    process.stdin.resume();
  });
}

// Read a secret from the TTY without echoing it — nothing is written for the typed characters, so
// neither the value nor its length is shown.
function promptHidden(prompt: string): Promise<string> {
  return new Promise((resolve) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    (rl as unknown as { _writeToOutput: (s: string) => void })._writeToOutput = (s) => {
      if (s.startsWith(prompt)) process.stdout.write(s);
    };
    rl.question(prompt, (ans) => { rl.close(); process.stdout.write("\n"); resolve(ans); });
  });
}

// Mirror of the Python CLI: `--token` wins (explicit, argv-visible); otherwise `--token-stdin`
// takes the token off the command line — XTROM_INSTALL_TOKEN, then piped stdin, then a hidden
// prompt — so it never lands in argv or shell history. Undefined ⇒ anonymous local install.
const TOKEN_RX = /^xtrom_dp_[A-Za-z0-9_-]{32,128}$/;
const TOKEN_HELP = "that doesn't look like an Xtrom enrollment token (they start with xtrom_dp_). "
  + "Copy it from Connect in the console and try again";

/** Refuse anything not shaped like an enrollment token, without echoing it. */
export function checkedToken(tok: string): string {
  if (!TOKEN_RX.test(tok)) throw new Error(TOKEN_HELP);
  return tok;
}

export async function resolveInstallToken(token: string | undefined, tokenStdin: boolean): Promise<string | undefined> {
  if (token) return checkedToken(token.trim());
  if (!tokenStdin) return undefined;
  const env = (process.env.XTROM_INSTALL_TOKEN ?? "").trim();
  if (env) return checkedToken(env);
  if (!process.stdin.isTTY) {
    const tok = (await readAllStdin()).trim();
    if (tok) return checkedToken(tok);
    throw new Error("--token-stdin: stdin was empty and XTROM_INSTALL_TOKEN is unset");
  }
  const tok = (await promptHidden("Paste your Xtrom install token (hidden): ")).trim();
  if (tok) return checkedToken(tok);
  throw new Error("--token-stdin: no token entered");
}

/** How to run this CLI again. Under npx there is no `xtrom` on PATH, so name the same package npx ran
 *  (npm passes it as npm_config_package); a name or URL only, never anything that looks like a token. */
export function selfCommand(env: Record<string, string | undefined> = process.env, here = fileURLToPath(import.meta.url)): string {
  if (env.npm_command !== "exec") return "xtrom";
  let spec = (env.npm_config_package ?? "").split(/\s+/)[0];
  if (!spec) spec = npxSpec(here);                     // `npx -y <url> …`: npx records the spec in its cache dir
  if (!spec || /xtrom_dp_|token=/i.test(spec) || /[\s;&|`$<>"'\\]/.test(spec)) return "xtrom";
  return `npx -y ${spec}`;
}

/** The package spec npx ran, from its cache dir (~/.npm/_npx/<id>/package.json lists it as a dependency). */
function npxSpec(here: string): string {
  const m = /^(.*[\\/]_npx[\\/][^\\/]+)[\\/]node_modules[\\/]/.exec(here);
  if (!m) return "";
  try {
    const deps = JSON.parse(readFileSync(join(m[1], "package.json"), "utf8")).dependencies ?? {};
    for (const name of ["xtrom", "@xtrom-ai/sdk"]) {
      const v = deps[name];
      if (typeof v !== "string") continue;
      if (/^https?:\/\//.test(v)) return v;                       // `npx -y <url>`: the tarball URL
      if (/^[\w.^~*<>=| -]+$/.test(v)) return name;                 // from the registry: its name
    }
    return "";
  } catch { return ""; }
}

export async function run(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (cmd === "hook") return hookMain(rest); // never parse hook args strictly: it must not fail loud
  if (cmd === "__ship") { const { main } = await import("./local/shipper.ts"); return main(rest); } // detached background spool drainer (spawned by the hook)
  let values: Record<string, unknown>;
  try {
    ({ values } = parseArgs({
      args: rest, strict: true, allowPositionals: false,
      options: {
        project: { type: "boolean" }, monitor: { type: "boolean" }, strict: { type: "boolean" }, json: { type: "boolean" },
        url: { type: "string" }, token: { type: "string" }, "token-stdin": { type: "boolean" }, agent: { type: "string" },
        all: { type: "boolean" }, since: { type: "string" }, limit: { type: "string" }, off: { type: "boolean" },
        config: { type: "string", multiple: true }, tools: { type: "string", multiple: true }, fetch: { type: "boolean" },
        "header-env": { type: "string", multiple: true }, format: { type: "string" }, output: { type: "string" },
        "fail-on": { type: "string" }, lock: { type: "boolean" }, "allow-flagged": { type: "boolean" },
        "lock-file": { type: "string" }, report: { type: "boolean" }, repo: { type: "string" }, commit: { type: "string" },
        policy: { type: "string" }, key: { type: "string" }, "no-verify": { type: "boolean" },
      },
    }));
  } catch (e) {
    process.stderr.write(`${(e as Error).message}\n\n${HELP}\n`);
    return 2;
  }
  const scope: Scope = values.project ? "project" : "user";
  const home = homedir();
  let ids: string[] = [];
  if (cmd === "install" || cmd === "uninstall" || cmd === "status") {
    try {
      ids = resolveAgents((values.agent as string | undefined) ?? (cmd === "install" ? "auto" : "all"), home, process.env);
    } catch (e) {
      process.stderr.write(`xtrom: ${(e as Error).message}\n`);
      return 2;
    }
  }
  switch (cmd) {
    case "install": {
      let token: string | undefined;
      try {
        token = await resolveInstallToken(values.token as string | undefined, !!values["token-stdin"]); // resolve once, not per agent
      } catch (e) {
        process.stderr.write(`xtrom: ${(e as Error).message}\n`);
        return 2;
      }
      let runtime = "";
      const labels: string[] = [];
      for (const agent of ids) {
        const label = AGENTS[agent].label;
        let r;
        try {
          r = install(scope, {
            agent, monitor: !!values.monitor, strict: !!values.strict,
            controlPlaneUrl: values.url as string | undefined, token,
          });
        } catch (e) { // includes malformed JSON: the file is left untouched
          process.stderr.write(`xtrom: ${label}: ${(e as Error).message}\n`);
          return 2;
        }
        runtime = r.runtime;
        labels.push(label);
        console.log(`Hooks added for ${label}: ${r.settingsPath}`);
        if (r.backup) console.log(`  Backup: ${r.backup}`);
        if (agent === "codex") console.log("  Codex asks you to trust new hooks: open Codex and approve Xtrom in /hooks.");
        if (r.pythonHookPresent) console.log("  Note: the Python xtrom hook is also installed here; run `xtrom uninstall` from one of them to avoid double prompts.");
      }
      console.log(`Runtime: ${runtime}`);
      const cfg = readConfig(paths());
      console.log("\n" + installSummary(labels, { reporting: !!(cfg.control_plane_url && cfg.token), monitor: cfg.mode === "monitor", cmd: selfCommand() }).join("\n"));
      return 0;
    }
    case "uninstall":
      for (const agent of ids) {
        if (existsSync(settingsPath(scope, home, process.cwd(), agent))) {
          console.log(`Xtrom hooks removed for ${AGENTS[agent].label}: ${uninstall(scope, { agent })}`);
        }
      }
      return 0;
    case "status": {
      const found = new Set(detected(home, process.env));
      let rows = ids.map((agent) => status(scope, { agent }));
      if (!values.agent || values.agent === "all") rows = rows.filter((r) => r.installed || found.has(r.agent));
      if (values.json) console.log(JSON.stringify(rows, null, 2));
      else console.log(statusLines(rows, String(readConfig(paths()).mode ?? "enforce")).join("\n"));
      return 0;
    }
    case "log": {
      let sinceS: number | null;
      try { sinceS = parseSince(values.since as string | undefined); } catch (e) {
        process.stderr.write(`xtrom: ${(e as Error).message}\n`);
        return 2;
      }
      const limit = Math.max(1, Math.min(Number(values.limit ?? 50) || 50, 1000));
      const rows = readAudit(paths().audit, { sinceS, includeAllowed: !!values.all, limit });
      if (values.json) console.log(JSON.stringify(rows, null, 2));
      else console.log(logLines(rows, { includeAllowed: !!values.all }).join("\n"));
      return 0;
    }
    case "connect": {
      try {
        if (values.off) {
          setReporting(undefined, undefined);
          console.log("Reporting is off. Xtrom keeps deciding on this machine; nothing is sent.");
          return 0;
        }
        if (!values.url) {
          process.stderr.write("xtrom: connect needs --url (your console's API URL) and a token (--token-stdin)\n");
          return 2;
        }
        const token = await resolveInstallToken(values.token as string | undefined, !!values["token-stdin"] || !values.token);
        setReporting(values.url as string, token);
      } catch (e) {
        process.stderr.write(`xtrom: ${(e as Error).message}\n`);
        return 2;
      }
      console.log(`Reporting to ${values.url}: decision metadata only (tool, verdict, reason), never arguments or output.`);
      console.log("Same hooks, same local decisions. `xtrom connect --off` stops reporting.");
      return 0;
    }
    case "discover": {
      const rows = discover();
      if (values.json) console.log(JSON.stringify(rows, null, 2));
      else if (!rows.length) console.log("No MCP servers found.");
      else for (const r of rows) {
        const hints = r.risk_hints.length ? ` [${r.risk_hints.join("; ")}]` : "";
        console.log(`${r.name}\t${r.transport}\t${r.command_or_url}\t${r.source_file}${hints}`);
      }
      return 0;
    }
    case "scan":
      return scanCommand(values);
    case "test":
      return testCommand(values);
    case "selftest": {
      // The bar a runtime must pass before it replaces a working one (deployRuntime): it must still BLOCK.
      const { blocksCanonicalAttack } = await import("./local/selftest.ts");
      const ok = await blocksCanonicalAttack();
      console.log(ok ? "ok: the canonical tainted exfiltration is denied" : "FAILED: the hook did not deny the canonical attack");
      return ok ? 0 : 1;
    }
    case "version":
    case "--version":
      console.log(SDK_VERSION);
      return 0;
    case undefined:
    case "help":
    case "--help":
    case "-h":
      console.log(HELP);
      return 0;
    default:
      process.stderr.write(`unknown command: ${cmd}\n\n${HELP}\n`);
      return 2;
  }
}

/** `xtrom scan`: exit 0 clean, 1 findings at or above --fail-on (or the lock can't be written), 2 usage. */
async function scanCommand(values: Record<string, unknown>): Promise<number> {
  const S = await import("./local/scan.ts");
  const fail = (msg: string) => { process.stderr.write(`xtrom scan: ${msg}\n`); return 2; };
  const format = String(values.format ?? "text");
  if (!["text", "json", "sarif"].includes(format)) return fail("--format is text, json or sarif");
  const failOn = String(values["fail-on"] ?? "high");
  if (![...S.SEVERITIES.filter((x) => x !== "info"), "none"].includes(failOn)) return fail("--fail-on is high, medium, low or none");
  const headers: Record<string, string> = {};
  for (const h of (values["header-env"] as string[] | undefined) ?? []) {
    const m = /^([A-Za-z0-9-]{1,64})=([A-Za-z_][A-Za-z0-9_]*)$/.exec(h);
    if (!m) return fail("--header-env takes NAME=ENV_VAR (the value is read from the environment, never the command line)");
    const v = process.env[m[2]];
    if (!v) return fail(`--header-env: ${m[2]} is not set`);
    if (/[\r\n]/.test(v)) return fail(`--header-env: ${m[2]} contains a line break`);
    headers[m[1]] = v;
  }
  const cwd = process.cwd();
  const lockPath = join(cwd, String(values["lock-file"] ?? S.LOCK_FILE));
  let lock = null;
  try {
    if (!values.lock && existsSync(lockPath)) lock = S.parseLock(readFileSync(lockPath, "utf8"));
  } catch (e) { return fail((e as Error).message); }
  let r;
  try {
    r = await S.scan({ cwd, configs: values.config as string[] | undefined, tools: values.tools as string[] | undefined,
      fetch: !!values.fetch, headers, lock });
  } catch (e) { return fail((e as Error).message); }
  let code = S.failed(r, failOn as never) ? 1 : 0;
  if (values.lock) {
    const { lock: built, refused } = S.buildLock(r.servers, !!values["allow-flagged"]);
    if (!Object.keys(built.servers).length) return fail("no tool lists to lock: pass --fetch or --tools LABEL=FILE");
    writeFileSync(lockPath, S.lockText(built));
    lock = built;
    process.stderr.write(`Wrote ${lockPath}: ${Object.values(built.servers).reduce((n, s) => n + Object.keys(s.tools).length, 0)} tools.\n`);
    if (refused.length) {
      process.stderr.write(`Left out ${refused.length} flagged tool(s): ${refused.slice(0, 10).map(S.safeText).join(", ")}. `
        + "Review them, then pass --allow-flagged to lock them anyway (duplicate names are never locked).\n");
      code = 1;
    }
  }
  const out = format === "json" ? JSON.stringify(r, null, 2) + "\n" : format === "sarif" ? JSON.stringify(S.sarif(r), null, 2) + "\n"
    : S.textReport(r, failOn as never).join("\n") + "\n";
  if (values.output) writeFileSync(String(values.output), out);
  else process.stdout.write(out);
  if (values.report) {
    const cfg = readConfig(paths());
    const url = String(process.env.XTROM_CONTROL_PLANE_URL ?? cfg.control_plane_url ?? "");
    const token = String(process.env.XTROM_TOKEN ?? cfg.token ?? "");
    if (!url || !token) return fail("--report needs XTROM_CONTROL_PLANE_URL and XTROM_TOKEN (or `xtrom connect`)");
    if (!S.fetchAllowed(url)) return fail("--report sends only over https://");
    const repo = String(values.repo ?? process.env.GITHUB_REPOSITORY ?? basenameOf(cwd));
    const commit = String(values.commit ?? process.env.GITHUB_SHA ?? "");
    try {
      const res = await fetch(url.replace(/\/+$/, "") + "/v1/scan-reports", { method: "POST", redirect: "manual",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "x-xtrom-api-version": "1" },
        body: JSON.stringify(S.reportPayload(r, lock, repo, commit)), signal: AbortSignal.timeout(15_000) });
      if (!res.ok) return fail(`--report: the console answered HTTP ${res.status}`);
      process.stderr.write("Reported to the console: counts and tool hashes only.\n");
    } catch (e) { return fail(`--report: ${(e as Error).message}`); }
  }
  return code;
}

/** `xtrom test`: exit 0 when no attack gets as far as --fail-on (default: run), 1 when one does, 2 usage. */
async function testCommand(values: Record<string, unknown>): Promise<number> {
  const S = await import("./local/scan.ts");
  const T = await import("./local/policytest.ts");
  const fail = (msg: string) => { process.stderr.write(`xtrom test: ${msg}\n`); return 2; };
  const format = String(values.format ?? "text");
  if (!["text", "json"].includes(format)) return fail("--format is text or json");
  const failOn = String(values["fail-on"] ?? "run");
  if (!(T.FAIL_ON as readonly string[]).includes(failOn)) return fail("--fail-on is run, hold or none");
  if (!values.policy) return fail("--policy FILE is required: the agent's policy (GET /v1/policies/{agent}, signed) or a bundle payload");
  const cwd = process.cwd();
  let loaded;
  try {
    const keyPem = values.key ? readFileSync(String(values.key), "utf8") : undefined;
    loaded = T.readPolicy(readFileSync(String(values.policy), "utf8"), { keyPem, noVerify: !!values["no-verify"] });
  } catch (e) { return fail((e as Error).message); }
  const raw: Array<{ label: string; raw: unknown[] }> = [];
  try {
    await S.scan({ cwd, configs: values.config as string[] | undefined, tools: values.tools as string[] | undefined,
      fetch: !!values.fetch, onTools: (label, list) => raw.push({ label, raw: list }) });
  } catch (e) { return fail((e as Error).message); }
  if (!raw.length) return fail("no tool lists: pass --tools LABEL=FILE (a tools/list response) or --fetch");
  const r = T.runTests(T.manifestOf(raw), loaded, SDK_VERSION);
  const out = format === "json" ? JSON.stringify(r, null, 2) + "\n" : T.textReport(r).join("\n") + "\n";
  if (values.output) writeFileSync(String(values.output), out);
  else process.stdout.write(out);
  if (values.report) {
    const cfg = readConfig(paths());
    const url = String(process.env.XTROM_CONTROL_PLANE_URL ?? cfg.control_plane_url ?? "");
    const token = String(process.env.XTROM_TOKEN ?? cfg.token ?? "");
    if (!url || !token) return fail("--report needs XTROM_CONTROL_PLANE_URL and XTROM_TOKEN (or `xtrom connect`)");
    if (!S.fetchAllowed(url)) return fail("--report sends only over https://");
    const repo = String(values.repo ?? process.env.GITHUB_REPOSITORY ?? basenameOf(cwd));
    const commit = String(values.commit ?? process.env.GITHUB_SHA ?? "");
    try {
      const res = await fetch(url.replace(/\/+$/, "") + "/v1/scan-reports", { method: "POST", redirect: "manual",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "x-xtrom-api-version": "1" },
        body: JSON.stringify(T.reportPayload(r, repo, commit)), signal: AbortSignal.timeout(15_000) });
      if (!res.ok) return fail(`--report: the console answered HTTP ${res.status}`);
      process.stderr.write("Reported to the console: counts and the policy version only.\n");
    } catch (e) { return fail(`--report: ${(e as Error).message}`); }
  }
  return T.failed(r, failOn) ? 1 : 0;
}

function basenameOf(p: string): string { return p.split(/[\\/]/).filter(Boolean).pop() ?? "repository"; }

function isMain(): boolean {
  // npm links bin entries via symlinks (node_modules/.bin/xtrom), so compare real paths.
  try { return !!process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); }
  catch { return false; }
}
if (isMain()) {
  run(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (e) => { process.stderr.write(`xtrom: ${(e as Error).message}\n`); process.exitCode = 1; },
  );
}
