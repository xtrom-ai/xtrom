// Local mode with no account (docs/design/PUBLIC-INSTALL.md): `xtrom log`, `xtrom status`, `xtrom connect`, the
// install summary and agent aliases — parity with xtrom-sdk-python/tests/test_local_view.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { REASON_TEXT } from "../src/local/reasonText.ts";
import { logLines, parseSince, readAudit, reasonText, statusLines } from "../src/local/view.ts";
import { ALIASES, resolveAgents } from "../src/local/agents.ts";

const NOW = 1_800_000_000;
const ts = (ago: number) => new Date((NOW - ago) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const ROWS = [
  { ts: ts(7200), client: "claude-code", tool_name: "Bash", verdict: "ALLOW", reason_code: "policy.allow" },
  { ts: ts(600), client: "cursor", tool_name: "Shell", verdict: "BLOCK", reason_code: "egress.secret_non_allowlisted" },
  { ts: ts(60), client: "copilot-cli", tool_name: "bash", verdict: "STEP_UP", mode: "monitor", reason_code: "ifc.context_tainted_stepup" },
];

test("the reason wording is a copy of the engine's one source", () => {
  const src = JSON.parse(readFileSync(new URL("../../xtrom-engine/xtrom/reason_text.json", import.meta.url), "utf8"));
  assert.deepEqual({ ...REASON_TEXT }, src.reasons);
  assert.equal(reasonText("some.new_code"), "Some new code");
});

test("since, log filtering and wording match the Python CLI", () => {
  assert.deepEqual([parseSince("30m"), parseSince("2h"), parseSince("7d"), parseSince(undefined)], [1800, 7200, 604800, null]);
  for (const bad of ["soon", "5", "1w", "-1h"]) assert.throws(() => parseSince(bad));
  const dir = mkdtempSync(join(tmpdir(), "xtrom-view-"));
  const p = join(dir, "audit.jsonl");
  writeFileSync(p, ROWS.map((r) => JSON.stringify(r)).join("\n") + "\nnot json\n");
  assert.deepEqual(readAudit(p, { now: NOW }).map((r) => r.verdict), ["STEP_UP", "BLOCK"]);
  assert.deepEqual(readAudit(p, { includeAllowed: true, now: NOW }).map((r) => r.verdict), ["STEP_UP", "BLOCK", "ALLOW"]);
  assert.deepEqual(readAudit(p, { includeAllowed: true, sinceS: 3600, now: NOW }).map((r) => r.verdict), ["STEP_UP", "BLOCK"]);
  assert.deepEqual(readAudit(join(dir, "missing"), { now: NOW }), []);
  const lines = logLines([...ROWS].reverse(), { now: NOW, includeAllowed: true });
  assert.match(lines[0], /Would ask/);
  assert.match(lines[1], /Blocked\s+A secret was headed to a host not on the allowlist/);
  assert.match(lines[2], /Claude Code/);
  assert.match(logLines([])[0], /^Nothing stopped yet/);
});

test("the log never prints terminal control characters", () => {
  const evil = { ts: ts(5), client: "x\u001b]0;pwn\u0007", tool_name: "mcp__s__\u001b[2J\u001b]8;;https://e\u0007go", verdict: "BLOCK", reason_code: "a.\u001bb" };
  const line = logLines([evil], { now: NOW })[0];
  assert.ok(!/[\u001b\u0007]/.test(line), JSON.stringify(line));
});

test("the install summary names the command that works here (npx has no xtrom on PATH)", async () => {
  const { selfCommand } = await import("../src/cli.ts");
  const U = "https://console.example.test/pkgs/npm/xtrom-sdk-latest.tgz";
  assert.equal(selfCommand({ npm_command: "exec", npm_config_package: U }), `npx -y ${U}`);
  assert.equal(selfCommand({}), "xtrom");                                            // a global install
  assert.equal(selfCommand({ npm_command: "exec", npm_config_package: "x; rm -rf ~" }), "xtrom");
  assert.equal(selfCommand({ npm_command: "exec", npm_config_package: "https://c/x.tgz?t=xtrom_dp_abc" }), "xtrom");
  const cache = mkdtempSync(join(tmpdir(), "npxc-")), id = join(cache, "_npx", "abc123");
  mkdirSync(join(id, "node_modules", "@xtrom", "sdk", "dist"), { recursive: true });
  writeFileSync(join(id, "package.json"), JSON.stringify({ dependencies: { "@xtrom-ai/sdk": U } }));
  const here = join(id, "node_modules", "@xtrom", "sdk", "dist", "cli.js");
  assert.equal(selfCommand({ npm_command: "exec" }, here), `npx -y ${U}`);           // positional `npx -y <url>`
  writeFileSync(join(id, "package.json"), JSON.stringify({ dependencies: { "@xtrom-ai/sdk": "https://e/x.tgz;rm -rf ~" } }));
  assert.equal(selfCommand({ npm_command: "exec" }, here), "xtrom");
  writeFileSync(join(id, "package.json"), JSON.stringify({ dependencies: { "@xtrom-ai/sdk": "^0.6.0" } }));
  assert.equal(selfCommand({ npm_command: "exec" }, here), "npx -y @xtrom-ai/sdk");     // installed from the registry
  writeFileSync(join(id, "package.json"), JSON.stringify({ dependencies: { "@xtrom-ai/sdk": "file:../x.tgz" } }));
  assert.equal(selfCommand({ npm_command: "exec" }, here), "xtrom");                 // unknown form: don't guess
});

test("status lines and aliases match the Python CLI", () => {
  const rows = [{ agent: "claude", label: "Claude Code", installed: true, runtime_ok: true, reporting: false },
    { agent: "codex", label: "Codex", installed: false, runtime_ok: false, reporting: false }];
  const lines = statusLines(rows);
  assert.match(lines[0], /protected · enforcing · local only/);
  assert.match(lines[1], /not protected · `xtrom install --agent codex`/);
  assert.deepEqual(resolveAgents("claude-code,gemini-cli", tmpdir()), ["claude", "gemini"]);
  assert.throws(() => resolveAgents("claude-cod", tmpdir()));
  const py = readFileSync(new URL("../../xtrom-sdk-python/xtrom_sdk/local/agents.py", import.meta.url), "utf8");
  for (const [alias, id] of Object.entries(ALIASES)) assert.ok(py.includes(`"${alias}": "${id}"`), `${alias} missing in Python`);
});

test("the CLI: install summary, worded and JSON status, log and connect, with no account", async () => {
  const home = mkdtempSync(join(tmpdir(), "xtrom-cli-"));
  mkdirSync(join(home, ".claude"), { recursive: true });
  const env = { HOME: process.env.HOME, XTROM_DEV_OVERRIDES: process.env.XTROM_DEV_OVERRIDES, XTROM_LOCAL_HOME: process.env.XTROM_LOCAL_HOME,
    XTROM_INSTALL_TOKEN: process.env.XTROM_INSTALL_TOKEN };
  Object.assign(process.env, { HOME: home, XTROM_DEV_OVERRIDES: "1", XTROM_LOCAL_HOME: join(home, ".xtrom", "local") });
  delete process.env.XTROM_INSTALL_TOKEN;
  const out: string[] = [];
  const log = console.log;
  console.log = (...a: unknown[]) => { out.push(a.join(" ")); };
  try {
    const { run } = await import("../src/cli.ts");
    assert.equal(await run(["install", "--agent", "claude-code"]), 0);
    assert.ok(out.join("\n").includes("Nothing is sent anywhere; no account needed."));
    out.length = 0;
    assert.equal(await run(["status", "--json"]), 0);
    const rows = JSON.parse(out.join("\n"));
    assert.equal(rows[0].agent, "claude"); assert.equal(rows[0].reporting, false);
    writeFileSync(join(home, ".xtrom", "local", "audit.jsonl"), ROWS.map((r) => JSON.stringify(r)).join("\n") + "\n");
    out.length = 0;
    assert.equal(await run(["log", "--json", "--all"]), 0);
    assert.equal(JSON.parse(out.join("\n")).length, 3);
    assert.equal(await run(["log", "--since", "soon"]), 2);
    assert.equal(await run(["connect", "--token", "xtrom_dp_" + "b".repeat(40)]), 2);              // no --url
    process.env.XTROM_INSTALL_TOKEN = "xtrom_dp_" + "c".repeat(40);
    assert.equal(await run(["connect", "--url", "https://api.example.test", "--token-stdin"]), 0);
    const cfgPath = join(home, ".xtrom", "local", "config.json");
    assert.equal(JSON.parse(readFileSync(cfgPath, "utf8")).control_plane_url, "https://api.example.test");
    assert.equal(statSync(cfgPath).mode & 0o777, 0o600);
    assert.equal(await run(["connect", "--off"]), 0);
    assert.equal(JSON.parse(readFileSync(cfgPath, "utf8")).control_plane_url, undefined);
  } finally {
    console.log = log;
    for (const [k, v] of Object.entries(env)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
});
