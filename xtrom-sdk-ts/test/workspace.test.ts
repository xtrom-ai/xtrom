// The workspace mode in the TS SDK (docs/design/WORKSPACE-MODE.md): it wins over the local mode both ways,
// monitor loosens only while fresh and unexpired, and nothing stale, malformed or absent loosens.
// Mirrors test_workspace_mode.py in the Python SDK; the hook file is shared, so its format is checked too.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FRESH_MS, parseWorkspaceMode, resolveWorkspaceMode } from "../src/workspace.ts";
import { paths, resolveMode, WORKSPACE_FILE, writeWorkspaceMode } from "../src/local/hook.ts";
import { spoolEvent } from "../src/local/spool.ts";
import { run } from "../src/local/shipper.ts";
import { Session } from "../src/session.ts";

const NOW = Date.UTC(2027, 0, 15, 8, 0, 0);
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const MON = { mode: "monitor" as const, expires_at: iso(NOW + 3600_000) };
const tmp = () => mkdtempSync(join(tmpdir(), "xtrom-ws-"));

test("parse accepts only a well-formed answer", () => {
  assert.deepEqual(parseWorkspaceMode({ workspace_mode: MON }), { ...MON, held: {} });
  assert.deepEqual(parseWorkspaceMode({ workspace_mode: { mode: "enforce", expires_at: "x" } }), { mode: "enforce", expires_at: null, held: {} });
  for (const bad of [{}, { workspace_mode: null }, { workspace_mode: { mode: "off" } }, { workspace_mode: { mode: "monitor" } },
    { workspace_mode: { mode: "monitor", expires_at: "soon" } }]) assert.equal(parseWorkspaceMode(bad), null);
});

test("the workspace wins both ways; monitor needs to be fresh and live", () => {
  assert.deepEqual(resolveWorkspaceMode("monitor", null, null, NOW), ["monitor", "local"]);
  assert.deepEqual(resolveWorkspaceMode("monitor", { mode: "enforce", expires_at: null }, NOW - 10 * 86400_000, NOW), ["enforce", "workspace"]);
  assert.deepEqual(resolveWorkspaceMode("enforce", MON, NOW - 60_000, NOW), ["monitor", "workspace"]);
  assert.deepEqual(resolveWorkspaceMode("enforce", MON, NOW - FRESH_MS - 1, NOW), ["enforce", "workspace_stale"]);
  assert.deepEqual(resolveWorkspaceMode("monitor", MON, NOW - 60_000, NOW + 3601_000), ["enforce", "workspace_stale"]);
});

test("a session follows the workspace both ways, and a custom reporter without it keeps the local mode", () => {
  let wm: [typeof MON | { mode: "enforce"; expires_at: null } | null, number | null] = [null, null];
  const s = new Session("svc", { mode: "enforce", reporter: { report() {}, workspaceMode: () => wm } });
  assert.deepEqual(s.modeAndSource(), ["enforce", "local"]);
  wm = [{ mode: "monitor", expires_at: iso(Date.now() + 3600_000) }, Date.now()];
  assert.equal(s.mode, "monitor");
  wm = [{ mode: "monitor", expires_at: iso(Date.now() + 3600_000) }, Date.now() - FRESH_MS - 5000];
  assert.equal(s.mode, "enforce", "a stale monitor never loosens");
  assert.equal(new Session("svc", { mode: "monitor", reporter: { report() {} } }).mode, "monitor");
});

test("the hook applies what the shipper saved, fails safe, and shares the Python file format", () => {
  const p = paths(tmp());
  mkdirSync(p.base, { recursive: true });
  writeFileSync(p.config, JSON.stringify({ mode: "monitor" }));
  assert.equal(resolveMode(p, NOW)[0], "monitor", "never heard: the config");
  writeWorkspaceMode(p, { mode: "enforce", expires_at: null }, NOW);
  assert.deepEqual(resolveMode(p, NOW), ["enforce", "workspace"]);
  writeWorkspaceMode(p, MON, NOW);
  assert.deepEqual(resolveMode(p, NOW + 60_000), ["monitor", "workspace"]);
  assert.deepEqual(resolveMode(p, NOW + FRESH_MS + 1000), ["enforce", "workspace_stale"]);
  const file = join(p.base, WORKSPACE_FILE);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  assert.equal(JSON.parse(readFileSync(file, "utf8")).received_at, NOW / 1000, "seconds on disk, as Python writes");
  writeFileSync(file, JSON.stringify({ ...MON, received_at: NOW / 1000 }));       // as the Python shipper writes it
  assert.deepEqual(resolveMode(p, NOW + 60_000), ["monitor", "workspace"]);
  writeFileSync(file, "{garbage");
  assert.equal(resolveMode(p, NOW)[0], "monitor", "unreadable: as if never heard");
});

test("the shipper saves the mode from the ingest answer and reports what applies", async () => {
  const p = paths(tmp());
  assert.equal(spoolEvent(p, { id: "w1", identity: "claude-code-local", action: "read_file", verdict: "ALLOW" }), true);
  process.env.XTROM_CONTROL_PLANE_URL = "https://cp.example";
  process.env.XTROM_TOKEN = "xtrom-token";
  const exp = iso(Date.now() + 3600_000);
  const sent: Record<string, unknown>[] = [];
  try {
    let t = Date.now();
    await run(p, { now: () => (t += 20_000), sleep: async () => {}, post: async (_u, _tk, events, _to, _f, hear) => {
      sent.push(...events);
      hear?.({ mode: "monitor", expires_at: exp });
      return ["ok", null];
    } });
  } finally {
    delete process.env.XTROM_CONTROL_PLANE_URL;
    delete process.env.XTROM_TOKEN;
  }
  assert.equal(resolveMode(p)[0], "monitor");
  const beats = sent.filter((e) => e.kind === "heartbeat");
  assert.ok(beats.length && beats.at(-1)!.mode === "monitor" && beats.at(-1)!.mode_source === "workspace", JSON.stringify(beats.at(-1)));
});

test("a quarantined or held agent is stopped even in monitor; an unverifiable answer never releases it", async () => {
  const { Session, BlockedError, StepUpRequired } = await import("../src/index.ts");
  const nowS = NOW / 1000;
  let wm: Record<string, unknown> | null = null;
  const reporter = { report() {}, workspaceMode: () => [wm, NOW] as [never, number] };
  const s = new Session("svc-a", { mode: "monitor", reporter, clock: () => nowS } as never);
  const read = s.guard("read_file", async () => "ok");
  assert.equal(await read({ path: "x" }), "ok");
  wm = { ...MON, held: { "svc-a": { mode: "block", until: null } } };
  await assert.rejects(() => read({ path: "x" }), (e: unknown) => e instanceof BlockedError && e.decision.reasonCode === "agent.quarantined");
  wm = { ...MON, held: { "svc-a": { mode: "hold", until: nowS + 60 } } };
  await assert.rejects(() => read({ path: "x" }), (e: unknown) => e instanceof StepUpRequired && e.decision.reasonCode === "agent.held");
  wm = { ...MON, held: { "svc-a": { mode: "hold", until: nowS - 1 } } };
  assert.equal(await read({ path: "x" }), "ok");                                     // the hold ended
  wm = { ...MON, held: { "svc-b": { mode: "block", until: null } } };
  assert.equal(await read({ path: "x" }), "ok");                                     // another agent's quarantine
});
