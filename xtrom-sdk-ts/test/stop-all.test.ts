// Stop all agents in the TS SDK and its coding-agent hook (docs/design/STOP-ALL-AGENTS.md). Mirrors test_stop_all.py in
// the Python SDK: every call is refused, monitor or not, and only an answer the SDK accepted releases it.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { carryHolds, heldAs, parseWorkspaceMode, resolveWorkspaceMode, type WorkspaceMode } from "../src/workspace.ts";
import { evaluate, paths, stopped, WORKSPACE_FILE, writeWorkspaceMode } from "../src/local/hook.ts";
import { setReporting } from "../src/local/install.ts";
import { DecisionReporter, postEvents } from "../src/reporter.ts";
import { BlockedError, Session } from "../src/index.ts";

const NOW = Date.UTC(2027, 0, 15, 8, 0, 0), DAY = 86400_000;
const MON = { mode: "monitor" as const, expires_at: "2027-01-15T09:00:00Z" };
const STOP: WorkspaceMode = { ...MON, held: {}, stopped: true };
const verifier = (payload: Record<string, unknown> | null) => ({ verify: () => payload });

test("the stop is read only from an accepted answer", () => {
  assert.equal(parseWorkspaceMode({ workspace_mode: MON, stop_all: true })?.stopped, true);
  assert.equal(parseWorkspaceMode({ workspace_mode: MON })?.stopped, undefined);
  assert.equal(parseWorkspaceMode({ workspace_mode: MON, stop_all: "yes" })?.stopped, undefined);
  assert.equal(parseWorkspaceMode({ directive: {} }, verifier({ workspace_mode: MON, stop_all: true }))?.stopped, true);
  assert.equal(parseWorkspaceMode({ workspace_mode: MON, stop_all: true }, verifier({ workspace_mode: MON }))?.stopped, undefined);
  assert.deepEqual(parseWorkspaceMode({ workspace_mode: MON, stop_all: true }, verifier(null)), { mode: "enforce", expires_at: null });
});

test("a stop doesn't depend on a valid mode", () => {
  const want = { mode: "enforce", expires_at: null, held: {}, stopped: true };
  for (const mode of [null, "off", { mode: "off" }, { mode: "monitor", expires_at: "soon" }]) {
    const answer = { workspace_mode: mode, stop_all: true };
    assert.deepEqual(parseWorkspaceMode(answer), want);
    assert.deepEqual(parseWorkspaceMode({ directive: {} }, verifier(answer)), want);
    assert.equal(parseWorkspaceMode({ workspace_mode: mode }), null);   // without a stop, it still says nothing
  }
});

test("a stop is enforced in monitor, never goes stale, and an unverifiable answer keeps it", () => {
  assert.equal(heldAs(STOP, "anyone", (NOW + 90 * DAY) / 1000), "stopped");
  assert.deepEqual(resolveWorkspaceMode("monitor", STOP, NOW - 90 * DAY, NOW), ["enforce", "workspace"]);
  assert.equal(carryHolds({ mode: "enforce", expires_at: null }, STOP).stopped, true);
  assert.equal(carryHolds({ mode: "enforce", expires_at: null, held: {} }, STOP).stopped, undefined);
});

test("a session refuses every call while stopped, and reports it as enforced", async () => {
  let wm: WorkspaceMode = STOP;
  const events: Record<string, unknown>[] = [];
  const s = new Session("svc-a", { mode: "monitor", reporter: { report: (e: never) => { events.push(e); },
    workspaceMode: () => [wm, NOW] }, clock: () => NOW / 1000 } as never);
  let ran = 0;
  const read = s.guard("read_file", async () => { ran += 1; });
  await assert.rejects(() => read({ path: "x" }), (e: unknown) => e instanceof BlockedError && e.decision.reasonCode === "workspace.stopped");
  assert.equal(ran, 0);
  assert.notEqual(events.at(-1)?.mode, "monitor");
  wm = { ...MON, held: {} };
  await read({ path: "x" });
  assert.equal(ran, 1);
});

test("a stop that arrives while a call waits for approval wins", async () => {
  for (const [wm, code] of [[STOP, "workspace.stopped"],
    [{ ...MON, held: { "svc-a": { mode: "block", until: null } } }, "agent.quarantined"]] as [WorkspaceMode, string][]) {
    let now: WorkspaceMode | null = null, ran = 0;
    const s = new Session("svc-a", { policy: { capabilities: new Set(["wire_transfer"]) }, reporter: { report: () => {}, workspaceMode: () => [now, NOW] },
      clock: () => NOW / 1000, onStepUp: () => { now = wm; return true; } } as never);
    const pay = s.guard("wire_transfer", async () => { ran += 1; });
    await assert.rejects(() => pay({ iban: "DE1", amount: 50_000 }),
      (e: unknown) => e instanceof BlockedError && e.decision.reasonCode === code);
    assert.equal(ran, 0);
  }
});

test("disconnecting ends a stop nothing could release", () => {
  const home = mkdtempSync(join(tmpdir(), "xtrom-stop-home-")), p = paths(home);
  mkdirSync(p.base, { recursive: true });
  writeFileSync(p.config, JSON.stringify({ mode: "enforce", control_plane_url: "https://cp.example", token: "t" }));
  writeWorkspaceMode(p, STOP, NOW);
  setReporting("https://cp.example", "t2", home);                                    // still the workspace's to release
  assert.equal(stopped(p), true);
  setReporting(undefined, undefined, home);
  assert.equal(stopped(p), false);
});

test("a long held list doesn't hide the stop, and the heartbeat confirms it", async () => {
  const held = Array.from({ length: 5000 }, (_, i) => ({ agent: `svc-${i}-with-a-long-name`, mode: "block" }));
  const answer = JSON.stringify({ held_agents: held, workspace_mode: MON, stop_all: true });
  const fetchImpl = (async () => new Response(answer, { status: 202 })) as unknown as typeof fetch;
  let heard: WorkspaceMode | null = null;
  await postEvents("https://cp.example/v1/ingest", "t", [], 1000, fetchImpl, (wm) => { heard = wm; });
  assert.equal((heard as WorkspaceMode | null)?.stopped, true);
  const rep = new DecisionReporter("https://cp.example", "t", { intervalMs: 0, fetchImpl });
  assert.equal(rep.heartbeatEvent().agents_stopped, undefined);
  rep.report({ id: "x", verdict: "ALLOW" });
  await rep.flush();
  assert.equal(rep.heartbeatEvent().agents_stopped, true);
});

test("the hook refuses every tool call while stopped, whichever SDK heard it", async () => {
  const p = paths(mkdtempSync(join(tmpdir(), "xtrom-stop-")));
  mkdirSync(p.base, { recursive: true });
  writeFileSync(p.config, JSON.stringify({ mode: "monitor" }));
  const call = (tool_name: string, tool_input = {}) => evaluate({ hook_event_name: "PreToolUse", session_id: "s", tool_name, tool_input }, p);
  assert.equal((await call("Read", { file_path: "a.txt" }))[0], null);
  writeWorkspaceMode(p, STOP, NOW - 90 * DAY);
  for (const [tool, input] of [["Read", { file_path: "a.txt" }], ["Bash", { command: "ls" }], ["mcp__x__y", {}], ["Unknown", {}]] as const) {
    const [word, why] = await call(tool, input);
    assert.equal(word, "deny", tool);
    assert.match(why, /stopped every agent/);
  }
  writeWorkspaceMode(p, MON);                                                        // didn't verify
  assert.equal(stopped(p), true);
  writeWorkspaceMode(p, { mode: "enforce", expires_at: null, held: {} });            // released
  assert.equal((await call("Read", { file_path: "a.txt" }))[0], null);
  assert.equal(JSON.parse(readFileSync(join(p.base, WORKSPACE_FILE), "utf8")).stopped, undefined);
  writeFileSync(join(p.base, WORKSPACE_FILE), JSON.stringify({ mode: "enforce", expires_at: null, received_at: 1, stopped: true })); // as Python writes
  assert.equal((await call("Read", { file_path: "a.txt" }))[0], "deny");
});
