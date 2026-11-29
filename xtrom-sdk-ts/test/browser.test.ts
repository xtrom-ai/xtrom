// Browser-agent scenarios shared with the Python hook (xtrom-sdk-python/browser_scenarios.json): both
// runtimes must reach the same verdict on every step, in order (post steps record taint and pending input).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { classifyBrowser, isBrowserTool } from "../src/local/browser.ts";
import { handle, paths, type Json } from "../src/local/hook.ts";

const PRODUCT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const SCENARIOS = JSON.parse(readFileSync(join(PRODUCT, "xtrom-sdk-python", "browser_scenarios.json"), "utf8")) as {
  steps: Array<{ session: string; event: "pre" | "post"; tool: string; input: Json; expect?: string }>;
};

test("browser-agent scenarios: same verdicts as the Python hook", async () => {
  const p = paths(mkdtempSync(join(tmpdir(), "xtrom-br-")));
  for (const s of SCENARIOS.steps) {
    const out = await handle({ session_id: s.session, tool_name: s.tool, tool_input: s.input, tool_response: "x",
      hook_event_name: s.event === "pre" ? "PreToolUse" : "PostToolUse" }, p);
    if (s.event === "pre") {
      const got = out ? (out.hookSpecificOutput as Json).permissionDecision : "allow";
      assert.equal(got, s.expect, `${s.session} ${s.tool} ${JSON.stringify(s.input)}`);
    }
  }
});

test("browser classifier recognises browser servers, not lookalikes", () => {
  assert.ok(isBrowserTool("mcp__playwright__browser_click"));
  assert.ok(isBrowserTool("mcp__chrome-devtools__click"));
  assert.ok(isBrowserTool("mcp__claude-in-chrome__navigate"));
  assert.ok(isBrowserTool("mcp__anything__browser_snapshot"));
  assert.ok(isBrowserTool("computer"));
  assert.ok(!isBrowserTool("mcp__github__create_issue"));
  assert.ok(!isBrowserTool("mcp__chromatic__click"));
  assert.equal(classifyBrowser("mcp__playwright__browser_tabs", { action: "new", url: "https://a.example" })?.kind, "navigate");
  assert.equal(classifyBrowser("mcp__playwright__browser_tabs", { action: "list" })?.kind, "observe");
  assert.equal(classifyBrowser("computer", { action: "brand_new_action" })?.kind, "submit");
  assert.equal(classifyBrowser("mcp__playwright__browser_unknown_thing", {}), null);
});
