// Strict mode for managed fleets: a hook that can't decide blocks the call (parity: tests/test_hook_strict.py).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { install } from "../src/local/install.ts";
import { paths } from "../src/local/hook.ts";

const CLI = join(dirname(fileURLToPath(import.meta.url)), "..", "src", "cli.ts");
const tmp = () => mkdtempSync(join(tmpdir(), "xtrom-strict-"));

function hook(home: string, stdin: string, strictEnv = false, event: string | null = "pre") {
  const env: NodeJS.ProcessEnv = { ...process.env, HOME: home };
  delete env.XTROM_HOOK_STRICT;
  if (strictEnv) env.XTROM_HOOK_STRICT = "1";
  const args = event === null ? [CLI, "hook"] : [CLI, "hook", "--event", event];
  const r = spawnSync(process.execPath, args, { input: stdin, env, encoding: "utf8" });
  return { code: r.status ?? -1, out: r.stdout };
}
const denied = (r: { code: number; out: string }) =>
  r.code === 2 || JSON.parse(r.out || "{}")?.hookSpecificOutput?.permissionDecision === "deny";

for (const [name, stdin] of [["text that isn't JSON", "not json"], ["an empty payload", ""], ["a JSON array", "[1, 2]"]] as const) {
  for (const event of ["pre", null]) { // with and without the agent's event hint
    test(`${name} (event hint: ${event ?? "none"}) is never denied by default and blocks in strict mode`, () => {
      const home = tmp();
      assert.ok(!denied(hook(home, stdin, false, event)));
      assert.ok(denied(hook(home, stdin, true, event)));
    });
  }
}

test("after the call (post event) strict mode has nothing to block", () => {
  assert.ok(!denied(hook(tmp(), "not json", true, "post")));
});

test("strict from the shared config file (as the Python installer writes it) blocks", () => {
  const home = tmp();
  const p = paths(home);
  mkdirSync(p.base, { recursive: true });
  writeFileSync(p.config, JSON.stringify({ mode: "enforce", strict: true }));
  assert.ok(denied(hook(home, "not json")));
});

test("install --strict sets strict, and a re-install without it keeps it", () => {
  const home = tmp();
  mkdirSync(join(home, ".claude"), { recursive: true });
  const o = { home, runtimeDir: join(home, "rt") };
  install("user", { ...o, strict: true });
  assert.equal(JSON.parse(readFileSync(paths(home).config, "utf8")).strict, true);
  install("user", o);
  assert.equal(JSON.parse(readFileSync(paths(home).config, "utf8")).strict, true);
});
