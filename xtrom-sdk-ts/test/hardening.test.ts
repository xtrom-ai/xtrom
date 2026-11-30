// Code-scanning fixes: Windows argument quoting matches Python's subprocess.list2cmdline byte for byte (the two SDKs
// write each other's hook lines), and trailing-character trimming stays linear on hostile input.
import { test } from "node:test";
import assert from "node:assert/strict";
import { winQuote } from "../src/local/agents.ts";
import { trimEnd } from "../src/enforce.ts";

// [argument, subprocess.list2cmdline([argument])], generated with CPython 3.12.
const CASES: [string, string][] = [
  ["plain", "plain"], ["with space", '"with space"'], ["C:\\Program Files\\xtrom\\", '"C:\\Program Files\\xtrom\\\\"'],
  ['a"b', 'a\\"b'], ["trail\\", "trail\\"], ["\\\\server\\share\\", "\\\\server\\share\\"], ['q\\"x', 'q\\\\\\"x'],
  ["", '""'], ["tab\there", '"tab\there"'], ['back\\\\"slash', 'back\\\\\\\\\\"slash'], ["C:\\x\\y z\\", '"C:\\x\\y z\\\\"'],
];

test("winQuote is subprocess.list2cmdline for one argument", () => {
  for (const [arg, want] of CASES) assert.equal(winQuote(arg), want, JSON.stringify(arg));
});

test("trimEnd strips only trailing copies and stays linear on a long run", () => {
  assert.equal(trimEnd("https://x.example///", "/"), "https://x.example");
  assert.equal(trimEnd("abc", "/"), "abc");
  assert.equal(trimEnd("////", "/"), "");
  const hostile = "/".repeat(200_000) + "x";   // /\/+$/ took seconds on this; a scan takes microseconds
  const t = performance.now();
  assert.equal(trimEnd(hostile, "/"), hostile);
  assert.ok(performance.now() - t < 50);
});

import { closeSync, fstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setReporting } from "../src/local/install.ts";
import { paths, WORKSPACE_FILE, writeWorkspaceMode } from "../src/local/hook.ts";

test("a config that was world-readable holds the token only at 0600, written atomically", () => {
  const home = mkdtempSync(join(tmpdir(), "xtrom-cfg-"));
  const p = paths(home);
  mkdirSync(p.base, { recursive: true });
  writeFileSync(p.config, "{}\n", { mode: 0o644 });     // a config someone left world-readable
  setReporting("https://api.example.test", "xtrom_dp_" + "a".repeat(40), home);
  const fd = openSync(p.config, "r");                    // one handle: the mode and the content of the same file
  try {
    assert.equal(fstatSync(fd).mode & 0o777, 0o600);
    assert.equal(JSON.parse(readFileSync(fd, "utf8")).token, "xtrom_dp_" + "a".repeat(40));
  } finally {
    closeSync(fd);
  }
  assert.deepEqual(readdirSync(p.base).filter((f) => f.endsWith(".new")), [], "no temporary file is left behind");
});

test("only a valid workspace mode reaches the file", () => {
  const home = mkdtempSync(join(tmpdir(), "xtrom-wm-"));
  const p = paths(home);
  const file = join(p.base, WORKSPACE_FILE);
  mkdirSync(p.base, { recursive: true });
  writeWorkspaceMode(p, { mode: "monitor", expires_at: "2030-01-01T00:00:00Z" });
  assert.equal(JSON.parse(readFileSync(file, "utf8")).mode, "monitor");
  writeWorkspaceMode(p, { mode: "disabled" as never, expires_at: null });
  assert.equal(JSON.parse(readFileSync(file, "utf8")).mode, "monitor", "an unknown mode is not written");
  writeWorkspaceMode(p, { mode: "enforce", expires_at: "x\n$(rm -rf ~)" });
  assert.equal(JSON.parse(readFileSync(file, "utf8")).mode, "monitor", "a malformed expiry is not written");
});
