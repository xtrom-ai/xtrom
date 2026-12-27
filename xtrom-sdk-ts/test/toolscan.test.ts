// `xtrom scan` must judge an MCP tool exactly as the gateway will: the same canonical form and hash (so a lock file's
// pins match), the same flags and findings (so CI and the gateway agree on what is poisoned), and the same
// side-effect verdict. The gateway writes the expected values into xtrom-engine/tool_integrity_golden.json.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { RULES, analyzeTool, cmpCodePoints, sideEffects } from "../src/local/toolscan.ts";

const GOLDEN = JSON.parse(readFileSync(resolve(dirname(fileURLToPath(import.meta.url)),
  "../../xtrom-engine/tool_integrity_golden.json"), "utf8"));

test("the rules are the gateway's rules", () => {
  assert.deepEqual(RULES, GOLDEN.rules);
});

for (const v of GOLDEN.vectors) {
  test(`golden: ${v.name}`, () => {
    const got = analyzeTool(v.tool);
    assert.equal(got.ok, v.ok, "ok");
    if (!v.ok) return;
    assert.equal(got.name, v.tool_name);
    assert.equal(got.canonical, v.canonical);
    assert.equal(got.hash, v.hash);
    assert.deepEqual(got.flags, v.flags ?? []);
    assert.deepEqual(got.findings, v.findings ?? []);
  });
}

test("golden: side effects", () => {
  for (const s of GOLDEN.side_effects) assert.equal(sideEffects(s.tool), s.side_effects, s.tool);
});

test("a parsed definition hashes like its text", () => {
  for (const v of GOLDEN.vectors.filter((x: { ok: boolean }) => x.ok)) {
    assert.equal(analyzeTool(JSON.parse(v.tool)).hash, v.hash, v.name);
  }
});

test("__proto__ in a definition is data, never a prototype", () => {
  const got = analyzeTool('{"name":"p","__proto__":{"polluted":true}}');
  assert.ok(got.ok);
  assert.match(got.canonical!, /"__proto__":\{"polluted":true\}/);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("code point order, not UTF-16 order", () => {
  assert.ok(cmpCodePoints("\uffff", "\ud83d\ude00") < 0);
  assert.ok(cmpCodePoints("a", "ab") < 0);
  assert.equal(cmpCodePoints("é", "é"), 0);
});
