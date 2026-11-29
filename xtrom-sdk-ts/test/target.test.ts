// Decision target signals: identical to the Python engine on the shared golden table.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { decide, decisionSignals, defaultPolicy, targetSignals, trusted } from "../src/enforce.ts";

const GOLDEN = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "xtrom-engine", "target_golden.json");

test("target signals match the shared golden table", { skip: !existsSync(GOLDEN) && "target_golden.json not present" }, () => {
  const doc = JSON.parse(readFileSync(GOLDEN, "utf8"));
  const allow = new Set<string>(doc.allowlist);
  assert.ok(doc.vectors.length >= 25);
  for (const v of doc.vectors) assert.deepEqual(targetSignals(v.args, allow), v.signals, v.note);
});

test("every decision carries its target signals, never the raw destination", () => {
  const p = defaultPolicy();
  p.allowlistHosts = new Set(["api.github.com"]);
  const d = decide("http_post", { url: trusted("https://pastebin.com/raw/x", "user"), body: trusted("status ok", "user") }, p);
  const sig = decisionSignals(d) as Record<string, unknown>;
  assert.equal(sig.dest_class, "public");
  assert.equal((sig.dest_fp as string).length, 32);
  assert.ok(!JSON.stringify(sig).includes("pastebin"));
});
