// Command and script arguments: judged by their runs of key characters, not as values (shared vectors).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { defaultPolicy, isCodeTool, looksLikeSecretArg } from "../src/enforce.ts";
import { Session } from "../src/session.ts";

const doc = JSON.parse(readFileSync(new URL("../../xtrom-engine/command_golden.json", import.meta.url), "utf8"));

test("the same tools count as running code as in the Python reference", () => {
  assert.deepEqual(doc.tools.filter((v: { tool: string; code: boolean }) => isCodeTool(v.tool) !== v.code), []);
});

test("command arguments get the Python reference's verdict on every shared vector", () => {
  assert.ok(doc.args.length >= 3000);
  const bad = doc.args.filter(([tool, arg, form, text, secret]: [string, string, number, string, boolean]) =>
    looksLikeSecretArg(tool, arg, doc.forms[form].replaceAll("{}", () => text)) !== secret);
  assert.deepEqual(bad.slice(0, 5), []);
});

test("a session doesn't hold an ordinary command as a secret, and still holds one that carries a key", async () => {
  const s = new Session("a", { policy: { ...defaultPolicy(), capabilities: new Set(["execute_shell"]), env: "dev" } });
  const run = s.guard("execute_shell", async (a: { command: string }) => a.command);
  const cmd = "sed -E 's|/old/[a-z]+(Foo|Bar)?|/new/X9|g' src/checkout.ts";
  assert.equal(await run({ command: cmd }), cmd);
  await assert.rejects(run({ command: "echo k9Xq2Lm8VtRz4Kp1Wn6Yb3Hc5Jd0Fg > out" }),
    (e: { decision: { reasonCode: string } }) => e.decision.reasonCode === "egress.secret_to_durable_sink");
});
