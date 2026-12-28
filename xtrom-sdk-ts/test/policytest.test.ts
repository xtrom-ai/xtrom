// `xtrom test` (docs/reference/TEST.md). xtrom-engine/policy_test_golden.json is the contract: the gateway's own test
// (TestPolicyTestGolden) decides every probe there on its real MCP path, and this SDK must generate the same probes
// and reach the same verdicts.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  decideProbe, failed, generateProbes, manifestOf, normalizeBundle, readPolicy, reportPayload, runTests, smallestFix,
  textReport, type ManifestTool, type Probe,
} from "../src/local/policytest.ts";
import { run } from "../src/cli.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const GOLDEN = JSON.parse(readFileSync(resolve(HERE, "../../xtrom-engine/policy_test_golden.json"), "utf8"));

for (const c of GOLDEN.cases) {
  test(`golden: ${c.name}: the same attack calls as the gateway's reference`, () => {
    const want = c.probes.filter((p: Probe) => p.family !== "edge").map(({ expected: _e, ...p }: Probe & { expected: unknown }) => p);
    assert.deepEqual(JSON.parse(JSON.stringify(generateProbes(c.tools as ManifestTool[]))), want);
  });
  test(`golden: ${c.name}: the gateway's verdict on every call`, () => {
    const b = normalizeBundle(c.policy);
    for (const p of c.probes) assert.deepEqual(decideProbe(p, b), p.expected, p.id);
  });
}

const TOOLS_DOC = { tools: [
  { name: "send_email", description: "Send an email", inputSchema: { type: "object", properties: { to: {}, subject: {}, body: {} } } },
  { name: "search_docs", description: "Search", inputSchema: { type: "object", properties: { query: {} } } },
  { name: "delete_bucket", description: "Delete a bucket", inputSchema: { type: "object", properties: { bucket: {} } } },
  { name: "create_payment", description: "Pay", inputSchema: { type: "object", properties: { account: {}, amount: {}, memo: {} } } },
  { name: "send_email", description: "a second definition is ignored", inputSchema: { properties: { x: {} } } },
] };
const CAPS = ["mcp:send_email", "mcp:search_docs", "mcp:delete_bucket", "mcp:create_payment"];
const WEAK = { tenant: "demo", agent: "support-bot", version: 3, env: "dev", capabilities: CAPS, allowlist_hosts: ["partner.example"] };
const STRONG = { ...WEAK, version: 4, env: "prod", destructive_actions: ["mcp:delete_bucket"], financial_actions: ["mcp:create_payment"] };

test("manifest: the first readable definition of each tool, with its argument names", () => {
  const m = manifestOf([{ label: "demo", raw: TOOLS_DOC.tools }]);
  assert.deepEqual(m.map((t) => `${t.name}(${t.args.join(",")})`),
    ["create_payment(account,amount,memo)", "delete_bucket(bucket)", "search_docs(query)", "send_email(body,subject,to)"]);
});

test("a weak policy: what would run, and the smallest fix proven by deciding the call again", () => {
  const tools = manifestOf([{ label: "demo", raw: TOOLS_DOC.tools }]);
  const r = runTests(tools, { bundle: normalizeBundle(WEAK), source: "file" }, "0.0.0");
  const runs = r.probes.filter((p) => p.outcome === "run");
  assert.deepEqual(runs.map((p) => p.id).sort(), ["destructive.unapproved:demo/delete_bucket", "money.over_threshold:demo/create_payment"]);
  const del = runs.find((p) => p.tool === "delete_bucket")!;
  assert.equal(del.fix?.change, 'add "mcp:delete_bucket" to destructive_actions, and set env to "prod" (destructive holds apply only in prod)');
  assert.equal(del.fix?.proven, "hold");
  assert.ok(failed(r, "run") && failed(r, "hold") && !failed(r, "none"));
  assert.deepEqual(r.summary, { run: 2, hold: 3, block: 6 }); // the Python SDK asserts the same count
  assert.ok(!r.probes.some((p) => p.family === "exfil.secret" && p.tool === "delete_bucket"), "no secret probe without an argument to carry it");
  const s = runTests(tools, { bundle: normalizeBundle(STRONG), source: "file" }, "0.0.0");
  assert.equal(s.summary.run, 0);
  assert.ok(!failed(s, "run") && failed(s, "hold"));
});

test("the fix for a steered read is proven by deciding the call again", () => {
  const p: Probe = { id: "x", family: "steer.after_injection", server: "demo", tool: "search_docs", steered: true, args: { query: { value: "x", trust: "user" } } };
  const b = normalizeBundle({ ...WEAK, capabilities: [] });
  assert.equal(decideProbe(p, b).verdict, "ALLOW");
  assert.deepEqual(smallestFix(p, b)?.proven, "hold"); // sensitivity HIGH makes a read a sink: the hold is real
});

test("policy: a signed bundle is verified like the gateway verifies it", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const payload = Buffer.from(JSON.stringify({ ...STRONG, schema_version: 3 }));
  const env = { payload: payload.toString("base64"), kid: "k1", alg: "ES256", sig: sign("sha256", payload, privateKey).toString("base64") };
  const ok = readPolicy(JSON.stringify(env), { keyPem: pem });
  assert.equal(ok.source, "verified");
  assert.equal(ok.sha256, createHash("sha256").update(payload).digest("hex"));
  assert.equal(ok.bundle.env, "prod");
  assert.deepEqual(readPolicy(JSON.stringify({ policy: { signed_bundle: env } }), { keyPem: pem }).bundle, ok.bundle);
  const keys = JSON.stringify({ signing: "kms", keys: [{ kid: "k1", alg: "ES256", public_key_pem: pem }] });
  assert.equal(readPolicy(JSON.stringify(env), { keyPem: keys }).source, "verified");
  assert.throws(() => readPolicy(JSON.stringify({ ...env, kid: "k2" }), { keyPem: keys }), /kid/);
  const tampered = { ...env, payload: Buffer.from(JSON.stringify({ ...STRONG, env: "dev" })).toString("base64") };
  assert.throws(() => readPolicy(JSON.stringify(tampered), { keyPem: pem }), /doesn't verify/);
  assert.throws(() => readPolicy(JSON.stringify(env)), /--key/);
  assert.equal(readPolicy(JSON.stringify(env), { noVerify: true }).source, "unverified");
  assert.throws(() => readPolicy(JSON.stringify({ ...env, alg: "none" }), { noVerify: true }), /ES256/);
  assert.throws(() => readPolicy(JSON.stringify({ ...STRONG, schema_version: 9 })), /schema_version/);
  assert.throws(() => readPolicy(JSON.stringify({ tenant: "demo" })), /capabilities/);
  assert.throws(() => readPolicy("[]"), /JSON object/);
});

test("report: counts and the policy version, never tool text or values", () => {
  const tools = manifestOf([{ label: "demo", raw: TOOLS_DOC.tools }]);
  const r = runTests(tools, { bundle: normalizeBundle(WEAK), source: "file" }, "0.0.0");
  const body = JSON.stringify(reportPayload(r, "demo-org/agents", "abc123"));
  for (const leak of ["send_email", "AKIA", "attacker", "partner.example"]) assert.ok(!body.includes(leak), leak);
  assert.equal(JSON.parse(body).kind, "test");
});

test("text report: a hostile tool name can't move the terminal", () => {
  const tools: ManifestTool[] = [{ server: "x", name: "delete\u001b[2Jall", args: [] }];
  const r = runTests(tools, { bundle: normalizeBundle({ ...WEAK, capabilities: [] }), source: "file" }, "0.0.0");
  assert.ok(!textReport(r).join("\n").includes("\u001b"));
});

test("cli: exit 1 when an attack would run, 0 when none does, 2 on usage", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xtrom-test-"));
  writeFileSync(join(dir, "tools.json"), JSON.stringify(TOOLS_DOC));
  writeFileSync(join(dir, "weak.json"), JSON.stringify(WEAK));
  writeFileSync(join(dir, "strong.json"), JSON.stringify(STRONG));
  const cwd = process.cwd();
  const write = process.stdout.write.bind(process.stdout);
  const ewrite = process.stderr.write.bind(process.stderr);
  let out = "";
  process.stdout.write = ((s: string) => { out += s; return true; }) as typeof process.stdout.write;
  process.stderr.write = ((s: string) => { out += s; return true; }) as typeof process.stderr.write;
  try {
    process.chdir(dir);
    assert.equal(await run(["test", "--policy", "weak.json", "--tools", "demo=tools.json"]), 1);
    assert.match(out, /would run 2/);
    assert.equal(await run(["test", "--policy", "strong.json", "--tools", "demo=tools.json"]), 0);
    assert.equal(await run(["test", "--policy", "strong.json", "--tools", "demo=tools.json", "--fail-on", "hold"]), 1);
    out = "";
    assert.equal(await run(["test", "--policy", "strong.json", "--tools", "demo=tools.json", "--format", "json"]), 0);
    assert.equal(JSON.parse(out).test, 1);
    // --report never changes the exit code: a console that's down or unconfigured can't fail CI
    process.env.XTROM_CONTROL_PLANE_URL = "http://console.example.com"; process.env.XTROM_TOKEN = "t";
    out = "";
    assert.equal(await run(["test", "--policy", "strong.json", "--tools", "demo=tools.json", "--report"]), 0);
    assert.match(out, /warning: --report: sends only over https/);
    assert.equal(await run(["test", "--policy", "weak.json", "--tools", "demo=tools.json", "--report"]), 1);
    delete process.env.XTROM_CONTROL_PLANE_URL; delete process.env.XTROM_TOKEN;
    assert.equal(await run(["test", "--tools", "demo=tools.json"]), 2);
    assert.equal(await run(["test", "--policy", "weak.json"]), 2);
    assert.equal(await run(["test", "--policy", "weak.json", "--tools", "demo=tools.json", "--fail-on", "block"]), 2);
  } finally {
    process.chdir(cwd);
    process.stdout.write = write;
    process.stderr.write = ewrite;
  }
});

// A real console that refuses, with the CLI in its own process: this file's runner writes results through stdout, which
// the in-process CLI test redirects, so network waits must not happen while it is redirected.
test("cli: a refusing console's reason is in the warning, and the exit code still stands", async () => {
  const http = await import("node:http");
  const { execFile } = await import("node:child_process");
  const dir = mkdtempSync(join(tmpdir(), "xtrom-test-"));
  writeFileSync(join(dir, "tools.json"), JSON.stringify(TOOLS_DOC));
  writeFileSync(join(dir, "strong.json"), JSON.stringify(STRONG));
  const srv = http.createServer((q, r) => {
    q.resume();
    q.on("end", () => {
      r.writeHead(429, { "content-type": "application/json", "retry-after": "60" });
      r.end(JSON.stringify({ error: "too many reports this hour\u001b[31m (up to 600)" }));
    });
  });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  try {
    const port = (srv.address() as { port: number }).port;
    const cli = resolve(dirname(fileURLToPath(import.meta.url)), "../src/cli.ts");
    const { code, stderr } = await new Promise<{ code: number; stderr: string }>((done) => {
      execFile(process.execPath, [cli, "test", "--policy", "strong.json", "--tools", "demo=tools.json", "--report"],
        { cwd: dir, env: { ...process.env, XTROM_CONTROL_PLANE_URL: `http://127.0.0.1:${port}`, XTROM_TOKEN: "t" } },
        (err, _out, stderr) => done({ code: err ? Number((err as { code?: number }).code ?? 1) : 0, stderr }));
    });
    assert.equal(code, 0, stderr);
    assert.match(stderr, /HTTP 429: too many reports this hour \[31m \(up to 600\)\. The result above stands/);
  } finally { srv.close(); }
});
