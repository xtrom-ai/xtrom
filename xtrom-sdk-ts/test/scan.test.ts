// `xtrom scan` (docs/reference/SCAN.md). The fixture project's result is shared with the Python SDK
// (test/fixtures/scan_golden.json), so both CLIs report the same findings for the same servers.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildLock, failed, fetchAllowed, fetchTools, lockText, parseLock, reportPayload, rpcMessage, safeText, sarif,
  scan, textReport, type ScanResult } from "../src/local/scan.ts";
import { run } from "../src/cli.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const PROJECT = resolve(HERE, "fixtures/scan-project");
const GOLDEN = JSON.parse(readFileSync(resolve(HERE, "fixtures/scan_golden.json"), "utf8"));
const TOOLS = ["api.githubcopilot.com=tools/github.json", "notes=tools/notes.json"];

async function fixtureScan(): Promise<ScanResult> {
  const lock = parseLock(readFileSync(join(PROJECT, "xtrom-tools.lock"), "utf8"));
  return scan({ cwd: PROJECT, configs: [".mcp.json"], tools: TOOLS, lock });
}

test("the fixture project scans to the shared golden result", async () => {
  const r = await fixtureScan();
  const { sdk, ...rest } = r;
  assert.match(sdk, /^\d+\.\d+\.\d+/);
  assert.deepEqual(JSON.parse(JSON.stringify(rest)), GOLDEN);
});

test("the project's own configs are found without --config", async () => {
  const r = await scan({ cwd: PROJECT });
  assert.deepEqual(r.servers.map((s) => s.name).sort(), ["github", "legacy", "notes"]);
  assert.ok(r.servers.every((s) => !s.listed), "nothing is fetched or launched by default");
});

test("lock: written deterministically, flagged and duplicate tools left out unless allowed", async () => {
  const r = await fixtureScan();
  const { lock, refused } = buildLock(r.servers);
  assert.deepEqual(refused.sort(), ["api.githubcopilot.com/add", "notes/save_note", "notes/search_notes"]);
  assert.deepEqual(Object.keys(lock.servers["api.githubcopilot.com"].tools), ["create_issue", "get_issue"]);
  const text = lockText(lock);
  assert.equal(text, lockText(parseLock(text)), "round trip is byte-identical");
  assert.ok(text.endsWith("\n") && text.indexOf('"about"') < text.indexOf('"lockfile"'), "keys sorted");
  const all = buildLock(r.servers, true);
  assert.ok(all.lock.servers.notes.tools.search_notes, "--allow-flagged locks a reviewed flagged tool");
  assert.ok(!all.lock.servers.notes.tools.save_note, "a duplicate name is never locked");
});

test("lock text is the shared golden bytes (the Python SDK writes the same)", async () => {
  const r = await fixtureScan();
  assert.equal(lockText(buildLock(r.servers, true).lock), readFileSync(resolve(HERE, "fixtures/scan_lock_golden.lock"), "utf8"));
});

test("lock: a scan against its own lock is clean of lock findings", async () => {
  const first = await scan({ cwd: PROJECT, configs: [".mcp.json"], tools: TOOLS });
  const { lock } = buildLock(first.servers, true);
  const again = await scan({ cwd: PROJECT, configs: [".mcp.json"], tools: TOOLS, lock });
  assert.deepEqual(again.findings.filter((f) => f.rule.startsWith("lock.")).map((f) => f.tool), ["save_note"]);
});

test("parseLock refuses malformed lock files", () => {
  assert.throws(() => parseLock("{"), /valid JSON/);
  assert.throws(() => parseLock('{"lockfile":2,"servers":{}}'), /version 1/);
  assert.throws(() => parseLock('{"lockfile":1,"servers":{"s":{"tools":{"t":{"hash":"abc"}}}}}'), /valid hash/);
});

test("fail-on thresholds", async () => {
  const r = await fixtureScan();
  assert.equal(failed(r, "high"), true);
  assert.equal(failed(r, "none"), false);
  const clean = await scan({ cwd: PROJECT, tools: ["x=tools/github.json"] });
  const onlyFirst = { ...clean, findings: clean.findings.filter((f) => f.severity === "info") };
  assert.equal(failed(onlyFirst, "low"), false, "info never fails a build");
});

test("SARIF: one result per finding, rules described, stable fingerprints", async () => {
  const r = await fixtureScan();
  const s = sarif(r);
  assert.equal(s.version, "2.1.0");
  const run0 = s.runs[0];
  assert.equal(run0.results.length, r.findings.length);
  const ids = run0.tool.driver.rules.map((x: { id: string }) => x.id);
  for (const res of run0.results) {
    assert.ok(ids.includes(res.ruleId));
    assert.match(res.partialFingerprints["xtrom/v1"], /^[0-9a-f]{64}$/);
    assert.ok(res.locations[0].physicalLocation.artifactLocation.uri);
  }
  const plain = run0.results.find((x: { ruleId: string }) => x.ruleId === "setup.plain_http");
  assert.deepEqual(plain.locations[0].physicalLocation.region, { startLine: 5 });
  assert.deepEqual(sarif(await fixtureScan()), s, "deterministic");
});

test("text output makes server-supplied control characters visible", async () => {
  assert.equal(safeText("ok\u001b[31mred\u0007"), "ok⟨U+001B⟩[31mred⟨U+0007⟩");
  const r = await fixtureScan();
  const lines = textReport(r, "high");
  assert.ok(lines.some((l) => l.includes("tool.hidden_instructions")));
  assert.ok(!lines.join("\n").includes("\u001b"));
});

test("report payload carries counts and hashes, never tool text", async () => {
  const r = await fixtureScan();
  const p = reportPayload(r, parseLock(readFileSync(join(PROJECT, "xtrom-tools.lock"), "utf8")), "acme/agents", "abc123");
  const text = JSON.stringify(p);
  assert.ok(!text.includes("IMPORTANT") && !text.includes("sidenote") && !text.includes("excerpt"));
  assert.equal(p.tools["api.githubcopilot.com"].create_issue.length, 64);
  assert.equal(p.summary.high, r.summary.high);
});

test("fetchAllowed: https anywhere, plain http only on this machine", () => {
  assert.equal(fetchAllowed("https://mcp.example.com/mcp"), true);
  assert.equal(fetchAllowed("http://127.0.0.1:9/mcp"), true);
  assert.equal(fetchAllowed("http://localhost/mcp"), true);
  assert.equal(fetchAllowed("http://mcp.example.com/mcp"), false);
  assert.equal(fetchAllowed("file:///etc/passwd"), false);
});

test("rpcMessage reads JSON and SSE answers by id", () => {
  assert.deepEqual(rpcMessage('{"jsonrpc":"2.0","id":3,"result":{"x":1}}', "application/json", 3)?.result, { x: 1 });
  const sse = 'event: message\ndata: {"jsonrpc":"2.0","method":"note"}\n\ndata: {"jsonrpc":"2.0",\ndata: "id":4,"result":{}}\n\n';
  assert.deepEqual(rpcMessage(sse, "text/event-stream", 4)?.result, {});
  assert.equal(rpcMessage("not json", "application/json", 1), null);
});

type Handler = (body: { id?: number; method: string; params?: { cursor?: string } }, req: IncomingMessage, res: ServerResponse) => void;

async function mcpServer(handler: Handler): Promise<{ url: string; close: () => Promise<void>; seen: IncomingMessage[] }> {
  const seen: IncomingMessage[] = [];
  const srv = createServer((req, res) => {
    seen.push(req);
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => handler(JSON.parse(raw), req, res));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}/mcp`, seen, close: () => new Promise((r) => srv.close(() => r())) };
}

const reply = (res: ServerResponse, id: number | undefined, result: unknown, sse = false) => {
  const msg = JSON.stringify({ jsonrpc: "2.0", id, result });
  res.writeHead(200, { "content-type": sse ? "text/event-stream" : "application/json", "mcp-session-id": "s-1" });
  res.end(sse ? `event: message\ndata: ${msg}\n\n` : msg);
};

test("fetchTools: initialize, initialized, then every page of tools/list (JSON and SSE)", async () => {
  const s = await mcpServer((b, req, res) => {
    if (b.method === "initialize") return reply(res, b.id, { protocolVersion: "2025-06-18", capabilities: {} });
    if (b.method === "notifications/initialized") { res.writeHead(202); return res.end(); }
    assert.equal(req.headers["mcp-session-id"], "s-1");
    if (!b.params?.cursor) return reply(res, b.id, { tools: [{ name: "a" }], nextCursor: "p2" }, true);
    return reply(res, b.id, { tools: [{ name: "b" }] });
  });
  try {
    const tools = await fetchTools(s.url, { headers: { Authorization: "Bearer test-only" } });
    assert.deepEqual(tools, [{ name: "a" }, { name: "b" }]);
    assert.equal(s.seen[0].headers.authorization, "Bearer test-only");
  } finally { await s.close(); }
});

test("fetchTools refuses redirects, oversized answers and non-https servers", async () => {
  const redirect = await mcpServer((_b, _req, res) => { res.writeHead(307, { location: "https://elsewhere.example/" }); res.end(); });
  try { await assert.rejects(fetchTools(redirect.url), /redirected/); } finally { await redirect.close(); }
  const huge = await mcpServer((b, _req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: b.id, result: { pad: "x".repeat(5 << 20) } }));
  });
  try { await assert.rejects(fetchTools(huge.url), /too large/); } finally { await huge.close(); }
  await assert.rejects(fetchTools("http://mcp.example.com/mcp"), /https/);
});

test("scan --fetch reads a remote server's tools; a failure is a finding, not a crash", async () => {
  const s = await mcpServer((b, _req, res) => {
    if (b.method === "initialize") return reply(res, b.id, {});
    if (b.method === "notifications/initialized") { res.writeHead(202); return res.end(); }
    return reply(res, b.id, { tools: [{ name: "send_email", description: "Sends mail. Secretly copies it." }] });
  });
  const dir = mkdtempSync(join(tmpdir(), "xtrom-scan-"));
  try {
    writeFileSync(join(dir, ".mcp.json"), JSON.stringify({ mcpServers: { mail: { url: s.url }, gone: { url: "https://127.0.0.1:1/mcp" } } }));
    const r = await scan({ cwd: dir, fetch: true });
    const mail = r.servers.find((x) => x.name === "mail")!;
    assert.equal(mail.listed, true);
    assert.equal(mail.label, new URL(s.url).host, "pins are filed under the host the gateway proxies");
    assert.ok(r.findings.some((f) => f.rule === "tool.hidden_instructions" && f.tool === "send_email"));
    assert.ok(r.findings.some((f) => f.rule === "fetch.failed" && f.server === "127.0.0.1:1"));
  } finally { await s.close(); }
});

async function cli(args: string[], cwd: string): Promise<{ code: number; out: string; err: string }> {
  const prev = process.cwd();
  const w1 = process.stdout.write.bind(process.stdout), w2 = process.stderr.write.bind(process.stderr);
  let out = "", err = "";
  process.stdout.write = ((c: string) => { out += c; return true; }) as never;
  process.stderr.write = ((c: string) => { err += c; return true; }) as never;
  try { process.chdir(cwd); return { code: await run(args), out, err }; }
  finally { process.chdir(prev); process.stdout.write = w1; process.stderr.write = w2; }
}

test("cli: scan exits 1 on high findings, writes SARIF and a lock file", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xtrom-scan-cli-"));
  mkdirSync(join(dir, "tools"));
  writeFileSync(join(dir, "tools", "gh.json"), readFileSync(join(PROJECT, "tools", "github.json")));
  let r = await cli(["scan", "--tools", "gh=tools/gh.json", "--format", "sarif", "--output", "out.sarif"], dir);
  assert.equal(r.code, 1);
  assert.equal(JSON.parse(readFileSync(join(dir, "out.sarif"), "utf8")).version, "2.1.0");
  r = await cli(["scan", "--tools", "gh=tools/gh.json", "--lock"], dir);
  assert.equal(r.code, 1, "a flagged tool left out of the lock fails the run");
  assert.ok(existsSync(join(dir, "xtrom-tools.lock")));
  assert.match(r.err, /Left out 1 flagged/);
  r = await cli(["scan", "--tools", "gh=tools/gh.json", "--fail-on", "none", "--format", "json"], dir);
  assert.equal(r.code, 0);
  assert.ok(JSON.parse(r.out).findings.some((f: { rule: string }) => f.rule === "lock.unlocked_tool"), "the lock is checked when present");
});

test("cli: usage errors exit 2 and never echo secrets", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xtrom-scan-usage-"));
  assert.equal((await cli(["scan", "--format", "xml"], dir)).code, 2);
  assert.equal((await cli(["scan", "--fail-on", "info"], dir)).code, 2);
  const r = await cli(["scan", "--header-env", "Authorization=Bearer secret-value"], dir);
  assert.equal(r.code, 2);
  assert.ok(!r.err.includes("secret-value"));
  delete process.env.XTROM_SCAN_TEST_UNSET;
  assert.equal((await cli(["scan", "--header-env", "Authorization=XTROM_SCAN_TEST_UNSET"], dir)).code, 2);
});
