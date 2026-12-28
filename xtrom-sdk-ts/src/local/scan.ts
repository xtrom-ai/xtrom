// `xtrom scan`: review MCP servers before any agent uses them (docs/reference/SCAN.md). Reads MCP configs, judges
// each tool definition exactly as the gateway will (toolscan.ts), flags risky setup, and writes or checks the lock
// file whose hashes the console turns into proposed pins. Mirror of xtrom_sdk/local/scan.py; both reproduce
// test/fixtures/scan_golden.json.
//
// Safe by default: it never launches a local server (that runs the server's code), it fetches only over HTTPS (plain
// HTTP to loopback only), follows no redirects, caps every response, and never prints header values. Output that
// came from a server is untrusted text: control characters are made visible before it reaches a terminal.
import { createHash } from "node:crypto";
import { closeSync, existsSync, fstatSync, openSync, readFileSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";
import { parseTomlLite } from "./discover.ts";
import { serverOf } from "./inventory.ts";
import { analyzeTool, cmpCodePoints, sideEffects, type Finding, type ToolFlag } from "./toolscan.ts";
import { SDK_VERSION } from "../version.ts";

type Json = Record<string, any>;
export type Severity = "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["high", "medium", "low", "info"];

export const LOCK_FILE = "xtrom-tools.lock";
export const PROJECT_CONFIGS = [".mcp.json", join(".cursor", "mcp.json"), join(".vscode", "mcp.json")];
const MAX_FILE_BYTES = 8 << 20;
const MAX_TOOLS_PER_SERVER = 2000;
const MAX_RESPONSE_BYTES = 4 << 20;
const MAX_PAGES = 20;
const FETCH_TIMEOUT_MS = 15_000;
const LOOPBACK = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?$/i;

/** Every rule a finding can carry, with its severity and the words a reviewer reads. */
export const RULE_INFO: Record<string, { severity: Severity; title: string }> = {
  "tool.hidden_instructions": { severity: "high", title: "Tool text carries instructions aimed at the model" },
  "tool.hidden_unicode": { severity: "high", title: "Tool text hides invisible or direction-changing characters" },
  "tool.cross_tool": { severity: "high", title: "Tool text tries to change how other tools are used" },
  "tool.duplicate_name": { severity: "high", title: "Server lists the same tool name more than once" },
  "tool.sensitive_path": { severity: "medium", title: "Tool text names a credential or agent-config path" },
  "tool.unreadable": { severity: "high", title: "Malformed tool definition (no name, or not valid JSON)" },
  "tool.side_effects": { severity: "info", title: "Calls have side effects: new definitions need approval" },
  "setup.plain_http": { severity: "high", title: "Remote server over plain HTTP" },
  "setup.secret_env": { severity: "medium", title: "Config passes a credential in the environment" },
  "setup.static_auth": { severity: "medium", title: "Config carries fixed authentication headers" },
  "setup.unpinned_package": { severity: "medium", title: "Server package isn't pinned to a version" },
  "setup.remote": { severity: "info", title: "Remote server" },
  "lock.changed_tool": { severity: "high", title: "Tool definition differs from the lock file" },
  "lock.unlocked_tool": { severity: "medium", title: "Tool isn't in the lock file" },
  "lock.missing_tool": { severity: "low", title: "Locked tool is no longer listed" },
  "fetch.failed": { severity: "low", title: "Couldn't list the server's tools" },
};

const FLAG_RULE: Record<ToolFlag, string> = {
  hidden_instructions: "tool.hidden_instructions", hidden_unicode: "tool.hidden_unicode", cross_tool: "tool.cross_tool",
  duplicate_name: "tool.duplicate_name", sensitive_path: "tool.sensitive_path",
};

export interface ScanTool { name: string; hash: string; flags: string[]; side_effects: boolean }
export interface ScanServer {
  label: string; name: string; source: string; where: "remote" | "local"; transport: string;
  notes: string[]; tools: ScanTool[]; listed: boolean; error?: string;
}
export interface ScanFinding {
  rule: string; severity: Severity; server: string; source: string; tool?: string; field?: string;
  message: string; excerpt?: string; line?: number;
}
export interface ScanResult {
  scan: 1; sdk: string; servers: ScanServer[]; findings: ScanFinding[]; summary: Record<Severity, number>;
}
export type Lock = { lockfile: 1; about: string; servers: Record<string, { tools: Record<string, { hash: string; flags: string[]; side_effects: boolean }> }> };

const isObj = (v: unknown): v is Json => !!v && typeof v === "object" && !Array.isArray(v);

/** Read a file of at most `max` bytes. One open file: the size checked is the size of what is read. */
export function readCapped(path: string, max = MAX_FILE_BYTES): string {
  const fd = openSync(path, "r");
  try {
    if (fstatSync(fd).size > max) throw new Error(`${path} is larger than ${max} bytes`);
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

/** (name, config) for every MCP server a config file names, under the keys the agents use. */
export function serverEntries(data: unknown): Array<[string, Json]> {
  const out: Array<[string, Json]> = [];
  const seen = new Set<string>();
  const addFrom = (m: unknown) => {
    if (!isObj(m)) return;
    for (const [name, cfg] of Object.entries(m)) if (isObj(cfg) && !seen.has(name)) { seen.add(name); out.push([name, cfg]); }
  };
  const walk = (node: unknown, depth: number) => {
    if (depth > 8) return;
    if (Array.isArray(node)) { node.forEach((n) => walk(n, depth + 1)); return; }
    if (!isObj(node)) return;
    for (const k of ["mcpServers", "servers", "mcp_servers"]) addFrom(node[k]);
    if (isObj(node.mcp)) addFrom(node.mcp.servers ?? node.mcp.mcpServers);
    for (const [k, v] of Object.entries(node)) if (isObj(v) && !["mcpServers", "servers", "mcp_servers"].includes(k)) walk(v, depth + 1);
  };
  walk(data, 0);
  return out;
}

/** The label the gateway files this server's pins under: the upstream host for a remote server, else its name. */
export function serverLabel(name: string, cfg: Json): string {
  const url = cfg.url ?? cfg.serverUrl ?? cfg.httpUrl ?? cfg.endpoint;
  if (typeof url === "string") {
    const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?([^/?#]+)/i.exec(url);
    if (m) return m[1].toLowerCase();
  }
  return name;
}

/** The tools in a tools/list response, a {"tools": [...]} object or a bare array. */
export function toolsIn(doc: unknown): unknown[] | null {
  if (Array.isArray(doc)) return doc;
  if (!isObj(doc)) return null;
  if (isObj(doc.result) && Array.isArray(doc.result.tools)) return doc.result.tools;
  if (Array.isArray(doc.tools)) return doc.tools;
  return null;
}

/** Judge one server's tools; duplicate names are flagged as the gateway flags them. */
export function judgeTools(raw: unknown[]): { tools: ScanTool[]; unreadable: number; findings: Array<{ tool: string; f: Finding }>; dups: string[] } {
  const tools: ScanTool[] = [];
  const findings: Array<{ tool: string; f: Finding }> = [];
  const count = new Map<string, number>();
  let unreadable = 0;
  const analysed = raw.slice(0, MAX_TOOLS_PER_SERVER).map((t) => analyzeTool(t));
  for (const a of analysed) if (a.ok) count.set(a.name!, (count.get(a.name!) ?? 0) + 1);
  const done = new Set<string>();
  for (const a of analysed) {
    if (!a.ok) { unreadable++; continue; }
    if (done.has(a.name!)) continue;
    done.add(a.name!);
    const flags: string[] = [...a.flags!];
    if ((count.get(a.name!) ?? 0) > 1) flags.push("duplicate_name");
    flags.sort();
    tools.push({ name: a.name!, hash: a.hash!, flags, side_effects: sideEffects(a.name!) });
    for (const f of a.findings!) findings.push({ tool: a.name!, f });
  }
  tools.sort((x, y) => cmp(x.name, y.name));
  return { tools, unreadable, findings, dups: [...count].filter(([, n]) => n > 1).map(([n]) => n).sort(cmp) };
}

// ---- fetching a live server (streamable HTTP) ----

export interface FetchOpts { headers?: Record<string, string>; fetchImpl?: typeof fetch; timeoutMs?: number }

export function fetchAllowed(url: string): boolean {
  const m = /^([a-z][a-z0-9+.-]*):\/\/(?:[^/?#@]*@)?([^/?#]+)/i.exec(url);
  if (!m) return false;
  const scheme = m[1].toLowerCase();
  return scheme === "https" || (scheme === "http" && LOOPBACK.test(m[2]));
}

async function readCappedBody(res: Response): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > MAX_RESPONSE_BYTES) { await reader.cancel(); throw new Error("response too large"); }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** The JSON-RPC message with this id, from a JSON body or an SSE stream. */
export function rpcMessage(body: string, contentType: string, id: number): Json | null {
  const docs: unknown[] = [];
  if (/text\/event-stream/i.test(contentType)) {
    for (const ev of body.split(/\r?\n\r?\n/)) {
      const data = ev.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).replace(/^ /, "")).join("\n");
      if (data) try { docs.push(JSON.parse(data)); } catch { /* not JSON */ }
    }
  } else {
    try { docs.push(JSON.parse(body)); } catch { return null; }
  }
  for (const d of docs.flatMap((x) => (Array.isArray(x) ? x : [x]))) if (isObj(d) && d.id === id) return d;
  return null;
}

/** List a remote server's tools over streamable HTTP: initialize, initialized, then tools/list (paged). */
export async function fetchTools(url: string, o: FetchOpts = {}): Promise<unknown[]> {
  if (!fetchAllowed(url)) throw new Error("only https:// servers (or http:// on this machine) are fetched");
  const doFetch = o.fetchImpl ?? fetch;
  let session = "";
  let id = 0;
  const call = async (method: string, params: Json | undefined, notify = false): Promise<Json | null> => {
    const headers: Record<string, string> = {
      ...(o.headers ?? {}), "content-type": "application/json", accept: "application/json, text/event-stream",
    };
    if (session) headers["mcp-session-id"] = session;
    const msg: Json = { jsonrpc: "2.0", method, ...(params ? { params } : {}) };
    if (!notify) msg.id = ++id;
    const res = await doFetch(url, { method: "POST", headers, body: JSON.stringify(msg), redirect: "manual",
      signal: AbortSignal.timeout(o.timeoutMs ?? FETCH_TIMEOUT_MS) });
    if (res.status >= 300 && res.status < 400) throw new Error(`the server redirected (HTTP ${res.status}); not followed`);
    if (!res.ok && !(notify && res.status === 202)) throw new Error(`HTTP ${res.status}`);
    const sid = res.headers.get("mcp-session-id");
    if (sid && /^[\x21-\x7e]{1,256}$/.test(sid)) session = sid;
    const body = await readCappedBody(res);
    if (notify) return null;
    const reply = rpcMessage(body, res.headers.get("content-type") ?? "", id);
    if (!reply) throw new Error(`no answer to ${method}`);
    if (reply.error) throw new Error(`${method} failed: ${String(reply.error.message ?? "error").slice(0, 200)}`);
    return reply.result ?? {};
  };
  await call("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "xtrom-scan", version: SDK_VERSION } });
  await call("notifications/initialized", undefined, true);
  const tools: unknown[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_PAGES; page++) {
    const r = await call("tools/list", cursor ? { cursor } : {});
    if (!r || !Array.isArray(r.tools)) throw new Error("tools/list returned no tools array");
    tools.push(...r.tools);
    if (tools.length >= MAX_TOOLS_PER_SERVER || typeof r.nextCursor !== "string" || !r.nextCursor) break;
    cursor = r.nextCursor;
  }
  return tools;
}

/** Literal header values from a config; values that reference the environment are left to --header-env. */
export function configHeaders(cfg: Json): Record<string, string> {
  const out: Record<string, string> = {};
  for (const src of [cfg.headers, cfg.http_headers]) {
    if (!isObj(src)) continue;
    for (const [k, v] of Object.entries(src)) {
      if (typeof v === "string" && /^[A-Za-z0-9-]{1,64}$/.test(k) && !/\$\{|\$[A-Z_]/.test(v) && !/[\r\n]/.test(v)) out[k] = v;
    }
  }
  return out;
}

// ---- the scan ----

export interface ScanOpts {
  cwd: string;
  configs?: string[];            // explicit config files; default: the project's own
  tools?: string[];              // LABEL=PATH or PATH (label from the file name)
  fetch?: boolean;
  headers?: Record<string, string>;
  lock?: Lock | null;            // when given, every server is checked against it
  fetchImpl?: typeof fetch;
  onTools?: (label: string, raw: unknown[]) => void; // each server's raw tool list, for `xtrom test`
}

/** 1-based line of the first `"name"` in a config file, for SARIF locations. */
function lineOf(text: string, name: string): number | undefined {
  const needle = JSON.stringify(name);
  const lines = text.split(/\r?\n/);
  const i = lines.findIndex((l) => l.includes(needle) || l.includes(`[${name}]`) || l.includes(`.${name}]`));
  return i >= 0 ? i + 1 : undefined;
}

function rel(cwd: string, p: string): string {
  const r = relative(cwd, p);
  return (r && !r.startsWith("..") ? r : p).split("\\").join("/");
}

export async function scan(o: ScanOpts): Promise<ScanResult> {
  const servers: ScanServer[] = [];
  const findings: ScanFinding[] = [];
  const push = (f: Omit<ScanFinding, "severity">) => findings.push({ ...f, severity: RULE_INFO[f.rule].severity });
  const addTools = (s: ScanServer, raw: unknown[], line?: number) => {
    o.onTools?.(s.label, raw);
    const j = judgeTools(raw);
    s.tools = j.tools;
    s.listed = true;
    for (const { tool, f } of j.findings) {
      push({ rule: FLAG_RULE[f.flag], server: s.label, source: s.source, tool, field: f.field,
        message: `${RULE_INFO[FLAG_RULE[f.flag]].title}: ${tool}${f.field ? ` (${f.field})` : ""}`, excerpt: f.excerpt, line });
    }
    for (const tool of j.dups) {
      push({ rule: "tool.duplicate_name", server: s.label, source: s.source, tool, message: `${RULE_INFO["tool.duplicate_name"].title}: ${tool}`, line });
    }
    if (j.unreadable) {
      push({ rule: "tool.unreadable", server: s.label, source: s.source,
        message: `${j.unreadable} tool definition${j.unreadable > 1 ? "s" : ""} can't be read (no name, or not valid JSON)`, line });
    }
    for (const t of j.tools) {
      if (t.side_effects) push({ rule: "tool.side_effects", server: s.label, source: s.source, tool: t.name,
        message: `${t.name}: calls have side effects, so a definition nobody approved needs approval to run`, line });
    }
  };

  const configs = (o.configs?.length ? o.configs.map((c) => resolve(o.cwd, c))
    : o.tools?.length ? [] : PROJECT_CONFIGS.map((c) => join(o.cwd, c)).filter((p) => existsSync(p)));
  for (const path of configs) {
    const text = readCapped(path);
    let data: unknown;
    try { data = path.endsWith(".toml") ? parseTomlLite(text) : JSON.parse(text); } catch {
      throw new Error(`${rel(o.cwd, path)} isn't valid ${path.endsWith(".toml") ? "TOML" : "JSON"}`);
    }
    for (const [name, cfg] of serverEntries(data)) {
      const inv = serverOf(name, cfg, "scan", "project");
      if (!inv) continue;
      const source = rel(o.cwd, path);
      const line = lineOf(text, name);
      const s: ScanServer = { label: serverLabel(name, cfg), name, source, where: inv.where, transport: inv.transport,
        notes: inv.notes, tools: [], listed: false };
      servers.push(s);
      for (const n of inv.notes) {
        push({ rule: `setup.${n}`, server: s.label, source, message: `${RULE_INFO[`setup.${n}`].title}: ${name}`, line });
      }
      if (o.fetch && inv.where === "remote") {
        const url = String(cfg.url ?? cfg.serverUrl ?? cfg.httpUrl ?? cfg.endpoint);
        try {
          addTools(s, await fetchTools(url, { headers: { ...configHeaders(cfg), ...(o.headers ?? {}) }, fetchImpl: o.fetchImpl }), line);
        } catch (e) {
          s.error = String((e as Error).message).slice(0, 300);
          push({ rule: "fetch.failed", server: s.label, source, message: `${name}: ${s.error}`, line });
        }
      }
    }
  }

  for (const spec of o.tools ?? []) {
    const eq = spec.indexOf("=");
    const path = resolve(o.cwd, eq > 0 ? spec.slice(eq + 1) : spec);
    const label = eq > 0 ? spec.slice(0, eq) : basename(path).replace(/\.json$/i, "");
    const text = readCapped(path);
    let doc: unknown;
    try { doc = JSON.parse(text); } catch { throw new Error(`${rel(o.cwd, path)} isn't valid JSON`); }
    const raw = toolsIn(doc);
    if (!raw) throw new Error(`${rel(o.cwd, path)} has no tools (expected a tools/list response, {"tools": [...]} or an array)`);
    let s = servers.find((x) => x.label === label);
    if (!s) {
      s = { label, name: label, source: rel(o.cwd, path), where: "local", transport: "file", notes: [], tools: [], listed: false };
      servers.push(s);
    }
    addTools(s, raw, s.source === rel(o.cwd, path) ? 1 : undefined);
  }

  if (o.lock) checkLock(o.lock, servers, push);
  servers.sort((a, b) => cmp(a.label, b.label) || cmp(a.source, b.source));
  findings.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || cmp(a.server, b.server)
    || cmp(a.tool ?? "", b.tool ?? "") || cmp(a.rule, b.rule) || cmp(a.field ?? "", b.field ?? ""));
  const summary = { high: 0, medium: 0, low: 0, info: 0 } as Record<Severity, number>;
  for (const f of findings) summary[f.severity]++;
  return { scan: 1, sdk: SDK_VERSION, servers, findings, summary };
}

/** Code point order everywhere, so the Python SDK sorts the same way. */
const cmp = cmpCodePoints;

// ---- lock file ----

export const LOCK_ABOUT = "Reviewed MCP tool definitions, written by `xtrom scan --lock`. Import it in the Xtrom console "
  + "(Coverage, Before deployment) to propose pins: once approved, a gateway trusts exactly these definitions from the "
  + "first call and quarantines any other.";

export function buildLock(servers: ScanServer[], allowFlagged = false): { lock: Lock; refused: string[] } {
  const lock: Lock = { lockfile: 1, about: LOCK_ABOUT, servers: {} };
  const refused: string[] = [];
  for (const s of [...servers].sort((a, b) => cmp(a.label, b.label))) {
    if (!s.listed) continue;
    const tools: Lock["servers"][string]["tools"] = {};
    for (const t of s.tools) {
      if (t.flags.length && !allowFlagged) { refused.push(`${s.label}/${t.name}`); continue; }
      if (t.flags.includes("duplicate_name")) { refused.push(`${s.label}/${t.name}`); continue; }
      tools[t.name] = { hash: t.hash, flags: t.flags, side_effects: t.side_effects };
    }
    lock.servers[s.label] = { tools: { ...(lock.servers[s.label]?.tools ?? {}), ...tools } };
  }
  return { lock, refused };
}

/** Deterministic text: keys in code point order, two-space indent, trailing newline, so the file diffs cleanly in
 *  review and both SDKs write the same bytes. Hand-written because JSON.stringify puts integer-like keys first. */
export function lockText(lock: Lock): string {
  const enc = (v: unknown, pad: string): string => {
    if (Array.isArray(v)) {
      if (!v.length) return "[]";
      return "[\n" + v.map((x) => pad + "  " + enc(x, pad + "  ")).join(",\n") + "\n" + pad + "]";
    }
    if (isObj(v)) {
      const keys = Object.keys(v).sort(cmp);
      if (!keys.length) return "{}";
      return "{\n" + keys.map((k) => pad + "  " + JSON.stringify(k) + ": " + enc(v[k], pad + "  ")).join(",\n") + "\n" + pad + "}";
    }
    return JSON.stringify(v);
  };
  return enc(lock, "") + "\n";
}

export function parseLock(text: string): Lock {
  let d: unknown;
  try { d = JSON.parse(text); } catch { throw new Error(`${LOCK_FILE} isn't valid JSON`); }
  if (!isObj(d) || d.lockfile !== 1 || !isObj(d.servers)) throw new Error(`${LOCK_FILE} isn't a version 1 lock file`);
  for (const [label, s] of Object.entries(d.servers)) {
    if (!isObj(s) || !isObj(s.tools)) throw new Error(`${LOCK_FILE}: server ${label} has no tools`);
    for (const [name, t] of Object.entries(s.tools)) {
      if (!isObj(t) || typeof t.hash !== "string" || !/^[0-9a-f]{64}$/.test(t.hash)) throw new Error(`${LOCK_FILE}: ${label}/${name} has no valid hash`);
    }
  }
  return d as Lock;
}

function checkLock(lock: Lock, servers: ScanServer[], push: (f: Omit<ScanFinding, "severity">) => void): void {
  for (const s of servers) {
    if (!s.listed) continue;
    const locked = lock.servers[s.label]?.tools ?? {};
    const seen = new Set<string>();
    for (const t of s.tools) {
      seen.add(t.name);
      const l = locked[t.name];
      if (!l) push({ rule: "lock.unlocked_tool", server: s.label, source: s.source, tool: t.name, message: `${t.name} isn't in ${LOCK_FILE}` });
      else if (l.hash !== t.hash) push({ rule: "lock.changed_tool", server: s.label, source: s.source, tool: t.name,
        message: `${t.name} differs from the definition in ${LOCK_FILE}: review it, then run xtrom scan --lock` });
    }
    for (const name of Object.keys(locked).sort(cmp)) {
      if (!seen.has(name)) push({ rule: "lock.missing_tool", server: s.label, source: s.source, tool: name, message: `${name} is locked but the server no longer lists it` });
    }
  }
}

// ---- output ----

/** Server text is untrusted: make control characters visible so it can't drive the terminal. */
export function safeText(s: string): string {
  return s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, (c) => `⟨U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}⟩`);
}

export function textReport(r: ScanResult, failOn: Severity | "none"): string[] {
  const lines: string[] = [];
  const listed = r.servers.filter((s) => s.listed);
  const tools = listed.reduce((n, s) => n + s.tools.length, 0);
  lines.push(`Scanned ${r.servers.length} MCP server${r.servers.length === 1 ? "" : "s"}; ${tools} tool${tools === 1 ? "" : "s"} from ${listed.length}.`);
  const shown = r.findings.filter((f) => f.severity !== "info");
  for (const f of shown) {
    lines.push(`${f.severity.toUpperCase().padEnd(6)} ${safeText(f.message)}  [${f.rule}] ${f.source}${f.line ? `:${f.line}` : ""}`);
    if (f.excerpt) lines.push(`       ${safeText(f.excerpt)}`);
  }
  const se = r.findings.filter((f) => f.rule === "tool.side_effects").length;
  if (se) lines.push(`${se} tool${se === 1 ? " has" : "s have"} side effects; with a gateway, a definition nobody approved needs approval to run.`);
  if (!r.servers.length) lines.push("No MCP servers found. Pass --config FILE or --tools LABEL=FILE.");
  else if (!listed.length) lines.push("No tool lists read: pass --fetch for remote servers, or --tools LABEL=FILE with a saved tools/list.");
  const s = r.summary;
  lines.push(`${s.high} high, ${s.medium} medium, ${s.low} low.${failOn === "none" ? "" : failed(r, failOn) ? ` Failing: findings at or above ${failOn}.` : ""}`);
  return lines;
}

export function failed(r: ScanResult, failOn: Severity | "none"): boolean {
  if (failOn === "none") return false;
  const bar = SEVERITIES.indexOf(failOn);
  return r.findings.some((f) => f.severity !== "info" && SEVERITIES.indexOf(f.severity) <= bar);
}

const SARIF_LEVEL: Record<Severity, string> = { high: "error", medium: "warning", low: "note", info: "note" };
const SECURITY_SEVERITY: Record<Severity, string> = { high: "8.0", medium: "5.0", low: "2.0", info: "0.0" };

export function sarif(r: ScanResult): Json {
  const used = [...new Set(r.findings.map((f) => f.rule))].sort(cmp);
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "xtrom scan", version: r.sdk, informationUri: "https://github.com/xtrom-ai/xtrom/blob/main/docs/reference/SCAN.md",
        rules: used.map((id) => ({ id, name: id.replace(/[._](\w)/g, (_, c: string) => c.toUpperCase()),
          shortDescription: { text: RULE_INFO[id].title }, defaultConfiguration: { level: SARIF_LEVEL[RULE_INFO[id].severity] },
          properties: { "security-severity": SECURITY_SEVERITY[RULE_INFO[id].severity], tags: ["security", "mcp"] } })) } },
      results: r.findings.map((f) => ({
        ruleId: f.rule, level: SARIF_LEVEL[f.severity],
        message: { text: f.excerpt ? `${f.message}: ${f.excerpt}` : f.message },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.source }, ...(f.line ? { region: { startLine: f.line } } : {}) } }],
        partialFingerprints: { "xtrom/v1": createHash("sha256").update([f.rule, f.server, f.tool ?? "", f.field ?? ""].join("\u0000")).digest("hex") },
      })),
    }],
  };
}

/** What `--report` sends: counts, labels and hashes only. Never a description, excerpt, header or path outside the repo. */
export function reportPayload(r: ScanResult, lock: Lock | null, repo: string, commit: string): Json {
  const byRule: Record<string, number> = {};
  for (const f of r.findings) byRule[f.rule] = (byRule[f.rule] ?? 0) + 1;
  const tools: Record<string, Record<string, string>> = {};
  for (const s of r.servers) if (s.listed) tools[s.label] = Object.fromEntries(s.tools.map((t) => [t.name, t.hash]));
  return {
    repo: repo.slice(0, 200), commit: commit.slice(0, 64), sdk: r.sdk, summary: r.summary, rules: byRule,
    servers: r.servers.length, tools,
    lock: lock ? Object.fromEntries(Object.entries(lock.servers).map(([l, s]) => [l, Object.fromEntries(
      Object.entries(s.tools).map(([n, t]) => [n, { hash: t.hash, flags: t.flags, side_effects: t.side_effects }]))])) : null,
  };
}
