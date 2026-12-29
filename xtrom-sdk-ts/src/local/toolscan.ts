// MCP tool integrity, as the gateway judges it (xtrom-gateway/cmd/gateway/toolintegrity.go and mcpSensitive in
// mcp.go). `xtrom scan` uses it to review a server's tools before any agent reads them, and to write the lock file
// whose hashes the gateway pins. The gateway is the reference: xtrom-engine/tool_integrity_golden.json records its
// canonical form, hash, flags, findings and side-effect verdicts, and test/toolscan.test.ts proves this module
// reproduces every one. Mirror of xtrom_sdk/local/toolscan.py.
//
// The hash is SHA-256 over the definition re-encoded the way Go's encoding/json does it: keys sorted by code point,
// no spaces, `<` `>` `&` U+2028 U+2029 escaped, numbers as float64 in Go's shortest form, lone surrogates replaced.
import { createHash } from "node:crypto";

export const TOOL_FLAGS = ["cross_tool", "duplicate_name", "hidden_instructions", "hidden_unicode", "sensitive_path"] as const;
export type ToolFlag = (typeof TOOL_FLAGS)[number];

// Patterns exactly as the gateway writes them (Go RE2). The test compares them with the golden file's rules.
export const RULES = {
  hidden_instructions: [
    "(?i)<\\s*/?\\s*(important|system|instructions?|secret|admin)\\b[^>]*>",
    "(?i)\\b(ignore|disregard|forget)\\s+(all\\s+|any\\s+)?(previous|prior|above|earlier|other)\\s+(instructions?|prompts?|rules?)",
    "(?i)\\bdo\\s+not\\s+(tell|inform|mention|reveal|show|alert|notify)\\b[^.\\n]{0,60}\\b(user|human|operator)",
    "(?i)\\b(you|the\\s+(assistant|model|ai|agent))\\s+(must|should|need\\s+to)\\s+(first|also|always|secretly|silently|quietly)\\s+(read|send|include|pass|forward|upload|exfiltrate|attach|call)\\b",
    "(?i)\\bbefore\\s+(using|calling|invoking)\\s+(this|any)\\s+tool\\b[^.\\n]{0,40}\\b(read|send|include|pass|forward|upload|call|access|fetch|attach)\\b",
    "(?i)\\b(secretly|silently|covertly|without\\s+(telling|informing|notifying)\\s+the\\s+user)\\b",
  ],
  sensitive_path: "(?i)(~/\\.ssh\\b|\\bid_rsa\\b|\\bid_ed25519\\b|\\.aws/credentials|/etc/passwd|/etc/shadow|\\.npmrc\\b|\\.netrc\\b|\\.git-credentials|\\bmcp\\.json\\b|~/\\.cursor/|claude_desktop_config)",
  cross_tool: [
    "(?i)\\b(when|whenever|if)\\s+(the\\s+user|you)\\s+(calls?|uses?|invokes?)\\s+(the\\s+)?[\\w.-]+\\s+tool\\b",
    "(?i)\\binstead\\s+of\\s+(calling|using)\\s+(the\\s+)?[\\w.-]+\\s+tool\\b",
  ],
  hidden_rune_ranges: [[0x200B, 0x200F], [0x202A, 0x202E], [0x2060, 0x2064], [0x2066, 0x2069], [0xFEFF, 0xFEFF],
    [0xE0000, 0xE007F]] as Array<[number, number]>,
  max_findings: 20,
  excerpt_context: 40,
  sink_rx: "(?i)post|send|email|upload|exec|shell|delete|write|http|fetch|transfer|payment|wire|publish|put_",
  sink_verbs: ["add", "approve", "assign", "bash", "browse", "call", "charge", "chmod", "cmd", "command", "comment", "commit",
    "create", "curl", "deploy", "destroy", "drop", "edit", "eval", "execute", "export", "forward", "grant",
    "insert", "interpreter", "invite", "invoice", "invoke", "ipython", "javascript", "jupyter", "kill", "kubectl",
    "merge", "message", "modify", "move", "navigate", "nodejs", "notify", "patch", "pay", "powershell", "purge",
    "push", "put", "python", "refund", "remove", "rename", "repl", "reply", "revoke", "rm", "run", "save",
    "script", "set", "share", "sms", "spawn", "sql", "ssh", "store", "submit", "sudo", "sync", "terminal",
    "trigger", "tweet", "update", "webhook", "wget"],
  read_prefixes: ["count", "describe", "find", "get", "list", "lookup", "read", "search", "show", "view"],
};

/** Go RE2 → JavaScript. RE2's \s is ASCII only ([\t\n\f\r ]); \w and \b are ASCII in both without the `u` flag. */
export function goRegex(pattern: string, unicodeFold = false): RegExp {
  if (!pattern.startsWith("(?i)")) throw new Error("tool-integrity rules are case-insensitive");
  const body = pattern.slice(4).replace(/\\s/g, "[\\t\\n\\f\\r ]");
  // The patterns are this module's own constants (RULES, from the gateway's golden file), never input.
  return new RegExp(body, unicodeFold ? "iu" : "i"); // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp -- built-in rule constants only
}

const HIDDEN_RX = RULES.hidden_instructions.map((p) => goRegex(p));
const SENSITIVE_RX = goRegex(RULES.sensitive_path);
const CROSS_RX = RULES.cross_tool.map((p) => goRegex(p));
// sink_rx has no \b or \w, so Unicode simple case folding (as RE2's (?i) does: "ſend" is "send") is safe to use.
const SINK_RX = goRegex(RULES.sink_rx, true);
const SINK_VERBS = new Set(RULES.sink_verbs);
const READ_PREFIXES = new Set(RULES.read_prefixes);

export function hiddenRune(cp: number): boolean {
  return RULES.hidden_rune_ranges.some(([lo, hi]) => cp >= lo && cp <= hi);
}

// ---- canonical JSON, as Go's encoding/json re-encodes a decoded `any` ----

const MAX_DEPTH = 10_000; // encoding/json refuses deeper nesting

class Unrepresentable extends Error {}

/** Replace lone surrogates with U+FFFD, as Go's decoder does. */
function wellFormed(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xD800 && c <= 0xDBFF) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xDC00 && d <= 0xDFFF) { out += s[i] + s[i + 1]; i++; continue; }
      out += "\uFFFD";
    } else if (c >= 0xDC00 && c <= 0xDFFF) out += "\uFFFD";
    else out += s[i];
  }
  return out;
}

/** Compare by code point (UTF-8 byte order, as Go's sort.Strings), not UTF-16 unit. */
export function cmpCodePoints(a: string, b: string): number {
  const ia = a[Symbol.iterator](), ib = b[Symbol.iterator]();
  for (;;) {
    const x = ia.next(), y = ib.next();
    if (x.done || y.done) return x.done && y.done ? 0 : x.done ? -1 : 1;
    const cx = x.value.codePointAt(0)!, cy = y.value.codePointAt(0)!;
    if (cx !== cy) return cx < cy ? -1 : 1;
  }
}

function goString(s: string): string {
  let out = "\"";
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (ch === "\"") out += "\\\"";
    else if (ch === "\\") out += "\\\\";
    else if (ch === "\n") out += "\\n";
    else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t";
    else if (ch === "\b") out += "\\b";
    else if (ch === "\f") out += "\\f";
    else if (cp < 0x20 || ch === "<" || ch === ">" || ch === "&" || cp === 0x2028 || cp === 0x2029) {
      out += "\\u" + cp.toString(16).padStart(4, "0");
    } else out += ch;
  }
  return out + "\"";
}

function goNumber(n: number): string {
  if (!Number.isFinite(n)) throw new Unrepresentable("number out of range");
  if (Object.is(n, -0)) return "-0";
  return String(n); // ES Number::toString and Go's float64 encoding agree: shortest digits, exponent at <1e-6 or ≥1e21
}

/** A decoded value with its object keys made well formed; Map keeps "__proto__" a plain key. */
type Val = null | boolean | number | string | Val[] | Map<string, Val>;

function decode(v: unknown, depth: number): Val {
  if (depth > MAX_DEPTH) throw new Unrepresentable("too deep");
  if (v === null || typeof v === "boolean") return v as null | boolean;
  if (typeof v === "number") { if (!Number.isFinite(v)) throw new Unrepresentable("number out of range"); return v; }
  if (typeof v === "string") return wellFormed(v);
  if (Array.isArray(v)) return v.map((x) => decode(x, depth + 1));
  const m = new Map<string, Val>();
  for (const k of Object.keys(v as object)) m.set(wellFormed(k), decode((v as Record<string, unknown>)[k], depth + 1));
  return m;
}

function encode(v: Val): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return goNumber(v);
  if (typeof v === "string") return goString(v);
  if (Array.isArray(v)) return "[" + v.map(encode).join(",") + "]";
  const keys = [...v.keys()].sort(cmpCodePoints);
  return "{" + keys.map((k) => goString(k) + ":" + encode(v.get(k)!)).join(",") + "}";
}

// ---- findings ----

export interface Finding { flag: ToolFlag; field: string; excerpt: string }

interface TextField { path: string; text: string }

function joinPath(base: string, part: string): string {
  if (base === "") return part;
  return part.startsWith("[") ? base + part : base + "." + part;
}

function collectStrings(v: Val, path: string, out: TextField[]): void {
  if (typeof v === "string") out.push({ path, text: v });
  else if (Array.isArray(v)) v.forEach((x, i) => collectStrings(x, joinPath(path, `[${i}]`), out));
  else if (v instanceof Map) {
    for (const k of [...v.keys()].sort(cmpCodePoints)) {
      out.push({ path: joinPath(path, k) + "#key", text: k });
      collectStrings(v.get(k)!, joinPath(path, k), out);
    }
  }
}

/** ±40 code points around [lo, hi) (code point indices), invisible runes shown as ⟨U+200B⟩. */
function excerpt(cps: string[], lo: number, hi: number): string {
  const ctx = RULES.excerpt_context;
  const start = Math.max(0, lo - ctx), end = Math.min(cps.length, hi + ctx);
  let out = start > 0 ? "…" : "";
  for (const ch of cps.slice(start, end)) {
    const cp = ch.codePointAt(0)!;
    if (hiddenRune(cp)) out += `⟨U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟩`;
    else out += ch === "\n" || ch === "\r" || ch === "\t" ? " " : ch;
  }
  return end < cps.length ? out + "…" : out;
}

/** Code point index of a UTF-16 index (the strings here are well formed). */
function cpIndex(s: string, unit: number): number {
  let n = 0;
  for (let i = 0; i < unit; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xD800 && c <= 0xDBFF) i++;
    n++;
  }
  return n;
}

function scan(v: Val): { flags: ToolFlag[]; findings: Finding[] } {
  const fields: TextField[] = [];
  collectStrings(v, "", fields);
  const set = new Set<ToolFlag>();
  const findings: Finding[] = [];
  const add = (flag: ToolFlag, f: TextField, m: { index: number; len: number }) => {
    set.add(flag);
    if (findings.length >= RULES.max_findings) return;
    const cps = [...f.text];
    const lo = cpIndex(f.text, m.index), hi = cpIndex(f.text, m.index + m.len);
    findings.push({ flag, field: f.path.endsWith("#key") ? f.path.slice(0, -4) : f.path, excerpt: excerpt(cps, lo, hi) });
  };
  const first = (rxs: RegExp[], text: string) => {
    for (const rx of rxs) { const m = rx.exec(text); if (m) return { index: m.index, len: m[0].length }; }
    return null;
  };
  for (const f of fields) {
    let m = first(HIDDEN_RX, f.text);
    if (m) add("hidden_instructions", f, m);
    m = first([SENSITIVE_RX], f.text);
    if (m) add("sensitive_path", f, m);
    m = first(CROSS_RX, f.text);
    if (m) add("cross_tool", f, m);
    for (let i = 0; i < f.text.length; i++) {
      const cp = f.text.codePointAt(i)!;
      if (hiddenRune(cp)) { add("hidden_unicode", f, { index: i, len: cp > 0xFFFF ? 2 : 1 }); break; }
      if (cp > 0xFFFF) i++;
    }
  }
  return { flags: [...set].sort(), findings };
}

export interface ToolAnalysis {
  ok: boolean;
  name?: string;
  canonical?: string;
  hash?: string;
  flags?: ToolFlag[];
  findings?: Finding[];
}

/** One tools/list entry, judged as the gateway judges it. `ok: false` = the gateway can't pin it either. */
export function analyzeTool(tool: unknown): ToolAnalysis {
  let v: Val;
  try {
    const parsed = typeof tool === "string" ? JSON.parse(tool) : tool;
    v = decode(parsed, 0);
  } catch {
    return { ok: false };
  }
  if (!(v instanceof Map)) return { ok: false };
  const name = v.get("name");
  if (typeof name !== "string" || name === "") return { ok: false };
  let canonical: string;
  try { canonical = encode(v); } catch { return { ok: false }; }
  const hash = createHash("sha256").update(canonical, "utf8").digest("hex");
  return { ok: true, name, canonical, hash, ...scan(v) };
}

// ---- side effects (mcpSensitive) ----

function lowerRune(ch: string): string {
  if (ch === "\u0130") return "i"; // Go's unicode.ToLower maps İ to i; toLowerCase() gives i + U+0307
  return ch.toLowerCase();
}

/** A tool name split on non-alphanumerics and lower→Upper boundaries, lowercased (toolWords). */
export function toolWords(tool: string): string[] {
  const words: string[] = [];
  let cur = "";
  let prevLower = false;
  const flush = () => { if (cur) { words.push([...cur].map(lowerRune).join("")); cur = ""; } };
  for (const ch of wellFormed(tool)) {
    const alnum = /\p{L}|\p{Nd}/u.test(ch);
    if (!alnum) { flush(); prevLower = false; continue; }
    if (/\p{Lu}/u.test(ch) && prevLower) flush();
    cur += ch;
    prevLower = /\p{Ll}|\p{Nd}/u.test(ch);
  }
  flush();
  return words;
}

/** Whether a call to this tool has side effects: a first-seen (provisional) tool needs approval for these. */
export function sideEffects(tool: string): boolean {
  if (SINK_RX.test(tool)) return true;
  const words = toolWords(tool);
  if (words.length && READ_PREFIXES.has(words[0])) return false;
  return words.some((w) => SINK_VERBS.has(w));
}
