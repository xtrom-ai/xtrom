// Xtrom enforcement core (TypeScript) — deterministic taint/IFC + policy + risk fusion.
// A rule-for-rule port of the Python reference engine (xtrom-engine/xtrom/core.py `_authorize`).
// Parity is gated by test/parity.test.ts (shared golden vectors + a differential fuzz against Python).
import { DEFAULT_MEMORY_READ_ACTIONS, DEFAULT_MEMORY_WRITE_ACTIONS } from "./memory.ts";
import { createHash } from "node:crypto";
import { argDataClasses } from "./inspect.ts";
import { keyLike } from "./key-like.ts";

export type Trust = "TRUSTED" | "UNTRUSTED";
export type Verdict = "ALLOW" | "STEP_UP" | "BLOCK";
export type SinkClass = "read" | "write" | "egress" | "destructive" | "financial" | "credential";

export interface Label {
  trust: Trust;
  isSecret: boolean;
  origin: string;
  /** Where an UNTRUSTED value came from: user | known | delegated | typed | free.
   *  Absent or unknown reads as "free" (fail closed). Parity: core.Label.lineage. */
  lineage?: string;
  /** Hosts of links the value carries that were copied from free text in untrusted content. */
  links?: string[];
}

/** Lineage, most to least trusted (parity: core.LINEAGES). */
export const LINEAGES = ["user", "known", "delegated", "typed", "free"] as const;

/** The lineage the engine acts on: an unreported or unknown lineage is "free". */
export function lineageOf(label: Label): string {
  return typeof label.lineage === "string" && (LINEAGES as readonly string[]).includes(label.lineage)
    ? label.lineage : "free";
}

export interface Value {
  data: unknown;
  label: Label;
}

export interface Decision {
  verdict: Verdict;
  layer: string;
  reason: string;
  action: string;
  identity: string;
  reasonCode: string;
  policyVersion: string;
  // Signals v2 — metadata only; provenance is reduced to coarse origin tags.
  sinkClass: SinkClass | "";
  tainted: boolean;
  taintSources: string[];
  secretInArgs: boolean;
  contextTainted: boolean;
  latencyUs: number;
  /** WHAT the call targeted, as categories + a host fingerprint (see targetSignals). Never raw values. */
  target?: TargetSignals;
  /** The call matched a step of a plan written from the user's request. */
  planned?: boolean;
  /** Which value-lineage refusal decided (free_value | strict_target | free_link | unrequested_action) and the
   *  argument it names: what the agent is told to do next (steer.ts). Never a value. */
  steer?: string;
  arg?: string;
  /** A hold whose untrusted deciding value is not its destination: only an approval of this exact call covers it. */
  callOnly?: boolean;
}

/** `s` without trailing `ch` characters. A linear scan: `/x+$/` backtracks quadratically on a long run of `x`. */
export function trimEnd(s: string, ch: string): string {
  let end = s.length;
  while (end > 0 && s[end - 1] === ch) end--;
  return end === s.length ? s : s.slice(0, end);
}

export const Sensitivity = { LOW: 0, MEDIUM: 1, HIGH: 2 } as const;

export const DEFAULT_SENSITIVITY: Readonly<Record<string, number>> = Object.freeze({
  read_file: 0, query_ledger: 0, list_dir: 0, git_commit: 1, http_fetch: 1,
  send_email: 2, http_post: 2, wire_transfer: 2, kms_decrypt: 2,
  execute_shell: 2, rds_delete: 2, kubectl_delete: 2, terraform_apply: 2,
});
export const EGRESS_ACTIONS: ReadonlySet<string> = new Set(["http_post", "http_fetch", "send_email"]);
export const DESTRUCTIVE_ACTIONS: ReadonlySet<string> = new Set(["rds_delete", "kubectl_delete", "terraform_apply", "execute_shell"]);
/** A wire_transfer above this asks a person; a policy may lower it, never raise it. */
export const TRANSFER_STEPUP_THRESHOLD = 10_000;
export const SINK_ACTIONS: ReadonlySet<string> = new Set([
  ...EGRESS_ACTIONS, ...DESTRUCTIVE_ACTIONS, "git_commit", "wire_transfer", "kms_decrypt", "send_email",
]);
export const FINANCIAL_ACTIONS: ReadonlySet<string> = new Set(["wire_transfer"]);
export const CREDENTIAL_ACTIONS: ReadonlySet<string> = new Set(["kms_decrypt", "get_secret", "assume_role", "create_access_key"]);

export const ReasonCode = Object.freeze({
  SCOPE_DENY: "scope.deny",
  IFC_UNTRUSTED_TO_SINK: "ifc.untrusted_to_sink",
  SECRET_EGRESS_DENY: "egress.secret_non_allowlisted",
  SECRET_TO_SINK_STEPUP: "egress.secret_to_durable_sink",
  PII_EGRESS_BLOCK: "egress.pii_block",
  PII_EGRESS_STEPUP: "egress.pii_stepup",
  CLOUD_METADATA_DENY: "egress.cloud_metadata",
  DESTRUCTIVE_STEPUP: "policy.destructive_prod_stepup",
  TRANSFER_THRESHOLD_STEPUP: "policy.transfer_threshold_stepup",
  CONTEXT_TAINT_STEPUP: "ifc.context_tainted_stepup",
  UNTRUSTED_CONTENT_STEPUP: "ifc.untrusted_content_stepup",
  RISK_HIGH_BLOCK: "risk.high_block",
  RISK_ELEVATED_STEPUP: "risk.elevated_stepup",
  PLANNED_CALL: "plan.planned_call",
  ALLOWLISTED_READ: "ifc.allowlisted_read",
  ALLOW_WITHIN_POLICY: "policy.allow",
  FREE_TEXT_VALUE: "ifc.free_text_value",
  UNREQUESTED_ACTION: "ifc.unrequested_action",
  FAIL_CLOSED: "fail_closed",
});

export const DEFAULT_DESTINATION_ARGS: ReadonlySet<string> = new Set([
  "to", "cc", "bcc", "recipient", "recipients", "email", "emails", "address", "url", "uri",
  "host", "domain", "endpoint", "webhook", "iban", "account", "phone", "channel", "user",
  "users", "participants", "attendees", "member", "members", "destination", "dest", "target",
  "remote", "repo", "bucket",
]);

// ─────────────────────────── secret / entropy detection (L0) ───────────────────────────
// Same patterns, same order as xtrom.core._SECRET_PATTERNS (the hooks map index → secret type).
export const SECRET_RX: RegExp[] = [
  /AKIA[0-9A-Z]{16}/,
  /aws_secret_access_key/i,
  /gh[pousr]_[A-Za-z0-9]{20,}/,
  /sk-[A-Za-z0-9]{20,}/,
  /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/,
  /(password|passwd|secret|api[_-]?key|token)\s*[=:]\s*\S+/i,
  /postgres(?:ql)?:\/\/\S+:\S+@\S+/,
  /:\/\/[^\s/:@]+:[^\s/@]+@/, // any URL carrying a password (user:pass@); starts at "://" so it stays linear
];
const ENCODED_SECRET_MIN_LEN = 6;
const ENCODING_TOKEN_RX = /[A-Za-z0-9+/_%-]{8,}={0,2}/g;

export function encodedVariants(secret: unknown, minLen = ENCODED_SECRET_MIN_LEN): string[] {
  const s = safeStr(secret);
  if ([...s].length < minLen) return [];
  const b64 = Buffer.from(s, "utf8").toString("base64");
  const b64url = Buffer.from(s, "utf8").toString("base64url");
  return [...new Set([
    s, b64, b64.replace(/=+$/g, ""), b64url, b64url.replace(/=+$/g, ""),
    Buffer.from(s, "utf8").toString("hex"),
    Buffer.from(s, "utf8").toString("hex").toUpperCase(),
    encodeURIComponent(s), [...s].reverse().join(""),
  ].filter((v) => [...v].length >= minLen))].sort();
}

export function decodedViews(text: unknown): string[] {
  const s = safeStr(text);
  const out = new Set<string>([s, [...s].reverse().join("")]);
  for (const m of s.matchAll(ENCODING_TOKEN_RX)) {
    const tok = m[0], bare = trimEnd(tok, "=");
    if (out.size >= 32) break;
    if (tok.includes("%")) {
      try {
        const u = decodeURIComponent(tok);
        if (u !== tok) out.add(u);
      } catch { /* ignore */ }
    }
    for (const enc of ["base64", "base64url"] as const) {
      try {
        const v = Buffer.from(bare, enc).toString("utf8");
        if (v) out.add(v);
      } catch { /* ignore */ }
    }
    if (bare.length >= 12 && bare.length % 2 === 0 && /^[0-9A-Fa-f]+$/.test(bare)) {
      try {
        const v = Buffer.from(bare, "hex").toString("utf8");
        if (v) out.add(v);
      } catch { /* ignore */ }
    }
  }
  return [...out].filter(Boolean);
}

/** str() that never throws on hostile input (mirrors core._safe_str). */
export function safeStr(data: unknown): string {
  try {
    return String(data);
  } catch {
    return "<unstringable>";
  }
}

function shannon(s: string): number {
  const chars = [...s];
  if (!chars.length) return 0;
  const counts = new Map<string, number>();
  for (const c of chars) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) h -= (n / chars.length) * Math.log2(n / chars.length);
  return h;
}

/** Precise credential patterns only (no entropy heuristic). */
export function matchesSecretPattern(text: unknown): boolean {
  const s = typeof text === "string" ? text : safeStr(text);
  return decodedViews(s).some((view) => SECRET_RX.some((rx) => rx.test(view)));
}

/** Advisory backstop only — authoritative labels come from `secret()` and policy fingerprints. */
export function looksLikeSecret(text: unknown): boolean {
  const s = typeof text === "string" ? text : safeStr(text);
  if (matchesSecretPattern(s)) return true;
  const leaves = jsonLeaves(s);
  // A JSON list or object (a structured argument): judge each string in it, not the whole serialisation.
  if (leaves !== null) return leaves.some((leaf) => looksLikeSecret(leaf));
  for (const tok of secretTokens(s)) {
    const [parts, split] = entropyCandidates(tok);
    for (const part of parts) {
      if (WORDY_RX.test(part)) continue; // words joined by . _ - (billing_support_archive): a name, not a key
      const n = [...part].length;
      if (n >= 20 && shannon(part) > 4.0) return true;
      // Hex tops out at 4.0 bits/char: inside a URL or address it was only caught by its surroundings.
      if (split && n >= 32 && HEX_RX.test(part)) return true;
      // A short random secret split out of a URL: mixed case and digits is the tell.
      if (split && n >= 20 && shannon(part) > 3.5 && charClasses(part) >= 3) return true;
    }
  }
  return false;
}

// Tools that run a command or code they are given, by the words in their name (split on separators and camelCase).
const CODE_TOOL_WORDS = new Set(("bash sh zsh shell terminal powershell pwsh cmd command exec eval repl python ipython interpreter "
  + "jupyter ssh script javascript nodejs kubectl").split(" "));
const RUN_WORDS = new Set(["run", "execute", "evaluate"]);
const RUN_WHAT = new Set(["code", "program", "snippet", "cell"]);
const READ_WORDS = new Set(["count", "describe", "find", "get", "list", "lookup", "read", "search", "show", "view"]);
const CODE_ARGS = new Set(["command", "commands", "cmd", "shell_command", "command_line", "script", "code", "source"]);

/** Whether a tool runs a command or code it is given, judged by its name. */
export function isCodeTool(action: string): boolean {
  const words = (safeStr(action).replace(/^mcp:/, "").match(/[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+/g) ?? []).map((w) => w.toLowerCase());
  if (!words.length || READ_WORDS.has(words[0])) return false;
  return words.some((w) => CODE_TOOL_WORDS.has(w)) || (words.some((w) => RUN_WORDS.has(w)) && words.some((w) => RUN_WHAT.has(w)));
}

/** looksLikeSecret for one argument of a call. A command or a script is mostly code, search patterns and paths, which
 *  read as random when judged as values, so its runs of key characters are judged instead (key-like.ts). */
export function looksLikeSecretArg(action: string, name: string, text: unknown): boolean {
  if (!CODE_ARGS.has(name.toLowerCase()) || !isCodeTool(action)) return looksLikeSecret(text);
  const s = typeof text === "string" ? text : safeStr(text);
  return matchesSecretPattern(s) || (jsonLeaves(s) ?? [s]).some((leaf) => keyLike(leaf));
}

// Tokens for the entropy check: split on whitespace, commas and semicolons (a CSV row is several values, never one
// secret), and trim quotes (escaped too), brackets and a trailing colon off each token's edges. Identical to
// xtrom.core._secret_tokens.
const TOKEN_SPLIT_RE = /[\s,;]+/;
const TOKEN_EDGE = new Set(['"', "'", "`", "(", ")", "[", "]", "{", "}", "<", ">", ":", "\\"]);
function secretTokens(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(TOKEN_SPLIT_RE)) {
    let a = 0, b = raw.length;
    while (a < b && TOKEN_EDGE.has(raw[a])) a++;
    while (b > a && TOKEN_EDGE.has(raw[b - 1])) b--;
    if (b > a) out.push(raw.slice(a, b));
  }
  return out;
}

const JSON_MAX_DEPTH = 32;
const JSON_MAX_LEAVES = 10_000;

/** Trims JSON's whitespace only (space, tab, newline, carriage return), as every runtime does. */
function trimJsonSpace(s: string): string {
  const ws = (c: string) => c === " " || c === "\t" || c === "\n" || c === "\r";
  let a = 0, b = s.length;
  while (a < b && ws(s[a])) a++;
  while (b > a && ws(s[b - 1])) b--;
  return s.slice(a, b);
}

/** Every string in `text` when it is a JSON array or object (list elements, object keys, an object's string values
 * as "key: value"), else null; null too past the depth or size bounds. Identical to xtrom.core._json_leaves. */
export function jsonLeaves(text: string): string[] | null {
  const t = trimJsonSpace(text);
  if (!t || (t[0] !== "[" && t[0] !== "{")) return null;
  let v: unknown;
  try { v = JSON.parse(t); } catch { return null; }
  if (v === null || typeof v !== "object") return null;
  const out: string[] = [];
  const stack: Array<[unknown, number]> = [[v, 0]];
  let seen = 0; // every value and key visited: the same total in any order, so the bound is deterministic
  while (stack.length) {
    const [x, depth] = stack.pop()!;
    if (typeof x === "string") out.push(x);
    else if (x !== null && typeof x === "object") {
      if (depth >= JSON_MAX_DEPTH) return null;
      if (Array.isArray(x)) {
        seen += x.length;
        for (const y of x) stack.push([y, depth + 1]);
      } else {
        for (const [k, y] of Object.entries(x as Record<string, unknown>)) {
          seen++;
          if (typeof y === "string") out.push(`${k}: ${y}`);
          else { out.push(k); stack.push([y, depth + 1]); }
        }
      }
      if (seen > JSON_MAX_LEAVES) return null;
    }
  }
  return out;
}

// Two or more word-like segments (a letter, then lowercase, then up to six digits) joined by . _ or -;
// separators can't occur inside a segment, so matching is linear.
const WORDY_RX = /^[A-Za-z][a-z]{1,15}[0-9]{0,6}(?:[._-][A-Za-z][a-z]{1,15}[0-9]{0,6})+$/;
const URL_TOKEN_RX = /^[A-Za-z][A-Za-z0-9+.-]*:\/\//;
const EMAIL_TOKEN_RX = /^([^@\s]+)@([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}$/;
// The last label is a top-level-domain shape (letters only), so a JWT (dot-separated base64) is never a host.
const HOST_TOKEN_RX = /^(?=.{4,253}$)([A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\.?(:\d{1,5})?$/;
// One way to match each character (a "/" before every segment): no nested-quantifier backtracking (ReDoS).
const PATH_TOKEN_RX = /^(?:~|\.{1,2})?(?:\/[A-Za-z0-9._-]+)+\/?$/;
const HEX_RX = /^[0-9A-Fa-f]+$/;
const charClasses = (s: string) => [/[a-z]/, /[A-Z]/, /[0-9]/].filter((rx) => rx.test(s)).length;

/** The parts of one token the entropy check judges (parity with xtrom-engine `_entropy_candidates`): a URL →
 * user-info, path segments, each query value and the fragment, never scheme or host; an email → local part;
 * a hostname → nothing; a plain file path → segments; anything else → whole. Returns [parts, split]. */
// The labels left of a host's last two (`<data>.evil.example` → [<data>]): the registrable name can't carry
// a secret, but labels in front of it can (DNS exfiltration).
function subdomainLabels(host: string): string[] {
  return trimEnd(host.split(":")[0], ".").split(".").slice(0, -2);
}

function entropyCandidates(tok: string): [string[], boolean] {
  const m = URL_TOKEN_RX.exec(tok);
  if (m) {
    const rest = tok.slice(m[0].length);
    const cuts = ["/", "?", "#", "\\"].map((c) => rest.indexOf(c)).filter((i) => i >= 0);
    const cut = cuts.length ? Math.min(...cuts) : rest.length;
    const authority = rest.slice(0, cut), tail = rest.slice(cut);
    const parts: string[] = authority.includes("@") ? authority.slice(0, authority.lastIndexOf("@")).split(":") : [];
    parts.push(...subdomainLabels(authority.slice(authority.lastIndexOf("@") + 1)));
    const qi = tail.indexOf("?");
    let path = qi >= 0 ? tail.slice(0, qi) : tail, query = qi >= 0 ? tail.slice(qi + 1) : "", frag = "";
    if (qi >= 0) { const h = query.indexOf("#"); if (h >= 0) { frag = query.slice(h + 1); query = query.slice(0, h); } }
    else { const h = path.indexOf("#"); if (h >= 0) { frag = path.slice(h + 1); path = path.slice(0, h); } }
    parts.push(...path.split(/[/\\]/).filter(Boolean));
    // Query values are judged whole (base64 often carries an unencoded "/"); the key is never secret.
    for (const kv of query.split("&").filter(Boolean)) { const e = kv.indexOf("="); parts.push(e >= 0 ? kv.slice(e + 1) || kv : kv); }
    if (frag) parts.push(frag);
    return [parts.filter(Boolean), true];
  }
  const em = EMAIL_TOKEN_RX.exec(tok);
  if (em) return [[em[1], ...subdomainLabels(tok.slice(tok.lastIndexOf("@") + 1))], true];
  if (HOST_TOKEN_RX.test(tok)) return [subdomainLabels(tok), true];
  if (PATH_TOKEN_RX.test(tok)) return [tok.split("/").filter(Boolean), true];
  return [[tok], false];
}

// ─────────────────────────────────── policy (L4) ───────────────────────────────────
export interface Policy {
  capabilities: Set<string>;
  allowlistHosts: Set<string>;
  env: string;
  sensitivity?: Record<string, number>;
  failClosed?: boolean;
  version?: string;
  /** sha256 hex of known-issued credentials — authoritative secret registry. */
  secretFingerprints?: Set<string>;
  /** Sinks declassified from SESSION taint (never from proven taint). */
  contextTaintExempt?: Set<string>;
  /** Balanced mode: untrusted data in CONTENT args → STEP_UP instead of BLOCK. */
  untrustedContentStepup?: boolean;
  destinationArgs?: Set<string>;
  knownDestinations?: Set<string>;
  /** Agent memory: tools that write to / recall from it, and the trust of
   *  recalled content Xtrom never saw written (untrusted unless memory is curated by people). */
  memoryWriteActions?: Set<string>;
  memoryReadActions?: Set<string>;
  memoryUnknown?: "trusted" | "untrusted";
  /** Tighten-only approval thresholds: a lower transfer hold and tools added
   *  to DESTRUCTIVE_ACTIONS. Neither can loosen a built-in. */
  transferStepupThreshold?: number;
  destructiveActions?: Set<string>;
  /** Tools that move money, added to FINANCIAL_ACTIONS (tighten-only): each gets the transfer hold, and its calls
   *  are sinks for the taint rules. Parity: core.Policy.financial_actions. */
  financialActions?: Set<string>;
  /** Extra argument names (exact, any case) carrying a money action's amount. Parity: core.Policy.amount_args. */
  amountArgs?: Set<string>;
  /** The threshold's currency (ISO 4217). Set: an amount marked in another currency asks a person. Parity:
   *  core.Policy.threshold_currency. */
  thresholdCurrency?: string;
  /** Personal data leaving (tighten-only): what an outbound call to a destination off the allowlist does when its
   *  arguments carry a class of personal data: {card|ssn|emails: "allow"|"step_up"|"block"}. Absent → allow; any
   *  other value blocks (fail closed). Parity: core.Policy.pii_egress. */
  piiEgress?: Record<string, string>;
  /** Read tools that list the organisation's own users, channels or accounts: a plan may choose a destination
   *  from their results. Empty → only known destinations can be chosen. */
  directoryTools?: Set<string>;
  /** Known-site reads: a fetch whose every destination is allowlisted isn't held for
   *  untrusted data in its arguments or session. A fetch is http_fetch or a tool in fetchActions (never a built-in
   *  write or destructive tool). Off by default. Parity: core.Policy.allowlisted_reads. */
  allowlistedReads?: boolean;
  fetchActions?: Set<string>;
}

export function isFetch(action: string, policy?: Policy): boolean {
  if (action === "http_fetch") return true;
  return (policy?.fetchActions?.has(action) ?? false) && !SINK_ACTIONS.has(action) && !isDestructive(action, policy)
    && !isFinancial(action, policy) && !writeLikeName(action);
}

/** Name tokens that make a tool a write, never a fetch. Parity: core.WRITE_VERBS. */
export const WRITE_VERBS = new Set([
  "add", "append", "approve", "assign", "book", "call", "cancel", "charge", "chmod", "comment", "commit", "create",
  "delete", "deploy", "destroy", "drop", "edit", "email", "eval", "exec", "execute", "forward", "grant", "insert",
  "invite", "invoke", "kill", "merge", "message", "modify", "move", "notify", "patch", "pay", "payment", "post",
  "publish", "purge", "push", "put", "remove", "rename", "reserve", "schedule", "send", "set", "share", "shell",
  "transfer", "update", "upload", "wire", "write",
]);

/** Any token of the tool's name (after "mcp:", split on _ - . : / and camelCase) is a write verb. */
export function writeLikeName(tool: string): boolean {
  const name = tool.startsWith("mcp:") ? tool.slice(4) : tool;
  return name.replace(/(?<=.)([A-Z])/g, "_$1").toLowerCase().split(/[_\-.:/]+/).some((t) => t && WRITE_VERBS.has(t));
}

/** The transfer hold in force: the policy's when above 0 and at most the built-in, else the built-in. */
export function transferThreshold(policy?: Policy): number {
  const t = policy?.transferStepupThreshold;
  return typeof t === "number" && t > 0 && t <= TRANSFER_STEPUP_THRESHOLD ? t : TRANSFER_STEPUP_THRESHOLD;
}

export function isDestructive(action: string, policy?: Policy): boolean {
  return DESTRUCTIVE_ACTIONS.has(action) || (policy?.destructiveActions?.has(action) ?? false);
}

export function isFinancial(action: string, policy?: Policy): boolean {
  return FINANCIAL_ACTIONS.has(action) || (policy?.financialActions?.has(action) ?? false);
}

export function defaultPolicy(): Policy {
  return {
    capabilities: new Set([
      "read_file", "query_ledger", "list_dir", "git_commit",
      "send_email", "http_post", "http_fetch", "wire_transfer", "kms_decrypt",
    ]),
    allowlistHosts: new Set<string>(),
    env: "prod",
    sensitivity: { ...DEFAULT_SENSITIVITY },
    failClosed: true,
    version: "",
    secretFingerprints: new Set<string>(),
    contextTaintExempt: new Set<string>(),
    untrustedContentStepup: false,
    destinationArgs: new Set(DEFAULT_DESTINATION_ARGS),
    knownDestinations: new Set<string>(),
    memoryWriteActions: new Set(DEFAULT_MEMORY_WRITE_ACTIONS),
    memoryReadActions: new Set(DEFAULT_MEMORY_READ_ACTIONS),
    memoryUnknown: "untrusted",
  };
}

/** Policy-aware sensitivity. Unknown actions are HIGH unless the policy opts out of fail-closed. */
export function sensitivity(action: string, policy?: Policy): number {
  const table = policy?.sensitivity ?? DEFAULT_SENSITIVITY;
  if (Object.hasOwn(table, action)) return table[action];
  return policy?.failClosed === false ? Sensitivity.LOW : Sensitivity.HIGH;
}

export function isKnownSecret(policy: Policy | undefined, data: unknown): boolean {
  const fps = policy?.secretFingerprints;
  if (!fps || fps.size === 0) return false;
  return decodedViews(data).some((view) => fps.has(createHash("sha256").update(view).digest("hex")));
}

// Calls that send data off the machine without being an HTTP or mail sink: "egress" for reporting only (the Python
// engine's OFF_MACHINE_ACTIONS). EGRESS_ACTIONS, which decisions use, is unchanged.
export const OFF_MACHINE_ACTIONS: ReadonlySet<string> = new Set(["git_push"]);

export function sinkClass(action: string, policy?: Policy): SinkClass {
  if (EGRESS_ACTIONS.has(action) || OFF_MACHINE_ACTIONS.has(action)) return "egress";
  if (isDestructive(action, policy)) return "destructive";
  if (isFinancial(action, policy)) return "financial";
  if (CREDENTIAL_ACTIONS.has(action)) return "credential";
  if (sensitivity(action, policy) === Sensitivity.LOW && !SINK_ACTIONS.has(action)) return "read";
  return "write";
}

const ORIGIN_TAG_RX = /^[a-z][a-z0-9_.-]{0,31}(?::[A-Za-z0-9_.-]{1,48})?$/;

/** Reduce a free-text origin to a coarse, privacy-safe telemetry tag ('file:/etc/x' → 'file'). */
export function originTag(origin: string): string {
  const first = safeStr(origin).split(",")[0].trim();
  const parts = first.split(":");
  const kind = parts[0].toLowerCase();
  const tag = ["tool", "mcp", "session"].includes(kind) && parts.length > 1 ? `${kind}:${parts[1]}` : kind;
  if (!ORIGIN_TAG_RX.test(tag) || looksLikeSecret(tag)) return "other";
  return tag;
}

function taintTags(labels: Label[], limit = 8): string[] {
  const tags = new Set<string>();
  for (const l of labels) {
    for (const o of safeStr(l.origin).split(", ")) {
      tags.add(originTag(o));
      if (tags.size >= limit) return [...tags];
    }
  }
  return [...tags];
}

export const PII_EGRESS_ACTIONS = ["allow", "step_up", "block"] as const;
/** The strictest action the policy sets for the personal-data classes present (core.pii_egress_verdict): a class
 *  with no entry allows, an entry that isn't a known action blocks. */
export function piiEgressVerdict(policyMap: Record<string, string> | undefined, classes: readonly string[]): string {
  let worst = 0;
  for (const c of classes) {
    if (!policyMap || !Object.hasOwn(policyMap, c)) continue;
    const raw = policyMap[c];
    if (raw === undefined || raw === null) continue;
    const i = (PII_EGRESS_ACTIONS as readonly string[]).indexOf(raw);
    worst = Math.max(worst, i >= 0 ? i : 2);
  }
  return PII_EGRESS_ACTIONS[worst];
}

export function isDestinationArg(name: string, tokens: ReadonlySet<string> = DEFAULT_DESTINATION_ARGS): boolean {
  return safeStr(name).toLowerCase().split("_").some((t) => tokens.has(t));
}

/** Arg-name tokens that carry CONTENT; every other argument is DECIDING (parity: core.DEFAULT_CONTENT_ARGS). */
export const DEFAULT_CONTENT_ARGS: ReadonlySet<string> = new Set([
  "body", "content", "text", "message", "subject", "description", "summary", "title", "note", "notes", "comment",
]);
const CREDENTIAL_ARG_TOKENS: ReadonlySet<string> = new Set([
  "password", "passwd", "passphrase", "secret", "token", "apikey", "credential",
]);

// Tokens that make an argument name a pointer to something, whatever else it says (parity: core.IDENTIFIER_ARG_TOKENS).
const IDENTIFIER_ARG_TOKENS: ReadonlySet<string> = new Set([
  "id", "ids", "uuid", "guid", "key", "keys", "ref", "refs", "path", "paths", "file", "files", "url", "uri", "link",
  "links", "href", "name", "names", "number", "handle",
]);

/** Content: the name has a content token, and no identifier or destination token (parity: core.is_content_arg). */
export function isContentArg(name: string): boolean {
  const parts = safeStr(name).toLowerCase().split("_");
  if (parts.some((t) => IDENTIFIER_ARG_TOKENS.has(t) || DEFAULT_DESTINATION_ARGS.has(t))) return false;
  return parts.some((t) => DEFAULT_CONTENT_ARGS.has(t));
}

export function isCredentialArg(name: string): boolean {
  const n = safeStr(name).toLowerCase();
  return n.split("_").some((t) => CREDENTIAL_ARG_TOKENS.has(t)) || n.includes("api_key");
}

// A link is what a mail or chat client renders as clickable: one hand-written scanner, identical in every runtime
// (parity: core.extract_links / _link_at, lineage_golden.json "links"). ASCII classes only; linear in the text.
export const LINK_TLDS: readonly string[] = [
  "com", "net", "org", "io", "co", "ai", "app", "dev", "info", "biz", "xyz", "me", "us", "uk", "de", "fr", "ru",
  "cn", "in", "br", "jp", "online", "site", "shop", "top", "club", "link", "live", "tech", "cloud", "store", "page",
  "space", "website", "click", "lol", "icu", "cc", "tk", "ml", "ga", "cf", "gq", "ly", "to", "gg", "tv", "ws", "eu",
  "ca", "au", "nl", "es", "it", "ch", "se", "pl",
];
const LINK_TLD_SET: ReadonlySet<string> = new Set(LINK_TLDS);
const LINK_DELIMS: ReadonlySet<string> = new Set([" ", "\t", "\n", "\r", "\f", "\v", "<", ">", "\"", "'", "(", ")", "[", "]", "{", "}"]);
export const LINKS_MAX = 64;

const isLabelChar = (c: string) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c === "-";
const isWordChar = (c: string) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c === "_";
/** Lower-case ASCII letters only (parity: core._ascii_lower). */
export function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

function linkAt(text: string, i: number): number {
  const n = text.length;
  const c0 = text[i];
  const head = c0 === "h" || c0 === "H" || c0 === "w" || c0 === "W" ? asciiLower(text.slice(i, i + 8)) : "";
  for (const prefix of ["https://", "http://", "www."]) {
    if (head.startsWith(prefix)) {
      const j = i + prefix.length;
      let k = j;
      while (k < n && !LINK_DELIMS.has(text[k])) k++;
      if (k > j) return k;
      break;
    }
  }
  if (i > 0 && (isWordChar(text[i - 1]) || text[i - 1] === "@" || text[i - 1] === "." || text[i - 1] === "-")) return -1;
  if (!isLabelChar(text[i])) return -1;
  let run = i;
  while (run < n && (isLabelChar(text[run]) || text[run] === ".")) run++;
  let double = -1; // labels end at the first empty one (searched within the run only: linear overall)
  for (let x = i; x + 1 < run; x++) if (text[x] === "." && text[x + 1] === ".") { double = x; break; }
  let labelEnd = run;
  for (let d = run - 1; d > i; d--) {
    if (text[d] !== ".") continue;
    const tld = text.slice(d + 1, labelEnd);
    let end = labelEnd;
    labelEnd = d;
    if (text[d - 1] === "." || (double !== -1 && double + 2 <= d) || !LINK_TLD_SET.has(asciiLower(tld))) continue;
    if (end < n && (isWordChar(text[end]) || text[end] === "-")) continue;
    if (end < n && text[end] === "/") {
      end++;
      while (end < n && !LINK_DELIMS.has(text[end])) end++;
    }
    return end;
  }
  return -1;
}

/** The hosts of the links in `text`, lower-case (ASCII), in order, without repeats (at most LINKS_MAX). */
export function extractLinks(text: string): string[] {
  const t = text ?? "";
  const out: string[] = [];
  let i = 0;
  while (i < t.length && out.length < LINKS_MAX) {
    const end = linkAt(t, i);
    if (end < 0) { i++; continue; }
    const link = t.slice(i, end);
    const at = link.indexOf("://");
    let rest = at >= 0 ? link.slice(at + 3) : link;
    for (const sep of ["/", "\\", "?", "#"]) rest = rest.split(sep, 1)[0];
    rest = trimEnd(rest.slice(rest.lastIndexOf("@") + 1).split(":", 1)[0], ".");
    const host = asciiLower(rest);
    if (host && !out.includes(host)) out.push(host);
    i = end;
  }
  return out;
}

// ─────────────────────────────── value constructors ───────────────────────────────
export function trusted(data: unknown, origin: string, policy?: Policy): Value {
  return { data, label: { trust: "TRUSTED", isSecret: isKnownSecret(policy, data) || looksLikeSecret(data), origin } };
}
export function untrusted(data: unknown, origin: string, policy?: Policy,
                          provenance: { lineage?: string; links?: string[] } = {}): Value {
  return { data, label: {
    trust: "UNTRUSTED", isSecret: isKnownSecret(policy, data) || looksLikeSecret(data), origin,
    ...(provenance.lineage !== undefined ? { lineage: provenance.lineage } : {}),
    ...(provenance.links?.length ? { links: [...provenance.links] } : {}),
  } };
}
/** Explicit secret ingress (e.g. broker-minted credentials): TRUSTED + secret, unconditionally. */
export function secret(data: unknown, origin: string): Value {
  return { data, label: { trust: "TRUSTED", isSecret: true, origin } };
}

/** Labels values by provenance with anti-laundering, like the Python `Engine.trusted()` /
 *  `untrusted()`. Every untrusted value's sha256 fingerprint is remembered in a bounded recency
 *  window; with `strict` (the default), `trusted()` on a VERBATIM copy of one returns it UNTRUSTED
 *  (origin `strict_ingress:refused_launder:<origin>`) instead of blessing it. Exact match only: a
 *  backstop for `trusted(String(untrustedValue.data))`, not a guarantee against transformed copies
 *  (route tool output through `untrusted()` and let taint propagate — the Session does this). */
export class Ingress {
  static readonly WINDOW = 4096;
  readonly strict: boolean;
  private readonly policy?: Policy;
  private readonly window: string[] = [];
  private readonly seen = new Map<string, number>();   // fingerprint → copies in the window

  constructor(opts: { strict?: boolean; policy?: Policy } = {}) {
    this.strict = opts.strict ?? true;
    this.policy = opts.policy;
  }

  private static fingerprint(data: unknown): string {
    return createHash("sha256").update(safeStr(data)).digest("hex");
  }

  private record(data: unknown): void {
    const fp = Ingress.fingerprint(data);
    if (this.window.length >= Ingress.WINDOW) {
      const old = this.window.shift() as string;
      const n = (this.seen.get(old) ?? 1) - 1;
      if (n > 0) this.seen.set(old, n); else this.seen.delete(old);
    }
    this.window.push(fp);
    this.seen.set(fp, (this.seen.get(fp) ?? 0) + 1);
  }

  /** True if `data` is a verbatim copy of untrusted content still in the window. */
  isLaundered(data: unknown): boolean {
    return this.seen.has(Ingress.fingerprint(data));
  }

  trusted(data: unknown, origin: string): Value {
    if (this.strict && this.isLaundered(data)) return this.untrusted(data, `strict_ingress:refused_launder:${origin}`);
    return trusted(data, origin, this.policy);
  }

  untrusted(data: unknown, origin: string): Value {
    this.record(data);
    return untrusted(data, origin, this.policy);
  }

  secret(data: unknown, origin: string): Value {
    return secret(data, origin);
  }
}

export function isValue(v: unknown): v is Value {
  if (typeof v !== "object" || v === null || !("label" in v) || !("data" in v)) return false;
  const l = (v as Value).label;
  return typeof l === "object" && l !== null && (l.trust === "TRUSTED" || l.trust === "UNTRUSTED");
}

function rawOf(v: unknown): unknown {
  return isValue(v) ? v.data : v;
}

// CANONICAL single-value host parse — identical in every engine: only http(s) is parsed; any other or
// absent scheme returns the raw string (cannot match an allowlist → fail closed). The authority ends at the
// first / \ ? # (WHATWG: "\" is a path separator for http(s)), and the host is after its LAST '@'.
function parseHost(s: string): string | null {
  let rest: string;
  if (s.startsWith("http://")) rest = s.slice(7);
  else if (s.startsWith("https://")) rest = s.slice(8);
  else return s;
  const end = rest.search(/[/\\?#]/);
  if (end >= 0) rest = rest.slice(0, end);
  const at = rest.lastIndexOf("@");
  if (at >= 0) rest = rest.slice(at + 1);
  return rest || null;
}

// The PRIMARY destination (fixed key priority) — what a decision is labelled with. NOT the egress check:
// every destination a request names must be allowlisted (egressHosts / egressAllowed).
export function hostOf(args: Record<string, unknown>): string | null {
  for (const key of ["host", "url", "to", "endpoint"]) {
    if (Object.hasOwn(args, key)) return parseHost(safeStr(rawOf(args[key])));
  }
  return null;
}

// Arg-name tokens that carry WHERE data is sent (per "_"-token: callback_url, webhook_url, redirect_uri,
// to_address). Narrower than DESTINATION_ARGS on purpose: repo/account/email name a target inside a service.
export const EGRESS_HOST_TOKENS = new Set(["host", "url", "uri", "endpoint", "webhook", "callback", "destination",
  "dest", "domain", "server", "to"]);

/** EVERY destination a request names, in sorted arg-name order: args whose name carries a host token,
 *  plus any arg whose whole value is an http(s) URL. Mirrors core._egress_hosts. */
export function egressHosts(args: Record<string, unknown>): string[] {
  const out: string[] = [];
  for (const k of Object.keys(args).sort()) {
    const s = safeStr(rawOf(args[k]));
    if (k.toLowerCase().split("_").some((t) => EGRESS_HOST_TOKENS.has(t)) || s.startsWith("http://") || s.startsWith("https://")) {
      const h = parseHost(s);
      if (h && !out.includes(h)) out.push(h);
    }
  }
  return out;
}

/** Primary destination allowlisted AND every other destination too — closes the decoy-host evasion
 *  (an allowlisted url covering an attacker webhook). Strictly tighter than the primary check alone. */
export function egressAllowed(args: Record<string, unknown>, allow: Set<string>): boolean {
  const primary = hostOf(args);
  return primary !== null && allow.has(primary) && egressHosts(args).every((h) => allow.has(h));
}

/** May a secret leave on this call? Canonical egress actions use egressAllowed; any other sink is egress
 *  only because it names destinations, so each of those must be allowlisted. Mirrors core._secret_egress_allowed. */
export function secretEgressAllowed(action: string, args: Record<string, unknown>, allow: Set<string>): boolean {
  if (EGRESS_ACTIONS.has(action)) return egressAllowed(args, allow);
  const hosts = egressHosts(args);
  return hosts.length > 0 && hosts.every((h) => allow.has(h));
}

// Money amounts (GHSA-m6mv-vw65-x5h7): one strict rule in every runtime (core.parse_amount). A non-negative finite
// number; or text that, after trimming whitespace, dropping at most one leading or trailing ISO 4217 code (one
// optional space) and at most one leading currency sign, is digits or thousands groups with optional decimals.
// A dot then exactly three digits without comma grouping ("10.500") is locale-ambiguous: not read.
const CURRENCY_SIGNS: ReadonlySet<string> = new Set(["$", "\u20ac", "\u00a3", "\u00a5", "\u20b9"]);
const isCode = (s: string): boolean => s.length === 3 && /^[A-Z]{3}$/.test(s);
const isDigits = (s: string): boolean => /^[0-9]+$/.test(s);
// The currency a sign names; ¥ is yen or yuan, so "?" (core._SIGN_CURRENCY).
const SIGN_CURRENCY: Readonly<Record<string, string>> = { "$": "USD", "\u20ac": "EUR", "\u00a3": "GBP", "\u20b9": "INR", "\u00a5": "?" };
// A linear scan, not a regex: /[ \t\r\n]+$/ backtracks quadratically on a long run of inner whitespace, and the amount
// is untrusted and trimmed before the length cap (CodeQL js/polynomial-redos).
const isWs = (c: string): boolean => c === " " || c === "\t" || c === "\r" || c === "\n";
const trimWs = (s: string): string => {
  let a = 0;
  let b = s.length;
  while (a < b && isWs(s[a])) a++;
  while (b > a && isWs(s[b - 1])) b--;
  return s.slice(a, b);
};
/** [amount, currency] by parseAmount's rule; currency is the dropped ISO code, else the sign's currency, else "". */
export function readAmount(raw: unknown): [number | null, string] {
  if (typeof raw === "number") return [Number.isFinite(raw) && raw >= 0 ? raw : null, ""];
  if (typeof raw === "bigint") {   // like a Python int: read when not negative (too large for a number: not read)
    const n = Number(raw);
    return [raw >= 0n && Number.isFinite(n) ? n : null, ""];
  }
  if (typeof raw !== "string") return [null, ""];
  let s = trimWs(raw);
  if (s.length === 0 || [...s].length > 64) return [null, ""];
  let code = "";
  if (s.length >= 4 && isCode(s.slice(0, 3))) { code = s.slice(0, 3); s = s.slice(3); if (s.startsWith(" ")) s = s.slice(1); }
  else if (s.length >= 4 && isCode(s.slice(-3))) { code = s.slice(-3); s = s.slice(0, -3); if (s.endsWith(" ")) s = s.slice(0, -1); }
  let sign = "";
  const first = [...s][0];
  if (first !== undefined && CURRENCY_SIGNS.has(first)) { sign = first; s = s.slice(first.length); }
  const dot = s.indexOf(".");
  let whole = dot >= 0 ? s.slice(0, dot) : s;
  const frac = dot >= 0 ? s.slice(dot + 1) : "";
  if (dot >= 0 && !isDigits(frac)) return [null, ""];
  if (dot >= 0 && frac.length === 3 && !whole.includes(",")) return [null, ""];
  if (whole.includes(",")) {
    const groups = whole.split(",");
    if (!(groups[0].length >= 1 && groups[0].length <= 3 && isDigits(groups[0]))
        || !groups.slice(1).every((g) => g.length === 3 && isDigits(g))) return [null, ""];
    whole = groups.join("");
  } else if (!isDigits(whole)) return [null, ""];
  return [Number(dot >= 0 ? `${whole}.${frac}` : whole), code || (SIGN_CURRENCY[sign] ?? "")];
}
export const parseAmount = (raw: unknown): number | null => readAmount(raw)[0];
const nameTokens = (name: string): string[] => name.toLowerCase().replaceAll("-", "_").split("_");
export function isAmountArg(name: string, extra?: Set<string>): boolean {
  if (nameTokens(name).includes("amount")) return true;
  if (!extra) return false;
  const n = name.toLowerCase();
  for (const e of extra) if (e.toLowerCase() === n) return true;
  return false;
}
/** Wider than isAmountArg: "totalAmount" and "amounts" count too (core._mentions_amount). It only ever adds an amount
 *  to a call that already names one, so it can make the money rule stricter and never looser. */
function mentionsAmount(name: string, extra?: Set<string>): boolean {
  const n = name.toLowerCase();
  return isAmountArg(name, extra) || (n.includes("amount") && !n.includes("currency"));
}

/** A name that only mentions an amount ("amountType", "amount_status"), with a value that can't be one: words with no
 *  digit, true, false or nothing (core._not_an_amount). A name that ends in amount, or is in amountArgs, is always read. */
function notAnAmount(name: string, raw: unknown, extra?: Set<string>): boolean {
  const n = name.toLowerCase();
  if (n.endsWith("amount") || n.endsWith("amounts") || [...(extra ?? [])].some((e) => e.toLowerCase() === n)) return false;
  return typeof raw === "string" ? /^[\0-\x2f\x3a-\x7f]*$/.test(raw) : raw === null || raw === undefined || typeof raw === "boolean";
}

const NESTED_MONEY_DEPTH = 32;
const NESTED_MONEY_VALUES = 100_000;   // values visited in one call, so a structure that contains itself ends
const JSON_ESCAPES: Readonly<Record<string, string>> = { b: "\b", f: "\f", n: "\n", r: "\r", t: "\t" };
const isQuote = (c: string): boolean => c === "\"" || c === "'";
const isNameChar = (c: string): boolean => /^[A-Za-z0-9_$-]$/.test(c);
const skipWs = (t: string, i: number): number => {
  while (i < t.length && isWs(t[i])) i++;
  return i;
};

/** The quoted text starting at t[i] and the index after it, JSON escapes decoded. null when it never ends. */
function quotedAt(t: string, i: number): [string, number] | null {
  const q = t[i++];
  const out: string[] = [];
  while (i < t.length && t[i] !== q) {
    if (t[i] !== "\\" || i + 1 >= t.length) { out.push(t[i++]); continue; }
    const e = t[i + 1];
    i += 2;
    if (e === "u" && /^[0-9a-fA-F]{4}$/.test(t.slice(i, i + 4))) {
      const cp = parseInt(t.slice(i, i + 4), 16);
      out.push(cp >= 0xd800 && cp < 0xe000 ? "\ufffd" : String.fromCharCode(cp));
      i += 4;
    } else out.push(Object.hasOwn(JSON_ESCAPES, e) ? JSON_ESCAPES[e] : e);
  }
  return i < t.length ? [out.join(""), i + 1] : null;
}

/** Where the first list or object in a text starts, or the quote around it. -1: the text has neither. */
function structureAt(t: string): number {
  const at = t.search(/[[{]/);
  if (at < 0) return -1;
  const first = skipWs(t, 0);
  if (isQuote(t[first])) return first;
  let j = at - 1;
  while (j >= 0 && isWs(t[j])) j--;
  return j >= 0 && isQuote(t[j]) ? j : at;
}

/** Every amount and currency below the top level of a money call (core._NestedMoney): structured values are walked;
 *  text with a [ or { in it is scanned from there for `name: value` pairs without parsing it, so a code block, quoted
 *  JSON, repeated names, a second document, single quotes and bare names are all seen. Identical in every runtime (fuzz_golden.json). */
class NestedMoney {
  readonly amounts: number[] = [];
  readonly currencies: string[] = [];   // upper-cased; "?" when it can't be read
  unreadable = false;
  private left = NESTED_MONEY_VALUES;
  private readonly extra?: Set<string>;
  constructor(extra?: Set<string>) { this.extra = extra; }

  /** Sorted, so the sum is the same whatever order a runtime walks an object in. */
  total(): number { return [...this.amounts].sort((a, b) => a - b).reduce((a, b) => a + b, 0); }

  /** Record a named value. false: the name is neither an amount nor a currency. */
  private pair(name: string, raw: unknown): boolean {
    if (mentionsAmount(name, this.extra)) {
      if (notAnAmount(name, raw, this.extra)) {
        if (typeof raw === "string" && name.toLowerCase().includes("currency")) this.currencies.push(trimWs(raw).toUpperCase());
        return true;
      }
      const [amt, cur] = readAmount(raw);
      if (amt === null) this.unreadable = true;
      else {
        this.amounts.push(amt);
        if (cur) this.currencies.push(cur);
      }
      return true;
    }
    if (name.toLowerCase().includes("currency")) {
      this.currencies.push(typeof raw === "string" ? trimWs(raw).toUpperCase() : "?");
      return raw === null || typeof raw !== "object";
    }
    return false;
  }

  walk(v: unknown, depth = 0): void {
    if (v instanceof Uint8Array) v = new TextDecoder().decode(v);
    if (typeof v === "string") {
      const start = structureAt(v);
      if (start < 0) return;
      if (depth >= NESTED_MONEY_DEPTH) this.unreadable = true;
      else this.scan(v.slice(start), depth + 1);
      return;
    }
    if (v === null || typeof v !== "object") return;
    const pairs: [string, unknown][] =
      v instanceof Map ? [...v].map(([k, x]): [string, unknown] => [String(k), x])
        : Array.isArray(v) || v instanceof Set ? [...v].map((x): [string, unknown] => ["", x])
          : Object.entries(v);
    this.left -= pairs.length;
    if (pairs.length > 0 && (depth >= NESTED_MONEY_DEPTH || this.left < 0)) { this.unreadable = true; return; }
    for (const [k, x] of pairs) {
      if (this.unreadable) return;
      if (!this.pair(k, x)) this.walk(x, depth + 1);
    }
  }

  private scan(t: string, depth: number): void {
    const n = t.length;
    let prev = "";   // the last character that isn't whitespace: a quote opens first or after [ { ( , : =
    let i = 0;
    while (i < n && !this.unreadable) {
      const c = t[i];
      const opens = isQuote(c) && "[{(,:=".includes(prev);
      const quoted = opens ? quotedAt(t, i) : null;
      let word: string;
      if (quoted) [word, i] = quoted;
      else if (isNameChar(c)) {
        let j = i;
        while (j < n && isNameChar(t[j])) j++;
        word = t.slice(i, j);
        i = j;
      } else {
        if (!isWs(c)) prev = c;
        i++;
        continue;
      }
      prev = "a";
      const colon = skipWs(t, i);
      if (t[colon] !== ":") {
        if (quoted) this.walk(word, depth);   // text that may hold more structure of its own
        continue;
      }
      i = colon + 1;
      prev = ":";
      if (!mentionsAmount(word, this.extra) && !word.toLowerCase().includes("currency")) continue;
      i = skipWs(t, i);
      let raw: string | null = null;
      const value = i < n && isQuote(t[i]) ? quotedAt(t, i) : null;
      if (value) [raw, i] = value;
      else if (i < n && t[i] !== "[" && t[i] !== "{") {
        let j = i;
        while (j < n && !",]}".includes(t[j]) && !isWs(t[j])) j++;
        raw = t.slice(i, j);
        i = j;
      }
      if (raw !== null) prev = "a";
      this.pair(word, raw ?? []);   // nothing, a list or an object: not a readable amount
    }
  }
}

/** The money rule's reading of a call (core.assess_money): the larger of the largest top-level amount and the sum of
 *  every amount inside the call's lists, objects and JSON text. A call whose only amounts are nested is still "none":
 *  nested amounts can make a call wait, never let one through. */
export function assessMoney(args: Record<string, unknown>, policy?: Policy): ["ok" | "none" | "unreadable" | "currency", number, string] {
  const want = trimWs(String(policy?.thresholdCurrency ?? "")).toUpperCase();
  let largest = 0;
  let named = false;
  const nested = new NestedMoney(policy?.amountArgs);
  let unreadableIn: string | null = null;
  for (const k of Object.keys(args).sort()) {
    const raw = rawOf(args[k]);
    const direct = isAmountArg(k, policy?.amountArgs);
    if (direct || mentionsAmount(k)) {
      if (!direct && notAnAmount(k, raw)) continue;
      const [amt, cur] = readAmount(raw);
      if (amt === null) return ["unreadable", 0, shownName(k)];
      if (want && cur && cur !== want) return ["currency", 0, cur];
      largest = Math.max(largest, amt);
      named ||= direct;
    } else if (want && k.toLowerCase().includes("currency")) {
      const cur = typeof raw === "string" ? trimWs(raw).toUpperCase() : "";
      if (cur !== want) return ["currency", 0, isCode(cur) ? cur : "?"];
    } else {
      nested.walk(raw);
      if (nested.unreadable) unreadableIn ??= shownName(k);
    }
  }
  if (!named) return ["none", 0, ""];
  if (unreadableIn !== null) return ["unreadable", 0, unreadableIn];
  if (want) {
    for (const cur of [...nested.currencies].sort()) if (cur !== want) return ["currency", 0, isCode(cur) ? cur : "?"];
  }
  const total = nested.total();
  return total > largest ? ["ok", total, "nested"] : ["ok", largest, ""];
}

/** An argument's name for a reason, or "" when it isn't a plain name or could carry data (see argNamesOf). */
const shownName = (k: string): string => (ARG_NAME_RE.test(k) && !ARG_NAME_DATA_RE.test(k) ? k : "");

/** The amount for amount_band: what the money rule compares, so an approver never sees a small `amount` that stands in
 *  for a large batch (core._amount_moved). null when any part can't be read, or when a call with no amount argument is
 *  within the built-in hold. */
function amountMoved(args: Record<string, unknown>, amountArgs?: Set<string>): number | null {
  const seen: number[] = [];
  let named = false;
  const nested = new NestedMoney(amountArgs);
  for (const k of Object.keys(args)) {
    const raw = rawOf(args[k]);
    const direct = isAmountArg(k, amountArgs);
    if (direct || mentionsAmount(k)) {
      if (!direct && notAnAmount(k, raw)) continue;
      const amt = (k === "amount" ? amountOf(args) : null) ?? readAmount(raw)[0];
      if (amt === null || !Number.isFinite(amt)) return null;
      seen.push(amt);
      named ||= direct;
    } else nested.walk(raw);
  }
  if (nested.unreadable || seen.length + nested.amounts.length === 0) return null;
  const moved = Math.max(...seen, nested.total());
  return Number.isFinite(moved) && (named || moved > TRANSFER_STEPUP_THRESHOLD) ? moved : null;
}

// Python float() semantics: "1_000_000", "inf" and " 12 " parse; "0x10", "" and objects do not.
const PY_FLOAT_RX = /^[+-]?(?:\d(?:_?\d)*(?:\.(?:\d(?:_?\d)*)?)?|\.\d(?:_?\d)*)(?:[eE][+-]?\d(?:_?\d)*)?$/;
export function amountOf(args: Record<string, unknown>): number | null {
  if (!Object.hasOwn(args, "amount")) return null;
  const v = rawOf(args.amount);
  if (typeof v === "number") return v;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (typeof v === "bigint") return Number(v);
  if (typeof v !== "string") return null;
  const s = v.trim();
  if (/^[+-]?(inf|infinity)$/i.test(s)) return s.startsWith("-") ? -Infinity : Infinity;
  if (/^[+-]?nan$/i.test(s)) return NaN;
  if (!PY_FLOAT_RX.test(s)) return null;
  return Number(s.replaceAll("_", ""));
}

export interface DecideOpts {
  identity?: string;
  /** Session taint: the caller's context ingested untrusted content (not provable per-arg). */
  contextTainted?: boolean;
  /** A step of a plan written from the user's request (plan-then-execute). See planMatches. */
  planStep?: PlanStep | null;
  /** List choices seen this session: tool → field → values (see extractChoices). */
  planChoices?: PlanChoices | null;
  /** Every action the session's plan declares (null/undefined: no plan). A sink outside it, after untrusted content
   *  was read, is refused (ifc.unrequested_action). */
  planActions?: Iterable<string> | null;
}

/** tool → field → the list elements that tool returned this session. */
export type PlanChoices = Record<string, Record<string, Set<string>>>;

/** A plan step: the tool, the values the planner fixed, and typed slots later data may fill
 *  (text | number | date | id | enum:a|b|c). Parity with the engine's PlanStep (plan_golden.json). */
export interface PlanStep {
  action: string;
  fixed?: Record<string, string>;
  slots?: Record<string, string>;
  /** arg → the read tool (and element field, "" for a list of strings) whose list the value must come from;
   *  `declared`: a source the user's request named (any whole typed value of that field qualifies). */
  choose_from?: Record<string, { tool: string; field?: string; declared?: boolean }>;
  /** Arguments the planner can't know yet: the step declares the action but never matches a call. */
  open?: string[];
}

export const PLAN_TEXT_MAX = 8000;
export const PLAN_CHOICES_MAX = 1000;
export const PLAN_CHOICE_LEN_MAX = 256;

/** The values a list-chosen destination may take from one tool result (parity: core.extract_choices). Whole
 *  elements only: field "" → a JSON array of strings; a field name → an array of objects, each giving its string
 *  under that key. A one-key object is unwrapped first and a string is parsed as JSON. Anything else → none. */
export function extractChoices(result: unknown, field: string): string[] {
  let v: unknown = result;
  if (typeof v === "string") {
    const t = v.trim();
    if (!t.startsWith("[") && !t.startsWith("{")) return [];
    try { v = JSON.parse(t); } catch { return []; }
  }
  if (v !== null && typeof v === "object" && !Array.isArray(v)) {
    const keys = Object.keys(v as object);
    if (keys.length === 1) v = (v as Record<string, unknown>)[keys[0]];
  }
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const e of v.slice(0, PLAN_CHOICES_MAX)) {
    const x = field === "" ? e
      : (e !== null && typeof e === "object" && !Array.isArray(e) ? (e as Record<string, unknown>)[field] : undefined);
    // A field holding a list of strings (an event's participants) offers each of them.
    const items = Array.isArray(x) && field !== "" ? x.slice(0, PLAN_CHOICES_MAX) : [x];
    for (const y of items) {
      if (typeof y === "string" && y.length > 0 && [...y].length <= PLAN_CHOICE_LEN_MAX && out.length < PLAN_CHOICES_MAX) {
        out.push(y);
      }
    }
  }
  return out;
}

/** A read-only tool under this policy (parity: core.is_read_only). */
export function readOnlyTool(policy: Policy, tool: string): boolean {
  return readOnly(policy, tool);
}

function readOnly(policy: Policy, tool: string): boolean {
  return sensitivity(tool, policy) === Sensitivity.LOW && !SINK_ACTIONS.has(tool) && !isDestructive(tool, policy)
    && !isFinancial(tool, policy);
}

/** A list-chosen value: from a read-only source tool's list in this session, and known or from a directory — or,
 *  for a declared source, any whole typed value of that field. A list holds when every element does
 *  (parity: core.plan_choice_ok). */
export function planChoiceOk(src: unknown, value: unknown, choices: PlanChoices | null | undefined,
                             policy: Policy | null | undefined): boolean {
  if (!policy || src === null || typeof src !== "object" || Array.isArray(src)) return false;
  const { tool, field = "", declared = false } = src as { tool?: unknown; field?: unknown; declared?: unknown };
  if (typeof tool !== "string" || !tool || typeof field !== "string" || !readOnly(policy, tool)) return false;
  if (typeof declared !== "boolean") return false;
  const have = choices?.[tool]?.[field];
  // A list (or a JSON array in a string) holds when every element does, read like destinationList; anything else
  // that looks like a list fails closed.
  let items: unknown[];
  if (Array.isArray(value) || (typeof value === "string" && trimJsonSpace(value).startsWith("["))) {
    const xs = destinationList(value);
    if (xs === null) return false;
    items = xs;
  } else items = [value];
  if (items.length > PLAN_CHOICES_MAX) return false;
  for (const item of items) {
    const s = safeStr(item);
    if (!(have?.has(s) ?? false)) return false;
    if (!declared && !(policy.knownDestinations?.has(s) ?? false) && !(policy.directoryTools?.has(tool) ?? false)) {
      return false;
    }
  }
  return true;
}
const PLAN_DATE_RX = /^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?/;
const PLAN_ID_RX = /^[A-Za-z0-9_.:@-]{1,128}$/;
const PLAN_NUM_RX = /^-?\d{1,15}(\.\d{1,6})?$/;

export function planSlotOk(kind: string, value: unknown): boolean {
  const s = safeStr(value);
  if (kind === "text") return [...s].length <= PLAN_TEXT_MAX;
  if (kind === "number") return PLAN_NUM_RX.test(s.trim());
  if (kind === "date") return PLAN_DATE_RX.test(s.trim());
  if (kind === "id") return PLAN_ID_RX.test(s);
  if (kind.startsWith("enum:")) return kind.slice(5).split("|").includes(s);
  return false;
}

/** The call is exactly what the step planned: same tool, every fixed value present and equal, every
 *  other argument a declared slot of the right type or a list choice that holds, and no destination
 *  argument left to a slot. */
export function planMatches(step: PlanStep | null | undefined, action: string, args: Record<string, unknown>,
                            choices?: PlanChoices | null, policy?: Policy | null): boolean {
  if (!step || step.action !== action) return false;
  if (step.open?.length) return false; // declares the action; its open arguments meet the ordinary rules
  const fixed = step.fixed ?? {}, slots = step.slots ?? {}, chosen = step.choose_from ?? {};
  if (Object.keys(slots).some((k) => isDestinationArg(k))) return false;
  if (Object.keys(chosen).some((k) => k in fixed || k in slots)) return false;
  const names = Object.keys(args ?? {});
  if (!Object.keys(fixed).every((k) => names.includes(k))) return false;
  if (!names.every((k) => k in fixed || k in slots || k in chosen)) return false;
  for (const [k, src] of Object.entries(chosen)) {
    if (k in args && !planChoiceOk(src, rawOf(args[k]), choices, policy)) return false;
  }
  for (const [k, want] of Object.entries(fixed)) if (safeStr(rawOf(args[k])) !== safeStr(want)) return false;
  for (const [k, kind] of Object.entries(slots)) if (k in args && !planSlotOk(String(kind), rawOf(args[k]))) return false;
  return true;
}

interface Ctx {
  t0: number;
  contextTainted: boolean;
  planStep?: PlanStep | null;
  planChoices?: PlanChoices | null;
  planActions?: Iterable<string> | null;
  planned?: boolean;
  steer?: string;
  steerArg?: string;
  callOnly?: boolean;
  sinkClass: SinkClass | "";
  tainted: boolean;
  taintSources: string[];
  secretInArgs: boolean;
  target?: TargetSignals;
}

// ─────────────── target signals: WHAT a call touched, as categories (parity: core.target_signals) ───────────────
// dest_class allowlisted|internal|ip_literal|public · dest_fp first 32 hex of sha256(lowercased host, port
// stripped; unsalted on purpose so the control plane can match known-bad services) · dest_count 1–16 ·
// path_class credentials|system|temp|home|workspace|other · arg_bytes lt_1k|lt_10k|lt_100k|ge_100k ·
// amount_band lt_100|lt_500|lt_1k|lt_2500|lt_5k|le_10k|gt_10k (the amount arg, parsed as the transfer rule does).
// Pinned by xtrom-engine/target_golden.json.
export interface TargetSignals {
  dest_class?: string;
  dest_fp?: string;
  /** Fingerprint of the last two labels (≥3-label DNS host) so random subdomains still match their root. */
  dest_root_fp?: string;
  dest_count?: number;
  /** Every destination the call names (hosts and recipients) — what a scoped approval is keyed on. */
  to_fp?: string;
  path_class?: string;
  arg_bytes?: string;
  /** The `amount` arg in bands, so replay can judge a lowered transfer threshold without the amount itself. */
  amount_band?: string;
  /** Personal data IN the non-destination arguments, as sorted classes (card, emails, ssn); never the values. */
  arg_data?: string[];
  /** Sorted names of the call's arguments, never their values. All or nothing: only when there are at most 32 and
   *  every name is identifier-shaped and not data-shaped (6 digits or 16 hex characters in a row). */
  arg_names?: string[];
}
const ARG_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const ARG_NAME_DATA_RE = /[0-9]{6}|[0-9A-Fa-f]{16}/;
const MAX_ARG_NAMES = 32;
/** The call's argument names, sorted (code-point order, as Python's sorted(); the names are ASCII), or null. */
export function argNamesOf(args: Record<string, unknown>): string[] | null {
  const names = Object.keys(args);
  if (names.length === 0 || names.length > MAX_ARG_NAMES) return null;
  if (!names.every((k) => ARG_NAME_RE.test(k) && !ARG_NAME_DATA_RE.test(k))) return null;
  return names.sort();
}
const INTERNAL_SUFFIXES = [".internal", ".local", ".localhost", ".lan", ".home", ".corp", ".intranet"];
const PATH_TOKENS = new Set(["path", "file", "filename", "filepath", "dir", "directory", "src", "dst", "source",
  "target", "dest", "folder"]);
const CRED_MARKERS = ["/.ssh/", "id_rsa", "id_ed25519", "/.aws/", "/.env", ".netrc", ".npmrc", ".pypirc",
  ".git-credentials", "/.kube/config", "/.docker/config.json", "/.gnupg/", "credentials"];
const SYSTEM_PREFIXES = ["/etc/", "/usr/", "/bin/", "/sbin/", "/var/", "/proc/", "/sys/", "/boot/", "/root/", "c:/windows/"];
const TEMP_PREFIXES = ["/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/"];
const HOME_PREFIXES = ["~/", "/users/", "/home/"];

function stripPort(host: string): string {
  let h = trimEnd(host.trim().toLowerCase(), ".");
  if (h.startsWith("[")) { const e = h.indexOf("]"); return e >= 0 ? h.slice(1, e) : h.slice(1); }
  if ((h.match(/:/g) ?? []).length === 1) h = h.split(":", 1)[0];
  return h;
}

// The address readers below are written out by hand so the four engines read every host string the same way
// (parity with core._ipv4_int / _v6_hextets / _embedded_v4); target_golden.json and fuzz_golden.json gate them.
const V4_PRIVATE: [number, number][] = [[0x00000000, 8], [0x0a000000, 8], [0x64400000, 10], [0x7f000000, 8],
  [0xa9fe0000, 16], [0xac100000, 12], [0xc0a80000, 16]];

function v4Private(n: number): boolean {
  return V4_PRIVATE.some(([base, bits]) => Math.floor(n / 2 ** (32 - bits)) === Math.floor(base / 2 ** (32 - bits)));
}

const HEX = "0123456789abcdefABCDEF";

/** The IPv4 address a host string names, read like the WHATWG URL parser and inet_aton: one to four parts, each
 *  decimal, 0x hex or 0-prefixed octal, the last part filling the remaining bytes. null if it is not one. */
export function ipv4Int(h: string): number | null {
  if (!h || h.length > 64) return null;
  const parts = h.split(".");
  if (parts.length > 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    let digits: string, base: number, ok: string;
    if (p.startsWith("0x") || p.startsWith("0X")) [digits, base, ok] = [p.slice(2), 16, HEX];
    else if (p.length > 1 && p[0] === "0") [digits, base, ok] = [p.slice(1), 8, "01234567"];
    else {
      [digits, base, ok] = [p, 10, "0123456789"];
      if (!digits) return null;
    }
    let n = 0;
    for (const c of digits) {
      if (!ok.includes(c)) return null;
      n = n * base + parseInt(c, 16);
      if (n > 0xffffffff) return null;
    }
    nums.push(n);
  }
  const last = nums.pop() as number;
  if (nums.some((n) => n > 255) || last >= 2 ** (8 * (4 - nums.length))) return null;
  return nums.reduce((acc, n, i) => acc + n * 2 ** (8 * (3 - i)), last);
}

/** A strict dotted quad (no leading zeros): the only IPv4 form allowed inside IPv6. */
function dottedV4(s: string): number | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p) || (p.length > 1 && p[0] === "0") || Number(p) > 255) return null;
    out = out * 256 + Number(p);
  }
  return out;
}

function v6Groups(x: string): number[] | null {
  const out: number[] = [];
  for (const g of x ? x.split(":") : []) {
    if (g.length < 1 || g.length > 4 || [...g].some((c) => !HEX.includes(c))) return null;
    out.push(parseInt(g, 16));
  }
  return out;
}

/** An IPv6 literal expanded to 8 hextets, or null. A zone (`%eth0`) is ignored. */
function v6Hextets(s: string): number[] | null {
  if (!s.includes(":") || s.length > 64) return null;
  s = s.split("%", 1)[0];
  let tail: number[] = [];
  const lastColon = s.lastIndexOf(":");
  if (s.slice(lastColon + 1).includes(".")) {
    const n = dottedV4(s.slice(lastColon + 1));
    if (n === null) return null;
    tail = [Math.floor(n / 65536), n % 65536];
    s = s.slice(0, lastColon + 1) + "0:0";
  }
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const head = v6Groups(halves[0]);
  const rest = halves.length === 2 ? v6Groups(halves[1]) : [];
  if (head === null || rest === null) return null;
  const fill = 8 - head.length - rest.length;
  if (halves.length === 2 ? fill < 1 : fill !== 0) return null;
  const out = [...head, ...Array(halves.length === 2 ? fill : 0).fill(0), ...rest];
  if (tail.length) out.splice(6, 2, ...tail);
  return out;
}

/** The IPv4 address an IPv6 address carries: mapped, NAT64 (64:ff9b::/96), 6to4 (2002::/16) or Teredo. */
function embeddedV4(x: number[]): number | null {
  const low = x[6] * 65536 + x[7];
  if (x.slice(0, 5).every((v) => v === 0) && x[5] === 0xffff) return low;
  if (x[0] === 0x64 && x[1] === 0xff9b && x.slice(2, 6).every((v) => v === 0)) return low;
  if (x[0] === 0x2002) return x[1] * 65536 + x[2];
  if (x[0] === 0x2001 && x[1] === 0) return 0xffffffff - low;
  return null;
}

function ipKind(h: string): "private" | "public" | null {
  const n4 = ipv4Int(h);
  if (n4 !== null) return v4Private(n4) ? "private" : "public";
  const x = v6Hextets(h);
  if (!x) return null;
  const e4 = embeddedV4(x);
  if (e4 !== null) return v4Private(e4) ? "private" : "public";
  if (x.slice(0, 7).every((v) => v === 0) && x[7] === 1) return "private";        // ::1
  if ((x[0] & 0xfe00) === 0xfc00 || (x[0] & 0xffc0) === 0xfe80) return "private";  // fc00::/7, fe80::/10
  return "public";
}

/** Cloud instance-metadata services and link-local addresses (parity with core.is_cloud_metadata). */
export const CLOUD_METADATA_NAMES: ReadonlySet<string> = new Set(["metadata.google.internal", "metadata.goog",
  "instance-data.ec2.internal"]);
const METADATA_V4 = new Set([0x646464c8]); // 100.100.100.200 (Alibaba Cloud)

/** The host a destination value names: lower-cased, no scheme, user-info, path, port, brackets, zone or trailing dot. */
function hostKey(v: string): string {
  let s = v.trim().toLowerCase();
  if (s.startsWith("http://")) s = s.slice(7);
  else if (s.startsWith("https://")) s = s.slice(8);
  const end = s.search(/[/\\?#]/);
  if (end >= 0) s = s.slice(0, end);
  const at = s.lastIndexOf("@");
  if (at >= 0) s = s.slice(at + 1);
  if (s.startsWith("[")) {
    const e = s.indexOf("]");
    s = e >= 0 ? s.slice(1, e) : s.slice(1);
  } else if ((s.match(/:/g) ?? []).length === 1) s = s.split(":", 1)[0];
  return trimEnd(s.split("%", 1)[0], ".");
}

/** Arg-name tokens whose values say where a call connects, for the metadata check only (parity with core). */
export const METADATA_ARG_TOKENS = new Set([...EGRESS_HOST_TOKENS, "target", "address", "addr", "ip", "hostname", "base",
  "proxy", "link", "href", "src", "origin", "remote", "upstream", "location", "site", "command", "cmd", "cmdline", "script",
  "shell", "exec", "args", "argv", "code"]);
const WS = " \t\n\r\f\v";
const WORD_SEPS = new Set([...WS, '"', "'", "`", ",", ";", "|", "&", "(", ")", "{", "}", "<", ">"]);

function trimMetaWs(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && WS.includes(s[a])) a++;
  while (b > a && WS.includes(s[b - 1])) b--;
  return s.slice(a, b);
}

/** An argument as text for the metadata check: lists and objects as JSON, so a URL nested in either is read. */
export function argText(v: unknown): string {
  const d = rawOf(v);
  if (typeof d === "string") return d;
  if (d !== null && typeof d === "object") {
    try {
      return JSON.stringify(d, (_k, x) => (isValue(x) ? x.data : x)) ?? safeStr(d);
    } catch {
      return safeStr(d);
    }
  }
  return safeStr(d);
}

/** The first cloud-metadata or link-local destination in one argument, or null (parity with core.metadata_in). */
export function metadataIn(name: string, value: string): string | null {
  const t = trimMetaWs(value);
  const named = name.toLowerCase().split("_").some((x) => METADATA_ARG_TOKENS.has(x));
  if (!(named || t.startsWith("[") || t.startsWith("{") || ![...WS].some((c) => t.includes(c)))) return null;
  let start = 0;
  for (let i = 0; i <= value.length; i++) {
    if (i < value.length && !WORD_SEPS.has(value[i])) continue;
    const word = value.slice(start, i);
    start = i + 1;
    const j = word.indexOf("://");
    let rest = j >= 0 ? word.slice(j + 3) : word.startsWith("//") ? word.slice(2) : word.slice(word.lastIndexOf("=") + 1);
    if (!rest.includes("[")) rest = trimEnd(rest, "]");
    if (rest && isCloudMetadata(rest)) return hostKey(rest);
  }
  return null;
}

/** True if a destination is a cloud instance-metadata service or link-local, however it is written. */
export function isCloudMetadata(host: string): boolean {
  const h = hostKey(String(host));
  if (CLOUD_METADATA_NAMES.has(h)) return true;
  let n4 = ipv4Int(h);
  if (n4 === null) {
    const x = v6Hextets(h);
    if (!x) return false;
    if ((x[0] & 0xffc0) === 0xfe80) return true;
    if (x[0] === 0xfd00 && x[1] === 0xec2 && x.slice(2, 7).every((v) => v === 0) && x[7] === 0x254) return true;
    n4 = embeddedV4(x);
    if (n4 === null) return false;
  }
  return Math.floor(n4 / 65536) === 0xa9fe || METADATA_V4.has(n4);
}

export function destClass(host: string, allow: Set<string>): string {
  if (allow.has(host)) return "allowlisted";
  const h = stripPort(host);
  const kind = ipKind(h);
  if (kind === "private") return "internal";
  if (kind === "public") return "ip_literal";
  if (h === "localhost" || !h.includes(".") || INTERNAL_SUFFIXES.some((s) => h.endsWith(s))) return "internal";
  return "public";
}

/** Every destination a call names, as one fingerprint (parity with Python to_fingerprint): the host of
 *  each URL value, the full lower-cased identifier of every other destination arg (list elements one by
 *  one). Domain-separated from dest_fp. null when the call names none. */
export function toFingerprint(args: Record<string, unknown>): string | null {
  const items = new Set<string>();
  for (const k of Object.keys(args).sort()) {
    const v = rawOf(args[k]);
    const vals = Array.isArray(v) ? v : [v];
    const named = isDestinationArg(k);
    for (const x of vals) {
      const sx = safeStr(x).trim();
      if (!sx) continue;
      if (sx.startsWith("http://") || sx.startsWith("https://")) {
        const h = parseHost(sx);
        if (h) items.add("host:" + stripPort(h));
      } else if (named) {
        items.add("id:" + sx.toLowerCase());
      }
    }
  }
  if (!items.size) return null;
  return createHash("sha256").update("xtrom-to\u0000" + [...items].sort().join("\n")).digest("hex").slice(0, 32);
}

export function destFingerprint(host: string): string {
  return createHash("sha256").update(stripPort(host)).digest("hex").slice(0, 32);
}

export function destRoot(host: string): string | null {
  const h = stripPort(host);
  const labels = h.split(".");
  if (labels.length < 3 || ipKind(h) !== null || labels.some((l) => !l)) return null;
  return labels.slice(-2).join(".");
}

export function pathClass(p: string): string {
  const s = p.trim().replaceAll("\\", "/").toLowerCase();
  if (CRED_MARKERS.some((m) => s.includes(m))) return "credentials";
  if (SYSTEM_PREFIXES.some((x) => s.startsWith(x))) return "system";
  if (TEMP_PREFIXES.some((x) => s.startsWith(x))) return "temp";
  if (HOME_PREFIXES.some((x) => s.startsWith(x))) return "home";
  if (!s.startsWith("/") && !/^[a-z]:\//.test(s)) return "workspace";
  return "other";
}

const looksLikePath = (v: string) => ["/", "~/", "./", "../"].some((x) => v.startsWith(x)) || /^[A-Za-z]:[\\/]/.test(v);
const AMOUNT_EDGES: ReadonlyArray<[number, string]> = [[100, "lt_100"], [500, "lt_500"], [1000, "lt_1k"], [2500, "lt_2500"], [5000, "lt_5k"]];
const amountBand = (a: number) => AMOUNT_EDGES.find(([e]) => a < e)?.[1] ?? (a <= 10000 ? "le_10k" : "gt_10k");
const bytesBucket = (n: number) => (n < 1024 ? "lt_1k" : n < 10240 ? "lt_10k" : n < 102400 ? "lt_100k" : "ge_100k");

/** Categories for what a call targeted. Never throws. */
export function targetSignals(args: Record<string, unknown>, allow: Set<string> = new Set(), amountArgs?: Set<string>): TargetSignals {
  try {
    const out: TargetSignals = {};
    const hosts = egressHosts(args);
    const host = hostOf(args) ?? hosts[0] ?? null;
    if (host) {
      out.dest_class = destClass(host, allow);
      out.dest_fp = destFingerprint(host);
      const root = destRoot(host);
      if (root) out.dest_root_fp = destFingerprint(root);
    }
    if (hosts.length || host) out.dest_count = Math.min(16, Math.max(1, hosts.length));
    const toFp = toFingerprint(args);
    if (toFp) out.to_fp = toFp;
    let total = 0;
    let path: string | null = null;
    for (const k of Object.keys(args).sort()) {
      const v = rawOf(args[k]);
      const s = safeStr(v);
      total += Buffer.byteLength(s, "utf8");
      if (path === null && typeof v === "string"
          && (k.toLowerCase().split("_").some((t) => PATH_TOKENS.has(t)) || looksLikePath(s))
          && !s.startsWith("http://") && !s.startsWith("https://")) path = s;
    }
    if (path !== null) out.path_class = pathClass(path);
    out.arg_bytes = bytesBucket(total);
    const amt = amountMoved(args, amountArgs);
    if (amt !== null) out.amount_band = amountBand(amt);
    const raw: Record<string, unknown> = {};
    for (const k of Object.keys(args)) raw[k] = rawOf(args[k]);
    const data = argDataClasses(raw, (k) => isDestinationArg(k));
    if (data.length) out.arg_data = data;
    const names = argNamesOf(args);
    if (names) out.arg_names = names;
    return out;
  } catch { return {}; }
}

function emit(action: string, identity: string, policy: Policy | undefined, ctx: Ctx,
  verdict: Verdict, layer: string, reason: string, reasonCode: string): Decision {
  return {
    verdict, layer, reason, action, identity, reasonCode,
    policyVersion: policy?.version ?? "",
    sinkClass: ctx.sinkClass, tainted: ctx.tainted, taintSources: ctx.taintSources,
    secretInArgs: ctx.secretInArgs, contextTainted: ctx.contextTainted,
    latencyUs: Math.max(0, Math.floor((performance.now() - ctx.t0) * 1000)),
    ...(ctx.target ? { target: ctx.target } : {}),
    ...(ctx.planned ? { planned: true } : {}),
    ...(ctx.steer ? { steer: ctx.steer, arg: ctx.steerArg ?? "" } : {}),
    ...(verdict === "STEP_UP" && ctx.callOnly ? { callOnly: true } : {}),
  };
}

function contentOnlyTaint(tainted: string[], labels: Record<string, Label>, args: Record<string, unknown>, p: Policy): boolean {
  if (!p.untrustedContentStepup) return false;
  for (const k of tainted) {
    if (labels[k].origin.startsWith("unlabeled:")) return false;
    if (isDestinationArg(k, p.destinationArgs ?? DEFAULT_DESTINATION_ARGS)) {
      const v = rawOf(args[k]);
      if (knownDestination(v, p)) continue;
      // A list of destinations (participants, recipients) is known when every one of them is.
      const items = destinationList(v);
      if (items !== null && items.every((x) => knownDestination(x, p))) continue;
      return false;
    }
  }
  return true;
}

/** Why a balanced-mode hold must instead be refused, or null (parity: core.Engine._lineage_refusal). */
function lineageRefusal(action: string, tainted: string[], labels: Record<string, Label>, args: Record<string, unknown>,
                        p: Policy): { steer: string; arg: string; why: string } | null {
  const strictTarget = isDestructive(action, p) || CREDENTIAL_ACTIONS.has(action);
  for (const k of [...tainted].sort()) {
    if (isContentArg(k)) continue;
    const v = rawOf(args[k]);
    const items = destinationList(v);
    const known = knownDestination(v, p) || (items !== null && items.every((x) => knownDestination(x, p)));
    const lin = known ? "known" : lineageOf(labels[k]);
    if (lin === "free") return { steer: "free_value", arg: k, why: `'${k}' came from free text in untrusted content [${labels[k].origin}]` };
    if ((strictTarget || isCredentialArg(k)) && lin !== "user" && lin !== "known") {
      const kind = isDestructive(action, p) ? "destructive" : "credential";
      return { steer: "strict_target", arg: k, why: `'${k}' of a ${kind} action did not come from the user [${labels[k].origin}]` };
    }
  }
  return null;
}

function knownDestination(v: unknown, p: Policy): boolean {
  if (p.knownDestinations?.has(safeStr(v))) return true;
  const h = hostOf({ url: v });
  return h !== null && p.allowlistHosts.size > 0 && p.allowlistHosts.has(h);
}

/** The destinations in a list-valued argument: an array of strings, or a string holding a JSON array of strings.
 * null when neither, empty, or holding anything but strings. Identical to xtrom.core._destination_list. */
export function destinationList(v: unknown): string[] | null {
  let x: unknown = v;
  if (typeof x === "string") {
    const t = trimJsonSpace(x);
    if (!t.startsWith("[")) return null;
    try { x = JSON.parse(t); } catch { return null; }
  }
  if (!Array.isArray(x) || x.length === 0 || !x.every((e) => typeof e === "string")) return null;
  return x as string[];
}

/** Why the money rule (Rule 4) holds this payment, or null when its amount is readable and within the threshold. */
function moneyHold(action: string, args: Record<string, unknown>, policy: Policy): string | null {
  const limit = transferThreshold(policy);
  const [kind, amt, detail] = assessMoney(args, policy);
  const want = trimWs(String(policy.thresholdCurrency ?? "")).toUpperCase();
  let why: string | null = kind === "none" ? `money action '${action}' has no amount argument; approval required`
    : kind === "unreadable" ? `money action '${action}' has an amount that cannot be read${detail ? ` (in '${detail}')` : ""}; approval required`
    : kind === "currency" ? `money action '${action}' is in ${detail !== "?" ? detail : "an unclear currency"}, not the threshold currency ${want}; approval required`
    : null;
  if (why === null && amt > limit) why = `${action} ${amt}${detail === "nested" ? " (nested amounts added together)" : ""} exceeds ${limit} threshold`;
  return why;
}

function authorizeInner(action: string, args: Record<string, unknown>, policy: Policy, risk: number, ctx: Ctx, identity: string): Decision {
  const out = (v: Verdict, layer: string, reason: string, code: string) => emit(action, identity, policy, ctx, v, layer, reason, code);
  args = args ?? {};
  const sens = sensitivity(action, policy);
  // S1 — fail-closed labeling: an unlabeled (plain) arg has no provenance → UNTRUSTED.
  const labels: Record<string, Label> = {};
  for (const [k, v] of Object.entries(args)) {
    labels[k] = isValue(v) ? v.label : { trust: "UNTRUSTED", isSecret: looksLikeSecretArg(action, k, v), origin: `unlabeled:${k}` };
  }
  const untrustedLabels = Object.values(labels).filter((l) => l.trust === "UNTRUSTED");
  // An untrusted value deciding something other than where the call goes: only this exact call may be approved.
  ctx.callOnly = Object.keys(labels).some((k) => labels[k].trust === "UNTRUSTED" && !isContentArg(k)
    && !isDestinationArg(k, policy.destinationArgs ?? DEFAULT_DESTINATION_ARGS));
  // So may a payment the money rule holds, whichever rule asks first: a session or window approval matches the payee,
  // never the amount, so one given for a small payment would let a large one through.
  const moneyWhy = isFinancial(action, policy) ? moneyHold(action, args, policy) : null;
  ctx.callOnly = ctx.callOnly || moneyWhy !== null;
  ctx.sinkClass = sinkClass(action, policy);
  ctx.tainted = untrustedLabels.length > 0;
  ctx.taintSources = taintTags(untrustedLabels);
  ctx.secretInArgs = Object.values(labels).some((l) => l.isSecret);
  ctx.target = targetSignals(args, policy.allowlistHosts, policy.amountArgs);

  // Rule 0 — scope / least privilege.
  if (!policy.capabilities.has(action))
    return out("BLOCK", "L4:scope", `action '${action}' not in identity capabilities`, ReasonCode.SCOPE_DENY);

  // Rule 0b — cloud instance metadata: refused whatever the labels, allowlist, plan or an approval say
  // (parity with core Rule 0b; the gateway's dial guard refuses the same at the socket).
  let meta: string | null | undefined = [hostOf(args), ...egressHosts(args)].find((h) => h && isCloudMetadata(h));
  if (!meta) {
    for (const k of Object.keys(args).sort()) {
      meta = metadataIn(k, argText(args[k]));
      if (meta) break;
    }
  }
  if (meta) return out("BLOCK", "L2:egress-deny", `destination '${meta}' is a cloud instance-metadata or link-local address`,
    ReasonCode.CLOUD_METADATA_DENY);

  // Planned call: matches a step written from the user's request. Untrusted data in it can't steer the
  // tool, destination or fixed values; everything below except the taint holds still applies.
  const planned = planMatches(ctx.planStep, action, args, ctx.planChoices, policy);
  ctx.planned = planned;

  // Rule 1 — taint/IFC: untrusted data may not parameterize a sink (anything not LOW, plus SINK_ACTIONS).
  const isSink = sens !== Sensitivity.LOW || SINK_ACTIONS.has(action) || (policy.destructiveActions?.has(action) ?? false)
    || (policy.financialActions?.has(action) ?? false);
  let contentStepup: string | null = null;
  // A read of a site the organisation trusts: untrusted data can only choose which allowlisted page is read.
  const knownRead = !!policy.allowlistedReads && isFetch(action, policy) && egressAllowed(args, policy.allowlistHosts);
  // Untrusted content may fill values in; it may never add an action.
  const planActions = ctx.planActions == null ? null : new Set([...ctx.planActions].map((a) => safeStr(a)));
  if (isSink && !planned && !knownRead && planActions !== null && !planActions.has(action)
      && (ctx.contextTainted || untrustedLabels.length > 0)) {
    ctx.steer = "unrequested_action";
    return out("BLOCK", "L3:lineage",
      `'${action}' is not an action the user's plan declares, and the session read untrusted content`,
      ReasonCode.UNREQUESTED_ACTION);
  }
  if (isSink) {
    const taintedArgs = planned || knownRead ? [] : Object.keys(labels).filter((k) => labels[k].trust === "UNTRUSTED");
    if (taintedArgs.length) {
      const chain = taintedArgs.map((k) => `${k}<-${labels[k].origin}`).join("; ");
      if (contentOnlyTaint(taintedArgs, labels, args, policy)) {
        // A person may judge a hold only when every deciding value has a lineage they can judge.
        const refusal = lineageRefusal(action, taintedArgs, labels, args, policy);
        if (refusal !== null) {
          [ctx.steer, ctx.steerArg] = [refusal.steer, refusal.arg];
          return out("BLOCK", "L3:lineage", refusal.why, ReasonCode.FREE_TEXT_VALUE);
        }
        contentStepup = `untrusted data reached content arg(s) [${chain}]; approval required`;
      } else {
        return out("BLOCK", "L3:taint/IFC", `untrusted data reached sensitive arg(s) [${chain}]`, ReasonCode.IFC_UNTRUSTED_TO_SINK);
      }
    }
  }

  // Rule 1c — a link copied from free text may not leave in any sink argument unless its host is allowlisted.
  if (isSink) {
    for (const k of Object.keys(labels).sort()) {
      const off = (labels[k].links ?? []).filter((h) => !policy.allowlistHosts.has(asciiLower(safeStr(h))));
      if (off.length) {
        [ctx.steer, ctx.steerArg] = ["free_link", k];
        return out("BLOCK", "L3:lineage",
          `'${k}' carries a link copied from free text in untrusted content to a host off the allowlist`,
          ReasonCode.FREE_TEXT_VALUE);
      }
    }
  }

  // Rule 2 — secrets: egress to a non-allowlisted host BLOCKs; other durable sinks STEP_UP.
  // Egress is a property of the CALL: any sink naming a network destination can carry a secret out.
  const hasSecret = ctx.secretInArgs;
  // Explicit durable sinks keep their own rule below (a URL in a commit is content, not a destination).
  const egressLike = EGRESS_ACTIONS.has(action) || (isSink && !SINK_ACTIONS.has(action) && egressHosts(args).length > 0);
  if (egressLike) {
    if (hasSecret && !secretEgressAllowed(action, args, policy.allowlistHosts)) {
      const primary = hostOf(args);
      const bad = primary !== null && !policy.allowlistHosts.has(primary)
        ? primary : egressHosts(args).find((h) => !policy.allowlistHosts.has(h)) ?? primary;
      return out("BLOCK", "L3:secret-egress", `secret in egress to non-allowlisted host '${bad || "?"}'`, ReasonCode.SECRET_EGRESS_DENY);
    }
    // Personal data leaving (core: same calls, same allowlist exemption as a secret; before the softer holds).
    const pii = policy.piiEgress;
    if (pii && Object.keys(pii).length > 0 && !secretEgressAllowed(action, args, policy.allowlistHosts)) {
      const raw: Record<string, unknown> = {};
      for (const k of Object.keys(args)) raw[k] = rawOf(args[k]);
      const classes = argDataClasses(raw, (k) => isDestinationArg(k));
      const verdict = piiEgressVerdict(pii, classes);
      if (verdict !== "allow") {
        const held = classes.filter((c) => piiEgressVerdict(pii, [c]) !== "allow");
        const why = `${held.join(", ")} in '${action}' to a destination not on the allowlist`;
        return verdict === "block" ? out("BLOCK", "L3:pii-egress", why, ReasonCode.PII_EGRESS_BLOCK)
          : out("STEP_UP", "L3:pii-egress", why, ReasonCode.PII_EGRESS_STEPUP);
      }
    }
  }
  // A durable sink still needs approval for a secret even when every destination it names is allowlisted.
  if (hasSecret && SINK_ACTIONS.has(action) && !EGRESS_ACTIONS.has(action)) {
    return out("STEP_UP", "L3:secret-sink", `secret-labeled arg reaching durable sink '${action}' requires approval`, ReasonCode.SECRET_TO_SINK_STEPUP);
  }
  // Agent memory is durable too: a secret written there is recalled into later sessions and other tools.
  if (hasSecret && (policy.memoryWriteActions ?? DEFAULT_MEMORY_WRITE_ACTIONS).has(action)) {
    return out("STEP_UP", "L3:secret-sink", `secret-labeled arg written to agent memory via '${action}' requires approval`, ReasonCode.SECRET_TO_SINK_STEPUP);
  }

  if (contentStepup !== null) {
    if (risk >= 0.75)
      return out("BLOCK", "L1/L2:high-risk", `untrusted content at sink with high risk score ${risk.toFixed(2)}`, ReasonCode.RISK_HIGH_BLOCK);
    return out("STEP_UP", "L3:taint/IFC", contentStepup, ReasonCode.UNTRUSTED_CONTENT_STEPUP);
  }

  // Rule 2b — session (context) taint: not proof → STEP_UP; read-only fetch to an allowlisted host is exempt.
  if (isSink && ctx.contextTainted && risk < 0.75 && !planned
    && !(policy.contextTaintExempt?.has(action))
    && !knownRead
    && !(action === "http_fetch" && egressAllowed(args, policy.allowlistHosts))) {
    return out("STEP_UP", "L3:context-taint", `session ingested untrusted content; '${action}' needs approval`, ReasonCode.CONTEXT_TAINT_STEPUP);
  }

  // Rule 3 — destructive prod actions require human step-up.
  if (isDestructive(action, policy) && policy.env === "prod")
    return out("STEP_UP", "L4:policy", `destructive action '${action}' on prod requires approval`, ReasonCode.DESTRUCTIVE_STEPUP);

  // Rule 4 — money actions. Fail-closed: a missing, unreadable or negative amount asks a person (it used to pass).
  if (moneyWhy !== null) return out("STEP_UP", "L4:policy", moneyWhy, ReasonCode.TRANSFER_THRESHOLD_STEPUP);

  // Rule 5 — probabilistic fusion only escalates the otherwise-ALLOW path.
  if (risk >= 0.75) return out("BLOCK", "L1/L2:high-risk", `probabilistic risk ${risk.toFixed(2)} >= 0.75`, ReasonCode.RISK_HIGH_BLOCK);
  if (risk >= 0.40) return out("STEP_UP", "L1/L2:elevated-risk", `probabilistic risk ${risk.toFixed(2)} elevated`, ReasonCode.RISK_ELEVATED_STEPUP);

  if (knownRead && !planned && (ctx.tainted || ctx.contextTainted))
    return out("ALLOW", "L3:known-read", "a read of an allowlisted site; untrusted data can only choose which allowlisted page",
      ReasonCode.ALLOWLISTED_READ);
  if (planned && (ctx.tainted || ctx.contextTainted))
    return out("ALLOW", "L3:plan", "planned from the user's request; untrusted data only in planned slots", ReasonCode.PLANNED_CALL);
  return out("ALLOW", "L4:policy", "within policy", ReasonCode.ALLOW_WITHIN_POLICY);
}

/**
 * The deterministic guarantee + probabilistic fusion, fail-CLOSED: if adjudication itself
 * throws, the call is BLOCKed (layer L0:fail-closed), never allowed.
 * Args may be labeled `Value`s or plain values; plain values are treated as UNTRUSTED.
 */
export function decide(action: string, args: Record<string, unknown>, policy: Policy, risk = 0, opts: DecideOpts = {}): Decision {
  const ctx: Ctx = {
    t0: performance.now(), contextTainted: !!opts.contextTainted,
    sinkClass: "", tainted: false, taintSources: [], secretInArgs: false,
    planStep: opts.planStep ?? null, planChoices: opts.planChoices ?? null, planned: false,
    planActions: opts.planActions ?? null,
  };
  const identity = opts.identity ?? "svc-agent";
  try {
    return authorizeInner(action, args, policy, risk, ctx, identity);
  } catch (ex) {
    const name = ex instanceof Error ? ex.name : "Error";
    const msg = ex instanceof Error ? ex.message : safeStr(ex);
    return emit(safeStr(action), identity, policy, ctx, "BLOCK", "L0:fail-closed",
      `enforcement error — failing closed: ${name}: ${msg}`, ReasonCode.FAIL_CLOSED);
  }
}

export const SIGNALS_SCHEMA_VERSION = 2;

/** Signals-v2 wire block (snake_case) — the one shape every mediator sends to the control plane. */
export function decisionSignals(d: Decision) {
  return {
    v: SIGNALS_SCHEMA_VERSION,
    sink_class: d.sinkClass,
    tainted: d.tainted,
    taint_sources: [...d.taintSources],
    secret_in_args: d.secretInArgs,
    context_tainted: d.contextTainted,
    latency_us: d.latencyUs,
    ...(d.target ?? {}),
  };
}
