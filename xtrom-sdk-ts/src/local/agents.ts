// Coding-agent adapters for the local hook — mirror of xtrom_sdk/local/agents.py (the differential
// test compares the two). An adapter is the only place that knows an agent's hook protocol: where its
// config lives and how our entry looks there, how its payload maps onto the canonical (Claude-style)
// payload the engine reads, and how a verdict is written back so the agent enforces it.
//
// Fail-closed rules shared by every adapter:
// - "ask" becomes "deny" where the agent can't pause for a human (Codex, Cursor, Gemini, Windsurf).
// - The launcher turns a crashed or missing runtime into exit 2, which every agent here treats as a block.
import { existsSync, statSync } from "node:fs";
import { join } from "node:path";

export const PRE = "PreToolUse";
export const POST = "PostToolUse";
// Entries are recognised by a marker argument on the hook command (schema-clean: no custom keys a
// strict config validator could reject). Each runtime owns only its own entries.
export const MARKER_PY = "--managed-by=xtrom-sdk-local";
export const MARKER_TS = "--managed-by=xtrom-sdk-ts";

type Json = Record<string, any>;
export type Decision = "deny" | "ask" | null;
export interface HookOutput { stdout: Json | null; exitCode: number; stderr: string }
const out = (stdout: Json | null = null, exitCode = 0, stderr = ""): HookOutput => ({ stdout, exitCode, stderr });

const URL_IN_TEXT = /https?:\/\/[^\s'"<>)]+/i;

/** How the agent starts the hook: `argv` is the exec form, `line()` the shell-string form. */
/** One Windows command-line argument, exactly as Python's subprocess.list2cmdline writes it (the Python SDK uses
 *  it, and CommandLineToArgvW reads it back): quoted only when it holds a space or tab or is empty; backslashes
 *  are literal unless they precede a quote, so a run of them before a quote, or before the closing quote, is
 *  doubled. */
export function winQuote(a: string): string {
  const quote = a === "" || a.includes(" ") || a.includes("\t");
  let out = quote ? '"' : "", bs = 0;
  for (const c of a) {
    if (c === "\\") { bs++; continue; }
    if (c === '"') { out += "\\".repeat(bs * 2) + '\\"'; bs = 0; continue; }
    out += "\\".repeat(bs) + c; bs = 0;
  }
  out += "\\".repeat(bs);
  return quote ? out + "\\".repeat(bs) + '"' : out;
}

export class HookCommand {
  readonly argv: readonly string[];
  constructor(argv: readonly string[]) { this.argv = argv; }
  line(): string {
    if (process.platform === "win32") return this.argv.map(winQuote).join(" ");
    return this.argv.map((a) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'"'"'`)}'`)).join(" ");
  }
}

function obj(value: unknown): Json {
  if (typeof value === "string") {
    try { value = JSON.parse(value); } catch { return { input: value }; }
  }
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Json;
  return value === null || value === undefined ? {} : { input: value };
}

export const mcpName = (server: string, tool: string) => `mcp__${server || "unknown"}__${tool || "tool"}`;

export abstract class Adapter {
  abstract readonly id: string;
  abstract readonly label: string;
  /** Attribution recorded on every decision. */
  abstract readonly client: string;
  /** Dir under $HOME whose presence means the agent is installed. */
  abstract readonly detect: readonly string[];
  abstract readonly userConfig: readonly string[];
  abstract readonly projectConfig: readonly string[];
  /** [native event, canonical event] */
  abstract readonly events: ReadonlyArray<readonly [string, string]>;
  readonly canAsk: boolean = false;
  readonly toolMap: Record<string, string> = {};
  /** The config file exists only for Xtrom (delete it when empty). */
  readonly ownsFile: boolean = false;

  /** Env var that relocates the agent's user dir (`detect`). */
  readonly homeEnv: string | null = null;

  /** `env` is consulted only for the real home (tests pass none), so a relocated agent
   * (COPILOT_HOME, CODEX_HOME) gets hooks where it actually reads them. */
  userDir(home: string, env?: Record<string, string | undefined>): string {
    const v = env && this.homeEnv ? env[this.homeEnv] : undefined;
    return v ? v.replace(/^~(?=$|[/\\])/, home) : join(home, ...this.detect);
  }

  configPath(scope: "user" | "project", home: string, projectDir: string, env?: Record<string, string | undefined>): string {
    if (scope !== "user" && scope !== "project") throw new Error("scope must be 'user' or 'project'");
    return scope === "project" ? join(projectDir, ...this.projectConfig)
      : join(this.userDir(home, env), ...this.userConfig.slice(this.detect.length));
  }

  toolName(name: string, _input: Json, _raw: Json): string {
    return Object.hasOwn(this.toolMap, name) ? this.toolMap[name] : name;
  }

  normalize(raw: Json, eventHint?: string | null): Json {
    let input = obj("tool_input" in raw ? raw.tool_input : raw.toolArgs);
    const name = this.toolName(String(raw.tool_name ?? raw.toolName ?? ""), input, raw);
    if (name === "WebFetch" && !("url" in input)) {
      const m = URL_IN_TEXT.exec(JSON.stringify(input));
      if (m) input = { ...input, url: m[0] };
    }
    const respKey = ["tool_response", "tool_output", "tool_result", "toolResult"].find((k) => k in raw);
    return {
      hook_event_name: this.canonicalEvent(String(raw.hook_event_name ?? ""), eventHint),
      session_id: raw.session_id || raw.sessionId || raw.conversation_id,
      cwd: [raw.cwd, raw.workingDirectory, raw.workspace_root].find((v) => typeof v === "string") ?? "",
      tool_name: name,
      tool_input: input,
      tool_response: respKey ? raw[respKey] : null,
    };
  }

  canonicalEvent(native: string, hint?: string | null): string {
    for (const [n, c] of this.events) if (native && native === n) return c;
    const h = (hint ?? "").toLowerCase();
    return h === "pre" ? PRE : h === "post" ? POST : native;
  }

  render(event: string, decision: Decision, reason = ""): HookOutput {
    if (event !== PRE || decision === null) return out();
    if (decision === "ask" && !this.canAsk) [decision, reason] = ["deny", this.noAsk(reason)];
    return this.verdict(decision, reason);
  }

  verdict(decision: "deny" | "ask", reason: string): HookOutput {
    return out({ hookSpecificOutput: { hookEventName: PRE, permissionDecision: decision, permissionDecisionReason: reason } });
  }

  noAsk(reason: string): string {
    return `${reason.replace(/\.+$/, "")}. ${this.label} can't pause for your approval, so Xtrom blocked it. `
      + "If you intended this, run it yourself in a terminal.";
  }

  /** Top-level keys the config needs besides `hooks`. */
  prepare(_data: Json): void {}

  abstract entry(canonicalEvent: string, cmd: HookCommand): Json;
}

/** Devin Desktop's tool names (docs.devin.ai, hooks). Devin also runs the hooks in Claude Code's settings, so the
 * Claude adapter reads them too: a Devin "exec" is judged as the shell command it is. Same in the Python SDK. */
const DEVIN_TOOLS: Record<string, string> = {
  exec: "Bash", read: "Read", write: "Write", edit: "Edit", apply_patch: "Edit", grep: "Grep", glob: "Glob",
  webfetch: "WebFetch", websearch: "WebSearch",
};

class ClaudeCode extends Adapter {
  id = "claude"; label = "Claude Code"; client = "claude-code";
  detect = [".claude"]; userConfig = [".claude", "settings.json"]; projectConfig = [".claude", "settings.json"];
  events = [[PRE, PRE], [POST, POST]] as const;
  override canAsk = true;
  override toolMap: Record<string, string> = DEVIN_TOOLS; // Claude Code's own names are capitalised: no collision
  entry(_e: string, cmd: HookCommand): Json {
    return { matcher: "*", hooks: [{ type: "command", command: cmd.argv[0], args: cmd.argv.slice(1), timeout: 10 }] };
  }
}

/** GitHub Copilot CLI (also VS Code's Copilot agent host). Native camelCase events, so the payload is
 * camelCase with runtime tool names; MCP tools surface as `<server>-<tool>`. */
class CopilotCLI extends Adapter {
  id = "copilot"; label = "GitHub Copilot CLI"; client = "copilot-cli";
  detect = [".copilot"]; userConfig = [".copilot", "hooks", "xtrom.json"]; projectConfig = [".github", "hooks", "xtrom.json"];
  events = [["preToolUse", PRE], ["postToolUse", POST]] as const;
  override canAsk = true;
  override ownsFile = true;
  override homeEnv = "COPILOT_HOME";
  override toolMap: Record<string, string> = {
    bash: "Bash", powershell: "Bash", view: "Read", create: "Write", edit: "Edit", str_replace_editor: "Edit",
    apply_patch: "Edit", grep: "Grep", rg: "Grep", glob: "Glob", web_fetch: "WebFetch", web_search: "WebSearch",
  };
  override toolName(name: string): string {
    if (Object.hasOwn(this.toolMap, name)) return this.toolMap[name];
    // Built-ins are snake_case; MCP tools are "<server>-<tool>" (github-mcp-server-get_me).
    if (name.includes("-") && !name.startsWith("mcp__")) {
      const i = name.lastIndexOf("-");
      return mcpName(name.slice(0, i), name.slice(i + 1));
    }
    return name;
  }
  override prepare(data: Json) { data.version ??= 1; }
  // Cloud agent treats "ask" as deny on its own; the CLI prompts.
  override verdict(decision: "deny" | "ask", reason: string): HookOutput {
    return out({ permissionDecision: decision, permissionDecisionReason: reason });
  }
  entry(_e: string, cmd: HookCommand): Json { return { type: "command", command: cmd.line(), timeoutSec: 10 }; }
}

class Cursor extends Adapter {
  id = "cursor"; label = "Cursor"; client = "cursor";
  detect = [".cursor"]; userConfig = [".cursor", "hooks.json"]; projectConfig = [".cursor", "hooks.json"];
  events = [["preToolUse", PRE], ["postToolUse", POST]] as const;
  override toolMap: Record<string, string> = {
    Shell: "Bash", Read: "Read", Write: "Write", Edit: "Edit", StrReplace: "Edit", MultiEdit: "Edit", Delete: "Edit",
    Grep: "Grep", Glob: "Glob", LS: "Glob", WebFetch: "WebFetch", WebSearch: "WebSearch",
  };
  override toolName(name: string, _input: Json, raw: Json): string {
    if (name.startsWith("MCP:")) return mcpName(String(raw.server_name || "cursor"), name.slice(4));
    return Object.hasOwn(this.toolMap, name) ? this.toolMap[name] : name;
  }
  // preToolUse is installed failClosed, where "no output" also blocks: always answer.
  override render(event: string, decision: Decision, reason = ""): HookOutput {
    if (event === PRE && decision === null) return out({ permission: "allow" });
    return super.render(event, decision, reason);
  }
  override verdict(_d: "deny" | "ask", reason: string): HookOutput {
    return out({ permission: "deny", user_message: reason, agent_message: reason });
  }
  override prepare(data: Json) { data.version ??= 1; }
  entry(e: string, cmd: HookCommand): Json {
    const entry: Json = { command: cmd.line(), timeout: 10 };
    if (e === PRE) entry.failClosed = true;
    return entry;
  }
}

/** OpenAI Codex CLI. Claude-shaped protocol, but "ask" is unsupported (Codex marks the hook failed and
 * runs the tool), so it must never be emitted. New hooks need a one-time trust in /hooks. */
class CodexCLI extends Adapter {
  id = "codex"; label = "OpenAI Codex CLI"; client = "codex";
  detect = [".codex"]; userConfig = [".codex", "hooks.json"]; projectConfig = [".codex", "hooks.json"];
  events = [[PRE, PRE], [POST, POST]] as const;
  override toolMap: Record<string, string> = { apply_patch: "Edit" };
  override homeEnv = "CODEX_HOME";
  entry(_e: string, cmd: HookCommand): Json {
    return { hooks: [{ type: "command", command: cmd.line(), timeout: 10, statusMessage: "Xtrom policy check" }] };
  }
}

class GeminiCLI extends Adapter {
  id = "gemini"; label = "Gemini CLI"; client = "gemini-cli";
  detect = [".gemini"]; userConfig = [".gemini", "settings.json"]; projectConfig = [".gemini", "settings.json"];
  events = [["BeforeTool", PRE], ["AfterTool", POST]] as const;
  override toolMap: Record<string, string> = {
    run_shell_command: "Bash", read_file: "Read", read_many_files: "Read", write_file: "Write", replace: "Edit",
    edit: "Edit", list_directory: "Glob", glob: "Glob", search_file_content: "Grep", grep: "Grep",
    web_fetch: "WebFetch", google_web_search: "WebSearch",
  };
  override toolName(name: string): string {
    if (Object.hasOwn(this.toolMap, name)) return this.toolMap[name];
    if (name.startsWith("mcp_") && !name.startsWith("mcp__")) {
      const rest = name.slice(4), i = rest.indexOf("_");
      return i < 0 ? mcpName(rest, "") : mcpName(rest.slice(0, i), rest.slice(i + 1));
    }
    return name;
  }
  override verdict(_d: "deny" | "ask", reason: string): HookOutput { return out({ decision: "deny", reason }); }
  entry(_e: string, cmd: HookCommand): Json {
    return { matcher: "*", hooks: [{ type: "command", command: cmd.line(), name: "xtrom", timeout: 10000,
      description: "Xtrom runtime firewall" }] };
  }
}

/** Windsurf / Devin Desktop Cascade. One event per action kind; the only way to block is exit 2 with
 * the reason on stderr. */
class Windsurf extends Adapter {
  id = "windsurf"; label = "Windsurf"; client = "windsurf";
  detect = [".codeium", "windsurf"]; userConfig = [".codeium", "windsurf", "hooks.json"]; projectConfig = [".windsurf", "hooks.json"];
  events = [["pre_run_command", PRE], ["pre_read_code", PRE], ["pre_write_code", PRE], ["pre_mcp_tool_use", PRE],
    ["post_run_command", POST], ["post_mcp_tool_use", POST]] as const;
  private tools: Record<string, string> = { run_command: "Bash", read_code: "Read", write_code: "Edit", mcp_tool_use: "mcp" };
  override normalize(raw: Json, eventHint?: string | null): Json {
    const action = String(raw.agent_action_name ?? "");
    const info: Json = raw.tool_info && typeof raw.tool_info === "object" && !Array.isArray(raw.tool_info) ? raw.tool_info : {};
    const i = action.indexOf("_");
    let tool = this.tools[i < 0 ? action : action.slice(i + 1)] ?? "";
    let input: Json;
    if (tool === "Bash") input = { command: String(info.command_line ?? ""), cwd: info.cwd ?? null };
    else if (tool === "mcp") {
      tool = mcpName(String(info.mcp_server_name ?? ""), String(info.mcp_tool_name ?? ""));
      input = obj(info.mcp_tool_arguments);
    } else input = Object.fromEntries(["file_path", "edits"].filter((k) => k in info).map((k) => [k, info[k]]));
    return {
      hook_event_name: this.canonicalEvent(action, eventHint), session_id: raw.trajectory_id || raw.execution_id,
      tool_name: tool, tool_input: input, tool_response: info.mcp_result ?? null,
    };
  }
  override verdict(_d: "deny" | "ask", reason: string): HookOutput { return out(null, 2, reason); }
  entry(_e: string, cmd: HookCommand): Json { return { command: cmd.line(), show_output: false }; }
}

/** Devin Desktop (formerly Windsurf) and the Devin CLI: PreToolUse / PostToolUse with Claude-style payloads and
 * lowercase tool names, under a "hooks" key in ~/.config/devin/config.json or .devin/config.json; a pre-hook blocks
 * by exiting 2 with the reason on stderr; "ask" becomes deny. Same in the Python SDK. */
class Devin extends Adapter {
  id = "devin"; label = "Devin Desktop"; client = "devin";
  detect = [".config", "devin"]; userConfig = [".config", "devin", "config.json"]; projectConfig = [".devin", "config.json"];
  events = [[PRE, PRE], [POST, POST]] as const;
  override toolMap: Record<string, string> = DEVIN_TOOLS;
  override verdict(_d: "deny" | "ask", reason: string): HookOutput { return out(null, 2, reason); }
  // The matcher is a regular expression on the tool name here (".*": every tool), not a glob.
  entry(_e: string, cmd: HookCommand): Json { return { matcher: ".*", hooks: [{ type: "command", command: cmd.line(), timeout: 10 }] }; }
}

const ADAPTERS: readonly Adapter[] = [new ClaudeCode(), new CopilotCLI(), new Cursor(), new CodexCLI(), new GeminiCLI(), new Windsurf(), new Devin()];
export const AGENTS: Readonly<Record<string, Adapter>> = Object.fromEntries(ADAPTERS.map((a) => [a.id, a]));
export const AGENT_IDS = ADAPTERS.map((a) => a.id);
export const DEFAULT_AGENT = "claude";

/** Unknown ids fall back to Claude Code so a hook invoked with a stray flag still enforces. */
export function getAdapter(id?: string | null): Adapter {
  const key = String(id || DEFAULT_AGENT).toLowerCase();
  return Object.hasOwn(AGENTS, key) ? AGENTS[key] : AGENTS[DEFAULT_AGENT];
}

const isDir = (p: string) => { try { return existsSync(p) && statSync(p).isDirectory(); } catch { return false; } };
export const detected = (home: string, env?: Record<string, string | undefined>) =>
  ADAPTERS.filter((a) => isDir(a.userDir(home, env))).map((a) => a.id);

/** `auto` → agents found on this machine (Claude Code if none); `all` → every adapter; otherwise a
 * comma list. Unknown ids throw, so a typo never silently protects nothing. */
// Names people type for an agent (its product name or CLI), mapped to the id. Same in the Python SDK.
export const ALIASES: Readonly<Record<string, string>> = Object.freeze({
  "claude-code": "claude", "copilot-cli": "copilot", "github-copilot": "copilot", "codex-cli": "codex",
  "openai-codex": "codex", "gemini-cli": "gemini", "devin-desktop": "devin", "devin-cli": "devin",
});

export function resolveAgents(spec: string | undefined, home: string, env?: Record<string, string | undefined>): string[] {
  const s = (spec ?? "auto").trim().toLowerCase().split(",")
    .map((x) => (Object.hasOwn(ALIASES, x.trim()) ? ALIASES[x.trim()] : x)).join(",");
  if (s === "auto") { const d = detected(home, env); return d.length ? d : [DEFAULT_AGENT]; }
  if (s === "all") return [...AGENT_IDS];
  const ids = [...new Set(s.split(",").map((x) => x.trim()).filter(Boolean))];
  const unknown = ids.filter((i) => !Object.hasOwn(AGENTS, i));
  if (unknown.length || !ids.length) {
    throw new Error(`unknown agent ${unknown.join(", ") || JSON.stringify(spec)}; choose from ${AGENT_IDS.join(", ")}, auto or all`);
  }
  return ids;
}

// ---------------------------------------------------------------- config entries (runtime-neutral)

function shellSplit(s: string): string[] {
  const outv: string[] = [];
  let cur = "", q: string | null = null, any = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) {
      if (c === q) q = null;
      else if (c === "\\" && q === '"' && i + 1 < s.length) cur += s[++i];
      else cur += c;
    } else if (c === "'" || c === '"') { q = c; any = true; }
    else if (c === "\\" && i + 1 < s.length) { cur += s[++i]; any = true; }
    else if (/\s/.test(c)) { if (cur || any) outv.push(cur); cur = ""; any = false; }
    else { cur += c; any = true; }
  }
  if (cur || any) outv.push(cur);
  return outv;
}

/** Each hook command inside one entry (flat or matcher-group form), as argv token lists. */
export function commandsIn(entry: unknown): string[][] {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) return [];
  const e = entry as Json;
  const res: string[][] = [];
  for (const h of [e, ...(Array.isArray(e.hooks) ? e.hooks : [])]) {
    if (!h || typeof h !== "object") continue;
    for (const key of ["command", "bash"]) {
      if (typeof h[key] !== "string") continue;
      const args: string[] = Array.isArray(h.args) ? h.args.map(String) : [];
      res.push(args.length ? [h[key], ...args] : shellSplit(h[key]));
      break;
    }
  }
  return res;
}

export function isOurs(entry: unknown, marker: string): boolean {
  return commandsIn(entry).some((argv) => argv.includes(marker));
}

/** The file our command runs: the launcher under /bin/sh, else the executable's script argument. */
export function hookScript(argv: string[]): string | null {
  if (argv.length >= 2 && argv[0] === "/bin/sh") return argv[1];
  const i = argv.indexOf("hook");
  if (i > 0) return argv[i - 1];
  return argv[0] ?? null;
}

const listOf = (hooks: unknown, native: string): unknown[] => {
  const v = hooks && typeof hooks === "object" ? (hooks as Json)[native] : undefined;
  return Array.isArray(v) ? v : [];
};

/** Replace this runtime's entries with fresh ones for every event the agent registers. */
export function applyEntries(a: Adapter, data: Json, commandFor: (canonical: string) => HookCommand, marker: string) {
  a.prepare(data);
  if (!data.hooks || typeof data.hooks !== "object" || Array.isArray(data.hooks)) data.hooks = {};
  for (const [native, canonical] of a.events) {
    data.hooks[native] = [...listOf(data.hooks, native).filter((e) => !isOurs(e, marker)), a.entry(canonical, commandFor(canonical))];
  }
}

export function removeEntries(a: Adapter, data: Json, marker: string) {
  if (!data.hooks || typeof data.hooks !== "object") return;
  for (const [native] of a.events) {
    if (Array.isArray(data.hooks[native])) data.hooks[native] = data.hooks[native].filter((e: unknown) => !isOurs(e, marker));
  }
}

const truthy = (v: unknown) => Array.isArray(v) ? v.length > 0 : v && typeof v === "object" ? Object.keys(v).length > 0 : !!v;

/** True when a file we own holds nothing but empty hook lists (safe to delete). */
export function onlyXtrom(a: Adapter, data: Json): boolean {
  const hooks = data.hooks;
  return a.ownsFile && Object.keys(data).every((k) => k === "version" || k === "hooks")
    && !(hooks && typeof hooks === "object" && !Array.isArray(hooks) && Object.values(hooks).some(truthy));
}

export const isInstalled = (a: Adapter, data: Json, marker: string) =>
  a.events.every(([n]) => listOf(data?.hooks, n).some((e) => isOurs(e, marker)));

export const ourScripts = (a: Adapter, data: Json, marker: string): (string | null)[] =>
  a.events.flatMap(([n]) => listOf(data?.hooks, n).filter((e) => isOurs(e, marker)).flatMap((e) => commandsIn(e).map(hookScript)));
