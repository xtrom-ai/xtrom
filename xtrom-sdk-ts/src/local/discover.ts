// Read-only MCP inventory across Claude Code, Cursor, Codex and VS Code configs.
// Reports server names, transport and env KEY names that look sensitive — never values.
// URLs are reported without query strings or userinfo (those often carry tokens).
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const SECRET_KEY_PARTS = ["token", "secret", "password", "passwd", "api_key", "apikey", "key", "credential"];

export interface Server { name: string; transport: string; command_or_url: string; source_file: string; risk_hints: string[] }
type Json = Record<string, any>;

function readJson(path: string): unknown {
  try { return JSON.parse(readFileSync(path, "utf8")); } catch { return null; }
}

// Minimal TOML reader for MCP config tables: [a.b] / [a."b c"] headers, key = "str" | 'str' | number |
// bool | ["arr"] | { k = "v" }. Anything else is skipped — discovery is advisory and never throws.
export function parseTomlLite(text: string): Json {
  const root: Json = {};
  let cur = root;
  const scalar = (raw: string): unknown => {
    const s = raw.trim();
    if (/^"(?:[^"\\]|\\.)*"$/.test(s)) { try { return JSON.parse(s); } catch { return s.slice(1, -1); } }
    if (/^'[^']*'$/.test(s)) return s.slice(1, -1);
    if (s === "true" || s === "false") return s === "true";
    if (/^[+-]?\d+(\.\d+)?$/.test(s)) return Number(s);
    return undefined;
  };
  const splitTop = (s: string): string[] => {
    const out: string[] = []; let depth = 0, q: string | null = null, buf = "";
    for (const ch of s) {
      if (q) { buf += ch; if (ch === q) q = null; continue; }
      if (ch === '"' || ch === "'") { q = ch; buf += ch; continue; }
      if (ch === "[" || ch === "{") depth++;
      if (ch === "]" || ch === "}") depth--;
      if (ch === "," && depth === 0) { out.push(buf); buf = ""; continue; }
      buf += ch;
    }
    if (buf.trim()) out.push(buf);
    return out;
  };
  const value = (raw: string): unknown => {
    const s = raw.trim();
    if (s.startsWith("[") && s.endsWith("]")) return splitTop(s.slice(1, -1)).map(value).filter((v) => v !== undefined);
    if (s.startsWith("{") && s.endsWith("}")) {
      const o: Json = {};
      for (const part of splitTop(s.slice(1, -1))) {
        const i = part.indexOf("=");
        if (i > 0) o[unquote(part.slice(0, i))] = value(part.slice(i + 1));
      }
      return o;
    }
    return scalar(s);
  };
  const unquote = (k: string) => k.trim().replace(/^"(.*)"$/, "$1").replace(/^'(.*)'$/, "$1");
  const keyPath = (h: string) => (h.match(/"[^"]*"|'[^']*'|[^.]+/g) ?? []).map(unquote);
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/^\s+/, "");
    if (!line || line.startsWith("#")) continue;
    const header = /^\[([^\[\]]+)\]\s*(#.*)?$/.exec(line);
    if (header) {
      cur = root;
      for (const k of keyPath(header[1])) cur = (cur[k] && typeof cur[k] === "object") ? cur[k] : (cur[k] = {});
      continue;
    }
    const i = line.indexOf("=");
    if (i <= 0) continue;
    const v = value(line.slice(i + 1).replace(/\s+#[^"']*$/, ""));
    if (v !== undefined) cur[unquote(line.slice(0, i))] = v;
  }
  return root;
}

function readToml(path: string): unknown {
  try { return parseTomlLite(readFileSync(path, "utf8")); } catch { return null; }
}

export function redactUrl(u: string): string {
  return u.replace(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/)[^/@?#]*@/, "$1").replace(/[?#].*$/, "");
}

function riskHints(cfg: Json): string[] {
  const hints: string[] = [];
  const url = cfg.url ?? cfg.endpoint;
  if (typeof url === "string" && /^(https?|wss?):\/\//i.test(url)) hints.push("remote URL");
  if (cfg.env && typeof cfg.env === "object" && !Array.isArray(cfg.env)) {
    const keys = Object.keys(cfg.env).filter((k) => SECRET_KEY_PARTS.some((p) => k.toLowerCase().includes(p)));
    if (keys.length) hints.push("secret env keys: " + keys.sort().join(", "));
  }
  if (cfg.headers && typeof cfg.headers === "object" && Object.keys(cfg.headers).length) hints.push("static auth headers");
  return hints;
}

function serverFrom(name: string, cfg: unknown, source: string): Server | null {
  if (!cfg || typeof cfg !== "object" || Array.isArray(cfg)) return null;
  const c = cfg as Json;
  const url = c.url ?? c.endpoint;
  const command = c.command;
  const transport = String(c.transport ?? c.type ?? (url ? "http" : command ? "stdio" : "unknown"));
  const commandOrUrl = typeof url === "string" ? redactUrl(url) : String(url ?? command ?? "");
  return { name, transport, command_or_url: commandOrUrl, source_file: source, risk_hints: riskHints(c) };
}

export function extractServers(data: unknown, source: string): Server[] {
  const out: Server[] = [];
  const seen = new Set<string>();
  const addFrom = (m: unknown) => {
    if (!m || typeof m !== "object" || Array.isArray(m)) return;
    for (const [name, cfg] of Object.entries(m)) {
      const s = serverFrom(name, cfg, source);
      const key = `${s?.name}\u0000${s?.command_or_url}`;
      if (s && !seen.has(key)) { seen.add(key); out.push(s); }
    }
  };
  const walk = (node: unknown) => {
    if (Array.isArray(node)) { node.forEach(walk); return; }
    if (!node || typeof node !== "object") return;
    const n = node as Json;
    for (const k of ["mcpServers", "servers", "mcp_servers"]) addFrom(n[k]);
    if (n.mcp && typeof n.mcp === "object") addFrom(n.mcp.servers ?? n.mcp.mcpServers);
    for (const v of Object.values(n)) if (v && typeof v === "object") walk(v);
  };
  walk(data);
  return out;
}

export interface DiscoverOpts { home?: string; projectDir?: string; vscodeSettings?: string }

export function discover(o: DiscoverOpts = {}): Server[] {
  const home = o.home ?? homedir();
  const project = o.projectDir ?? process.cwd();
  const vscode = o.vscodeSettings ?? (process.platform === "darwin"
    ? join(home, "Library", "Application Support", "Code", "User", "settings.json")
    : process.platform === "win32"
      ? join(process.env.APPDATA ?? join(home, "AppData", "Roaming"), "Code", "User", "settings.json")
      : join(home, ".config", "Code", "User", "settings.json"));
  const candidates: Array<[string, (p: string) => unknown]> = [
    [join(home, ".claude.json"), readJson],
    [join(project, ".mcp.json"), readJson],
    [join(home, ".cursor", "mcp.json"), readJson],
    [join(project, ".cursor", "mcp.json"), readJson],
    [join(home, ".codex", "config.toml"), readToml],
    [vscode, readJson],
    [join(project, ".vscode", "mcp.json"), readJson],
  ];
  const servers: Server[] = [];
  for (const [path, reader] of candidates) {
    if (!existsSync(path)) continue;
    const data = reader(path);
    if (data !== null) servers.push(...extractServers(data, path));
  }
  return servers;
}
