// What this machine has set up for AI agents, reported to the console (docs/design/LOCAL-INVENTORY.md):
// the coding agents installed and whether an Xtrom hook covers each, and the MCP servers their configs
// name. Mirror of xtrom_sdk/local/inventory.py; both reproduce test/fixtures/inventory_golden.json.
//
// Minimum by design: a remote server is its scheme and host (hosted MCP URLs often carry the credential
// in the path), a local one its launcher and, for package launchers, the package name. Never arguments,
// env values or key names, headers, query strings or file paths. Risk is sent as fixed codes.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { detected, getAdapter } from "./agents.ts";
import { parseTomlLite } from "./discover.ts";
import { sortedJson } from "./hook.ts";

type Json = Record<string, any>;

export const NOTES = ["plain_http", "remote", "secret_env", "static_auth", "unpinned_package"] as const;
export interface InvServer {
  name: string; agent: string; scope: "user" | "project"; transport: string; where: "remote" | "local";
  host?: string; launcher?: string; package?: string; notes: string[];
}
export interface InvAgent { agent: string; hooked: boolean }
export interface Inventory { agents: InvAgent[]; servers: InvServer[]; truncated?: true }

const MAX_SERVERS = 300;
// Ingest refuses a record over 32,000 bytes (RECORD_MAX_BYTES); leave room for the envelope fields.
export const INVENTORY_MAX_BYTES = 30_000;
const SECRET_KEY_PARTS = ["token", "secret", "password", "passwd", "api_key", "apikey", "key", "credential", "auth"];
const NAME_RX = /[^A-Za-z0-9._@:/-]/g;
const LAUNCHER_RX = /^[A-Za-z0-9._+-]{1,64}$/;
const NPM_RX = /^(@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*(@[A-Za-z0-9._^~<>=*-]+)?$/i;
const PYPI_RX = /^[A-Za-z0-9][A-Za-z0-9._-]*(\[[A-Za-z0-9,._-]+\])?((==|>=|<=|~=|@)[A-Za-z0-9._*+-]+)?$/;
const IMAGE_RX = /^[a-z0-9][a-z0-9._\/-]*(:[A-Za-z0-9._-]+)?(@sha256:[a-f0-9]{64})?$/;
const HOST_RX = /^[A-Za-z0-9.-]{1,253}(:\d{1,5})?$|^\[[0-9A-Fa-f:.]+\](:\d{1,5})?$/;
const LOOPBACK = /^(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?$/i;
const DOCKER_VALUE_FLAGS = new Set(["-e", "--env", "--env-file", "-v", "--volume", "-p", "--publish", "--name", "--network",
  "-w", "--workdir", "--entrypoint", "-u", "--user", "--mount", "-l", "--label", "--platform", "--add-host", "-h", "--hostname"]);

function readJson(path: string): unknown {
  try { return JSON.parse(readFileSync(path, "utf8")); } catch { return null; }
}
function readToml(path: string): unknown {
  try { return parseTomlLite(readFileSync(path, "utf8")); } catch { return null; }
}
const isObj = (v: unknown): v is Json => !!v && typeof v === "object" && !Array.isArray(v);

function basename(cmd: string): string {
  const b = cmd.trim().split(/[\\/]/).pop() ?? "";
  return b.replace(/\.(exe|cmd|bat)$/i, "");
}

/** The package a launcher pulls, when it names one we can recognise; anything else is not sent. */
function packageOf(launcher: string, args: string[]): [string | undefined, boolean] {
  const plain = args.filter((a) => typeof a === "string");
  const firstFree = (from: number, skipValues: Set<string> = new Set()): string | undefined => {
    for (let i = from; i < plain.length; i++) {
      const a = plain[i];
      if (a === "--from" && i + 1 < plain.length) return plain[i + 1];
      if (skipValues.has(a)) { i++; continue; }
      if (a.startsWith("-")) continue;
      return a;
    }
    return undefined;
  };
  if (["npx", "bunx", "pnpx"].includes(launcher)) {
    const p = firstFree(0, new Set(["-p", "--package"]));
    if (!p || !NPM_RX.test(p)) return [undefined, false];
    const versioned = p.startsWith("@") ? p.indexOf("@", 1) > 0 : p.includes("@");
    return [p, !versioned || /@latest$/i.test(p)];
  }
  if (launcher === "uvx" || launcher === "pipx") {
    const from = launcher === "pipx" ? plain.indexOf("run") + 1 : 0;
    if (launcher === "pipx" && from === 0) return [undefined, false];
    const p = firstFree(from);
    if (!p || !PYPI_RX.test(p)) return [undefined, false];
    return [p, !/(==|@)/.test(p)];
  }
  if (launcher === "docker" || launcher === "podman") {
    const from = plain.indexOf("run") + 1;
    if (from === 0) return [undefined, false];
    const p = firstFree(from, DOCKER_VALUE_FLAGS);
    if (!p || !IMAGE_RX.test(p)) return [undefined, false];
    const tag = /:([A-Za-z0-9._-]+)(@|$)/.exec(p.slice(p.lastIndexOf("/") + 1));
    return [p, !p.includes("@sha256:") && (!tag || tag[1] === "latest")];
  }
  return [undefined, false];
}

function transportOf(c: Json, remote: boolean): string {
  const t = String(c.transport ?? c.type ?? "").toLowerCase().replace(/[^a-z]/g, "");
  if (t === "stdio") return "stdio";
  if (t === "sse") return "sse";
  if (t === "ws" || t === "websocket") return "ws";
  if (t === "http" || t === "streamablehttp") return "http";
  return remote ? "http" : c.command ? "stdio" : "unknown";
}

export function serverOf(name: string, cfg: unknown, agent: string, scope: "user" | "project"): InvServer | null {
  if (!isObj(cfg)) return null;
  const notes = new Set<string>();
  const url = cfg.url ?? cfg.serverUrl ?? cfg.httpUrl ?? cfg.endpoint;
  const out: InvServer = {
    name: String(name).replace(NAME_RX, "-").slice(0, 64) || "unnamed", agent, scope,
    transport: "unknown", where: "local", notes: [],
  };
  if (typeof url === "string" && /^[a-z][a-z0-9+.-]*:\/\//i.test(url)) {
    const m = /^([a-z][a-z0-9+.-]*):\/\/(?:[^/?#@]*@)?([^/?#]*)/i.exec(url);
    const scheme = (m?.[1] ?? "").toLowerCase();
    const host = (m?.[2] ?? "").toLowerCase();
    out.where = "remote";
    if (HOST_RX.test(host)) out.host = `${scheme}://${host}`;
    if (!LOOPBACK.test(host)) notes.add("remote");
    if ((scheme === "http" || scheme === "ws") && !LOOPBACK.test(host)) notes.add("plain_http");
    out.transport = transportOf(cfg, true);
  } else if (typeof cfg.command === "string" && cfg.command.trim()) {
    const launcher = basename(cfg.command);
    out.launcher = LAUNCHER_RX.test(launcher) ? launcher : "local";
    const [pkg, unpinned] = packageOf(out.launcher, Array.isArray(cfg.args) ? cfg.args : []);
    if (pkg) out.package = pkg;
    if (unpinned) notes.add("unpinned_package");
    out.transport = transportOf(cfg, false);
  } else {
    out.transport = transportOf(cfg, false);
  }
  const env = isObj(cfg.env) ? cfg.env : isObj(cfg.environment) ? cfg.environment : null;
  if (env && Object.keys(env).some((k) => SECRET_KEY_PARTS.some((p) => k.toLowerCase().includes(p)))) notes.add("secret_env");
  if (isObj(cfg.headers) && Object.keys(cfg.headers).length) notes.add("static_auth");
  if (isObj(cfg.http_headers) && Object.keys(cfg.http_headers).length) notes.add("static_auth");
  if (typeof cfg.bearer_token_env_var === "string") notes.add("secret_env");
  out.notes = NOTES.filter((n) => notes.has(n));
  return out;
}

function serversIn(map: unknown, agent: string, scope: "user" | "project", into: InvServer[]): void {
  if (!isObj(map)) return;
  for (const [name, cfg] of Object.entries(map)) {
    const s = serverOf(name, cfg, agent, scope);
    if (s) into.push(s);
  }
}

export interface InventoryOpts { home: string; env?: Record<string, string | undefined>; platform?: string;
  hooked?: (agent: string) => boolean }

function vscodeUserDir(home: string, env: Record<string, string | undefined> | undefined, platform: string): string {
  if (platform === "darwin") return join(home, "Library", "Application Support", "Code", "User");
  if (platform === "win32") return join(env?.APPDATA ?? join(home, "AppData", "Roaming"), "Code", "User");
  return join(home, ".config", "Code", "User");
}

/** The machine's inventory. Reads a handful of small config files; never throws. */
export function buildInventory(o: InventoryOpts): Inventory {
  const { home, env } = o;
  const platform = o.platform ?? process.platform;
  const dir = (id: string) => getAdapter(id).userDir(home, env);
  const servers: InvServer[] = [];
  const safe = (f: () => void) => { try { f(); } catch { /* one bad config never hides the rest */ } };

  safe(() => {
    const claude = readJson(join(home, ".claude.json"));
    if (isObj(claude)) {
      serversIn(claude.mcpServers, "claude", "user", servers);
      if (isObj(claude.projects)) for (const p of Object.values(claude.projects)) if (isObj(p)) serversIn(p.mcpServers, "claude", "project", servers);
    }
  });
  safe(() => { const c = readJson(join(dir("cursor"), "mcp.json")); if (isObj(c)) serversIn(c.mcpServers, "cursor", "user", servers); });
  safe(() => { const c = readToml(join(dir("codex"), "config.toml")); if (isObj(c)) serversIn(c.mcp_servers, "codex", "user", servers); });
  safe(() => { const c = readJson(join(dir("gemini"), "settings.json")); if (isObj(c)) serversIn(c.mcpServers, "gemini", "user", servers); });
  safe(() => { const c = readJson(join(dir("windsurf"), "mcp_config.json")); if (isObj(c)) serversIn(c.mcpServers, "windsurf", "user", servers); });
  safe(() => { const c = readJson(join(dir("copilot"), "mcp-config.json")); if (isObj(c)) serversIn(c.mcpServers, "copilot", "user", servers); });
  safe(() => {
    const vs = vscodeUserDir(home, env, platform);
    const settings = readJson(join(vs, "settings.json"));
    if (isObj(settings) && isObj(settings.mcp)) serversIn(settings.mcp.servers, "vscode", "user", servers);
    const mcp = readJson(join(vs, "mcp.json"));
    if (isObj(mcp)) serversIn(mcp.servers, "vscode", "user", servers);
  });

  const seen = new Set<string>();
  const unique = servers.filter((s) => {
    const k = [s.agent, s.scope, s.name, s.host ?? "", s.launcher ?? "", s.package ?? ""].join("\u0000");
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  unique.sort((a, b) => cmp(a.agent, b.agent) || cmp(a.name, b.name) || cmp(a.scope, b.scope)
    || cmp(a.host ?? "", b.host ?? "") || cmp(a.launcher ?? "", b.launcher ?? "") || cmp(a.package ?? "", b.package ?? ""));

  const agents = detected(home, env)
    .map((id) => ({ agent: id, hooked: !!(o.hooked && safeBool(() => o.hooked!(id))) }))
    .sort((a, b) => cmp(a.agent, b.agent));
  return fitBudget(agents, unique);
}

/** Keep the report within MAX_SERVERS and the ingest record limit. When it must cut, the servers with the most
 *  setup risks are kept first (then canonical order), and the report says it was truncated. Same rule as the
 *  Python SDK. */
export function fitBudget(agents: InvAgent[], servers: InvServer[], budget = INVENTORY_MAX_BYTES): Inventory {
  if (servers.length <= MAX_SERVERS && JSON.stringify({ agents, servers }).length <= budget) return { agents, servers };
  let size = JSON.stringify({ agents, servers: [], truncated: true }).length;
  const order = servers.map((s, i) => [s, i] as const).sort((a, b) => b[0].notes.length - a[0].notes.length || a[1] - b[1]);
  const kept: number[] = [];
  for (const [s, i] of order) {
    const add = JSON.stringify(s).length + (kept.length ? 1 : 0);
    if (kept.length < MAX_SERVERS && size + add <= budget) { kept.push(i); size += add; }
  }
  kept.sort((a, b) => a - b);
  return { agents, servers: kept.map((i) => servers[i]), truncated: true };
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
function safeBool(f: () => boolean): boolean { try { return f(); } catch { return false; } }

/** Stable fingerprint: the shipper resends only when this changes (or a day passed). Identical to the Python
 *  SDK's (sorted keys, json.dumps separators; the inventory is ASCII by construction): both runtimes share
 *  one state file, so a machine with both must not see a change that isn't there. */
export function inventoryFingerprint(inv: Inventory): string {
  return createHash("sha256").update(sortedJson(inv)).digest("hex");
}
