// What the local CLI tells a person (docs/design/PUBLIC-INSTALL.md): the install summary, `xtrom status` and
// `xtrom log` in words. Parity with xtrom_sdk/local/view.py. Pure functions over the local audit log and status
// rows. The audit log holds metadata only (time, agent, tool, verdict, reason, untrusted-source hosts).
import { readFileSync } from "node:fs";
import { AGENTS, ALIASES } from "./agents.ts";
import { REASON_TEXT } from "./reasonText.ts";

type Row = Record<string, unknown>;
// Tool names come from the agent or an MCP server: never let one carry terminal escape sequences to the screen.
// eslint-disable-next-line no-control-regex
const safe = (s: unknown): string => String(s).replace(/[\u0000-\u001f\u007f-\u009f]/g, "?");

export function reasonText(code: unknown): string {
  const c = String(code ?? "").trim();
  if (!c) return "";
  if (Object.hasOwn(REASON_TEXT, c)) return REASON_TEXT[c];
  const h = c.replace(/[._]/g, " ");
  return h.charAt(0).toUpperCase() + h.slice(1);
}

/** "30m", "2h", "7d" → seconds; undefined/"" → no limit. Anything else throws. */
export function parseSince(spec: string | undefined): number | null {
  if (!spec) return null;
  const m = /^(\d{1,5})([mhd])$/.exec(spec.trim().toLowerCase());
  if (!m) throw new Error(`--since takes a number and m, h or d (e.g. 30m, 2h, 7d), not '${spec}'`);
  return Number(m[1]) * ({ m: 60, h: 3600, d: 86400 } as Record<string, number>)[m[2]];
}

const epoch = (ts: unknown): number | null => {
  const s = String(ts ?? "");
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(s)) return null;
  const t = Date.parse(s.slice(0, 19) + "Z");
  return Number.isNaN(t) ? null : t / 1000;
};

/** Newest-first decisions from the local audit log; without includeAllowed only what was stopped or held. */
export function readAudit(path: string, o: { sinceS?: number | null; includeAllowed?: boolean; limit?: number; now?: number } = {}): Row[] {
  const now = o.now ?? Date.now() / 1000, limit = o.limit ?? 50;
  let lines: string[];
  try { lines = readFileSync(path, "utf8").split("\n"); } catch { return []; }
  const rows: Row[] = [];
  for (let i = lines.length - 1; i >= 0 && rows.length < limit; i--) {
    let d: unknown;
    try { d = JSON.parse(lines[i]); } catch { continue; }
    if (!d || typeof d !== "object" || Array.isArray(d) || !("verdict" in d)) continue;
    const r = d as Row;
    const t = epoch(r.ts);
    if (o.sinceS != null && (t === null || now - t > o.sinceS)) continue;
    if (!o.includeAllowed && r.verdict === "ALLOW") continue;
    rows.push(r);
  }
  return rows;
}

function verdictWord(d: Row): string {
  const monitor = d.mode === "monitor";
  if (d.verdict === "BLOCK") return monitor ? "Would block" : "Blocked";
  if (d.verdict === "STEP_UP") return monitor ? "Would ask" : "Asked you";
  return "Allowed";
}

function agentLabel(client: unknown): string {
  const c = String(client ?? "");
  const id = Object.hasOwn(ALIASES, c) ? ALIASES[c] : c;            // hooks record e.g. "claude-code"
  return Object.hasOwn(AGENTS, id) ? AGENTS[id].label : (c ? safe(c).slice(0, 40) : "Unknown agent");
}

const pad = (s: string, n: number) => s + " ".repeat(Math.max(0, n - s.length));

function clock(ts: unknown, now: number): string {
  const t = epoch(ts);
  if (t === null) return "—";
  const d = new Date(t * 1000), today = new Date(now * 1000);
  const two = (n: number) => String(n).padStart(2, "0");
  if (d.toDateString() === today.toDateString()) return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
  return `${d.toLocaleString("en-US", { month: "short" })} ${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`;
}

export function logLines(rows: Row[], o: { now?: number; includeAllowed?: boolean } = {}): string[] {
  const now = o.now ?? Date.now() / 1000;
  if (!rows.length) return [o.includeAllowed ? "Nothing yet." : "Nothing stopped yet. `xtrom log --all` shows everything Xtrom decided."];
  const width = Math.max(...rows.map((d) => agentLabel(d.client).length));
  const toolW = Math.min(24, Math.max(...rows.map((d) => safe(d.tool_name ?? "—").length)));
  return rows.map((d) => `${pad(clock(d.ts, now), 12)} ${pad(agentLabel(d.client), width)}  `
    + `${pad(safe(d.tool_name ?? "—").slice(0, toolW), toolW)}  ${pad(verdictWord(d), 11)} ${safe(reasonText(d.reason_code))}`);
}

export function statusLines(rows: Row[], mode = "enforce"): string[] {
  if (!rows.length) return ["No coding agents found on this machine. `xtrom install --agent all` sets up every one Xtrom supports."];
  const width = Math.max(...rows.map((r) => String(r.label ?? r.agent ?? "").length));
  return rows.map((r) => {
    const name = pad(String(r.label ?? r.agent ?? ""), width);
    if (!r.installed) return `${name}  not protected · \`xtrom install --agent ${r.agent}\``;
    if (!r.runtime_ok) return `${name}  broken: the hook script is missing · run \`xtrom install\` again`;
    const how = mode === "monitor" ? "monitoring (records, never blocks)" : "enforcing";
    const where = r.reporting ? "reporting to your Xtrom console" : "local only, nothing sent";
    return `${name}  protected · ${how} · ${where}`;
  });
}

export function installSummary(labels: string[], o: { reporting: boolean; monitor: boolean; cmd?: string }): string[] {
  const cmd = o.cmd ?? "xtrom";
  const lines = [`Xtrom is protecting: ${labels.join(", ")}.`,
    o.reporting ? "Decisions are made on this machine; metadata goes to your Xtrom console."
      : "Decisions are made on this machine. Nothing is sent anywhere; no account needed."];
  if (o.monitor) lines.push("Monitor mode: risky calls are recorded, not blocked. Re-run without --monitor to enforce.");
  lines.push("", `  ${cmd} log         what Xtrom stopped (--all for everything)`, `  ${cmd} status      what's protected`,
    o.reporting ? `  ${cmd} connect --off   stop reporting` : `  ${cmd} connect     report to your team's Xtrom console`);
  return lines;
}
