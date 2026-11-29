// Local decision spool + detached background-shipper launcher. Port of xtrom_sdk/local/spool.py.
//
// A coding-agent hook is a short-lived process: it runs for one tool call and exits. A fresh remote
// HTTPS round-trip (cold DNS + TLS) routinely outlives it, so posting inline either blocks the tool
// call or is killed mid-flight when the process exits. Delivery is therefore DECOUPLED from the hook:
//   • the hook calls spoolEvent() — a few-millisecond local write of ONE metadata event to its own
//     file under the local spool dir (never blocks, never touches the network), then
//   • ensureShipper() makes sure a single detached `shipper` process is running; it drains the spool
//     to the control plane with retry/backoff + liveness heartbeats, on its own lifetime.
//
// The spool is durable across hook-process exits and reboots. Same tamper-protected local home as the
// rest of the hook (see hook.paths). Cross-platform: POSIX detaches via { detached: true } +
// start-new-session; Windows keeps the child alive with { detached: true, windowsHide: true }.
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, closeSync, existsSync, fstatSync, mkdirSync, openSync, readFileSync, readdirSync, renameSync, statSync, writeFileSync, writeSync } from "node:fs";
import { hostname } from "node:os";
import { dirname, extname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { devOverrides, type LocalPaths } from "./hook.ts";

export const SPOOL_DIRNAME = "spool";
export const LOCK_NAME = "shipper.lock";
// Backpressure bound: match the reporter's in-memory queue. Past this the hook drops (enforcement
// first — a telemetry backlog must never wedge the agent); the shipper reports the loss via `dropped`.
export let MAX_SPOOL_FILES = 10_000;
export function setMaxSpoolFiles(n: number) { MAX_SPOOL_FILES = n; } // tests
// A lock whose mtime is older than this is assumed dead (crashed shipper) and may be stolen. The live
// shipper touches it every loop (< 1s), so this only trips on an actual crash/kill.
export const LOCK_STALE_MS = 120_000;
const SAFE_HOST = /[^A-Za-z0-9._-]/g;

export const spoolDir = (p: LocalPaths) => join(p.base, SPOOL_DIRNAME);
export const lockPath = (p: LocalPaths) => join(p.base, LOCK_NAME);

function chmodQuiet(path: string, mode: number) {
  try { chmodSync(path, mode); } catch { /* non-POSIX fs */ }
}

function ensureSpool(p: LocalPaths): string {
  const d = spoolDir(p);
  mkdirSync(d, { recursive: true });
  chmodQuiet(p.base, 0o700);
  chmodQuiet(d, 0o700);
  return d;
}

/** Spooled event files oldest-first (names begin with a zero-padded epoch-ms → lexical == chronological). */
export function spoolFiles(p: LocalPaths): string[] {
  try {
    return readdirSync(spoolDir(p)).filter((n) => n.endsWith(".json")).sort().map((n) => join(spoolDir(p), n));
  } catch { return []; }
}

// Delivery accounting (parity with the Python spool): hook processes are short-lived and concurrent,
// so the count lives on disk. Each spooled event appends one byte to seq.log and takes the resulting
// size as its seq; an event that couldn't be spooled, or that the control plane rejected, appends to
// dropped.log. The shipper's heartbeat reports both plus the files still waiting.
export const SEQ_LOG = "seq.log";
export const DROPPED_LOG = "dropped.log";
export const STREAM_FILE = "stream";

function append(path: string, n = 1): number {
  const fd = openSync(path, "a", 0o600);
  try {
    writeSync(fd, ".".repeat(n));
    return fstatSync(fd).size;
  } finally { closeSync(fd); }
}

/** This install's delivery-accounting stream (created once; concurrent creators agree). */
export function streamId(p: LocalPaths): string {
  const f = join(p.base, STREAM_FILE);
  try { writeFileSync(f, randomBytes(8).toString("hex"), { flag: "wx", mode: 0o600 }); } catch { /* exists */ }
  const v = readFileSync(f, "utf8").trim();
  return /^[a-f0-9]{16,32}$/.test(v) ? v : "";
}

/** Count events that will never reach the control plane (shed or rejected). Never throws. */
export function recordDropped(p: LocalPaths, n = 1): void {
  if (n <= 0) return;
  try { append(join(p.base, DROPPED_LOG), n); } catch { /* best-effort */ }
}

/** Heartbeat accounting: {stream, last_seq, dropped_total, pending}, or {} if unavailable. */
export function ledger(p: LocalPaths): Record<string, unknown> {
  try {
    const stream = streamId(p);
    if (!stream) return {};
    const size = (name: string) => { try { return statSync(join(p.base, name)).size; } catch { return 0; } };
    return { stream, last_seq: size(SEQ_LOG), dropped_total: size(DROPPED_LOG), pending: spoolFiles(p).length };
  } catch { return {}; }
}

/** Write ONE metadata event to its own spool file (atomic, 0600). Returns false (dropped) if the spool
 *  is at its bound — never blocks and never throws into the hook's decision path. */
export function spoolEvent(p: LocalPaths, event: Record<string, unknown>, now = Date.now()): boolean {
  let numbered = false;
  try {
    const d = ensureSpool(p);
    // Number the event first, so even one that is shed below is accounted for.
    const stream = streamId(p);
    if (stream) {
      event = { ...event, stream, seq: append(join(p.base, SEQ_LOG)) };
      numbered = true;
    }
    if (readdirSync(d).filter((n) => n.endsWith(".json")).length >= MAX_SPOOL_FILES) {
      if (numbered) recordDropped(p);
      return false;
    }
    const name = `${String(now).padStart(15, "0")}-${process.pid}-${randomBytes(4).toString("hex")}.json`;
    const final = join(d, name);
    const tmp = `${final}.new`;
    writeFileSync(tmp, JSON.stringify(event), { mode: 0o600 });
    renameSync(tmp, final);
    chmodQuiet(final, 0o600);
    return true;
  } catch {
    if (numbered) recordDropped(p);
    return false;
  }
}

/** True if a lock exists and is fresh (a live shipper is draining). A stale lock (crashed shipper)
 *  reads as not-running so ensureShipper respawns — the shipper's own lock steal makes that safe. */
export function shipperRunning(p: LocalPaths, now = Date.now()): boolean {
  try { return now - statSync(lockPath(p)).mtimeMs < LOCK_STALE_MS; } catch { return false; }
}

/** Absolute path of the cli entry in the same (installed) runtime this module runs from, plus the node
 *  flags it needs (type-stripping only when running a .ts checkout). */
function shipperCommand(): [string, string[]] {
  const here = fileURLToPath(import.meta.url);          // .../runtime/sdk-ts/local/spool.(js|ts)
  const ext = extname(here);
  const cli = join(dirname(dirname(here)), `cli${ext}`); // .../runtime/sdk-ts/cli.(js|ts)
  const flags = ext === ".ts" ? ["--experimental-strip-types", "--no-warnings"] : [];
  return [cli, flags];
}

/** Spawn a detached shipper unless one is already running. Best-effort: a failure just means delivery
 *  waits for the next hook call. Double-spawn is harmless — the second shipper can't take the lock and
 *  exits immediately. */
export function ensureShipper(p: LocalPaths): void {
  try {
    if (shipperRunning(p)) return;
    if (process.env.XTROM_SHIPPER_DISABLE && devOverrides()) return;   // tests / debugging only
    const [cli, flags] = shipperCommand();
    // The base dir goes as `--home` (an env var would need XTROM_DEV_OVERRIDES).
    const child = spawn(process.execPath, [...flags, cli, "__ship", "--home", p.base], {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
      cwd: p.base,
      env: { ...process.env },
    });
    child.unref();                                       // the agent process must not wait on the shipper
  } catch { /* delivery just waits for the next hook call */ }
}

/** STABLE per-install heartbeat id — ONE enforcement point per machine/install, NOT per shipper
 * process. The shipper is single-instance (lock-guarded), so a restarted shipper reuses the same
 * identity; a pid+random id made a single agent show up as many churning "stale" points in fleet
 * health. Keyed on host + the local-home path. Canary cohorting uses stableId() separately. */
export function instanceId(base?: string): string {
  let host = "";
  try { host = hostname(); } catch { /* sandboxed */ }
  const h = host.replace(SAFE_HOST, "-").slice(0, 40) || "sdk";
  const home = base ?? (devOverrides() ? process.env.XTROM_LOCAL_HOME : undefined) ?? h;
  const suffix = createHash("sha256").update(`${h}|${home}`).digest("hex").slice(0, 8);
  return `${h}-${suffix}`.slice(0, 64);
}

// Internal, used by the shipper's lock acquisition.
export function ensureBase(p: LocalPaths) {
  mkdirSync(p.base, { recursive: true });
  chmodQuiet(p.base, 0o700);
  if (!existsSync(spoolDir(p))) ensureSpool(p);
}
