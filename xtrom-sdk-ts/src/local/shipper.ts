// Background decision shipper — drains the local spool to the control plane. Port of
// xtrom_sdk/local/shipper.py. Spawned detached by the coding-agent hook (see spool.ensureShipper),
// it outlives any single short-lived hook process. Exactly one runs per machine (single-instance
// lock); it:
//   1. acquires the lock (a fresh lock ⇒ another shipper is draining, so exit),
//   2. drains spooled events in batches via reporter.postEvents — the SAME delivery path as the
//      in-process SDK, so classification/retry/backoff are identical,
//   3. deletes a spool file ONLY after the control plane accepts (ok) or definitively rejects it; a
//      transient failure KEEPS the file (durable — redelivered next run), an auth failure stops,
//   4. emits a liveness heartbeat every interval so the console's Enforcement-health screen can tell
//      "no attacks" from "enforcement stopped",
//   5. idle-exits after a quiet grace period, releasing the lock.
import { trimEnd } from "../enforce.ts";
import { closeSync, openSync, readFileSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync, writeSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { homedir, hostname } from "node:os";
import { dirname, join } from "node:path";
import { INGEST_PATH, postEvents, requireSecureUrl, type WireEvent } from "../reporter.ts";
import { SDK_VERSION } from "../version.ts";
import { deviceLabel, paths, readConfig, resolveMode, stopped, writeWorkspaceMode, type LocalPaths } from "./hook.ts";
import { hooked } from "./install.ts";
import { buildInventory, inventoryFingerprint, type Inventory } from "./inventory.ts";
import type { WorkspaceMode } from "../workspace.ts";
import { ensureBase, instanceId, ledger, lockPath, LOCK_STALE_MS, recordDropped, spoolFiles } from "./spool.ts";
import { pinnedKeys, runUpdateCheck, secureUrl, updateReadiness } from "./updater.ts";

const UPDATE_FAILED_FILE = "update-failed.json";   // the last release downloaded and refused here, and when

export const BATCH = 50;
export const POLL_MS = 1000;
export const IDLE_EXIT_MS = 30_000;
export const HEARTBEAT_INTERVAL_MS = 60_000;
export const MAX_RETRIES = 6;
export const HEARTBEAT_MAX_IDENTITIES = 200;
export const BACKOFF_MIN_MS = 2_000;
export const BACKOFF_MAX_MS = 300_000;
const MEDIATOR = "sdk-ts";

function creds(p: LocalPaths): [string | undefined, string | undefined] {
  const cfg = readConfig(p);
  return [process.env.XTROM_CONTROL_PLANE_URL || (cfg.control_plane_url as string | undefined),
    process.env.XTROM_TOKEN || (cfg.token as string | undefined)];
}

/** Single-instance guard via O_CREAT|O_EXCL ('wx'); a stale lock (crashed shipper) is stolen. Returns
 *  false when a live shipper already holds it. */
export function acquireLock(p: LocalPaths, now = Date.now()): boolean {
  ensureBase(p);
  const lp = lockPath(p);
  for (let i = 0; i < 2; i++) {
    try {
      const fd = openSync(lp, "wx", 0o600);
      try { writeSync(fd, String(process.pid)); } finally { closeSync(fd); }
      return true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") return false;
      let age = Infinity;
      try { age = now - statSync(lp).mtimeMs; } catch { /* vanished: retry the create */ }
      if (age < LOCK_STALE_MS) return false;            // a live shipper holds it
      try { unlinkSync(lp); } catch { return false; }   // steal the dead lock, then retry
    }
  }
  return false;
}

export function refreshLock(p: LocalPaths): void {
  try { const t = new Date(); utimesSync(lockPath(p), t, t); } catch { /* best-effort */ }
}

export function releaseLock(p: LocalPaths): void {
  try { rmSync(lockPath(p), { force: true }); } catch { /* best-effort */ }
}

function isoNow(now: number): string {
  return new Date(now).toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** How the console sees a stop arrive. */
const stopSeen = (p: LocalPaths): Record<string, unknown> => (stopped(p) ? { agents_stopped: true } : {});

function heartbeat(instance: string, counts: Record<string, number>, ids: Set<string>, now: number, mode: string, status?: string, modeSource?: string, accounting: Record<string, unknown> = {}, failedPath?: string): WireEvent {
  const hb: WireEvent = {
    kind: "heartbeat", mediator: MEDIATOR, mediator_version: SDK_VERSION,
    // ready | no_key | failed: whether this install can update itself (Node verifies ES256 itself, no extra needed)
    self_update: updateReadiness({ failedPath, current: SDK_VERSION }),
    instance_id: instance, interval_s: HEARTBEAT_INTERVAL_MS / 1000,
    ts: isoNow(now), counts: { ...counts }, dropped: 0, mode,
    ...accounting,   // stream / last_seq / dropped_total / pending (see spool.ledger)
  };
  if (modeSource) hb.mode_source = modeSource;   // dev_override / env_ignored flag a loosening attempt
  if (ids.size) hb.identities = [...ids].sort().slice(0, HEARTBEAT_MAX_IDENTITIES);
  // A clean idle-exit sends status="stopped" so the console retires this (stable) point instead of
  // paging it as "enforcement stopped reporting" — going quiet is normal for an ephemeral hook.
  if (status) hb.status = status;
  return hb;
}

// Size caps for self-update downloads (the signed manifest is small JSON; a runtime tarball is ~1 MB).
export const MAX_DIRECTIVE = 64 * 1024;
export const MAX_MANIFEST = 256 * 1024;
export const MAX_ARTIFACT = 64 * 1024 * 1024;
const MAX_REDIRECTS = 3;

/** GET a PUBLIC signed object (no token): https on every hop (redirects are followed by hand and each
 *  Location must be https), a capped body, and a hard timeout. Mirrors shipper.py's _get/_public_opener. */
export async function fetchPublic(url: string, timeoutMs: number, limit: number, f: typeof fetch = fetch): Promise<Buffer> {
  const signal = AbortSignal.timeout(timeoutMs);
  let u = url;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!secureUrl(u)) throw new Error("update URL must be https");
    const res = await f(u, { redirect: "manual", signal });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      await res.body?.cancel().catch(() => {});   // release the connection before the next hop
      if (!loc) throw new Error("update redirect without a location");
      u = new URL(loc, u).toString();
      continue;
    }
    if (!res.ok || !res.body) throw new Error(`update fetch: ${res.status}`);
    const declared = Number(res.headers.get("content-length") || "0");
    if (declared > limit) throw new Error("update response too large");
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
      size += chunk.byteLength;
      if (size > limit) throw new Error("update response too large");
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }
  throw new Error("too many update redirects");
}

/** Console-driven SDK self-update. INERT unless a release key is pinned in this build —
 *  runUpdateCheck short-circuits before any network when the key is empty, so by default this is a
 *  no-op with zero update traffic. Never throws into the shipper. */
async function updateCheck(p: LocalPaths, baseUrl: string, token: string): Promise<void> {
  try {
    if (!Object.keys(pinnedKeys()).length) return;
    const { RuntimeSwapApplier, systemTarExtract } = await import("./appliers.ts");
    const { deployRuntime } = await import("./install.ts");
    const runtimeTarget = dirname(dirname(fileURLToPath(import.meta.url)));   // …/runtime/sdk-ts
    const auth = { authorization: "Bearer " + token, "x-xtrom-api-version": "1" };
    const directiveUrl = trimEnd(baseUrl, "/") + "/v1/update-directive";
    await runUpdateCheck({
      mediator: MEDIATOR, currentVersion: SDK_VERSION, stableId: hostname(),
      trustPath: join(p.base, "update-trust.json"),   // revocations + newest manifest seen
      failedPath: join(p.base, UPDATE_FAILED_FILE),   // a refused release waits a day before another try
      clock: Date.now,
      deps: {
        fetchDirective: async () => {
          const res = await fetch(directiveUrl, { headers: auth, redirect: "manual", signal: AbortSignal.timeout(10_000) });
          if (!res.ok) throw new Error(`update directive: ${res.status}`); // a redirect never carries the token
          const body = await res.text();
          if (body.length > MAX_DIRECTIVE) throw new Error("update directive too large");
          return JSON.parse(body);
        },
        // The signed manifest + artifact are PUBLIC signed objects — fetched with NO token, so the
        // enrollment token is never sent to the (operator-set) pkgs host.
        fetchText: async (u) => (await fetchPublic(u, 15_000, MAX_MANIFEST)).toString("utf8"),
        fetchArtifact: async (u) => fetchPublic(u, 60_000, MAX_ARTIFACT),
        applier: new RuntimeSwapApplier({
          extract: systemTarExtract, deploy: deployRuntime,
          runtimeTarget, tmpRoot: join(p.base, "updates"),
        }),
      },
    });
  } catch { /* an update check must never break the shipper */ }
}

const INVENTORY_RESEND_MS = 24 * 3600 * 1000;
const INVENTORY_CHECK_MS = 3600 * 1000;   // configs can be large (~/.claude.json): look for changes at most hourly

/** The machine's inventory (docs/design/LOCAL-INVENTORY.md), sent when it changed or a day passed. A refusal
 *  (an older control plane) is remembered too, so it is retried daily, not on every run. Never throws. */
async function sendInventory(p: LocalPaths, full: string, token: string, instance: string, post: typeof postEvents,
  nowMs: number, build: () => Inventory, hear: (wm: WorkspaceMode) => void): Promise<void> {
  try {
    const statePath = join(p.base, "inventory-sent.json");
    let prev: { fp?: unknown; at?: unknown; checked?: unknown } = {};
    try { prev = JSON.parse(readFileSync(statePath, "utf8")); } catch { /* first send */ }
    if (typeof prev.checked === "number" && nowMs - prev.checked >= 0 && nowMs - prev.checked < INVENTORY_CHECK_MS) return;
    const inv = build();
    const fp = inventoryFingerprint(inv);
    if (prev.fp === fp && typeof prev.at === "number" && nowMs - prev.at >= 0 && nowMs - prev.at < INVENTORY_RESEND_MS) {
      writeFileSync(statePath, JSON.stringify({ ...prev, checked: nowMs }), { mode: 0o600 });
      return;
    }
    const ev = { kind: "local_inventory", mediator: MEDIATOR, mediator_version: SDK_VERSION, instance_id: instance,
      machine: deviceLabel(), ts: isoNow(nowMs), ...inv } as unknown as WireEvent;
    const [result] = await post(full, token, [ev], undefined, undefined, hear);
    if (result === "ok" || result === "reject") writeFileSync(statePath, JSON.stringify({ fp, at: nowMs, checked: nowMs }), { mode: 0o600 });
  } catch { /* the inventory is advisory: it never breaks the shipper */ }
}

export interface ShipperDeps {
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  post?: typeof postEvents;
  inventory?: () => Inventory;
}

/** Drain the spool until idle, then exit. Deps are injectable for tests. Never throws. */
export async function run(p: LocalPaths = paths(), deps: ShipperDeps = {}): Promise<number> {
  const now = deps.now ?? Date.now;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const post = deps.post ?? postEvents;
  const [url, token] = creds(p);
  if (!url || !token) return 0;
  let full: string;
  try { full = trimEnd(requireSecureUrl(url), "/") + INGEST_PATH; } catch { return 0; }
  if (!acquireLock(p, now())) return 0;
  const instance = instanceId(p.base);   // STABLE per install — one enforcement point, not one per process
  let [mode, modeSource] = resolveMode(p);
  // The workspace mode rides on every ingest answer: save it for the hook, and report what applies.
  const hear = (wm: WorkspaceMode): void => {
    writeWorkspaceMode(p, wm, now());
    [mode, modeSource] = resolveMode(p, now());
  };
  await updateCheck(p, url, token);      // inert unless a release key is pinned in this build
  await sendInventory(p, full, token, instance, post, now(),
    deps.inventory ?? (() => buildInventory({ home: homedir(), env: process.env, hooked: (a) => hooked(a) })), hear);
  let counts: Record<string, number> = { allow: 0, step_up: 0, block: 0 };
  let ids = new Set<string>();
  let hbNext = now();                    // beat promptly so even a <60s burst registers one live heartbeat
  let attempt = 0;
  let idle = 0;
  let broke = false;                     // a break (token revoked / retries exhausted) is NOT a clean exit
  try {
    while (idle < IDLE_EXIT_MS) {
      refreshLock(p);
      const files = spoolFiles(p).slice(0, BATCH);
      if (files.length) {
        const events: WireEvent[] = [];
        const good: string[] = [];
        for (const f of files) {
          try { events.push(JSON.parse(readFileSync(f, "utf8"))); good.push(f); }
          catch { unlink(f); recordDropped(p); }          // corrupt spool file → drop it, never wedge the queue
        }
        if (!events.length) { idle = 0; continue; }
        const [result, retryAfter] = await post(full, token, events, undefined, undefined, hear);
        if (result === "ok" || result === "reject") {
          for (const f of good) unlink(f);
          if (result === "reject") recordDropped(p, good.length);   // definitively refused: these never arrive
          idle = 0; attempt = 0;
          if (result === "ok") {
            for (const ev of events) {
              const v = String(ev.verdict ?? "").toLowerCase();
              if (v in counts) counts[v] += 1;
              const id = ev.identity;
              if (typeof id === "string" && id && ids.size < HEARTBEAT_MAX_IDENTITIES) ids.add(id);
            }
          }
        } else if (result === "pause") {
          broke = true; break;                            // token revoked/rotated: stop; a later run retries the kept files
        } else {                                          // transient: keep the files and back off
          attempt += 1;
          if (attempt > MAX_RETRIES) { broke = true; break; }
          const delay = retryAfter ?? Math.min(BACKOFF_MAX_MS, BACKOFF_MIN_MS * 2 ** (attempt - 1));
          await sleep(Math.min(delay, 30_000));
        }
      } else {
        idle += POLL_MS;
        await sleep(POLL_MS);
      }
      if (now() >= hbNext) {
        await post(full, token, [heartbeat(instance, counts, ids, now(), mode, undefined, modeSource, { ...ledger(p), ...stopSeen(p) }, join(p.base, UPDATE_FAILED_FILE))],
          undefined, undefined, hear);
        counts = { allow: 0, step_up: 0, block: 0 };
        ids = new Set();
        hbNext = now() + HEARTBEAT_INTERVAL_MS;
      }
    }
    if (!broke) {
      // Clean idle-exit: tell the console so this point goes "stopped" rather than aging into a stale
      // "enforcement stopped reporting" page. (On a break a final POST would only fail.)
      try { await post(full, token, [heartbeat(instance, counts, ids, now(), mode, "stopped", modeSource, { ...ledger(p), ...stopSeen(p) }, join(p.base, UPDATE_FAILED_FILE))]); }
      catch { /* best effort */ }
    }
  } finally {
    releaseLock(p);
  }
  return 0;
}

function unlink(f: string): void {
  try { unlinkSync(f); } catch { /* raced with another run */ }
}

export async function main(argv: string[] = []): Promise<number> {
  try {
    const i = argv.indexOf("--home");
    const base = i >= 0 ? argv[i + 1] : undefined;
    const p: LocalPaths | undefined = base
      ? { base, sessions: join(base, "sessions"), audit: join(base, "audit.jsonl"), config: join(base, "config.json") }
      : undefined;
    return await run(p);
  } catch { return 0; }
}
