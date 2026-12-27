// DecisionReporter — ships privacy-scrubbed decision METADATA to the control-plane ingest API.
// Port of xtrom_sdk/reporter.py. Invariants: never blocks or breaks enforcement (bounded queue; a full
// queue drops, counted in `dropped`); metadata only, never raw argument values; zero deps.
// Transient failures (network, timeout, 408/425/429/5xx) keep the batch and retry with backoff,
// honouring Retry-After — the gateway's policy. 401/403 or a redirect pause 5 minutes and keep the
// batch; any other 4xx drops it. Events carry ids and are written idempotently, so retries never
// double-count.
import type { ResultInspection } from "./inspect.ts";
import { carryHolds, parseWorkspaceMode, type WorkspaceMode } from "./workspace.ts";
import { directiveVerifierFromEnv } from "./directive.ts";
import { randomBytes, randomUUID } from "node:crypto";
import { hostname } from "node:os";
import { decisionSignals, type Decision, trimEnd } from "./enforce.ts";
import { API_VERSION, SDK_VERSION } from "./version.ts";
import { policyFingerprint } from "./fingerprint.ts";
import type { Policy } from "./enforce.ts";

export const INGEST_PATH = "/v1/ingest";
export const HEARTBEAT_MAX_IDENTITIES = 200;
const LATENCY_WINDOW = 4096;
export const BACKOFF_MIN_MS = 2_000;
export const BACKOFF_MAX_MS = 300_000;
export const AUTH_PAUSE_MS = 300_000;
export const RETRY_AFTER_CAP_MS = 3_600_000;

export type SendResult = "ok" | "retry" | "pause" | "reject";

export function classifyStatus(code: number): SendResult {
  if (code >= 200 && code < 300) return "ok";
  if (code === 401 || code === 403 || (code >= 300 && code < 400)) return "pause";
  if (code === 408 || code === 425 || code === 429 || code >= 500) return "retry";
  return "reject";
}

/** Retry-After in seconds → ms, clamped to [1s, 1h]; HTTP-date or junk → null (use backoff). */
export function retryAfterMs(value: string | null | undefined): number | null {
  if (value == null || !/^\s*\d+(\.\d+)?\s*$/.test(value)) return null;
  return Math.min(RETRY_AFTER_CAP_MS, Math.max(1_000, Number(value) * 1000));
}

export type WireEvent = Record<string, unknown>;

export interface ReporterOpts {
  batch?: number;
  intervalMs?: number;
  maxQueue?: number;
  /** Seconds between liveness beats (0 disables). Default 60; first beat on the first flush. */
  heartbeatInterval?: number;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

function isoNow(): string {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function pct(sorted: number[], p: number): number {
  const k = Math.floor((p / 100) * (sorted.length - 1) + 0.5);
  return sorted[Math.max(0, Math.min(k, sorted.length - 1))];
}

function instanceId(): string {
  let host = "";
  try { host = hostname(); } catch { /* sandboxed */ }
  const h = host.replace(/[^A-Za-z0-9._:-]/g, "-").slice(0, 40) || "sdk";
  return `${h}-${process.pid}-${randomBytes(3).toString("hex")}`.slice(0, 64);
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/** The bearer token rides on every request: refuse plaintext HTTP except to this machine. */
export function requireSecureUrl(url: string): string {
  let u: URL;
  try { u = new URL(String(url ?? "")); } catch { u = new URL("invalid:"); }
  const host = u.hostname.toLowerCase();
  if (u.protocol === "https:" && host) return url;
  if (u.protocol === "http:" && (LOOPBACK.has(host) || host.endsWith(".localhost"))) return url;
  throw new Error("control-plane URL must be https:// (plain http is allowed only for localhost)");
}

/** POST one batch to the ingest API → [result, retryAfterMs]. The single delivery path shared by
 *  DecisionReporter and the background shipper, so classification/retry semantics stay identical.
 *  `url` is the full ingest URL (base + INGEST_PATH). Never throws — a down control plane classifies
 *  as "retry" so the caller keeps the batch. */
export async function postEvents(url: string, token: string, events: WireEvent[],
  timeoutMs = 5000, fetchImpl: typeof fetch = fetch,
  onWorkspaceMode?: (wm: WorkspaceMode) => void): Promise<[SendResult, number | null]> {
  try {
    const res = await fetchImpl(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer " + token,
        "x-xtrom-api-version": API_VERSION,
      },
      body: JSON.stringify({ events }),
      redirect: "manual", // the token never follows a redirect: a 3xx classifies as a pause
      signal: AbortSignal.timeout(timeoutMs),
    });
    const result = classifyStatus(res.status);
    if (result === "ok" && onWorkspaceMode) {
      // The workspace mode rides on every accepted answer: a few hundred bytes, plus about 120 per held agent. An
      // answer cut short can't be parsed, and the SDK would miss a quarantine or a stop, so the cap leaves room.
      try {
        const text = (await res.text()).slice(0, 1024 * 1024);
        const wm = parseWorkspaceMode(JSON.parse(text), directiveVerifierFromEnv());
        if (wm) onWorkspaceMode(wm);
      } catch { /* an unreadable body leaves the mode as it was */ }
    } else {
      await res.body?.cancel().catch(() => {});
    }
    return [result, result === "retry" ? retryAfterMs(res.headers?.get?.("retry-after")) : null];
  } catch {
    // An unreachable control plane must never affect the agent: keep the batch and retry.
    return ["retry", null];
  }
}

export class DecisionReporter {
  dropped = 0;
  readonly instanceId = instanceId();
  /** Random per process. Decisions carry it with a `seq` from 1; heartbeats carry `last_seq` and
   *  `dropped_total`, so the control plane can tell decisions that never arrived from ones shed. */
  readonly stream = randomBytes(8).toString("hex");
  private seq = 0;
  /** The workspace mode the last accepted batch carried, and when it arrived (epoch ms). */
  private workspace: [WorkspaceMode, number] | null = null;
  private url: string;
  private token: string;
  private q: WireEvent[] = [];
  private batch: number;
  private maxQueue: number;
  private timeoutMs: number;
  private fetchImpl: typeof fetch;
  private timer: ReturnType<typeof setInterval> | null = null;
  private inflight: Promise<void> = Promise.resolve();
  private closed = false;
  private hbEvery: number;
  private hbNext = 0;
  private hbDroppedMark = 0;
  private hbCounts = { allow: 0, step_up: 0, block: 0 };
  private hbIds = new Set<string>();
  private hbIdsTruncated = false;
  private hbLat: number[] = [];
  private hbMode: string | null = null;
  private hbPolicy: string | null = null;
  /** Where the heartbeat reads the enforced policy for its fingerprint (Session); null → not reported. */
  private policySource: (() => Policy) | null = null;
  private attempt = 0;
  private resumeAt = 0;

  constructor(controlPlaneUrl: string, token: string, opts: ReporterOpts = {}) {
    requireSecureUrl(controlPlaneUrl);
    this.url = trimEnd(controlPlaneUrl, "/") + INGEST_PATH;
    this.token = token;
    this.batch = opts.batch ?? 50;
    this.maxQueue = opts.maxQueue ?? 10_000;
    this.timeoutMs = opts.timeoutMs ?? 5000;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.hbEvery = Number(opts.heartbeatInterval ?? 60) || 0;
    const interval = opts.intervalMs ?? 2000;
    if (interval > 0) {
      this.timer = setInterval(() => { void this.tick(); }, interval);
      this.timer.unref?.(); // never keep the agent's process alive
    }
  }

  /** Enqueue a decision event. Non-blocking: if the queue is full the event is dropped. Events held
   *  for retry share the same bound. */
  report(event: WireEvent): void {
    this.seq += 1;
    event = { ...event, stream: this.stream, seq: this.seq };
    if (this.hbEvery > 0) this.observe(event);
    if (this.q.length >= this.maxQueue) { this.dropped += 1; return; }
    this.q.push(event);
  }

  private observe(ev: WireEvent): void {
    const v = String(ev.verdict ?? "").toLowerCase() as keyof typeof this.hbCounts;
    if (v in this.hbCounts) this.hbCounts[v] += 1;
    const id = ev.identity;
    if (typeof id === "string" && id && !this.hbIds.has(id)) {
      if (this.hbIds.size < HEARTBEAT_MAX_IDENTITIES) this.hbIds.add(id);
      else this.hbIdsTruncated = true;
    }
    const lat = ev.latency_us;
    if (Number.isInteger(lat) && (lat as number) > 0 && this.hbLat.length < LATENCY_WINDOW) this.hbLat.push(lat as number);
    if (ev.mode === "enforce" || ev.mode === "monitor") this.hbMode = ev.mode;
    if (ev.policy_version) this.hbPolicy = String(ev.policy_version);
  }

  /** Report a fingerprint of the policy `source()` returns in every heartbeat (read at each beat, so a policy changed at
   *  runtime is reported as changed). */
  attachPolicy(source: () => Policy): void { this.policySource = source; }

  /** Snapshot + reset the window as a signals-v2 heartbeat (sent even with zero traffic). */
  heartbeatEvent(): WireEvent {
    const lat = [...this.hbLat].sort((a, b) => a - b);
    const ev: WireEvent = {
      kind: "heartbeat", mediator: "sdk-ts", mediator_version: SDK_VERSION,
      instance_id: this.instanceId, interval_s: Math.trunc(Math.min(3600, Math.max(10, this.hbEvery))),
      ts: isoNow(), counts: { ...this.hbCounts }, dropped: Math.max(0, this.dropped - this.hbDroppedMark),
      stream: this.stream, last_seq: this.seq, dropped_total: this.dropped,
    };
    const ids = [...this.hbIds].sort();
    if (ids.length) ev.identities = ids;
    if (this.hbIdsTruncated) ev.identities_truncated = true;
    if (lat.length) ev.latency_us = { p50: pct(lat, 50), p95: pct(lat, 95), p99: pct(lat, 99) };
    if (this.hbMode) ev.mode = this.hbMode;
    if (this.hbPolicy) ev.policy_version = this.hbPolicy;
    if (this.workspace?.[0]?.stopped === true) ev.agents_stopped = true;   // how the console sees a stop arrive
    if (this.policySource) {
      let fp = "";
      try { fp = policyFingerprint(this.policySource()); } catch { fp = ""; }   // a broken source never breaks the beat
      if (fp) ev.policy_fingerprint = fp;
    }
    this.hbDroppedMark = this.dropped;
    this.hbCounts = { allow: 0, step_up: 0, block: 0 };
    this.hbIds = new Set();
    this.hbIdsTruncated = false;
    this.hbLat = [];
    return ev;
  }

  private beatDue(): boolean {
    if (this.hbEvery <= 0 || Date.now() < this.hbNext) return false;
    this.hbNext = Date.now() + this.hbEvery * 1000;
    return true;
  }

  private tick(): Promise<void> {
    // Serialize posts so batches never overlap; errors are swallowed inside post().
    this.inflight = this.inflight.then(async () => {
      if (Date.now() < this.resumeAt) return;
      const batch = this.q.splice(0, this.batch);
      if (this.beatDue()) batch.push(this.heartbeatEvent());
      if (batch.length) await this.post(batch);
    });
    return this.inflight;
  }

  private async post(batch: WireEvent[]): Promise<void> {
    const [result, wait] = await this.send(batch);
    if (result === "ok") { this.attempt = 0; return; }
    if (result === "reject") { this.dropped += batch.length; return; }
    let delay: number;
    if (result === "pause") delay = AUTH_PAUSE_MS;
    else {
      this.attempt += 1;
      delay = wait ?? Math.min(BACKOFF_MAX_MS, BACKOFF_MIN_MS * 2 ** (this.attempt - 1)) * (0.5 + Math.random() / 2);
    }
    this.resumeAt = Date.now() + delay;
    // Back to the front, in order, within the queue bound (newest events overflow first).
    const room = Math.max(0, this.maxQueue - this.q.length);
    const keep = batch.slice(0, room);
    this.dropped += batch.length - keep.length;
    this.q.unshift(...keep);
    if (this.q.length > this.maxQueue) this.dropped += this.q.splice(this.maxQueue).length;
  }

  /** [mode, receivedAt] from the control plane, or [null, null] before the first answer. */
  workspaceMode(): [WorkspaceMode | null, number | null] {
    return this.workspace ? [this.workspace[0], this.workspace[1]] : [null, null];
  }

  private send(batch: WireEvent[]): Promise<[SendResult, number | null]> {
    return postEvents(this.url, this.token, batch, this.timeoutMs, this.fetchImpl,
      (wm) => {
        this.workspace = [carryHolds(wm, this.workspace?.[0]), Date.now()];
      });
  }

  /** Best-effort drain of everything queued (bounded by the per-request timeout). Makes one attempt
   *  even inside a backoff window, and stops at the first failure. */
  async flush(): Promise<void> {
    this.resumeAt = 0;
    while (this.q.length && Date.now() >= this.resumeAt) await this.tick();
    await this.inflight;
  }

  /** Stop the timer and flush (idempotent). */
  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    if (this.timer) clearInterval(this.timer);
    await this.flush();
  }
}

const OWNER_RX = /^[A-Za-z0-9._@+-]{1,128}$/;
const DEVICE_RX = /^[A-Za-z0-9._-]{1,64}$/;
const CLIENT_RX = /^[a-z0-9][a-z0-9._-]{0,31}$/;

export interface Attribution { owner?: string; device?: string; client?: string }

/** Human-owner attribution: explicit values, else XTROM_OWNER / XTROM_DEVICE / XTROM_CLIENT.
 *  Values that don't fit the control-plane-enforced shapes are dropped. Never guessed from the OS. */
export function attribution(owner?: string | null, device?: string | null, client?: string | null): Attribution {
  const env = process.env;
  const vals: Array<[keyof Attribution, unknown, RegExp]> = [
    ["owner", owner || env.XTROM_OWNER, OWNER_RX],
    ["device", device || env.XTROM_DEVICE, DEVICE_RX],
    ["client", client || env.XTROM_CLIENT, CLIENT_RX],
  ];
  const out: Attribution = {};
  for (const [k, v, rx] of vals) if (typeof v === "string" && rx.test(v)) out[k] = v;
  return out;
}

export interface EventOpts extends Attribution {
  sessionId?: string;
  mode?: string;
  approved?: boolean | null;
  /** guard(..., { source: true }) — the call's OUTPUT is labeled untrusted and taints the session. */
  taintSource?: boolean;
  /** What the call RETURNED (inspectResult) — flags + byte count, never content. */
  result?: ResultInspection | null;
  /** Flags of everything the session had ingested BEFORE this call. */
  contextFlags?: Iterable<string>;
}

/** Map a decision → the metadata-only ingest event (signals v2). Never includes argument values. */
export function decisionEvent(identity: string, d: Decision, opts: EventOpts = {}): WireEvent {
  // The free-text `reason` is intentionally NOT sent — it can interpolate raw argument-derived
  // values (host, amount, exception text, taint origins) that would cross to the control plane.
  // Only the closed-enum `reason_code` leaves; the console renders human text from it.
  const ev: WireEvent = {
    id: randomUUID().replaceAll("-", ""),
    identity,
    action: d.action,
    verdict: String(d.verdict).toUpperCase(),
    layer: d.layer,
    ts: isoNow(),
    mediator: "sdk-ts",
    mediator_version: SDK_VERSION,
  };
  if (d.reasonCode) ev.reason_code = d.reasonCode;
  if (d.policyVersion) ev.policy_version = d.policyVersion;
  if ("sinkClass" in d) Object.assign(ev, decisionSignals(d));
  if (opts.taintSource) ev.taint_source = true;
  if (opts.result) { ev.result_flags = [...opts.result.flags]; ev.result_bytes = opts.result.bytes; }
  const ctx = [...new Set(opts.contextFlags ?? [])].sort();
  if (ctx.length) ev.context_flags = ctx;
  if (opts.sessionId) ev.session_id = opts.sessionId;
  if (opts.mode === "enforce" || opts.mode === "monitor") ev.mode = opts.mode;
  if (ev.verdict === "STEP_UP" && opts.approved !== undefined && opts.approved !== null) ev.approved = !!opts.approved;
  for (const k of ["owner", "device", "client"] as const) if (opts[k]) ev[k] = opts[k];
  return ev;
}
