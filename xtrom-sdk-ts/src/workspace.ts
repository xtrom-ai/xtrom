// The workspace mode, as an agent applies it (docs/design/WORKSPACE-MODE.md in the Xtrom repo).
// Mirrors xtrom_sdk/workspace.py. The control plane returns `workspace_mode: {mode, expires_at}` on every
// ingest response. The workspace wins over the local mode (install config, `new Session({mode})`,
// XTROM_MODE) in both directions, with one fail-safe rule: monitor loosens only while it is fresh and
// unexpired. Enforce, once heard, sticks.

/** An agent the workspace stops: block (quarantine, every call refused) or hold (SOC hold, every call waits for a
 *  person until `until`, epoch seconds). design/CONTAINMENT-ENFORCEMENT.md. */
export type HeldAgent = { mode: "block" | "hold"; until: number | null };
/** `held` is present only in an answer the SDK accepted (verified, or unsigned without a key): an unverifiable
 *  answer leaves the agents held before held. */
export type WorkspaceMode = { mode: "enforce" | "monitor"; expires_at: string | null; held?: Record<string, HeldAgent>;
  /** true while every agent is stopped (design/STOP-ALL-AGENTS.md), absent otherwise; an answer without `held` wasn't
   *  accepted and says nothing about it (see carryHolds). */
  stopped?: boolean };

/** `wm` with the holds and the stop of `prev` where `wm` says nothing about them: an answer that didn't verify never
 *  releases an agent. */
export function carryHolds(wm: WorkspaceMode, prev: WorkspaceMode | null | undefined): WorkspaceMode {
  if (wm.held || !prev) return wm;
  const out = { ...wm };
  if (prev.held) out.held = prev.held;
  if (prev.stopped) out.stopped = true;
  return out;
}

function parseHeld(raw: unknown): Record<string, HeldAgent> {
  const out: Record<string, HeldAgent> = {};
  for (const h of Array.isArray(raw) ? raw : []) {
    if (!h || typeof h !== "object") continue;
    const { agent, mode, until } = h as Record<string, unknown>;
    if (typeof agent === "string" && (mode === "block" || mode === "hold")) {
      out[agent] = { mode, until: typeof until === "number" && Number.isInteger(until) ? until : null };
    }
  }
  return out;
}

/** How the workspace holds `identity` at `nowSeconds`: "stopped" (every agent is), "block", "hold" (until its end) or
 *  "". */
export function heldAs(wm: WorkspaceMode | null | undefined, identity: string,
  nowSeconds: number): "stopped" | "block" | "hold" | "" {
  if (wm?.stopped === true) return "stopped";
  const h = wm?.held?.[identity];
  if (!h) return "";
  if (h.mode === "hold" && h.until !== null && nowSeconds >= h.until) return "";
  return h.mode;
}
export type WorkspaceSource = "local" | "workspace" | "workspace_stale";

/** Monitor heard longer ago than this no longer loosens anything. */
export const FRESH_MS = 15 * 60 * 1000;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** A validated {mode, expires_at} from a response body, or null. Monitor needs a well-formed expiry. With a
 *  verifier (./directive.ts) the mode comes only from the signed directive; without a valid one, enforce. */
export function parseWorkspaceMode(payload: unknown,
  verifier?: { verify(envelope: unknown): Record<string, unknown> | null } | null): WorkspaceMode | null {
  let held: Record<string, HeldAgent> | undefined;
  let stopped = false;
  if (verifier) {
    const d = verifier.verify(payload && typeof payload === "object" ? (payload as Record<string, unknown>).directive : null);
    if (!d) return { mode: "enforce", expires_at: null };
    held = parseHeld(d.held_agents);
    stopped = d.stop_all === true;
    payload = { workspace_mode: d.workspace_mode };
  } else if (payload && typeof payload === "object") {
    held = parseHeld((payload as Record<string, unknown>).held_agents);
    stopped = (payload as Record<string, unknown>).stop_all === true;
  }
  const wm = payload && typeof payload === "object" ? (payload as Record<string, unknown>).workspace_mode : null;
  const { mode: sent, expires_at: exp } = (wm && typeof wm === "object" ? wm : {}) as Record<string, unknown>;
  let mode = sent;
  if ((mode !== "enforce" && mode !== "monitor") || (mode === "monitor" && !(typeof exp === "string" && ISO.test(exp)))) {
    if (!stopped) return null;
    mode = "enforce";   // a stop holds whatever the answer says about the mode
  }
  const out: WorkspaceMode = { mode: mode as WorkspaceMode["mode"], expires_at: mode === "monitor" ? (exp as string) : null };
  if (held) out.held = held;
  if (stopped) out.stopped = true;
  return out;
}

/** [mode, source]. source: local (never heard from the workspace) | workspace | workspace_stale (a monitor
 *  too old or past its expiry, so enforce). `receivedAt` and `now` are epoch milliseconds. */
export function resolveWorkspaceMode(localMode: "enforce" | "monitor", wm: WorkspaceMode | null | undefined,
  receivedAt: number | null | undefined, now: number): ["enforce" | "monitor", WorkspaceSource] {
  if (!wm || (wm.mode !== "enforce" && wm.mode !== "monitor")) return [localMode, "local"];
  if (wm.mode === "enforce" || wm.stopped === true) return ["enforce", "workspace"];   // a stop is never a would-block
  const exp = Date.parse(String(wm.expires_at ?? ""));
  const fresh = typeof receivedAt === "number" && Number.isFinite(receivedAt) && now - receivedAt <= FRESH_MS;
  const live = Number.isFinite(exp) && now < exp;
  return fresh && live ? ["monitor", "workspace"] : ["enforce", "workspace_stale"];
}
