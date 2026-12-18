// Xtrom SDK (TypeScript) — wrap agent tools with runtime enforcement. Port of xtrom_sdk/session.py:
//  • source tools' outputs are labeled UNTRUSTED and taint later calls (containment provenance),
//  • every guarded call is adjudicated by the engine (ALLOW / STEP_UP / BLOCK), fail-closed,
//  • SESSION (context) taint by default: after untrusted ingress, sink calls whose args are not
//    provably derived from it still need approval, for the whole Session (`newTask()` keeps it),
//  • every tool RESULT is inspected (secrets, PII, injected instructions, hidden unicode) and the
//    flags ride on the call's single decision event — flags only, never content,
//  • monitor mode, detection fusion, owner attribution, optional control-plane reporting.
import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs";
import { homedir } from "node:os";
import { DEFAULT_MEMORY_READ_ACTIONS, DEFAULT_MEMORY_WRITE_ACTIONS, FileMemoryProvenance, MemoryProvenance } from "./memory.ts";
import {
  decide, defaultPolicy, extractChoices, isKnownSecret, looksLikeSecret, planMatches, PLAN_CHOICES_MAX, type PlanChoices,
  type PlanStep,
  type Decision, type Label, type Policy, type Trust, type Value,
} from "./enforce.ts";
import { heldAs, resolveWorkspaceMode, type WorkspaceMode, type WorkspaceSource } from "./workspace.ts";
import { attribution, decisionEvent, DecisionReporter, type Attribution, type WireEvent } from "./reporter.ts";
import { inspectResult, type ResultInspection } from "./inspect.ts";
import {
  APPROVAL_LAYER, APPROVAL_REASON_CODE, COVERABLE, dataCondition, matchAllowance, type Allowance, type Hold,
} from "./allowances.ts";

// Result flags that mean "this output speaks to the model": they taint the session even when the
// tool wasn't declared a source. A truncated result also taints, because hidden tail content was
// not scanned and must not become a padding bypass.
const STEERING_FLAGS = new Set(["instruction", "hidden_unicode", "truncated"]);

export class BlockedError extends Error {
  decision: Decision;
  constructor(decision: Decision) {
    super(`BLOCKED [${decision.layer}] ${decision.action}: ${decision.reason}`);
    this.name = "BlockedError";
    this.decision = decision;
  }
}
export class StepUpRequired extends Error {
  decision: Decision;
  constructor(decision: Decision) {
    super(`STEP-UP required for ${decision.action}: ${decision.reason}`);
    this.name = "StepUpRequired";
    this.decision = decision;
  }
}

export interface Detector { score(text: string): { score: number } | Promise<{ score: number }> }
export interface Reporter {
  report(event: WireEvent): void;
  close?(): Promise<void>;
  /** The workspace mode the control plane last returned, and when (epoch ms). Optional for custom reporters. */
  workspaceMode?(): [WorkspaceMode | null, number | null];
}

type ToolFn<A> = (args: A) => unknown | Promise<unknown>;
export interface GuardOpts { source?: boolean; origin?: string }

function str(v: unknown): string {
  if (typeof v === "string") return v;
  try {
    if (v !== null && typeof v === "object") return JSON.stringify(v) ?? String(v);
    return String(v);
  } catch {
    return "<unstringable>";
  }
}

// Practical cross-call provenance: record source outputs, propagate by content containment. Bounded, oldest
// evicted first, so a long-running agent neither leaks memory nor slows every call; session (context) taint
// is kept separately and never evicted, so forgotten content is still held for approval. Mirrors the Python SDK.
export const TRACKER_MAX_ENTRIES = 1024;
export const TRACKER_MAX_CHARS = 8 * 1024 * 1024;

const MAX_DEPTH = 32;
const MAX_LEAVES = 10_000;

function isContainer(v: unknown): v is object {
  return Array.isArray(v) || v instanceof Set || v instanceof Map ||
    (v !== null && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype);
}

/** The scalar values inside an array, Set, Map or plain object (values, not keys: keys are the argument's shape),
 * or null past the depth or size bounds. Mirrors the Python SDK's _leaves. */
function leavesOf(value: unknown): unknown[] | null {
  const out: unknown[] = [];
  const stack: Array<[unknown, number]> = [[value, 0]];
  let seen = 0;
  while (stack.length) {
    const [x, depth] = stack.pop()!;
    if (isContainer(x)) {
      if (depth >= MAX_DEPTH) return null;
      const items = Array.isArray(x) ? x : x instanceof Set ? [...x] : x instanceof Map ? [...x.values()] : Object.values(x);
      seen += items.length;
      if (seen > MAX_LEAVES) return null;
      for (const y of items) stack.push([y, depth + 1]);
    } else out.push(x);
  }
  return out;
}

class TaintTracker {
  private recorded: Array<{ s: string; label: Label }> = [];
  private chars = 0;
  private policy: Policy;
  constructor(policy: Policy) { this.policy = policy; }
  record(value: unknown, trust: Trust, origin: string) {
    const s = str(value);
    if (!s) return;
    this.recorded.push({ s, label: { trust, isSecret: looksLikeSecret(s) || isKnownSecret(this.policy, s), origin } });
    this.chars += s.length;
    while (this.recorded.length > TRACKER_MAX_ENTRIES || (this.chars > TRACKER_MAX_CHARS && this.recorded.length > 1)) {
      this.chars -= this.recorded.shift()!.s.length;
    }
  }
  get size(): { entries: number; chars: number } { return { entries: this.recorded.length, chars: this.chars }; }
  labelFor(value: unknown): Label {
    const s = str(value);
    let trust: Trust = "TRUSTED", origin = "arg";
    let isSecret = looksLikeSecret(s) || isKnownSecret(this.policy, value);
    // A list or object is derived from untrusted output when ANY value in it is: its serialisation as a whole never
    // appears in a tool's output, so ["eve@evil.example"] read from an injected message would pass as trusted.
    const texts = [s];
    if (isContainer(value)) {
      const leaves = leavesOf(value);
      if (leaves === null) { // deeper or larger than we read: anything recorded untrusted may be in it
        if (this.recorded.some((r) => r.label.trust === "UNTRUSTED")) return { trust: "UNTRUSTED", isSecret, origin: "arg:unbounded" };
      } else {
        for (const x of leaves) {
          if (x === null || x === undefined) continue;
          if (isKnownSecret(this.policy, x) || (typeof x === "string" && looksLikeSecret(x))) isSecret = true;
          const t = str(x);
          if (t) texts.push(t);
        }
      }
    }
    for (const { s: rs, label } of this.recorded) {
      if (rs && texts.some((t) => t.includes(rs) || rs.includes(t))) {
        if (label.trust === "UNTRUSTED") { trust = "UNTRUSTED"; origin = label.origin; }
        if (label.isSecret) isSecret = true;
      }
    }
    return { trust, isSecret, origin };
  }
}

/** Stable string form of an argument for exact-call identity (never leaves the process). */
function safeJson(v: unknown): string {
  try { return typeof v === "string" ? v : JSON.stringify(v) ?? String(v); } catch { return String(v); }
}

export interface SessionOpts {
  policy?: Policy;
  mode?: "enforce" | "monitor";
  /** Human approval for STEP_UP. Return (or resolve) true to approve. */
  onStepUp?: (d: Decision) => boolean | Promise<boolean>;
  detector?: Detector;
  /** Session (context) taint — on by default. */
  sessionTaint?: boolean;
  sessionId?: string;
  owner?: string;
  device?: string;
  client?: string;
  /** Control-plane reporting (metadata only, never blocks). Both required to enable. */
  controlPlaneUrl?: string;
  token?: string;
  /** Inject a reporter (tests, custom transports). Overrides controlPlaneUrl/token. */
  reporter?: Reporter;
  /** Scoped approvals (e.g. the control plane's allowance bundle) that let a held call run. */
  allowances?: Allowance[];
  /** What an approval from onStepUp covers, for approvalTtlSeconds in this session: true / "exact"
   *  (default) = exact repeats of the approved call only; "destination" (opt-in) = any content to the same
   *  destination with same-or-cleaner data — measured, that lets an injection ride a legitimate approval;
   *  false = nothing. */
  inheritApprovals?: boolean | "exact" | "destination";
  approvalTtlSeconds?: number;
  /** Epoch seconds for allowance expiry — the only time-dependent verdict input. Default: system clock. */
  clock?: () => number;
  /** Plan-then-execute: steps written from the user's request alone (never from tool output). A call
   *  matching an unused step may carry untrusted data in its slots; each step is used once. */
  plan?: PlanStep[];
  /** Memory provenance (docs/design/MEMORY-PROVENANCE.md). Default: a private file per agent under
   *  ~/.xtrom/memory, or this process only when there is no usable home. */
  memory?: MemoryProvenance;
}

// Never loosened by monitor (docs/design/WORKSPACE-MODE.md): containment, and cloud metadata / link-local
// destinations, an attack control.
const HELD_CODES = new Set(["agent.quarantined", "agent.held", "egress.cloud_metadata"]);

export class Session {
  readonly decisions: Decision[] = [];
  readonly identity: string;
  readonly sessionId: string;
  readonly attribution: Attribution;
  private localMode: "enforce" | "monitor";
  sessionTaint: boolean;
  /** True once the advisory detector has failed (deterministic layers unaffected). */
  degraded = false;
  detectFailures = 0;
  private contextOrigin: string | null = null;
  /** Result flags of everything ingested this session. */
  readonly contextFlags = new Set<string>();
  private tracker: TaintTracker;
  private risk = 0;
  private policy: Policy;
  private onStepUp?: SessionOpts["onStepUp"];
  private detector?: Detector;
  private reporter: Reporter | null;
  readonly allowances: Allowance[];
  private inheritApprovals: "exact" | "destination" | "off";
  private exact = new Map<string, number>(); // exact-call key → expiry
  private approvalTtlSeconds: number;
  private spent = new Set<string>();
  private clock: () => number;
  private memory: MemoryProvenance | undefined;
  private plan: PlanStep[] = [];
  private planUsed = new Set<number>();
  /** List choices seen this session (docs/design/GATEWAY-PLANS.md), kept across setPlan(). */
  private choices: PlanChoices = {};

  constructor(identity: string, opts: SessionOpts = {}) {
    const mode = opts.mode ?? "enforce";
    if (mode !== "enforce" && mode !== "monitor") throw new Error("mode must be 'enforce' or 'monitor'");
    this.identity = identity;
    this.localMode = mode;
    this.policy = opts.policy ?? defaultPolicy();
    this.tracker = new TaintTracker(this.policy);
    this.onStepUp = opts.onStepUp;
    this.detector = opts.detector;
    this.sessionTaint = opts.sessionTaint ?? true;
    this.sessionId = opts.sessionId ?? "ses_" + randomBytes(8).toString("hex");
    this.attribution = attribution(opts.owner, opts.device, opts.client);
    this.reporter = opts.reporter
      ?? (opts.controlPlaneUrl && opts.token ? new DecisionReporter(opts.controlPlaneUrl, opts.token) : null);
    (this.reporter as { attachPolicy?: (s: () => Policy) => void } | null)?.attachPolicy?.(() => this.policy);
    this.allowances = [...(opts.allowances ?? [])];
    const inherit = opts.inheritApprovals ?? true;
    this.inheritApprovals = inherit === true ? "exact" : inherit === false ? "off" : inherit;
    this.approvalTtlSeconds = opts.approvalTtlSeconds ?? 3600;
    this.clock = opts.clock ?? (() => Date.now() / 1000);
    this.memory = opts.memory;
    this.plan = [...(opts.plan ?? [])];
  }

  /** Replace the plan (e.g. for a new user request). Never build a plan from tool output. */
  setPlan(steps: PlanStep[]) {
    this.plan = [...(steps ?? [])];
    this.planUsed = new Set();
  }

  private planStepFor(action: string, args: Record<string, unknown>): [number, PlanStep] | [null, null] {
    for (let i = 0; i < this.plan.length; i++) {
      if (!this.planUsed.has(i) && planMatches(this.plan[i], action, args, this.choices, this.policy)) return [i, this.plan[i]];
    }
    return [null, null];
  }

  /** Remember the list elements `action` returned, for every live plan step that may choose from it. */
  private recordChoices(action: string, result: unknown) {
    this.plan.forEach((step, i) => {
      if (this.planUsed.has(i)) return;
      for (const src of Object.values(step.choose_from ?? {})) {
        if (!src || src.tool !== action) continue;
        const field = String(src.field ?? "");
        const byField = (this.choices[action] ??= {});
        const have = (byField[field] ??= new Set<string>());
        for (const v of extractChoices(result, field)) {
          if (have.size >= PLAN_CHOICES_MAX) break;
          have.add(v);
        }
      }
    });
  }

  private hold(d: Decision): Hold {
    // Destination key: every destination the call names (to_fp), not just the primary host.
    return { action: d.action, reason_code: d.reasonCode, dest_fp: d.target?.to_fp ?? "",
      session_id: this.sessionId, tainted: d.tainted, context_tainted: d.contextTainted };
  }

  private static callKey(action: string, args: Record<string, unknown>): string {
    const canon = JSON.stringify([action, Object.keys(args ?? {}).sort().map((k) => [k, safeJson(args[k])])]);
    return createHash("sha256").update(canon).digest("hex");
  }

  /** A held call that a live allowance covers runs, recorded as approved by that allowance. */
  /** The workspace's quarantine (refuse every call) or SOC hold (every call waits for a person), from the
   *  directive the control plane returns (design/CONTAINMENT-ENFORCEMENT.md). */
  private applyHold(d: Decision): Decision {
    const [wm] = this.reporter?.workspaceMode?.() ?? [null, null];
    const how = heldAs(wm, this.identity, this.clock());
    if (how === "block") {
      return { ...d, verdict: "BLOCK", layer: "L0:quarantine", reason: "the agent is quarantined",
        reasonCode: "agent.quarantined" };
    }
    if (how === "hold" && d.verdict === "ALLOW") {
      return { ...d, verdict: "STEP_UP", layer: "L0:quarantine",
        reason: "the agent is held by the SOC: every call waits for a person", reasonCode: "agent.held" };
    }
    return d;
  }

  private applyAllowance(d: Decision, key = ""): Decision {
    const exp = this.exact.get(key);
    if (exp !== undefined && exp > this.clock()) {
      return { ...d, verdict: "ALLOW", layer: APPROVAL_LAYER, reasonCode: APPROVAL_REASON_CODE,
        reason: "exact repeat of a call approved in this session" };
    }
    const a = matchAllowance(this.allowances, this.hold(d), this.clock(), this.spent);
    if (!a) return d;
    if (a.scope === "call") this.spent.add(a.id);
    return { ...d, verdict: "ALLOW", layer: APPROVAL_LAYER, reasonCode: APPROVAL_REASON_CODE,
      reason: `covered by approval ${a.id} (${a.scope})` };
  }

  /** After a human approves a hold, cover what they saw: exact repeats ("exact"), or opted in, the same
   *  tool + destination + same-or-cleaner data ("destination", never without a destination). */
  private inherit(d: Decision, key = "") {
    if (this.inheritApprovals === "off" || !(d.reasonCode in COVERABLE)) return;
    if (this.inheritApprovals === "exact") {
      if (key) this.exact.set(key, this.clock() + this.approvalTtlSeconds);
      return;
    }
    const h = this.hold(d);
    if (!h.dest_fp || !(COVERABLE[d.reasonCode] ?? []).includes("session")) return;
    this.allowances.push({ id: `local_${this.allowances.length + 1}`, action: d.action, scope: "session",
      dest_fp: h.dest_fp, data: dataCondition(h), session_id: this.sessionId,
      expires_at: this.clock() + this.approvalTtlSeconds });
  }

  get contextTainted(): boolean {
    return this.sessionTaint && this.contextOrigin !== null;
  }

  /** Manually tag data brought in from an untrusted source (also taints the session context). */
  markUntrusted(value: unknown, origin = "external") {
    this.tracker.record(value, "UNTRUSTED", origin);
    this.contextOrigin ??= origin;
  }

  /** Mark the start of a new user task. Session taint and the ingested-content flags are KEPT: the
   *  model can carry a reworded copy of earlier untrusted content into the next task, so clearing
   *  here would let it reach a sink unapproved. Context taint only ever holds sinks (reads are
   *  unaffected). For a genuinely fresh conversation, create a new Session. */
  newTask() {}

  /** The mode this session enforces in now: the workspace mode when the control plane has said one (it
   *  wins, both ways; monitor only while fresh and unexpired), else the `mode` given in code. */
  get mode(): "enforce" | "monitor" {
    return this.modeAndSource()[0];
  }

  modeAndSource(): ["enforce" | "monitor", WorkspaceSource] {
    const [wm, at] = this.reporter?.workspaceMode?.() ?? [null, null];
    return resolveWorkspaceMode(this.localMode, wm, at, this.clock() * 1000);   // the session's injected clock
  }

  /** Flush and stop the reporter (if any). */
  async close(): Promise<void> {
    await this.reporter?.close?.();
  }

  guard<A extends Record<string, unknown>>(action: string, fn: ToolFn<A>, opts: GuardOpts = {}) {
    return async (args: A): Promise<unknown> => {
      const argValues: Record<string, Value> = {};
      for (const [k, v] of Object.entries(args ?? {})) argValues[k] = { data: v, label: this.tracker.labelFor(v) };

      // Session taint applies to every call, source tools included (a dual-use tool can write).
      const [stepI, step] = this.planStepFor(action, argValues);
      let d = decide(action, argValues, this.policy, this.risk, {
        identity: this.identity, contextTainted: this.contextTainted, planStep: step, planChoices: this.choices,
      });
      d = this.applyHold(d);
      const key = Session.callKey(action, args as Record<string, unknown>);
      if (d.verdict === "STEP_UP") d = this.applyAllowance(d, key);
      this.decisions.push(d);

      let approved: boolean | null = null;
      if (d.verdict === "STEP_UP") {
        try {
          approved = this.onStepUp ? !!(await this.onStepUp(d)) : false;
        } catch {
          approved = false; // an approval hook that throws is a denial, never an approval
        }
        if (approved) this.inherit(d, key);
      }
      const priorFlags = [...this.contextFlags];
      // A quarantine or SOC hold is enforced in monitor mode too.
      const mode = HELD_CODES.has(String(d.reasonCode)) ? "enforce" : this.mode;
      const runs = !(mode === "enforce" && (d.verdict === "BLOCK" || (d.verdict === "STEP_UP" && !approved)));
      if (!runs) {
        this.report(d, approved, !!opts.source, priorFlags, null);
        if (d.verdict === "BLOCK") throw new BlockedError(d);
        throw new StepUpRequired(d);
      }

      if (stepI !== null && d.planned) this.planUsed.add(stepI); // a planned step runs once
      // The call runs: its decision is reported once, AFTER the result is inspected, so a single
      // evidence event carries the decision and what the call returned.
      let result: unknown;
      try {
        result = await fn(args);
      } catch (e) {
        this.report(d, approved, !!opts.source, priorFlags, null);
        throw e;
      }
      this.recordChoices(action, result);
      this.memoryWrite(action, args as Record<string, unknown>, argValues);
      const recalledUntrusted = this.memoryRecallUntrusted(action, result);
      const inspection = await this.ingestResult(result, !!opts.source || recalledUntrusted,
        recalledUntrusted ? "memory" : (opts.origin ?? `tool:${action}`));
      this.report(d, approved, !!opts.source, priorFlags, inspection);
      return result;
    };
  }

  private report(d: Decision, approved: boolean | null, source: boolean, contextFlags: string[],
                 result: ResultInspection | null) {
    if (!this.reporter) return;
    try {
      this.reporter.report(decisionEvent(this.identity, d, {
        sessionId: this.sessionId, mode: this.mode, approved, taintSource: source, result, contextFlags,
        ...this.attribution,
      }));
    } catch { /* reporting is best-effort */ }
  }

  private memoryStore(): MemoryProvenance {
    if (!this.memory) {
      try {
        const name = (this.identity || "agent").replace(/[^A-Za-z0-9_.-]/g, "-").slice(0, 80).replace(/^[.-]+|[.-]+$/g, "") || "agent";
        this.memory = new FileMemoryProvenance(`${homedir()}/.xtrom/memory/${name}.json`, fs);
      } catch {
        this.memory = new MemoryProvenance();   // no usable home (containers, serverless)
      }
    }
    return this.memory;
  }

  /** A memory write that ran: remember whether what it stored was clean or carried untrusted data. */
  private memoryWrite(action: string, args: Record<string, unknown>, argValues: Record<string, Value>): void {
    if (!(this.policy.memoryWriteActions ?? DEFAULT_MEMORY_WRITE_ACTIONS).has(action)) return;
    const tainted = this.contextTainted || Object.values(argValues).some((v) => v.label.trust === "UNTRUSTED");
    try { this.memoryStore().recordWrite({ ...args }, tainted); }
    catch { /* the tool already ran; unrecorded content reads as unknown (untrusted by default) */ }
  }

  /** Recalled memory is untrusted if any of it was written tainted or Xtrom never saw it written. */
  private memoryRecallUntrusted(action: string, result: unknown): boolean {
    if (!(this.policy.memoryReadActions ?? DEFAULT_MEMORY_READ_ACTIONS).has(action)) return false;
    try { return this.memoryStore().trustOf(result, this.policy.memoryUnknown ?? "untrusted") === "untrusted"; }
    catch { return true; }   // could not be judged: fail closed
  }

  private async ingestResult(result: unknown, source: boolean, origin: string): Promise<ResultInspection> {
    const inspection = inspectResult(result);
    for (const f of inspection.flags) this.contextFlags.add(f);
    const steering = inspection.flags.some((f) => STEERING_FLAGS.has(f));
    if (source || steering) {
      this.tracker.record(result, "UNTRUSTED", origin);
      this.contextOrigin ??= origin;
      if (this.detector) {
        try {
          const r = await this.detector.score(str(result));
          const score = Number(r.score);
          if (Number.isNaN(score)) throw new Error("detector returned NaN");
          this.risk = Math.max(this.risk, score);
        } catch {
          // Detection is advisory: never break the call path; surface via degraded/detectFailures.
          this.detectFailures += 1;
          this.degraded = true;
        }
      }
    } else if (inspection.flags.includes("secret")) {
      // A trusted tool returned a credential. An exfil firewall must catch BOTH verbatim and
      // laundered reuse, so two layers: record it TRUSTED-secret so a VERBATIM copy at an egress
      // arg hard-blocks (secret-egress), AND taint the context so a PARAPHRASED copy is stepped-up
      // at the next sink (Rule 2b). The engine ignores context taint for non-sink reads, so this
      // only gates egress/writes — no friction on ordinary reads.
      this.tracker.record(result, "TRUSTED", origin);
      this.contextOrigin ??= origin;
    }
    return inspection;
  }
}
