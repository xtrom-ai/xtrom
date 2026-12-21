// Allowances: a human approval for a held call (STEP_UP), scoped so the same kind of call isn't held
// again (design/APPROVAL-ALLOWANCES.md). Parity with xtrom-engine/xtrom/allowances.py, gated on
// ../xtrom-engine/allowance_golden.json.
//
// Consulted only after the engine returns STEP_UP, never for a BLOCK. Covers the same tool, the same
// destination and the same or cleaner data, and always expires.

export type Scope = "call" | "session" | "window";
export type DataCondition = "clean" | "context" | "untrusted";

export interface Allowance {
  id: string;
  action: string;
  scope: Scope;
  dest_fp?: string;
  data: DataCondition | string;
  session_id?: string;
  call_fp?: string;
  expires_at: number; // epoch seconds
  revoked_at?: number;
  uses_left?: number;
}

export interface Hold {
  action: string;
  reason_code: string;
  dest_fp?: string;
  session_id?: string;
  call_fp?: string;
  tainted?: boolean;
  context_tainted?: boolean;
  /** An untrusted deciding value other than the destination: only an approval of this exact call covers it. */
  call_only?: boolean;
}

export const COVERABLE: Readonly<Record<string, readonly Scope[]>> = Object.freeze({
  "ifc.untrusted_content_stepup": ["call", "session", "window"],
  "ifc.context_tainted_stepup": ["call", "session", "window"],
  "policy.destructive_prod_stepup": ["call", "session", "window"],
  "policy.transfer_threshold_stepup": ["call"],
  "egress.secret_to_durable_sink": ["call"],
  "egress.pii_stepup": ["call"],
});
const DATA_RANK: Readonly<Record<string, number>> = { clean: 0, context: 1, untrusted: 2 };
const SCOPE_ORDER: Readonly<Record<string, number>> = { call: 0, session: 1, window: 2 };
export const APPROVAL_REASON_CODE = "approval.allowance";
export const APPROVAL_LAYER = "L4:approval";

export function dataCondition(h: Hold): DataCondition {
  if (h.tainted) return "untrusted";
  if (h.context_tainted) return "context";
  return "clean";
}

/** The live allowance covering `hold`, narrowest scope first, or null. `spent`: call allowances
 *  already used locally. `now` is epoch seconds. */
export function matchAllowance(allowances: readonly Allowance[], hold: Hold, now: number,
                               spent: ReadonlySet<string> = new Set()): Allowance | null {
  const scopes = COVERABLE[hold.reason_code ?? ""];
  if (!scopes) return null;
  const cond = DATA_RANK[dataCondition(hold)];
  const sorted = [...allowances].sort((a, b) =>
    (SCOPE_ORDER[a.scope] ?? 9) - (SCOPE_ORDER[b.scope] ?? 9) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  for (const a of sorted) {
    if (a.revoked_at || !(Number(a.expires_at) > now)) continue;
    if (a.action !== hold.action || !scopes.includes(a.scope)) continue;
    if (hold.call_only !== undefined && hold.call_only !== false && a.scope !== "call") continue; // fail closed
    if (!(a.data in DATA_RANK) || DATA_RANK[a.data] < cond) continue;     // same or cleaner data only
    if (a.scope === "call") {
      if (hold.call_fp && a.call_fp === hold.call_fp && !spent.has(a.id) && (a.uses_left ?? 1) > 0) return a;
      continue;
    }
    if (!a.dest_fp || a.dest_fp !== hold.dest_fp) continue;               // a wider scope names a destination
    if (a.scope === "session" && (!a.session_id || a.session_id !== hold.session_id)) continue;
    return a;
  }
  return null;
}
