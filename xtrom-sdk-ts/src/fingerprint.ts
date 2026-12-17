// A short fingerprint of the policy an SDK enforces, reported in its heartbeat (policy_fingerprint).
//
// An SDK's policy lives in code and usually has no version, so the fleet couldn't tell which policy an instance runs or
// spot two instances of one agent running different ones. The fingerprint is a SHA-256 of the decision settings,
// canonicalised (sets sorted, object keys sorted), so the same policy gives the same fingerprint in every process.
//
// Secret material never goes in: secretFingerprints and the version label are left out, and only the listed decision
// settings are read. It is comparable between instances of the same SDK (the Python SDK fills defaults differently).
// Never throws: a policy that can't be read gives "".
import { createHash } from "node:crypto";
import type { Policy } from "./enforce.ts";

/** The decision settings, by their Policy field names. Never secretFingerprints, never version. */
export const FINGERPRINT_FIELDS = Object.freeze([
  "capabilities", "allowlistHosts", "env", "sensitivity", "failClosed", "contextTaintExempt", "untrustedContentStepup",
  "destinationArgs", "knownDestinations", "memoryWriteActions", "memoryReadActions", "memoryUnknown",
  "transferStepupThreshold", "destructiveActions", "financialActions", "amountArgs", "thresholdCurrency", "piiEgress",
  "directoryTools", "allowlistedReads", "fetchActions",
] as const);

function norm(v: unknown): unknown {
  if (v === undefined || v === null) return null;
  if (v instanceof Set) return [...v].map(norm).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  if (Array.isArray(v)) return v.map(norm);
  if (v instanceof Map) return norm(Object.fromEntries(v));
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    return Object.fromEntries(Object.keys(o).sort().map((k) => [k, norm(o[k])]));
  }
  if (typeof v === "number" && !Number.isFinite(v)) throw new Error("non-finite number");
  return v;
}

/** `pf_` and the first 16 hex digits of the SHA-256 of the policy's decision settings; "" if it can't be read. */
export function policyFingerprint(policy: Policy | null | undefined): string {
  try {
    if (!policy) return "";
    const p = policy as unknown as Record<string, unknown>;
    const doc: Record<string, unknown> = {};
    for (const f of FINGERPRINT_FIELDS) doc[f] = norm(p[f]);
    return "pf_" + createHash("sha256").update(JSON.stringify(norm(doc))).digest("hex").slice(0, 16);
  } catch {
    return "";
  }
}
