// Console-driven, SIGNED self-update of the local hook runtime. Security-critical: this is
// the one place the client fetches and executes new code, so the enforcement tool must not become the
// hijack vector. The trust model (see also updater.py — byte-for-byte the same):
//
//   1. DIRECTIVE ≠ ARTIFACT. The control plane only ever tells the client a *target version* + policy
//      + (approve mode) an approval. The client fetches the artifact from the trusted distribution and
//      verifies it LOCALLY against a public key PINNED IN THIS BUILD — never a key or bytes from the
//      control plane. So a fully-compromised control plane / stolen token can at worst pin you to a
//      validly-signed, published release — never arbitrary code.
//   2. VERIFY-THEN-PARSE. The manifest is signed as RAW BYTES (ES256/DER). We verify the signature over
//      the exact received bytes with the pinned key BEFORE parsing — no fragile cross-language JSON
//      canonicalization, and malformed/hostile JSON never reaches a parser until it's authenticated.
//   3. HASH PINNING. The signed manifest pins each artifact's SHA-256; the downloaded bytes are checked
//      against it before anything is applied.
//   4. FORWARD-ONLY. The client never "updates" to a version <= its current one (anti-rollback).
//   5. FAIL-CLOSED. Any verification/hash/apply failure keeps the OLD working runtime — an update can
//      never disable enforcement. The Applier does an atomic swap with a self-test + rollback.
//
// Dependency note: Node verifies ES256 with the stdlib `node:crypto` (zero extra deps). The Python port
// needs `cryptography` as an OPTIONAL extra (stdlib has no asymmetric verify); absent → auto-apply is
// disabled, fail-closed, and the console still surfaces "update available".
import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { RELEASE_KEYS } from "./updateKeys.ts";

export type UpdatePolicy = "off" | "approve" | "auto";

export interface Artifact { version: string; url: string; sha256: string }
/** issued_at: epoch seconds (freeze/rollback guard); revoked_kids: keys this manifest revokes. */
export interface Manifest { schema: number; issued_at?: number; revoked_kids?: string[]; artifacts: Record<string, Artifact>; _kid?: string }
/** The signed wrapper served at the pkgs index: base64 payload (the raw manifest JSON) + base64 DER sig,
 *  plus the `kid` of the pinned key that signed it. */
export interface SignedManifest { payload: string; sig: string; alg?: string; kid: string }
/** The client's update-trust state, kept in the local home: revoked kids + newest issued_at accepted. */
export interface UpdateTrust { revoked: string[]; last_issued_at: number }

// The pinned release KEYRING {kid: PEM} (updateKeys.ts, written by scripts/bake_update_key.py; parity with
// updater.py). Rotation = ship a build pinning old + new keys, then sign with the new kid; a manifest signed by
// a trusted key may revoke others (see nextTrust). XTROM_UPDATE_KEYS_JSON replaces it for tests and staging only.
export const PINNED_UPDATE_KEYS: Record<string, string> = (() => {
  let ring: unknown = RELEASE_KEYS;
  try {
    const override = JSON.parse(process.env.XTROM_UPDATE_KEYS_JSON || "null");
    if (override && typeof override === "object") ring = override;
  } catch { /* malformed override → the baked keyring */ }
  return Object.fromEntries(Object.entries(ring as Record<string, unknown>)
    .filter(([k, v]) => k && typeof v === "string" && v)) as Record<string, string>;
})();

/** The keyring to verify with: explicit `keys`, else the build's. */
export function pinnedKeys(keys?: Record<string, string>): Record<string, string> {
  return { ...(keys ?? PINNED_UPDATE_KEYS) };
}

export function loadTrust(path?: string): UpdateTrust {
  try {
    const t = JSON.parse(readFileSync(path as string, "utf8"));
    return { revoked: [...new Set((t.revoked ?? []).map(String))].sort() as string[], last_issued_at: Number.parseInt(t.last_issued_at, 10) || 0 };
  } catch { return { revoked: [], last_issued_at: 0 }; }
}

export function saveTrust(path: string | undefined, trust: UpdateTrust): void {
  if (!path) return;
  try { writeFileSync(path + ".new", JSON.stringify(trust), { mode: 0o600 }); renameSync(path + ".new", path); } catch { /* best-effort */ }
}

/** Trust after accepting `m`: its revocations added (never its own signing kid), newest issued_at kept.
 *  Monotonic — nothing is ever un-revoked. */
export function nextTrust(trust: UpdateTrust | undefined, m: Manifest): UpdateTrust {
  const t = trust ?? { revoked: [], last_issued_at: 0 };
  const add = (Array.isArray(m.revoked_kids) ? m.revoked_kids : []).filter((k) => typeof k === "string" && k !== (m._kid ?? ""));
  return { revoked: [...new Set([...t.revoked, ...add])].sort(), last_issued_at: Math.max(t.last_issued_at, Number.isInteger(m.issued_at) ? (m.issued_at as number) : 0) };
}

/** Lenient dotted-numeric compare — matches mediators.version_behind on the control plane. */
export function versionTuple(v: string): number[] {
  return String(v || "").split(".").map((p) => {
    let d = "";
    for (const ch of p) { if (ch >= "0" && ch <= "9") d += ch; else break; }
    return d ? parseInt(d, 10) : 0;
  });
}
export function versionBehind(reported: string, target: string): boolean {
  if (!reported || !target) return false;
  const a = versionTuple(reported), b = versionTuple(target);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? 0, y = b[i] ?? 0;
    if (x !== y) return x < y;
  }
  return false;
}

/** Verify the signed wrapper against the pinned keyring, THEN parse. Returns the Manifest (with `_kid`)
 *  or null (never throws, never parses unauthenticated bytes). No pinned key, an unknown or revoked kid,
 *  or an issued_at older than one already accepted → null (fail-closed). */
export function verifyManifest(signedJson: string, opts: { keys?: Record<string, string>; trust?: UpdateTrust } = {}): Manifest | null {
  try {
    const ring = pinnedKeys(opts.keys);
    if (!Object.keys(ring).length) return null;                 // no pinned key → verify nothing, apply nothing
    const wrapper = JSON.parse(signedJson) as SignedManifest;
    if (!wrapper || typeof wrapper.payload !== "string" || typeof wrapper.sig !== "string") return null;
    const kid = wrapper.kid;
    if (typeof kid !== "string" || !kid || !Object.hasOwn(ring, kid)) return null;      // unknown key → refuse
    const trust = opts.trust ?? { revoked: [], last_issued_at: 0 };
    if (trust.revoked.includes(kid)) return null;               // a revoked key never signs again
    const payload = Buffer.from(wrapper.payload, "base64");
    const sig = Buffer.from(wrapper.sig, "base64");
    const key = createPublicKey(ring[kid]);
    // ES256 only: a release key of any other type or curve is refused, never tried (mirrors updater.py).
    if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") return null;
    if (!cryptoVerify("sha256", payload, key, sig)) return null; // ES256 over the RAW bytes (DER sig)
    const m = JSON.parse(payload.toString("utf8")) as Manifest;  // verify-then-parse
    if (!m || typeof m !== "object" || typeof m.artifacts !== "object") return null;
    const issued = m.issued_at ?? 0;
    if (!Number.isInteger(issued) || issued < trust.last_issued_at) return null;  // older than accepted → replay
    return { ...m, _kid: kid };
  } catch {
    return null;                                                // any crypto/parse error → fail closed
  }
}

export function sha256Hex(bytes: Buffer | Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export interface UpdatePlan { mediator: string; version: string; url: string; sha256: string }

/** Only https, with a host and no credentials. Applied on the CLIENT to every update URL, the unsigned
 *  manifest URL from the directive included: the threat model assumes a compromised control plane, so a
 *  server-side check alone can't stop it pointing agents at file:, data: or http:. It doesn't judge the
 *  host: an https URL on an internal host is fetched without credentials, and used only if it's signed. */
export function secureUrl(url: unknown): boolean {
  if (typeof url !== "string" || url.length > 2048) return false;
  try {
    const u = new URL(url);
    return u.protocol === "https:" && !!u.hostname && !u.username && !u.password;
  } catch {
    return false;
  }
}

/** Decide whether to update THIS mediator, given a verified manifest and the console directive.
 *  Pure + dependency-free (the security gate, independent of crypto). Returns null = do nothing.
 *  Installs EXACTLY the operator's target: a manifest naming any other version (newer included) is
 *  ignored, so pinning a known-good version holds under "auto" too. */
export function planUpdate(
  manifest: Manifest | null, mediator: string, currentVersion: string,
  policy: UpdatePolicy, approvedTarget?: string | null, target?: string | null,
): UpdatePlan | null {
  if (!manifest || policy === "off") return null;
  const art = manifest.artifacts?.[mediator];
  if (!art || !art.version || !secureUrl(art.url) || !/^[0-9a-f]{64}$/.test(art.sha256 || "")) return null;
  if (!versionBehind(currentVersion, art.version)) return null;         // forward-only (never downgrade/equal)
  if (target != null && art.version !== target) return null;            // only the version the operator chose
  if (policy === "approve" && approvedTarget !== art.version) return null; // operator must approve THIS target
  return { mediator, version: art.version, url: art.url, sha256: art.sha256 };
}

/** OS-specific install, injected so it's testable and so the network/pip/npm swap stays out of this
 *  verified core. A real Applier downloads nothing — it receives already-verified bytes, swaps the
 *  runtime atomically with a self-test, and rolls back on failure (fail-closed). */
export interface Applier {
  apply(plan: UpdatePlan, artifact: Buffer): Promise<boolean>;
}
export interface UpdateDeps {
  fetchArtifact: (url: string) => Promise<Buffer>;
  applier: Applier;
}

/** Download → hash-pin → apply. Returns the new version on success, else null (old runtime kept). */
/** Download → hash-pin → apply. `onRefused` hears a release that was downloaded and refused (bad hash, or the
 *  applier said no), not a failed download, which is simply tried again. */
export async function applyUpdate(plan: UpdatePlan, deps: UpdateDeps, onRefused?: (version: string) => void): Promise<string | null> {
  let bytes: Buffer;
  try { bytes = await deps.fetchArtifact(plan.url); } catch { return null; }   // network: try again next run
  let ok = false;
  try {
    ok = sha256Hex(bytes) === plan.sha256 && (await deps.applier.apply(plan, bytes));   // bytes must match the signed hash
  } catch { ok = false; }                                       // never let an update failure break the agent
  if (ok) return plan.version;
  try { onRefused?.(plan.version); } catch { /* recording a refusal never breaks the check */ }
  return null;
}

// A release downloaded and refused here isn't tried again for a day (each try costs a download and a swap
// attempt). A new target is tried at once; a network error is retried on the next run. Mirrors updater.py.
export const RETRY_FAILED_AFTER_MS = 24 * 3600 * 1000;

function readFailure(path?: string): { version: string; at: number } | null {
  if (!path) return null;
  try {
    const d = JSON.parse(readFileSync(path, "utf8"));
    if (typeof d?.version === "string" && d.version && typeof d?.at === "number") return { version: d.version, at: d.at * 1000 };
  } catch { /* missing or corrupt: no failure on record */ }
  return null;
}

export function recentlyFailed(path: string | undefined, version: string, nowMs: number): boolean {
  const f = readFailure(path);
  if (!f || f.version !== version) return false;
  const age = nowMs - f.at;
  return age >= 0 && age < RETRY_FAILED_AFTER_MS;
}

export function recordFailure(path: string | undefined, version: string, nowMs: number): void {
  if (!path) return;
  try { writeFileSync(path, JSON.stringify({ version, at: nowMs / 1000 })); } catch { /* tried again next run */ }
}

/** For the heartbeat: "ready", "no_key" (no release key in this build) or "failed" (a newer release was
 *  downloaded here and refused). Node checks ES256 itself, so there is no "no_crypto" here. */
export function updateReadiness(opts: { keys?: Record<string, string>; failedPath?: string; current?: string } = {}): string {
  if (!Object.keys(pinnedKeys(opts.keys)).length) return "no_key";
  const f = readFailure(opts.failedPath);
  if (f && versionBehind(opts.current ?? "", f.version)) return "failed";
  return "ready";
}

/** End-to-end gate used by the shipper: verify the signed manifest, plan under the directive, apply.
 *  Everything network/OS is injected; the verified decision core is what's exercised in tests. */
export async function maybeUpdate(args: {
  signedManifestJson: string; mediator: string; currentVersion: string;
  policy: UpdatePolicy; approvedTarget?: string | null; keys?: Record<string, string>;
  trustPath?: string; deps: UpdateDeps; target?: string | null; onRefused?: (version: string) => void;
}): Promise<string | null> {
  // A verified manifest updates the trust file (revocations, newest issued_at) even with nothing to install.
  const trust = loadTrust(args.trustPath);
  const manifest = verifyManifest(args.signedManifestJson, { keys: args.keys, trust });
  if (manifest) saveTrust(args.trustPath, nextTrust(trust, manifest));
  const plan = planUpdate(manifest, args.mediator, args.currentVersion, args.policy, args.approvedTarget, args.target);
  if (!plan) return null;
  return applyUpdate(plan, args.deps, args.onRefused);
}

export interface Directive {
  policy?: UpdatePolicy; targets?: Record<string, string>; approved?: Record<string, string>;
  manifest_url?: string; rollout_percent?: number;
}

/** Stable canary membership: in the cohort iff a stable hash of the id falls under the rollout percent.
 *  Deterministic per id, so an agent never flips in/out of the canary between runs. */
export function inRolloutCohort(stableId: string, percent: unknown): boolean {
  let p = Number(percent);
  if (!Number.isFinite(p)) p = 100;
  if (p >= 100) return true;
  if (p <= 0) return false;
  const h = parseInt(createHash("sha256").update(String(stableId ?? "")).digest("hex").slice(0, 8), 16);
  return (h % 100) < p;
}
export interface UpdateCheckDeps extends UpdateDeps {
  fetchDirective: () => Promise<Directive>;
  fetchText: (url: string) => Promise<string>;
}

/** Orchestration the shipper calls on an interval. INERT by default: an empty pinned key (no release
 *  key baked in) short-circuits BEFORE any network, so a keyless build makes zero update traffic.
 *  Cheap/local gates first, signed-artifact fetch last. The manifest URL comes FROM the directive
 *  (operator/platform-set) — the client never guesses a distribution URL. Fully testable offline. */
export async function runUpdateCheck(args: {
  mediator: string; currentVersion: string; keys?: Record<string, string>; trustPath?: string;
  stableId?: string; deps: UpdateCheckDeps; failedPath?: string;
  clock?: () => number;   // ms; from the shipper, so this core stays clock-free (no clock → no backoff)
}): Promise<string | null> {
  try {
    if (!Object.keys(pinnedKeys(args.keys)).length) return null;   // no release key → disabled, no traffic
    const d = (await args.deps.fetchDirective()) || {};
    const policy = (d.policy ?? "approve") as UpdatePolicy;
    if (policy === "off") return null;
    const target = d.targets?.[args.mediator];
    if (!target || !versionBehind(args.currentVersion, target)) return null;   // forward-only
    if (!inRolloutCohort(args.stableId ?? "", d.rollout_percent ?? 100)) return null;  // not in the canary cohort yet
    const clock = args.clock;
    if (clock && recentlyFailed(args.failedPath, target, clock())) return null;   // refused here within the day: don't fetch it again
    if (!d.manifest_url || !secureUrl(d.manifest_url)) return null;   // no distribution configured, or not https
    const signed = await args.deps.fetchText(d.manifest_url);
    return maybeUpdate({
      signedManifestJson: signed, mediator: args.mediator, currentVersion: args.currentVersion,
      policy, approvedTarget: d.approved?.[args.mediator], keys: args.keys, trustPath: args.trustPath, deps: args.deps,
      target, onRefused: clock ? (v) => recordFailure(args.failedPath, v, clock()) : undefined,
    });
  } catch {
    return null;                                              // an update check must never break the shipper
  }
}
