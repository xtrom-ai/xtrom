// The signed enforcement directive, as the SDK checks it. Mirrors xtrom_sdk/directive.py (control plane:
// app/directive.py; the gateway does the same in settings_cache.go).
//
// The ingest response carries `directive`: {payload (base64), kid, alg, sig}, ES256 over the canonical JSON of
// {schema, tenant, enforcement_enabled, enforcement_kill_expires_at, workspace_mode, signed_at}. With
// XTROM_POLICY_VERIFY_KEY (the PEM from GET /v1/signing-keys, or a path to it) and XTROM_TENANT set, the
// workspace mode comes ONLY from a directive that verifies, is for this tenant and is no older than the last
// one accepted; anything else means enforce. Without the key the mode is taken from the response over TLS.
import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { readFileSync } from "node:fs";

export const DIRECTIVE_SCHEMA = "xtrom.directive/1";

export class DirectiveVerifier {
  private minSignedAt = 0;
  private readonly pem: string;
  private readonly tenant: string;
  private readonly kid: string;
  constructor(pem: string, tenant: string, kid = "") {
    this.pem = pem; this.tenant = tenant; this.kid = kid;
  }

  /** The verified payload, or null. Never throws, never parses unauthenticated bytes. */
  verify(envelope: unknown): Record<string, unknown> | null {
    try {
      if (!envelope || typeof envelope !== "object") return null;
      const e = envelope as Record<string, unknown>;
      if (e.alg !== "ES256" || typeof e.payload !== "string" || typeof e.sig !== "string") return null;
      if (this.kid && e.kid !== this.kid) return null;
      const payload = Buffer.from(e.payload, "base64");
      if (!cryptoVerify("sha256", payload, createPublicKey(this.pem), Buffer.from(e.sig, "base64"))) return null;
      const d = JSON.parse(payload.toString("utf8"));
      if (!d || typeof d !== "object" || d.schema !== DIRECTIVE_SCHEMA || d.tenant !== this.tenant) return null;
      if (!Number.isInteger(d.signed_at) || d.signed_at < this.minSignedAt) return null;   // a replay
      this.minSignedAt = d.signed_at;
      return d;
    } catch {
      return null;
    }
  }
}

let cached: { key: string; v: DirectiveVerifier } | null = null;

/** The process's verifier, or null when XTROM_POLICY_VERIFY_KEY is unset. A key without XTROM_TENANT can't
 *  bind the directive to this workspace, so it verifies nothing (monitor is never honoured). */
export function directiveVerifierFromEnv(env: NodeJS.ProcessEnv = process.env): DirectiveVerifier | null {
  let pem = (env.XTROM_POLICY_VERIFY_KEY ?? "").trim();
  if (!pem) return null;
  if (!pem.startsWith("-----BEGIN")) {
    try { pem = readFileSync(pem, "utf8"); } catch { pem = ""; }
  }
  const tenant = (env.XTROM_TENANT ?? "").trim() || "\0no-tenant", kid = (env.XTROM_POLICY_VERIFY_KID ?? "").trim();
  const key = [pem, tenant, kid].join("\n");
  if (!cached || cached.key !== key) cached = { key, v: new DirectiveVerifier(pem, tenant, kid) };
  return cached.v;
}
