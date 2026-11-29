// With XTROM_POLICY_VERIFY_KEY and XTROM_TENANT, the SDK takes monitor only from the signed directive on the
// ingest response (src/directive.ts, mirrors xtrom_sdk/directive.py).
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { DirectiveVerifier, DIRECTIVE_SCHEMA, directiveVerifierFromEnv } from "../src/directive.ts";
import { parseWorkspaceMode } from "../src/workspace.ts";

const MONITOR = { mode: "monitor", expires_at: "2030-01-01T00:00:00Z" } as const;
const ENFORCE = { mode: "enforce", expires_at: null };
const key = () => generateKeyPairSync("ec", { namedCurve: "P-256" });

function env(priv: ReturnType<typeof key>["privateKey"], o: { tenant?: string; at?: number; schema?: string; wm?: unknown } = {}) {
  const body = Buffer.from(JSON.stringify({ enforcement_enabled: true, enforcement_kill_expires_at: null,
    schema: o.schema ?? DIRECTIVE_SCHEMA, signed_at: o.at ?? 100, tenant: o.tenant ?? "demo", workspace_mode: o.wm ?? MONITOR }));
  return { payload: body.toString("base64"), kid: "k1", alg: "ES256", sig: sign("sha256", body, priv).toString("base64") };
}

test("monitor is taken only from a valid signed directive", () => {
  const k = key(), pem = k.publicKey.export({ type: "spki", format: "pem" }) as string;
  const v = new DirectiveVerifier(pem, "demo");
  // An accepted answer says who is held (design/CONTAINMENT-ENFORCEMENT.md); an unverifiable one doesn't.
  assert.deepEqual(parseWorkspaceMode({ workspace_mode: MONITOR, directive: env(k.privateKey) }, v), { ...MONITOR, held: {} });
  assert.deepEqual(parseWorkspaceMode({ workspace_mode: MONITOR }, v), ENFORCE);                        // unsigned
  assert.deepEqual(parseWorkspaceMode({ directive: env(key().privateKey, { at: 200 }) }, v), ENFORCE);    // wrong key
  assert.deepEqual(parseWorkspaceMode({ directive: env(k.privateKey, { tenant: "other", at: 200 }) }, v), ENFORCE);
  assert.deepEqual(parseWorkspaceMode({ directive: env(k.privateKey, { schema: "xtrom.bundle/2", at: 200 }) }, v), ENFORCE);
  const t = env(k.privateKey, { at: 300 });
  const b = JSON.parse(Buffer.from(t.payload, "base64").toString());
  b.workspace_mode.expires_at = "2099-01-01T00:00:00Z";
  assert.deepEqual(parseWorkspaceMode({ directive: { ...t, payload: Buffer.from(JSON.stringify(b)).toString("base64") } }, v), ENFORCE);
  assert.deepEqual(parseWorkspaceMode({ directive: env(k.privateKey, { at: 400, wm: ENFORCE }) }, v), { ...ENFORCE, held: {} });
  assert.deepEqual(parseWorkspaceMode({ directive: env(k.privateKey, { at: 150 }) }, v), ENFORCE);       // a replay
  assert.deepEqual(parseWorkspaceMode({ workspace_mode: MONITOR }, null), { ...MONITOR, held: {} });      // no key: as before
});

test("the verifier comes from the environment; a key without a tenant binds nothing", () => {
  const k = key(), pem = k.publicKey.export({ type: "spki", format: "pem" }) as string;
  assert.equal(directiveVerifierFromEnv({}), null);
  assert.deepEqual(parseWorkspaceMode({ directive: env(k.privateKey) }, directiveVerifierFromEnv({ XTROM_POLICY_VERIFY_KEY: pem, XTROM_TENANT: "demo" })), { ...MONITOR, held: {} });
  assert.deepEqual(parseWorkspaceMode({ directive: env(k.privateKey, { at: 500 }) }, directiveVerifierFromEnv({ XTROM_POLICY_VERIFY_KEY: pem })), ENFORCE);
});
