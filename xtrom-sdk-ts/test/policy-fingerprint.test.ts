// policyFingerprint: which policy an SDK instance enforces, reported in its heartbeat. Kept identical in spirit to
// xtrom-sdk-python/tests/test_policy_fingerprint.py: same policy → same fingerprint, any decision setting changed → a
// different one, secrets and the version label never go in.
import { test } from "node:test";
import assert from "node:assert/strict";
import { FINGERPRINT_FIELDS, policyFingerprint } from "../src/fingerprint.ts";
import { DecisionReporter } from "../src/reporter.ts";
import type { Policy } from "../src/enforce.ts";

const pol = (extra: Partial<Policy> = {}): Policy =>
  ({ capabilities: new Set(["read_file", "http_post"]), allowlistHosts: new Set(["api.example.com"]), env: "prod", ...extra });

test("the same policy gives the same fingerprint whatever the set order", () => {
  const a = pol();
  const b = pol({ capabilities: new Set(["http_post", "read_file"]) });
  assert.equal(policyFingerprint(a), policyFingerprint(b));
  assert.match(policyFingerprint(a), /^pf_[0-9a-f]{16}$/);
});

test("every decision setting changes it", () => {
  const base = policyFingerprint(pol());
  for (const change of [
    { capabilities: new Set(["read_file"]) }, { allowlistHosts: new Set(["evil.example"]) }, { env: "dev" },
    { untrustedContentStepup: true }, { transferStepupThreshold: 500 }, { financialActions: new Set(["create_payment"]) },
    { piiEgress: { card: "block" } }, { sensitivity: { read_file: 2 } },
  ] as Partial<Policy>[]) assert.notEqual(policyFingerprint(pol(change)), base, JSON.stringify(Object.keys(change)));
});

test("secrets and the version label never go in", () => {
  assert.ok(!(FINGERPRINT_FIELDS as readonly string[]).includes("secretFingerprints"));
  assert.ok(!(FINGERPRINT_FIELDS as readonly string[]).includes("version"));
  const q = pol({ version: "v9", secretFingerprints: new Set(["deadbeef".repeat(8)]) } as Partial<Policy>);
  assert.equal(policyFingerprint(pol()), policyFingerprint(q));
});

test("an unreadable policy gives nothing rather than throwing", () => {
  const odd = { get capabilities() { throw new Error("boom"); } } as unknown as Policy;
  assert.equal(policyFingerprint(odd), "");
  assert.equal(policyFingerprint(null), "");
});

test("the heartbeat reports it and follows a policy change", () => {
  const rep = new DecisionReporter("https://cp.example.test", "t", { intervalMs: 0, heartbeatInterval: 0 });
  assert.equal(rep.heartbeatEvent().policy_fingerprint, undefined);   // nothing attached
  let current = pol();
  rep.attachPolicy(() => current);
  const first = rep.heartbeatEvent().policy_fingerprint;
  assert.match(String(first), /^pf_/);
  current = pol({ env: "dev" });
  assert.notEqual(rep.heartbeatEvent().policy_fingerprint, first);
  rep.attachPolicy(() => { throw new Error("source broke"); });
  assert.equal(rep.heartbeatEvent().policy_fingerprint, undefined);   // a broken source never breaks the beat
});
