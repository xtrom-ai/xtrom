// Signed self-update — the security-critical core. Mirrors the Python updater tests.
import { strict as assert } from "node:assert";
import { test } from "node:test";
import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import {
  applyUpdate, inRolloutCohort, maybeUpdate, planUpdate, runUpdateCheck, secureUrl, sha256Hex, verifyManifest, versionBehind,
  type Applier, type UpdateCheckDeps, type UpdateDeps,
} from "../src/local/updater.ts";

test("inRolloutCohort is stable, bounded, and canaries ~percent of ids", () => {
  assert.equal(inRolloutCohort("host-a", 100), true);
  assert.equal(inRolloutCohort("host-a", 0), false);
  assert.equal(inRolloutCohort("host-a", 50), inRolloutCohort("host-a", 50));   // stable per id
  assert.equal(inRolloutCohort("host-a", "bad"), true);                          // bad percent → 100
  let ins = 0; for (let i = 0; i < 1000; i++) if (inRolloutCohort(`h${i}`, 10)) ins++;
  assert.ok(ins > 50 && ins < 170, `~10% expected, got ${ins}`);
});

// A throwaway release keypair for the tests (the real public half is pinned at build time).
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const KEYS = { "rel-1": publicKey.export({ type: "spki", format: "pem" }).toString() };

const ARTIFACT = Buffer.from("fake-sdk-ts-tarball-bytes");
const ART_SHA = sha256Hex(ARTIFACT);

function signedManifest(over = {}, key = privateKey): string {
  const manifest = {
    schema: 1,
    artifacts: { "sdk-ts": { version: "0.4.0", url: "https://console.xtrom.ai/pkgs/npm/x-0.4.0.tgz", sha256: ART_SHA } },
    ...over,
  };
  const payload = Buffer.from(JSON.stringify(manifest));
  const sig = cryptoSign("sha256", payload, key); // ES256/DER
  return JSON.stringify({ payload: payload.toString("base64"), sig: sig.toString("base64"), alg: "ES256", kid: "rel-1" });
}

const okDeps = (): UpdateDeps => ({
  fetchArtifact: async () => ARTIFACT,
  applier: { apply: async () => true } as Applier,
});

test("verifyManifest accepts a correctly-signed manifest and rejects tampering", () => {
  assert.ok(verifyManifest(signedManifest(), { keys: KEYS })?.artifacts["sdk-ts"].version === "0.4.0");
  // wrong key
  const other = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  assert.equal(verifyManifest(signedManifest({}, other), { keys: KEYS }), null);
  // tampered payload (flip a byte) with the original signature
  const w = JSON.parse(signedManifest());
  const p = Buffer.from(w.payload, "base64"); p[10] ^= 0xff; w.payload = p.toString("base64");
  assert.equal(verifyManifest(JSON.stringify(w), { keys: KEYS }), null);
  // no pinned key → verify nothing (auto-update inert, fail-closed)
  assert.equal(verifyManifest(signedManifest(), { keys: {} }), null);
  // garbage never reaches a parser as trusted
  assert.equal(verifyManifest("not json", { keys: KEYS }), null);
});

test("planUpdate is forward-only and gated by the console policy", () => {
  const m = verifyManifest(signedManifest(), { keys: KEYS });
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "auto")?.version, "0.4.0");
  assert.equal(planUpdate(m, "sdk-ts", "0.4.0", "auto"), null);      // already current
  assert.equal(planUpdate(m, "sdk-ts", "0.5.0", "auto"), null);      // never downgrade
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "off"), null);       // policy off
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "approve"), null);   // approve requires a matching approval
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "approve", "0.3.9"), null); // approval for a different target
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "approve", "0.4.0")?.version, "0.4.0");
  assert.equal(planUpdate(m, "sdk-py", "0.1.0", "auto"), null);      // no artifact for this mediator
  assert.ok(versionBehind("0.2.1", "0.3.0") && !versionBehind("0.3.0", "0.3.0"));
});

test("applyUpdate enforces the signed hash and fails closed", async () => {
  const m = verifyManifest(signedManifest(), { keys: KEYS })!;
  const plan = planUpdate(m, "sdk-ts", "0.3.1", "auto")!;
  assert.equal(await applyUpdate(plan, okDeps()), "0.4.0");         // hash matches → applied
  // artifact bytes don't match the signed sha256 → refuse, keep old
  assert.equal(await applyUpdate(plan, { fetchArtifact: async () => Buffer.from("evil"), applier: { apply: async () => true } }), null);
  // applier (atomic swap/self-test) fails → old runtime kept
  assert.equal(await applyUpdate(plan, { fetchArtifact: async () => ARTIFACT, applier: { apply: async () => false } }), null);
  // a throwing fetch never breaks the agent
  assert.equal(await applyUpdate(plan, { fetchArtifact: async () => { throw new Error("net down"); }, applier: { apply: async () => true } }), null);
});

test("maybeUpdate end-to-end: a compromised directive can't force arbitrary code", async () => {
  // auto policy + valid signed manifest → applies the signed, hash-pinned target
  assert.equal(await maybeUpdate({
    signedManifestJson: signedManifest(), mediator: "sdk-ts", currentVersion: "0.3.1",
    policy: "auto", keys: KEYS, deps: okDeps(),
  }), "0.4.0");
  // an attacker-supplied manifest (signed with the WRONG key) is refused even with policy auto
  const other = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey;
  assert.equal(await maybeUpdate({
    signedManifestJson: signedManifest({}, other), mediator: "sdk-ts", currentVersion: "0.3.1",
    policy: "auto", keys: KEYS, deps: okDeps(),
  }), null);
});

test("runUpdateCheck is inert without a pinned key and respects the directive", async () => {
  const checkDeps = (over: Partial<UpdateCheckDeps> = {}): UpdateCheckDeps => ({
    fetchDirective: async () => ({ policy: "auto", targets: { "sdk-ts": "0.4.0" }, approved: {}, manifest_url: "https://x/m.json" }),
    fetchText: async () => signedManifest(),
    fetchArtifact: async () => ARTIFACT,
    applier: { apply: async () => true } as Applier,
    ...over,
  });
  // No pinned key → disabled, and NO network at all (the directive fetch must not even be called).
  let touched = false;
  assert.equal(await runUpdateCheck({
    mediator: "sdk-ts", currentVersion: "0.3.1", keys: {},
    deps: checkDeps({ fetchDirective: async () => { touched = true; return {}; } }),
  }), null);
  assert.equal(touched, false, "a keyless build makes zero update traffic");
  // With a key: auto + newer target + valid signed manifest → applies
  assert.equal(await runUpdateCheck({
    mediator: "sdk-ts", currentVersion: "0.3.1", keys: KEYS, deps: checkDeps(),
  }), "0.4.0");
  // policy off → no-op; target not newer → no-op (never fetches the manifest)
  assert.equal(await runUpdateCheck({ mediator: "sdk-ts", currentVersion: "0.3.1", keys: KEYS,
    deps: checkDeps({ fetchDirective: async () => ({ policy: "off", targets: { "sdk-ts": "0.4.0" }, manifest_url: "u" }) }) }), null);
  let fetchedManifest = false;
  assert.equal(await runUpdateCheck({ mediator: "sdk-ts", currentVersion: "0.4.0", keys: KEYS,
    deps: checkDeps({ fetchText: async () => { fetchedManifest = true; return signedManifest(); } }) }), null);
  assert.equal(fetchedManifest, false, "forward-only gate short-circuits before fetching the manifest");
});

test("key rotation, monotonic revocation and replay protection (parity with updater.py)", async () => {
  const { loadTrust, nextTrust } = await import("../src/local/updater.ts");
  const { mkdtempSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const kp = () => { const k = generateKeyPairSync("ec", { namedCurve: "P-256" }); return { priv: k.privateKey, pem: k.publicKey.export({ type: "spki", format: "pem" }).toString() }; };
  const oldK = kp(), newK = kp();
  const keys = { "rel-1": oldK.pem, "rel-2": newK.pem };
  const art = (v: string, extra = {}) => ({ schema: 1, issued_at: Number(v.replaceAll(".", "")),
    artifacts: { "sdk-ts": { version: v, url: `https://pkgs.example/x-${v}.tgz`, sha256: ART_SHA } }, ...extra });
  const signed = (m: object, priv: unknown, kid?: string) => {
    const payload = Buffer.from(JSON.stringify(m));
    return JSON.stringify({ payload: payload.toString("base64"), sig: cryptoSign("sha256", payload, priv as never).toString("base64"), ...(kid ? { kid } : {}) });
  };
  assert.equal(verifyManifest(signed(art("0.4.0"), oldK.priv, "rel-1"), { keys })?._kid, "rel-1");
  assert.equal(verifyManifest(signed(art("0.4.0"), oldK.priv, "rel-9"), { keys }), null);   // unknown kid
  assert.equal(verifyManifest(signed(art("0.4.0"), oldK.priv, "rel-2"), { keys }), null);   // wrong key for kid
  assert.equal(verifyManifest(signed(art("0.4.0"), oldK.priv), { keys }), null);            // a wrapper must name its key

  const trustPath = join(mkdtempSync(join(tmpdir(), "xtrom-upd-")), "update-trust.json");
  const applied: string[] = [];
  const deps: UpdateDeps = { fetchArtifact: async () => ARTIFACT, applier: { apply: async (p) => { applied.push(p.version); return true; } } };
  const rotate = signed(art("0.5.0", { revoked_kids: ["rel-1", "rel-2"] }), newK.priv, "rel-2");
  assert.equal(await maybeUpdate({ signedManifestJson: rotate, mediator: "sdk-ts", currentVersion: "0.4.0", policy: "auto", keys, trustPath, deps }), "0.5.0");
  assert.deepEqual(loadTrust(trustPath), { revoked: ["rel-1"], last_issued_at: 50 });           // no self-revocation
  assert.equal(await maybeUpdate({ signedManifestJson: signed(art("0.6.0"), oldK.priv, "rel-1"), mediator: "sdk-ts",
    currentVersion: "0.5.0", policy: "auto", keys, trustPath, deps }), null);                     // revoked key refused
  assert.equal(verifyManifest(signed(art("0.4.0"), newK.priv, "rel-2"), { keys, trust: loadTrust(trustPath) }), null);  // replay
  assert.deepEqual(applied, ["0.5.0"]);
  assert.deepEqual(nextTrust(loadTrust(trustPath), { schema: 1, artifacts: {}, _kid: "rel-2", issued_at: 60 }).revoked, ["rel-1"]);
});

test("only the operator's target is installed, never just the newest", () => {
  const m = verifyManifest(signedManifest({ artifacts: { "sdk-ts": { version: "0.5.0", url: "https://console.xtrom.ai/pkgs/npm/x.tgz", sha256: ART_SHA } } }), { keys: KEYS });
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "auto", null, "0.4.0"), null);              // pinned to 0.4.0
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "auto", null, "0.5.0")?.version, "0.5.0");
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "approve", "0.5.0", "0.4.0"), null);
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "approve", "0.5.0", "0.5.0")?.version, "0.5.0");
});

test("update URLs must be https on the client", () => {
  for (const ok of ["https://console.xtrom.ai/pkgs/update-manifest.json", "https://pkgs.example.com:8443/m.json"]) assert.ok(secureUrl(ok), ok);
  for (const bad of ["http://console.xtrom.ai/m.json", "file:///etc/passwd", "data:,{}", "ftp://x/m", "https://u:p@x/m", "", null, 42, "https://x/" + "a".repeat(3000)]) {
    assert.equal(secureUrl(bad), false, String(bad));
  }
  const m = verifyManifest(signedManifest({ artifacts: { "sdk-ts": { version: "0.4.0", url: "http://console.xtrom.ai/x.tgz", sha256: ART_SHA } } }), { keys: KEYS });
  assert.equal(planUpdate(m, "sdk-ts", "0.3.1", "auto", null, "0.4.0"), null, "a signed but non-https artifact URL is never planned");
});

test("a non-https manifest URL from the directive is never fetched", async () => {
  const fetched: string[] = [];
  for (const url of ["http://internal.example/m.json", "file:///etc/passwd", "https://u:p@x/m.json"]) {
    const out = await runUpdateCheck({
      mediator: "sdk-ts", currentVersion: "0.3.1", keys: KEYS,
      deps: { ...okDeps(), fetchDirective: async () => ({ policy: "auto", targets: { "sdk-ts": "0.4.0" }, manifest_url: url }),
        fetchText: async (u) => { fetched.push(u); return "{}"; } } as UpdateCheckDeps,
    });
    assert.equal(out, null);
  }
  assert.deepEqual(fetched, []);
});

test("a release key that isn't P-256 is refused, never tried", () => {
  // An RSA key that really did sign the manifest is still refused: only ES256 (P-256) release keys count.
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsaRing = { "rel-1": rsa.publicKey.export({ type: "spki", format: "pem" }).toString() };
  assert.equal(verifyManifest(signedManifest({}, rsa.privateKey), { keys: rsaRing }), null);
  // So is another curve.
  const k1 = generateKeyPairSync("ec", { namedCurve: "secp256k1" });
  const k1Ring = { "rel-1": k1.publicKey.export({ type: "spki", format: "pem" }).toString() };
  assert.equal(verifyManifest(signedManifest({}, k1.privateKey), { keys: k1Ring }), null);
});

test("update downloads: https on every hop, capped bodies", async () => {
  const { fetchPublic } = await import("../src/local/shipper.ts");
  const res = (status: number, body = "", headers: Record<string, string> = {}) =>
    new Response(status >= 300 && status < 400 ? null : body, { status, headers });
  // a redirect to http is refused
  await assert.rejects(fetchPublic("https://a.example/m", 1000, 100, (async () => res(302, "", { location: "http://a.example/m" })) as typeof fetch));
  // a redirect to https is followed
  let n = 0;
  const hop = (async () => (n++ === 0 ? res(302, "", { location: "https://cdn.example/m" }) : res(200, "ok"))) as typeof fetch;
  assert.equal((await fetchPublic("https://a.example/m", 1000, 100, hop)).toString(), "ok");
  // an oversized body is refused, declared or not
  await assert.rejects(fetchPublic("https://a.example/m", 1000, 4, (async () => res(200, "too big")) as typeof fetch));
  await assert.rejects(fetchPublic("https://a.example/m", 1000, 4, (async () => res(200, "x", { "content-length": "999" })) as typeof fetch));
  // a non-https start is refused before any request
  let called = false;
  await assert.rejects(fetchPublic("file:///etc/passwd", 1000, 100, (async () => { called = true; return res(200, "x"); }) as typeof fetch));
  assert.equal(called, false);
});

test("selftest: a fresh hook denies the canonical tainted exfiltration, whatever XTROM_* says", async () => {
  const { blocksCanonicalAttack } = await import("../src/local/selftest.ts");
  const before = { mode: process.env.XTROM_MODE, dev: process.env.XTROM_DEV_OVERRIDES };
  process.env.XTROM_MODE = "monitor"; process.env.XTROM_DEV_OVERRIDES = "1";
  try {
    assert.equal(await blocksCanonicalAttack(), true);
    assert.equal(process.env.XTROM_MODE, "monitor", "the caller's environment is restored");
  } finally {
    if (before.mode === undefined) delete process.env.XTROM_MODE; else process.env.XTROM_MODE = before.mode;
    if (before.dev === undefined) delete process.env.XTROM_DEV_OVERRIDES; else process.env.XTROM_DEV_OVERRIDES = before.dev;
  }
});

test("a refused release isn't retried for a day, a network error is, and the heartbeat says failed (parity with updater.py)", async () => {
  const { mkdtempSync, existsSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { recentlyFailed, updateReadiness, RETRY_FAILED_AFTER_MS } = await import("../src/local/updater.ts");
  const failedPath = join(mkdtempSync(join(tmpdir(), "xtrom-upd-")), "update-failed.json");
  let down = true, fetched = 0, applied = 0;
  const check = () => runUpdateCheck({
    mediator: "sdk-ts", currentVersion: "0.3.1", keys: KEYS, failedPath, clock: Date.now,
    deps: {
      fetchDirective: async () => ({ policy: "auto", targets: { "sdk-ts": "0.4.0" }, manifest_url: "https://x/m.json" }),
      fetchText: async () => signedManifest(),
      fetchArtifact: async () => { fetched++; if (down) throw new Error("offline"); return ARTIFACT; },
      applier: { apply: async () => { applied++; return false; } } as Applier,   // the self-test fails
    },
  });
  assert.equal(await check(), null); assert.equal(existsSync(failedPath), false, "a download error isn't a refusal");
  down = false;
  assert.equal(await check(), null); assert.equal(applied, 1, "tried again, downloaded, refused");
  assert.equal(updateReadiness({ keys: KEYS, failedPath, current: "0.3.1" }), "failed");
  assert.equal(updateReadiness({ keys: KEYS, failedPath, current: "0.4.0" }), "ready");
  assert.equal(updateReadiness({ keys: {}, failedPath, current: "0.3.1" }), "no_key");
  assert.equal(await check(), null); assert.equal(fetched, 2, "not downloaded again within the day");
  assert.equal(recentlyFailed(failedPath, "0.4.1", Date.now()), false, "a new target is tried at once");
  assert.equal(recentlyFailed(failedPath, "0.4.0", Date.now() + RETRY_FAILED_AFTER_MS + 1000), false);
});
