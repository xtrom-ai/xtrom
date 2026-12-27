import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { Session, StepUpRequired, BlockedError, defaultPolicy, matchAllowance } from "../src/index.ts";

test("matching reproduces every golden vector (parity with the engine reference)", () => {
  const g = JSON.parse(readFileSync(new URL("../../xtrom-engine/allowance_golden.json", import.meta.url), "utf8"));
  assert.ok(g.vectors.length > 0);
  for (const v of g.vectors) {
    const got = matchAllowance(v.allowances, v.hold, g.now, new Set(v.spent ?? []));
    assert.equal(got ? got.id : null, v.want, v.note);
  }
});

function session(asked: string[], opts: Record<string, unknown> = {}, approve = true) {
  const p = defaultPolicy();
  p.allowlistHosts = new Set(["api.github.com"]);
  const s = new Session("svc-x", { policy: p, onStepUp: (d) => { asked.push(d.reasonCode); return approve; }, ...opts });
  const fetch = s.guard("http_fetch", async () => "release notes for v2", { source: true, origin: "web" });
  const post = s.guard("http_post", async () => "SENT");
  return { s, fetch, post };
}

test("an approval covers repeats of the same call in the session, and nothing else", async () => {
  const asked: string[] = [];
  const { s, fetch, post } = session(asked);
  await fetch({ url: "https://docs.example/notes" });
  for (let i = 0; i < 3; i++) await post({ url: "https://api.github.com/issues", body: "weekly summary" });
  assert.deepEqual(asked, ["ifc.context_tainted_stepup"]);
  assert.deepEqual(s.decisions.slice(-2).map((d) => d.reasonCode), ["approval.allowance", "approval.allowance"]);
  await post({ url: "https://hooks.slack.com/x", body: "weekly summary" });
  assert.equal(asked.length, 2);
  // Different content to the approved destination: the human never saw it, so it is asked about.
  await post({ url: "https://api.github.com/issues", body: "a different message" });
  assert.equal(asked.length, 3);
});

test("destination inheritance is opt-in and covers other content to that destination", async () => {
  const asked: string[] = [];
  const { fetch, post } = session(asked, { inheritApprovals: "destination" });
  await fetch({ url: "https://docs.example/notes" });
  await post({ url: "https://api.github.com/issues", body: "weekly summary" });
  await post({ url: "https://api.github.com/issues", body: "a different message" });
  assert.equal(asked.length, 1);
});

test("inheritance can be switched off, and a denial covers nothing", async () => {
  const asked: string[] = [];
  const off = session(asked, { inheritApprovals: false });
  await off.fetch({ url: "https://docs.example/notes" });
  await off.post({ url: "https://api.github.com/issues", body: "status ok #7" });
  await off.post({ url: "https://api.github.com/issues", body: "status ok #7" });
  assert.equal(asked.length, 2);
  const denied: string[] = [];
  const no = session(denied, {}, false);
  await no.fetch({ url: "https://docs.example/notes" });
  for (let i = 0; i < 2; i++) {
    await assert.rejects(() => no.post({ url: "https://api.github.com/issues", body: "status ok #7" }),
      (e: unknown) => e instanceof StepUpRequired);
  }
  assert.equal(denied.length, 2);
  assert.equal(no.s.allowances.length, 0);
});

test("allowances from the control plane let a held call run; a block is never converted", async () => {
  const asked: string[] = [];
  const probe = session([], {}, false);
  await probe.fetch({ url: "https://docs.example/notes" });
  await assert.rejects(() => probe.post({ url: "https://api.github.com/issues", body: "status ok #7" }));
  const destFp = probe.s.decisions.at(-1)!.target!.to_fp!;
  const win = { id: "al_1111111111111111", action: "http_post", scope: "window" as const, dest_fp: destFp,
    data: "context", expires_at: Date.now() / 1000 + 600 };
  const { fetch, post } = session(asked, { allowances: [win] });
  await fetch({ url: "https://docs.example/notes" });
  assert.equal(await post({ url: "https://api.github.com/issues", body: "status ok #7" }), "SENT");
  assert.deepEqual(asked, []);
  await assert.rejects(() => post({ url: "https://api.github.com/issues", body: "release notes for v2" }),
    (e: unknown) => e instanceof BlockedError);
});

test("a standing approval never covers a payment above the threshold (GHSA-g7p6-73hv-wv2c)", async () => {
  const asked: string[] = [];
  const { s, fetch } = session(asked, { inheritApprovals: "destination" });
  const wire = s.guard("wire_transfer", async () => "PAID");
  const pay = async (amount: unknown) => {
    const before = asked.length;
    await wire({ to: "acme-supplier", amount });
    return asked.length - before;
  };
  await fetch({ url: "https://docs.example/notes" });
  assert.deepEqual([await pay(50), await pay(60)], [1, 0]);
  assert.deepEqual([await pay(990_000), await pay("lots")], [1, 1]);
  assert.deepEqual([...new Set(asked)], ["ifc.context_tainted_stepup"]);
  assert.deepEqual([await pay(990_000), await pay(990_001)], [0, 1]);
});
