// Money actions (GHSA-m6mv-vw65-x5h7, GHSA-g7p6-73hv-wv2c). Strings are covered by the shared golden vectors (parity.test.ts); this adds
// what a string vector can't express, kept identical to xtrom-engine/tests/test_money.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import { assessMoney, decide, targetSignals, trusted, parseAmount, isAmountArg, type Policy } from "../src/enforce.ts";

test("readable amounts", () => {
  const cases: [unknown, number][] = [["10000", 10000], ["1,000,000", 1_000_000], ["$50,000.25", 50000.25],
    ["USD 9,999.50", 9999.5], ["9999 EUR", 9999], ["€1,234.56", 1234.56], [" 7 ", 7], [12, 12], [12.5, 12.5], [0, 0], [500n, 500]];
  for (const [raw, want] of cases) assert.equal(parseAmount(raw), want, String(raw));
});

test("unreadable amounts", () => {
  const cases: unknown[] = ["NaN", "nan", "inf", "-inf", "Infinity", "-5", "+5", "1e6", "0x10", "1_000", "12,34", "1,0000",
    ",100", "100,", "1.", ".5", "1.2.3", "10.500", "0.125", "", "   ", "USD", "$", "USD EUR", "$$5", "five", "5 dollars",
    "₹ 500", "1".repeat(65), true, false, null, undefined, -1, -0.5, NaN, Infinity, [5], { v: 5 }, -5n, 10n ** 400n];
  for (const raw of cases) assert.equal(parseAmount(raw), null, String(raw));
});

test("amount arguments are named by the token 'amount'", () => {
  for (const n of ["amount", "payment_amount", "amount_usd", "Fee-Amount"]) assert.ok(isAmountArg(n), n);
  for (const n of ["amounts", "totalamount", "iban", "value"]) assert.ok(!isAmountArg(n), n);
});

test("a long untrusted amount is rejected in linear time (CodeQL js/polynomial-redos)", () => {
  // Inner whitespace made the old regex trim quadratic: 80k characters took seconds. The amount is attacker-shaped.
  for (const s of ["1" + "\t".repeat(1_000_000) + "x", " ".repeat(1_000_000) + "5" + " ".repeat(1_000_000)]) {
    const t = performance.now();
    parseAmount(s);
    assert.ok(performance.now() - t < 250, `took ${performance.now() - t} ms`);
  }
  assert.equal(parseAmount(" \t\r\n 7 \n"), 7);
  assert.equal(parseAmount("1 \t 2"), null);
});

const pay = (args: Record<string, unknown>, extra: Partial<Policy> = {}): [string, string] => {
  const [kind, amt, cur] = assessMoney(args, { capabilities: new Set(["wire_transfer"]), ...extra } as Policy);
  return [kind, kind === "ok" ? String(amt) : cur];
};

test("amounts nested in values count (xtrom-engine/tests/test_money.py)", () => {
  class Payment { amount = 990_000; }
  const big: unknown[] = [[{ amount: 990_000 }], { batch: [{ items: [{ payment_amount: "990,000" }] }] }, { totalAmount: 990_000 },
    [new Payment()], new Map([["amount", 990_000]]), new Set([{ amount: 990_000n }]), ['{"amount": 990000}'],
    new TextEncoder().encode('{"amount": 990000}')];
  for (const payments of big) assert.deepEqual(pay({ amount: 1, payments }), ["ok", "990000"]);
  for (const amount of [true, null, undefined, [5], -5, NaN]) assert.equal(pay({ amount: 1, payments: [{ amount }] })[0], "unreadable");
  assert.deepEqual(pay({ amount: 900, lines: [{ amount: 400 }, { amount: "600" }] }), ["ok", "1000"]);
  assert.equal(pay({ payments: [{ amount: 5 }] })[0], "none");
  assert.deepEqual(pay({ amount: 5, lines: [{ currency: "KWD" }] }, { thresholdCurrency: "USD" }), ["currency", "KWD"]);
});

test("the reason says what was added up, or which argument can't be read", () => {
  const why = (args: Record<string, unknown>): string => decide("wire_transfer", Object.fromEntries(Object.entries(args).map(([k, v]) => [k, trusted(v, "user")])), { capabilities: new Set(["wire_transfer"]) } as Policy).reason;
  assert.match(why({ amount: 1, p: [{ amount: 990_000 }] }), /990000 \(nested amounts added together\) exceeds/);
  assert.match(why({ amount: 1, lines: [{ amount: "lots" }] }), /cannot be read \(in 'lines'\)/);
  assert.match(why({ amount: 1, "acct 4111111111111111": [{ amount: "lots" }] }), /cannot be read; approval/);
});

test("the band is the amount the rule compares, amountArgs included", () => {
  const args = { amount: 1, lines: [{ value: 990_000 }] };
  assert.equal(targetSignals(args, new Set(), new Set(["value"])).amount_band, "gt_10k");
  assert.equal(targetSignals(args).amount_band, "lt_100");
});

test("a structure that contains itself or is too deep can't be read", () => {
  const loop: unknown[] = [];
  loop.push(loop, loop);
  assert.equal(pay({ amount: 1, payments: loop })[0], "unreadable");
  let deep: unknown = { note: "x" };
  for (let i = 0; i < 40; i++) deep = [deep];
  assert.equal(pay({ amount: 1, payments: deep })[0], "unreadable");
});

test("a long nested text is read in linear time", () => {
  for (const memo of ["[" + "'".repeat(300_000), '["' + "\\".repeat(300_000), "[" + "{".repeat(300_000), "[" + ' "a" '.repeat(60_000), "[" + "a:".repeat(150_000)]) {
    const t = performance.now();
    pay({ amount: 1, memo });
    assert.ok(performance.now() - t < 2000, memo.slice(0, 10));
  }
});
