// Money actions (GHSA-m6mv-vw65-x5h7). Strings are covered by the shared golden vectors (parity.test.ts); this adds
// what a string vector can't express, kept identical to xtrom-engine/tests/test_money.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseAmount, isAmountArg } from "../src/enforce.ts";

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
