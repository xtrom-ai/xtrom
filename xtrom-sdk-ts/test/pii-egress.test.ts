// Personal data leaving (core.Policy.pii_egress). The string cases are shared golden vectors (parity.test.ts); this
// adds what a vector can't express, kept identical to xtrom-engine/tests/test_pii_egress.py.
import { test } from "node:test";
import assert from "node:assert/strict";
import { piiEgressVerdict } from "../src/enforce.ts";

test("the strictest action wins and an unknown value blocks", () => {
  const cases: [Record<string, string> | undefined, string[], string][] = [
    [{}, ["card"], "allow"],
    [{ card: "block" }, [], "allow"],
    [{ card: "block" }, ["ssn"], "allow"],
    [{ card: "step_up", ssn: "block" }, ["card", "ssn"], "block"],
    [{ card: "step_up" }, ["card", "emails"], "step_up"],
    [{ card: "allow" }, ["card"], "allow"],
    [{ card: "deny" }, ["card"], "block"],
    [{ card: "" }, ["card"], "block"],
    [undefined, ["card"], "allow"],
  ];
  for (const [m, classes, want] of cases) assert.equal(piiEgressVerdict(m, classes), want, JSON.stringify([m, classes]));
});
