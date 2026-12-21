// Cross-engine parity gate: the TS engine must reproduce the Python reference engine exactly —
// (1) on the shared golden vectors every engine is gated on, and (2) on a seeded differential fuzz
// that also covers what the golden file can't (context taint, balanced mode, policy variants).
// Skips (not fails) when the monorepo's Python engine isn't next to this package.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { decide, type Policy, type Value } from "../src/index.ts";

const ENGINE = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "xtrom-engine");
const GOLDEN = join(ENGINE, "fuzz_golden.json");
const havePython = existsSync(join(ENGINE, "xtrom", "core.py")) && spawnSync("python3", ["--version"]).status === 0;

type WireArg = { k: string; v: unknown; trust: "" | "TRUSTED" | "UNTRUSTED"; secret?: boolean; origin?: string;
  lineage?: string; links?: string[] };

function toArgs(args: WireArg[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  args.forEach((a, i) => {
    out[a.k] = a.trust === "" ? a.v
      : ({ data: a.v, label: { trust: a.trust, isSecret: !!a.secret, origin: a.origin ?? `fuzz:${i}`,
        ...(a.lineage !== undefined ? { lineage: a.lineage } : {}), ...(a.links ? { links: a.links } : {}) } } satisfies Value);
  });
  return out;
}

type Tuning = { untrusted_content_stepup?: boolean; known_destinations?: string[];
  transfer_stepup_threshold?: number; destructive_actions?: string[]; financial_actions?: string[]; amount_args?: string[]; threshold_currency?: string; pii_egress?: Record<string, string>;
  allowlisted_reads?: boolean; fetch_actions?: string[] };

function fixedPolicy(failClosed: boolean, tuning?: Tuning): Policy {
  return {
    capabilities: new Set(["read_file", "wire_transfer", "http_post", "send_email", "list_dir", "rds_delete", "custom_write", "ghost_action", "remember"]),
    sensitivity: { read_file: 0, list_dir: 0, remember: 0, http_post: 1, custom_write: 1, send_email: 2, wire_transfer: 2, rds_delete: 2 },
    allowlistHosts: new Set(["api.trusted.example"]), env: "prod", version: "fuzz", failClosed,
    untrustedContentStepup: !!tuning?.untrusted_content_stepup,
    knownDestinations: new Set(tuning?.known_destinations ?? []),
    transferStepupThreshold: tuning?.transfer_stepup_threshold,
    destructiveActions: new Set(tuning?.destructive_actions ?? []),
    financialActions: new Set(tuning?.financial_actions ?? []),
    amountArgs: new Set(tuning?.amount_args ?? []),
    thresholdCurrency: tuning?.threshold_currency,
    piiEgress: tuning?.pii_egress,
    allowlistedReads: !!tuning?.allowlisted_reads,
    fetchActions: new Set(tuning?.fetch_actions ?? []),
  };
}

test("golden vectors: identical verdicts to the Python/Go/Rust engines", { skip: !existsSync(GOLDEN) && "fuzz_golden.json not present" }, () => {
  const golden = JSON.parse(readFileSync(GOLDEN, "utf8"));
  assert.ok(golden.vectors.length >= 20);
  for (const v of golden.vectors) {
    const d = decide(v.action, toArgs(v.args), fixedPolicy(v.fail_closed ?? true, v.tuning), v.risk ?? 0);
    assert.equal(d.verdict, v.expected_verdict, v.note);
  }
});

// ── seeded differential fuzz ────────────────────────────────────────────────────────────────
function rng(seed: number) {
  return () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; };
}
const ACTIONS = ["read_file", "list_dir", "http_post", "http_fetch", "send_email", "wire_transfer", "rds_delete",
  "git_commit", "kms_decrypt", "execute_shell", "custom_write", "ghost_action", "get_secret", "terraform_apply", "query_ledger"];
const KEYS = ["url", "to", "host", "endpoint", "body", "amount", "recipient_email", "note", "channel", "subject",
  "message_id", "comment_ref"];
const VALUES: unknown[] = [
  "https://api.trusted.example/x", "http://a@b@api.trusted.example", "ftp://api.trusted.example/x", "https://evil.example/c",
  "api.trusted.example", "ops@corp.example", "AKIA0123456789ABCDEF", "password=hunter2", "aws_secret_access_key",
  "hello world", "", "42500", "9999", "1_000_000", "inf", "0x10", "nan", " 12000 ", 12001, 5,
  "Q9x7Lm2Vt8Rz4Kp1Wn6Yb3Hc5Jd0Fg", "known-dest", "https://user:pw@api.trusted.example/p",
];
const ORIGINS = ["tool:http_fetch", "file:/etc/passwd", "web:evil.example", "mcp:slack", "rag:https://x/y",
  "AKIA0123456789ABCDEF", "Tool:X", "session:abc, file:x", "unlabeled:body", "a".repeat(40), "", "x:y:z"];
const pick = <T>(r: () => number, xs: readonly T[]): T => xs[Math.floor(r() * xs.length)];

const LINEAGE_CHOICES = ["", "user", "known", "delegated", "typed", "free", "bogus"];
const LINK_CHOICES = [[], [], [], ["evil.example"], ["API.trusted.example"], ["evil.example", "api.trusted.example"]];

interface Case {
  action: string; args: WireArg[]; risk: number; context_tainted: boolean; plan_actions: string[] | null;
  policy: { fail_closed: boolean; env: string; balanced: boolean; exempt: string[]; known: string[]; allow: string[]; caps_all: boolean };
}

function genCases(n: number, seed: number): Case[] {
  const r = rng(seed);
  const cases: Case[] = [];
  for (let i = 0; i < n; i++) {
    const nargs = Math.floor(r() * 4);
    const used = new Set<string>();
    const args: WireArg[] = [];
    for (let j = 0; j < nargs; j++) {
      const k = pick(r, KEYS);
      if (used.has(k)) continue;
      used.add(k);
      const a: WireArg = { k, v: pick(r, VALUES), trust: pick(r, ["", "TRUSTED", "TRUSTED", "UNTRUSTED"] as const), secret: r() < 0.25, origin: pick(r, ORIGINS) };
      const lineage = pick(r, LINEAGE_CHOICES);
      if (lineage) a.lineage = lineage;
      const links = pick(r, LINK_CHOICES);
      if (links.length) a.links = links;
      args.push(a);
    }
    if (r() < 0.06) args.splice(0, args.length, { k: "amount", v: pick(r, ["42500", "1_000_000", "inf", "0x10", "9999", 12001, " 12000 ", "nan"]), trust: "TRUSTED", secret: false, origin: "user:input" });
    const action = args[0]?.k === "amount" && args.length === 1 ? "wire_transfer" : pick(r, ACTIONS);
    cases.push({
      action, args, risk: pick(r, [0, 0, 0.39, 0.4, 0.74, 0.75, 1]), context_tainted: r() < 0.4,
      plan_actions: r() < 0.6 ? null : ACTIONS.filter(() => r() < 0.4),
      policy: {
        fail_closed: r() < 0.8, env: r() < 0.8 ? "prod" : "dev", balanced: r() < 0.4,
        exempt: r() < 0.3 ? ["git_commit", "http_post"] : [], known: r() < 0.3 ? ["known-dest", "ops@corp.example"] : [],
        allow: r() < 0.85 ? ["api.trusted.example"] : [], caps_all: r() < 0.85,
      },
    });
  }
  return cases;
}

const PY = String.raw`
import json, sys
from xtrom.core import Engine, Policy, Value, Label, Trust, DEFAULT_SENSITIVITY, Sensitivity
out = []
for line in sys.stdin:
    c = json.loads(line)
    p = c["policy"]
    caps = set(c["all_actions"]) if p["caps_all"] else {"read_file", "http_post", "send_email"}
    sens = dict(DEFAULT_SENSITIVITY); sens["custom_write"] = Sensitivity.MEDIUM
    pol = Policy(capabilities=caps, allowlist_hosts=set(p["allow"]), env=p["env"], sensitivity=sens,
                 fail_closed=p["fail_closed"], version="diff", context_taint_exempt=set(p["exempt"]),
                 untrusted_content_stepup=p["balanced"], known_destinations=set(p["known"]))
    args = {}
    for i, a in enumerate(c["args"]):
        if a["trust"] == "":
            args[a["k"]] = a["v"]
        else:
            t = Trust.UNTRUSTED if a["trust"] == "UNTRUSTED" else Trust.TRUSTED
            args[a["k"]] = Value(a["v"], Label(t, bool(a["secret"]), a["origin"], lineage=a.get("lineage", ""),
                                             links=tuple(a.get("links") or ())))
    pa = c.get("plan_actions")
    d = Engine(pol, identity="diff").authorize(c["action"], args, risk=c["risk"], context_tainted=c["context_tainted"],
                                               plan_actions=None if pa is None else frozenset(pa))
    out.append({"verdict": d.verdict.value, "reason_code": d.reason_code, "layer": d.layer, "sink_class": d.sink_class,
                "tainted": d.tainted, "taint_sources": list(d.taint_sources), "secret_in_args": d.secret_in_args,
                "context_tainted": d.context_tainted, "call_only": d.call_only, "steer": d.steer, "arg": d.arg})
print(json.dumps(out))
`;

test("differential fuzz: 4000 seeded cases match the Python engine field-for-field", { skip: !havePython && "python reference engine not available" }, () => {
  const cases = genCases(Number(process.env.XTROM_FUZZ_N ?? 4000), Number(process.env.XTROM_FUZZ_SEED ?? 0x5eed));
  const res = spawnSync("python3", ["-c", PY], {
    input: cases.map((c) => JSON.stringify({ ...c, all_actions: ACTIONS })).join("\n"),
    env: { ...process.env, PYTHONPATH: ENGINE }, maxBuffer: 64 * 1024 * 1024, encoding: "utf8",
  });
  assert.equal(res.status, 0, res.stderr);
  const expected = JSON.parse(res.stdout);
  const seen = new Set<string>();
  cases.forEach((c, i) => {
    const sens: Record<string, number> = { read_file: 0, query_ledger: 0, list_dir: 0, git_commit: 1, http_fetch: 1,
      send_email: 2, http_post: 2, wire_transfer: 2, kms_decrypt: 2, execute_shell: 2, rds_delete: 2,
      kubectl_delete: 2, terraform_apply: 2, custom_write: 1 };
    const policy: Policy = {
      capabilities: new Set(c.policy.caps_all ? ACTIONS : ["read_file", "http_post", "send_email"]),
      allowlistHosts: new Set(c.policy.allow), env: c.policy.env, sensitivity: sens, failClosed: c.policy.fail_closed,
      version: "diff", contextTaintExempt: new Set(c.policy.exempt), untrustedContentStepup: c.policy.balanced,
      knownDestinations: new Set(c.policy.known),
    };
    const d = decide(c.action, toArgs(c.args), policy, c.risk, { identity: "diff", contextTainted: c.context_tainted,
      planActions: c.plan_actions });
    const got = { verdict: d.verdict, reason_code: d.reasonCode, layer: d.layer, sink_class: d.sinkClass, tainted: d.tainted,
      taint_sources: d.taintSources, secret_in_args: d.secretInArgs, context_tainted: d.contextTainted,
      call_only: !!d.callOnly, steer: d.steer ?? "", arg: d.arg ?? "" };
    assert.deepEqual(got, expected[i], `case ${i}: ${JSON.stringify(c)}`);
    seen.add(d.reasonCode);
  });
  // The fuzz must actually exercise every rule, or "parity" is vacuous.
  for (const code of ["scope.deny", "ifc.untrusted_to_sink", "egress.secret_non_allowlisted", "egress.secret_to_durable_sink",
    "policy.destructive_prod_stepup", "policy.transfer_threshold_stepup", "ifc.context_tainted_stepup",
    "ifc.untrusted_content_stepup", "risk.high_block", "risk.elevated_stepup", "policy.allow",
    "ifc.free_text_value", "ifc.unrequested_action"]) {
    assert.ok(seen.has(code), `fuzz never reached ${code}`);
  }
});

// The built-in action tables match xtrom-engine/builtin_actions.json (written from the Python reference;
// the gateway and the Rust bundle loader check the same file).
test("built-in action tables match the other engines", { skip: !existsSync(join(ENGINE, "builtin_actions.json")) && "builtin_actions.json not present" }, async () => {
  const { DEFAULT_SENSITIVITY, EGRESS_ACTIONS, DESTRUCTIVE_ACTIONS, SINK_ACTIONS, WRITE_VERBS } = await import("../src/enforce.ts");
  const want = JSON.parse(readFileSync(join(ENGINE, "builtin_actions.json"), "utf8"));
  const sorted = (xs: Iterable<string>) => [...xs].sort();
  assert.deepEqual({ ...DEFAULT_SENSITIVITY }, want.sensitivity);
  assert.deepEqual(sorted(EGRESS_ACTIONS), want.egress);
  assert.deepEqual(sorted(DESTRUCTIVE_ACTIONS), want.destructive);
  assert.deepEqual(sorted(SINK_ACTIONS), want.sinks);
  assert.deepEqual(sorted(WRITE_VERBS), want.write_verbs);
});
