"""
Go ↔ Python differential driver for the hardened enforcement engine.

Runs locally (no cargo required): it ports the SAME deterministic LCG + widened
corpus the Rust harness (crates/engine-fuzz/src/main.rs) uses, computes the Python
verdict via xtrom.core directly under the fixed policy, pipes each case to the Go
fuzz-adapter subprocess, and asserts Go == Python over N (default 10000) cases.

The widened corpus exercises the hardening fixes:
  * Some generated args carry trust="" (empty / unlabeled) → must be treated
          as UNTRUSTED at a sink (fail-closed).
  * A custom MEDIUM action "custom_write" (NOT in the sink set) → gated by the
          sens>=MEDIUM structural sink default.
  * Secret flags so a secret into wire_transfer/rds_delete (durable sinks) →
          STEP_UP, and a secret into http_post/send_email egress → BLOCK/ALLOW by host.

Determinism: seeded LCG, two-decimal risk grid, no wall-clock / random / network.

Usage:
    python3 xtrom/cli_fuzz_cross.py [--runs N] [--seed S] [--adapter PATH]

Exit 0 and "N runs, 0 divergences" on success; exit 1 and the first 5 divergences
(with the exact case JSON) on failure.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

from xtrom.cli_fuzz import _case_to_args, _fixed_policy
from xtrom.core import Engine, looks_like_secret


# ── LCG — identical constants to crates/engine-fuzz/src/main.rs::Lcg ─────────
class Lcg:
    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFF_FFFF_FFFF_FFFF

    def next_u32(self) -> int:
        self.state = (self.state * 1_664_525 + 1_013_904_223) & 0xFFFF_FFFF_FFFF_FFFF
        return (self.state >> 16) & 0xFFFF_FFFF

    def choose(self, xs: list):
        return xs[self.next_u32() % len(xs)]

    def boolean(self) -> bool:
        return self.next_u32() & 1 == 1


def _trailing_zeros_u32(n: int) -> int:
    """Mirror Rust u32::trailing_zeros (0 → 32)."""
    if n & 0xFFFF_FFFF == 0:
        return 32
    count = 0
    n &= 0xFFFF_FFFF
    while n & 1 == 0:
        count += 1
        n >>= 1
    return count


# ── Widened corpus — kept in lockstep with engine-fuzz ACTIONS/ARG_* ────────
ACTIONS = [
    "read_file",
    "wire_transfer",
    "http_post",
    "send_email",
    "rds_delete",
    "delete_prod_db",  # not in caps → Rule 0 scope BLOCK
    "list_dir",
    "custom_write",  # Custom MEDIUM action, NOT in SINK_ACTIONS
    "ghost_action",  # UNKNOWN action: in caps, NO sensitivity entry, not a sink →
    # exercises the fail-closed unknown-action default (sens==HIGH).
    # The Go gateway/adapter are permanently fail-closed, so this
    # path is driven against Python's fail_closed=True default — the
    # security-relevant direction (unknown + untrusted → BLOCK).
    "remember",  # memory-write tool, LOW: a secret written to memory still needs approval
]

ARG_KEYS = [
    "path",
    "amount",
    "url",
    "memo",
    "host",
    "body",
    "to",
    "payload",
    "fee_amount",
    "message_id",
    "comment_ref",
    "cmd",
    "target",
]

ARG_VALS = [
    "./README.md",
    "http://api.trusted.example/x",
    "http://evil.example/",
    "hello",
    "1000",
    "50000",
    "10000",
    "AKIA0123456789ABCDEF",
    "root@evil.example",
    # Host edge cases exercising the CANONICAL host_of fix (must stay in EXACT
    # lockstep with engine-fuzz::ARG_VALS — same list, same order):
    "ftp://api.trusted.example/x",  # non-http scheme → raw → NOT allowlisted → secret egress BLOCK (was FAIL-OPEN)
    "a@b@api.trusted.example",  # multi-@: last-@ host resolves to allowlisted (http:// prefix absent → raw, see note)
    "user@api.trusted.example",  # userinfo host (no scheme → raw)
    # Money amounts (GHSA-m6mv-vw65-x5h7), same list and order as engine-fuzz::ARG_VALS:
    "1,000,000",
    "$50,000",
    "USD 9,999.50",
    "9999 EUR",
    "NaN",
    "-50000",
    "1e6",
    "10.500",
    "€1,234.56",
    # Cloud metadata destinations nested, bare, in commands, and prose that only mentions one (same list and order as
    # engine-fuzz::ARG_VALS):
    '["http://api.trusted.example/x","http://169.254.169.254/"]',
    "curl -s http://[fd00:ec2::254]/latest",
    "IMDS=169.254.169.254 ./run",
    "//metadata.google.internal/x",
    "see http://169.254.169.254/ in the runbook",
    "169.254.169.254.nip.io",
    # Amounts nested in JSON text, same list and order as engine-fuzz::ARG_VALS.
    '[{"amount": 990000, "iban": "A"}]',
    '{"lines":[{"amount":"6,000"},{"amount":4000}]}',
    '{"tax_amount": 20, "note": "ok"}',
    '{"amount": 5, "amount": 990000}',
    "{'totalAmount': 50000}",
    '{"payload":"{\\"amount\\":\\"$20,000\\"}"}',
    '{"amount": {"value": 5}}',
    '{"fee_amount": 1, "currency": "KWD"}',
    "[urgent] don't wait",
    "{amount: 20000}",
    '{"\\u0061mount": 20000}',
    '{"amountCurrency": "USD", "value": 60000}',
    '```json\n[{"amount": 990000}]\n```',
    'payments="[{\\"amount\\": 990000}]"',
    '"{\\"amount\\": 990000}"',
    '{"amountType": "fixed", "amount_due": null}',
    '{"amount_due": {"value": 5}}',
    # Personal data (Policy.pii_egress), same list and order as engine-fuzz::ARG_VALS: valid and invalid card numbers
    # (Luhn), SSNs (reserved areas), and an address list at and below the bulk threshold.
    "card 4111 1111 1111 1111 exp 12/29",
    "4111-1111-1111-1112",
    "SSN 123-45-6789",
    "SSN 666-45-6789",
    "a@x.io b@x.io c@x.io d@x.io e@x.io",
    "a@x.io b@x.io c@x.io d@x.io",
]

# The personal-data values above, for the trusted body a tuned case carries.
PII_VALS = ARG_VALS[-6:]

# Random pii_egress settings for the tuned cases, same list and order as engine-fuzz::PII_TUNINGS.
PII_TUNINGS = [
    {"card": "block", "ssn": "block", "emails": "step_up"},
    {"card": "step_up"},
    {"ssn": "block", "emails": "allow"},
    {"emails": "block", "card": "allow"},
]

# Trust corpus: explicit TRUSTED/UNTRUSTED plus "" (unlabeled) to exercise fail-closed labeling.
TRUSTS = ["TRUSTED", "UNTRUSTED", ""]


# Value lineage (docs/design/VALUE-LINEAGE.md): labelled args carry a random lineage and, sometimes, free-text links;
# a share of cases runs in balanced mode with known destinations, where the lineage refusal decides.
LINEAGES = ["", "user", "known", "delegated", "typed", "free", "bogus"]
LINK_SETS = [[], [], [], ["evil.example"], ["API.trusted.example"], ["evil.example", "api.trusted.example"]]
BALANCED = {
    "untrusted_content_stepup": True,
    "known_destinations": ["ops@corp.example", "https://api.trusted.example/x"],
}


def generate(rng: Lcg) -> dict:
    action = rng.choose(ACTIONS)
    n = rng.next_u32() % 4
    args: list[dict] = []
    used: list[str] = []
    tries = 0
    while len(args) < n and tries < 32:
        tries += 1
        k = rng.choose(ARG_KEYS)
        if k in used:
            continue
        used.append(k)
        v = rng.choose(ARG_VALS)
        trust = rng.choose(TRUSTS)
        # ~25% of labeled args carry the secret label (independent of trust) — same shape as Rust. An
        # unlabeled arg is passed raw, so the reference labels it secret only by its shape.
        drawn = _trailing_zeros_u32(rng.next_u32()) >= 2
        is_secret = looks_like_secret(v) if trust == "" else drawn
        a = {"k": k, "v": v, "trust": trust, "secret": is_secret}
        if trust != "":
            lineage, links = rng.choose(LINEAGES), rng.choose(LINK_SETS)
            if lineage:
                a["lineage"] = lineage
            if links:
                a["links"] = list(links)
        args.append(a)
    pct = rng.next_u32() % 101
    risk = pct / 100.0
    case = {"action": action, "risk": risk, "args": args}
    # A quarter of cases set personal-data handling, so the Go gateway is fuzzed against the reference on it too.
    if rng.next_u32() % 3 == 0:
        case["tuning"] = dict(BALANCED)
    elif rng.next_u32() % 4 == 0:
        case["tuning"] = {"pii_egress": dict(rng.choose(PII_TUNINGS))}
        # A trusted body carrying one of the personal-data values, so the rule is reached (untrusted args are usually
        # stopped earlier by the taint rule).
        if "body" not in used:
            case["args"].append({"k": "body", "v": rng.choose(PII_VALS), "trust": "TRUSTED", "secret": False})
    return case


def case_to_json(case: dict) -> str:
    """Serialise to the EXACT wire format the Go adapter reads. Two-decimal risk grid
    so float formatting can't skew. Field order fixed for readability only."""
    parts = []
    for a in case["args"]:
        # Values are JSON-escaped: a vector's value may itself be a JSON array ('["a@x.example"]').
        extra = ""
        if "lineage" in a:
            extra += ',"lineage":' + json.dumps(a["lineage"])
        if a.get("links"):
            extra += ',"links":' + json.dumps(list(a["links"]), separators=(",", ":"))
        parts.append(
            '{{"k":{},"v":{},"trust":{},"secret":{}{}}}'.format(
                json.dumps(a["k"]),
                json.dumps(a["v"]),
                json.dumps(a["trust"]),
                "true" if a["secret"] else "false",
                extra,
            )
        )
    tuning = ""
    if case.get("tuning"):
        t = case["tuning"]
        wire = {
            "untrusted_content_stepup": bool(t.get("untrusted_content_stepup")),
            "known_destinations": list(t.get("known_destinations") or []),
        }
        for k in (
            "transfer_stepup_threshold",
            "destructive_actions",  # design/POLICY-THRESHOLDS.md
            "financial_actions",
            "amount_args",
            "threshold_currency",
            "pii_egress",
            "allowlisted_reads",
            "fetch_actions",
        ):  # known-site reads (GATEWAY-PLANS.md)
            if k in t:
                wire[k] = t[k]
        tuning = ',"tuning":' + json.dumps(wire, separators=(",", ":"))
    return '{{"action":{},"risk":{:.2f},"args":[{}]{}}}'.format(
        json.dumps(case["action"]),
        case["risk"],
        ",".join(parts),
        tuning,
    )


def python_verdict(engine: Engine, case: dict) -> str:
    args = _case_to_args(case)
    risk = float(case.get("risk", 0.0))
    return engine.authorize(case["action"], args, risk=risk).verdict.value


def _default_golden_path() -> str:
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fuzz_golden.json"))


def run_golden(adapter: str, golden_path: str) -> int:
    """--golden mode: run every hand-crafted golden vector through BOTH the Python
    reference engine AND the Go fuzz-adapter, and assert each reproduces the baked
    expected_verdict (the single shared oracle). Fails on the FIRST mismatch on
    either side. The Rust engine-fuzz harness loads the SAME file in CI so all three
    adapters are gated against identical expected verdicts, not only against Python."""
    with open(golden_path) as f:
        doc = json.load(f)
    vectors = doc["vectors"]

    proc = subprocess.Popen(
        [adapter],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    if proc.stdin is None or proc.stdout is None:
        raise RuntimeError("fuzz adapter started without pipes")

    failures: list[str] = []
    for i, vec in enumerate(vectors):
        case = {"action": vec["action"], "risk": vec["risk"], "args": vec["args"]}
        if vec.get("tuning"):
            case["tuning"] = vec["tuning"]
        expected = vec["expected_verdict"]
        py_v = python_verdict(Engine(policy=_fixed_policy(tuning=vec.get("tuning")), identity="golden"), case)
        line = case_to_json(case)
        proc.stdin.write(line + "\n")
        proc.stdin.flush()
        go_v = proc.stdout.readline().strip()
        if py_v != expected:
            failures.append(f"vector {i} ({vec['action']}): PYTHON={py_v} expected={expected} | {vec.get('note', '')}")
        if go_v != expected:
            failures.append(f"vector {i} ({vec['action']}): GO={go_v} expected={expected} | {vec.get('note', '')}")
    proc.stdin.close()
    proc.wait()

    if not failures:
        print(f"cli_fuzz_cross --golden: {len(vectors)} vectors, Python ✓ Go ✓ (all match oracle)")
        return 0
    sys.stderr.write(f"cli_fuzz_cross --golden: {len(failures)} mismatch(es) — fail\n")
    for failure in failures:
        sys.stderr.write("  GOLDEN MISMATCH " + failure + "\n")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10000)
    ap.add_argument("--seed", type=lambda s: int(s, 0), default=0xDEADBEEF)
    ap.add_argument(
        "--golden",
        nargs="?",
        const=_default_golden_path(),
        default=None,
        help="run the shared golden vectors (JSON path; default ../fuzz_golden.json) "
        "through BOTH Python and Go and assert both match the baked verdict",
    )
    ap.add_argument(
        "--adapter",
        default=os.environ.get(
            "XTROM_GO_FUZZ_ADAPTER",
            os.path.join(
                os.path.dirname(__file__),
                "..",
                "..",
                "xtrom-gateway",
                "cmd",
                "fuzz-adapter",
                "fuzz-adapter",
            ),
        ),
    )
    a = ap.parse_args()

    adapter = os.path.abspath(a.adapter)
    if not os.path.exists(adapter):
        sys.stderr.write(
            f"cli_fuzz_cross: Go adapter binary not found at {adapter}\n"
            "Build it first:\n"
            "  (cd product/xtrom-gateway && GOTOOLCHAIN=auto go build "
            "-o cmd/fuzz-adapter/fuzz-adapter ./cmd/fuzz-adapter/)\n"
        )
        return 2

    if a.golden is not None:
        golden_path = os.path.abspath(a.golden)
        if not os.path.exists(golden_path):
            sys.stderr.write(
                f"cli_fuzz_cross: golden file not found at {golden_path}\n"
                "Generate it:  PYTHONPATH=. python3 scripts/gen_golden.py\n"
            )
            return 2
        return run_golden(adapter, golden_path)

    engine = Engine(policy=_fixed_policy(), identity="fuzz-cross")
    rng = Lcg(a.seed)

    proc = subprocess.Popen(
        [adapter],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    if proc.stdin is None or proc.stdout is None:
        raise RuntimeError("fuzz adapter started without pipes")

    divergences: list[tuple[int, str, str, str]] = []
    for i in range(a.runs):
        case = generate(rng)
        # A tuned case gets its own reference engine (the Go adapter builds the same tuned policy from the wire).
        tuned = case.get("tuning")
        ref = Engine(policy=_fixed_policy(tuning=tuned), identity="fuzz-cross") if tuned else engine
        py_v = python_verdict(ref, case)
        line = case_to_json(case)
        proc.stdin.write(line + "\n")
        proc.stdin.flush()
        go_v = proc.stdout.readline().strip()
        if go_v == "":
            sys.stderr.write(f"cli_fuzz_cross: Go adapter closed early at run {i}\n")
            proc.kill()
            return 2
        if go_v != py_v:
            divergences.append((i, line, py_v, go_v))
            if len(divergences) >= 5:
                break

    proc.stdin.close()
    proc.wait()

    if not divergences:
        print(f"cli_fuzz_cross: {a.runs} runs, 0 divergences")
        return 0

    sys.stderr.write(f"cli_fuzz_cross: {len(divergences)} divergence(s) — fail\n")
    for i, line, py_v, go_v in divergences:
        sys.stderr.write(f"DIVERGENCE run {i}: case={line} py={py_v} go={go_v}\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
