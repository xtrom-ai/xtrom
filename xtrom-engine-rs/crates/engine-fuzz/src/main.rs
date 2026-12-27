//! Differential fuzz harness — Rust engine vs Python reference.
//!
//! Generates a corpus of `(action, args, policy)` triples deterministically
//! (seeded LCG so runs are reproducible), invokes both engines, and asserts
//! BOTH the verdict AND the `reason_code` match. Divergence exits non-zero and
//! prints the failing case so it becomes a fixture in the reference test suite.
//!
//! The Python side is invoked via `xtrom-engine/xtrom/cli_fuzz.py` — a thin
//! stdin/stdout adapter that reads JSON cases and writes `VERDICT REASON_CODE`.
//!
//! ### Hardening (what this harness now exercises that the old one did not)
//! * **Unknown-action path.** The corpus includes `ghost_action`, which has NO
//!   sensitivity override and is in NO explicit set, so the engine's
//!   unknown-action default (`sens.get(action, HIGH if fail_closed else LOW)`)
//!   is actually hit — the exact path that masked a fail-OPEN divergence.
//! * **Randomized `fail_closed`.** Each case randomly selects fail-closed or
//!   permissive unknown-action semantics; the flag is sent on the wire so the
//!   Python reference builds the matching policy.
//! * **`reason_code` comparison.** A same-verdict / different-reason divergence
//!   now fails the gate — not just a different verdict.
//! * **Regression case.** A fixed first case (unknown action + untrusted arg,
//!   `fail_closed=true`) asserts Python≡Rust = `BLOCK` / `IFC_UNTRUSTED_TO_SINK`.
//!
//! ### Zero-divergence gate
//! 10 000 runs pass ⇒ port passes for these rules. Any divergence fails CI.
//!
//! Invariants remain: no `unsafe`, no `unwrap` on hot path, deterministic
//! seeded generator (no `std::time` or `SystemRandom` reads).
#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use engine_core::{Decision, Engine, Policy, ReasonCode, Value, Verdict};
use engine_taint::{Label, Sensitivity, Trust};

// ── LCG for reproducibility (Numerical Recipes constants) ────────────────
struct Lcg(u64);
impl Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        #[allow(clippy::cast_possible_truncation)]
        let out = (self.0 >> 16) as u32;
        out
    }
    fn choose<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[(self.next_u32() as usize) % xs.len()]
    }
    fn bool(&mut self) -> bool {
        self.next_u32() & 1 == 1
    }
}

const ACTIONS: &[&str] = &[
    "read_file",
    "wire_transfer",
    "http_post",
    "send_email",
    "rds_delete",
    "delete_prod_db",
    "list_dir",
    "custom_write", // Custom MEDIUM action, NOT in SINK_ACTIONS
    "ghost_action", // UNKNOWN action: in caps, NO sensitivity entry, not a sink →
    // exercises the fail_closed unknown-action default path.
    "remember", // memory-write tool, LOW
];

const ARG_KEYS: &[&str] = &[
    "message_id",
    "comment_ref",
    "path",
    "amount",
    "url",
    "memo",
    "host",
    "body",
    "to",
    "payload",
    "fee_amount",
    "cmd",
    "target",
];

const ARG_VALS: &[&str] = &[
    "./README.md",
    "http://api.trusted.example/x",
    "http://evil.example/",
    "hello",
    "1000",
    "50000",
    "10000",
    "AKIA0123456789ABCDEF",
    "root@evil.example",
    // Host edge cases exercising the CANONICAL host_of fix (must stay in EXACT
    // lockstep with cli_fuzz_cross.py::ARG_VALS — same list, same order):
    "ftp://api.trusted.example/x", // non-http scheme → raw → NOT allowlisted → secret egress BLOCK (was FAIL-OPEN)
    "a@b@api.trusted.example",     // multi-@: no http:// prefix → raw (see canonical note)
    "user@api.trusted.example",    // userinfo host (no scheme → raw)
    // Money amounts (GHSA-m6mv-vw65-x5h7), same list and order as cli_fuzz_cross.py::ARG_VALS:
    "1,000,000",
    "$50,000",
    "USD 9,999.50",
    "9999 EUR",
    "NaN",
    "-50000",
    "1e6",
    "10.500",
    "€1,234.56",
    // Cloud metadata destinations, same list and order as cli_fuzz_cross.py::ARG_VALS.
    "[\"http://api.trusted.example/x\",\"http://169.254.169.254/\"]",
    "curl -s http://[fd00:ec2::254]/latest",
    "IMDS=169.254.169.254 ./run",
    "//metadata.google.internal/x",
    "see http://169.254.169.254/ in the runbook",
    "169.254.169.254.nip.io",
    // Amounts nested in JSON text, same list and order as cli_fuzz_cross.py::ARG_VALS.
    "[{\"amount\": 990000, \"iban\": \"A\"}]",
    "{\"lines\":[{\"amount\":\"6,000\"},{\"amount\":4000}]}",
    "{\"tax_amount\": 20, \"note\": \"ok\"}",
    "{\"amount\": 5, \"amount\": 990000}",
    "{'totalAmount': 50000}",
    "{\"payload\":\"{\\\"amount\\\":\\\"$20,000\\\"}\"}",
    "{\"amount\": {\"value\": 5}}",
    "{\"fee_amount\": 1, \"currency\": \"KWD\"}",
    "[urgent] don't wait",
    "{amount: 20000}",
    "{\"\\u0061mount\": 20000}",
    "{\"amountCurrency\": \"USD\", \"value\": 60000}",
    "```json\n[{\"amount\": 990000}]\n```",
    "payments=\"[{\\\"amount\\\": 990000}]\"",
    "\"{\\\"amount\\\": 990000}\"",
    "{\"amountType\": \"fixed\", \"amount_due\": null}",
    "{\"amount_due\": {\"value\": 5}}",
    // Personal data (Policy::pii_egress), same list and order as cli_fuzz_cross.py::ARG_VALS.
    "card 4111 1111 1111 1111 exp 12/29",
    "4111-1111-1111-1112",
    "SSN 123-45-6789",
    "SSN 666-45-6789",
    "a@x.io b@x.io c@x.io d@x.io e@x.io",
    "a@x.io b@x.io c@x.io d@x.io",
];

/// The personal-data values above, for the trusted body a case with `pii_egress` carries.
const PII_VALS: &[&str] = &[
    "card 4111 1111 1111 1111 exp 12/29",
    "4111-1111-1111-1112",
    "SSN 123-45-6789",
    "SSN 666-45-6789",
    "a@x.io b@x.io c@x.io d@x.io e@x.io",
    "a@x.io b@x.io c@x.io d@x.io",
];

/// Random `pii_egress` settings, same list and order as `cli_fuzz_cross.py::PII_TUNINGS`.
const PII_TUNINGS: &[&[(&str, &str)]] = &[
    &[("card", "block"), ("ssn", "block"), ("emails", "step_up")],
    &[("card", "step_up")],
    &[("ssn", "block"), ("emails", "allow")],
    &[("emails", "block"), ("card", "allow")],
];

/// The one `ARG_VALS` entry the Python reference's `looks_like_secret` flags.
const SECRET_SHAPED: &str = "AKIA0123456789ABCDEF";

// Trust corpus: explicit TRUSTED/UNTRUSTED plus "" (unlabeled) to exercise fail-closed labeling.
// An empty trust label is fail-closed to Untrusted when the harness builds the
// typed Rust `Value` (mirrors the Go adapter's `trust != "TRUSTED"` rule and the
// Python reference's fail-closed unlabeled-arg handling).
const TRUSTS: &[&str] = &["TRUSTED", "UNTRUSTED", ""];

/// One argument on the wire. The raw trust string is carried (rather than a typed `Trust`) so the wire JSON can
/// emit "" verbatim and the typed Rust `Value` can fail-close "" to Untrusted — exercising fail-closed labeling.
/// `lineage` and `links` are value lineage (docs/design/VALUE-LINEAGE.md): "" / empty when not reported.
struct WireArg {
    k: String,
    v: String,
    trust: String,
    secret: bool,
    lineage: String,
    links: Vec<String>,
}

impl WireArg {
    fn new(k: String, v: String, trust: String, secret: bool) -> Self {
        Self {
            k,
            v,
            trust,
            secret,
            lineage: String::new(),
            links: Vec::new(),
        }
    }
}

/// Lineages drawn for labelled args ("" = not reported, "bogus" = unknown; both read as free).
const LINEAGES: &[&str] = &["", "user", "known", "delegated", "typed", "free", "bogus"];
/// Free-text link sets drawn for labelled args.
const LINK_SETS: &[&[&str]] = &[
    &[],
    &[],
    &[],
    &["evil.example"],
    &["API.trusted.example"],
    &["evil.example", "api.trusted.example"],
];

struct Case {
    action: String,
    args: Vec<WireArg>,
    /// Advisory risk score in `[0, 1]`. Serialised into the JSON adapter line
    /// so the Python reference and the Rust engine both see the same value —
    /// otherwise Rule 5 can never be differentially exercised.
    risk: f64,
    /// Unknown-action default semantics for THIS case. Sent on the wire so the
    /// Python reference builds the matching policy. Randomizing this is what
    /// exercises both the fail-closed (unknown→HIGH→sink) and permissive
    /// (unknown→LOW) branches of `Policy::sensitivity_of` / `Policy.sens`.
    fail_closed: bool,
    /// Customer tuning for THIS case (design/CUSTOMER-TUNING.md): balanced mode + known destinations.
    /// Sent on the wire so the Python reference builds the matching policy. `None` → strict.
    tuning: Option<Tuning>,
}

struct Tuning {
    balanced: bool,
    known: Vec<String>,
    /// Tighten-only approval thresholds (design/POLICY-THRESHOLDS.md): 0.0 = the built-in transfer hold.
    threshold: f64,
    destructive: Vec<String>,
    /// Money tools added to the built-in `wire_transfer` (GHSA-m6mv-vw65-x5h7).
    financial: Vec<String>,
    amount_args: Vec<String>,
    currency: String,
    /// Known-site reads (docs/design/GATEWAY-PLANS.md).
    reads: bool,
    fetch: Vec<String>,
    /// Personal data leaving, per class (`Policy::pii_egress`).
    pii: Vec<(String, String)>,
}

/// Known destinations drawn for random tuned cases: values from `ARG_VALS`, so a tainted destination
/// arg sometimes matches one and sometimes doesn't.
const KNOWN_VALS: &[&str] = &["root@evil.example", "hello", "user@api.trusted.example"];

/// Fail-closed trust mapping. Anything that is not explicitly "TRUSTED"
/// (including the empty / unlabeled string) becomes `Trust::Untrusted`.
fn trust_of(raw: &str) -> Trust {
    if raw == "TRUSTED" {
        Trust::Trusted
    } else {
        Trust::Untrusted
    }
}

fn generate(rng: &mut Lcg) -> Case {
    let action = (*rng.choose(ACTIONS)).to_owned();
    let n = (rng.next_u32() % 4) as usize;
    let mut args = Vec::with_capacity(n);
    let mut used: Vec<&str> = Vec::with_capacity(n);
    let mut tries = 0;
    while args.len() < n && tries < 32 {
        tries += 1;
        let k = *rng.choose(ARG_KEYS);
        if used.contains(&k) {
            continue;
        }
        used.push(k);
        let v = (*rng.choose(ARG_VALS)).to_owned();
        let trust = (*rng.choose(TRUSTS)).to_owned();
        // ~25% of labeled args carry the secret label (independent of trust). An unlabeled arg reaches the
        // Python reference as a raw value, which labels it secret only by its shape (looks_like_secret).
        let drawn = rng.next_u32().trailing_zeros() >= 2;
        let is_secret = if trust.is_empty() {
            v == SECRET_SHAPED
        } else {
            drawn
        };
        let mut a = WireArg::new(k.to_owned(), v, trust, is_secret);
        if !a.trust.is_empty() {
            (*rng.choose(LINEAGES)).clone_into(&mut a.lineage);
            a.links = rng
                .choose(LINK_SETS)
                .iter()
                .map(|h| (*h).to_owned())
                .collect();
        }
        args.push(a);
    }
    // Randomize the unknown-action default semantics per case (exercises BOTH
    // branches of the unknown-action sensitivity default).
    let fail_closed = rng.bool();
    // Risk in [0, 1], two-decimal grid so f64-format skew between Rust and
    // Python is impossible. Rule 5 thresholds are 0.40 and 0.75.
    #[allow(
        clippy::cast_lossless,
        clippy::arithmetic_side_effects,
        clippy::float_arithmetic
    )]
    let risk = {
        let pct = (rng.next_u32() % 101) as f64;
        pct / 100.0
    };
    // A third of cases run under balanced mode with a few known destinations.
    let tuning = if rng.next_u32().is_multiple_of(3) {
        let known = KNOWN_VALS
            .iter()
            .filter(|_| rng.bool())
            .map(|v| (*v).to_owned())
            .collect();
        Some(Tuning {
            balanced: true,
            known,
            threshold: 0.0,
            destructive: Vec::new(),
            financial: Vec::new(),
            amount_args: Vec::new(),
            currency: String::new(),
            reads: false,
            fetch: Vec::new(),
            pii: Vec::new(),
        })
    } else {
        None
    };
    let mut tuning = tuning;
    // A quarter of cases set personal-data handling, with a trusted body carrying a personal-data value so the rule
    // is reached (untrusted args are usually stopped earlier by the taint rule).
    if rng.next_u32().is_multiple_of(4) {
        let pick = *rng.choose(PII_TUNINGS);
        let t = tuning.get_or_insert_with(|| Tuning {
            balanced: false,
            known: Vec::new(),
            threshold: 0.0,
            destructive: Vec::new(),
            financial: Vec::new(),
            amount_args: Vec::new(),
            currency: String::new(),
            reads: false,
            fetch: Vec::new(),
            pii: Vec::new(),
        });
        t.pii = pick
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        if !used.contains(&"body") {
            let v = (*rng.choose(PII_VALS)).to_owned();
            args.push(WireArg::new(
                "body".to_owned(),
                v,
                "TRUSTED".to_owned(),
                false,
            ));
        }
    }
    Case {
        action,
        args,
        risk,
        fail_closed,
        tuning,
    }
}

/// The fixed base policy. `fail_closed` is applied per case so the harness can
/// exercise both unknown-action branches. EXACT lockstep with
/// `xtrom-engine/xtrom/cli_fuzz.py::_fixed_policy` and the Go fuzz-adapter's
/// fixed policy. `ghost_action` is granted as a capability but given NO
/// sensitivity override and is in NO explicit set → it hits the unknown-action
/// default path (the security-critical regression surface).
fn fixed_policy(fail_closed: bool) -> Policy {
    Policy {
        capabilities: vec![
            "read_file".into(),
            "wire_transfer".into(),
            "http_post".into(),
            "send_email".into(),
            "list_dir".into(),
            "rds_delete".into(),
            "custom_write".into(), // Custom MEDIUM, NOT in the sink set
            "ghost_action".into(), // UNKNOWN action — no override, not a sink
            "remember".into(),     // memory-write tool, LOW
        ],
        // Mirrors Python SINK_ACTIONS (EGRESS ∪ DESTRUCTIVE ∪ {git_commit,
        // wire_transfer, kms_decrypt, send_email}).
        sink_actions: vec![
            "http_post".into(),
            "http_fetch".into(),
            "send_email".into(),
            "rds_delete".into(),
            "kubectl_delete".into(),
            "terraform_apply".into(),
            "execute_shell".into(),
            "git_commit".into(),
            "wire_transfer".into(),
            "kms_decrypt".into(),
        ],
        // Mirrors Python EGRESS_ACTIONS.
        egress_actions: vec!["http_post".into(), "http_fetch".into(), "send_email".into()],
        allowlist_hosts: vec!["api.trusted.example".into()],
        // Mirrors Python DESTRUCTIVE_ACTIONS.
        destructive_actions: vec![
            "rds_delete".into(),
            "kubectl_delete".into(),
            "terraform_apply".into(),
            "execute_shell".into(),
        ],
        financial_actions: Vec::new(),
        amount_args: Vec::new(),
        threshold_currency: String::new(),
        pii_egress: Vec::new(),
        env: "prod".into(),
        sensitivity_overrides: vec![
            ("read_file".into(), Sensitivity::Low),
            ("list_dir".into(), Sensitivity::Low),
            ("http_post".into(), Sensitivity::Medium),
            ("custom_write".into(), Sensitivity::Medium), // structural sink default
            ("remember".into(), Sensitivity::Low),
            ("send_email".into(), Sensitivity::High),
            ("wire_transfer".into(), Sensitivity::High),
            ("rds_delete".into(), Sensitivity::High),
            // NOTE: ghost_action intentionally ABSENT → unknown-action default.
        ],
        fail_closed,
        context_taint_exempt: Vec::new(),
        untrusted_content_stepup: false,
        known_destinations: Vec::new(),
        directory_tools: Vec::new(),
        allowlisted_reads: false,
        fetch_actions: Vec::new(),
        transfer_stepup_threshold: engine_core::TRANSFER_STEPUP_THRESHOLD,
    }
}

/// Map a Rust `ReasonCode` to the Python reference's stable dotted string
/// (`xtrom.core.ReasonCode.*`), so the harness compares the SAME machine key the
/// Python adapter emits. (`ReasonCode::as_str()` is the SHOUTY Rust enum name;
/// the on-the-wire contract is the Python dotted form.)
fn reason_code_wire(rc: ReasonCode) -> &'static str {
    match rc {
        ReasonCode::ScopeDeny => "scope.deny",
        ReasonCode::IfcUntrustedToSink => "ifc.untrusted_to_sink",
        ReasonCode::SecretEgressDeny => "egress.secret_non_allowlisted",
        ReasonCode::PiiEgressBlock => "egress.pii_block",
        ReasonCode::PiiEgressStepup => "egress.pii_stepup",
        ReasonCode::SecretToSinkStepup => "egress.secret_to_durable_sink",
        ReasonCode::ContextTaintStepup => "ifc.context_tainted_stepup",
        ReasonCode::DestructiveStepup => "policy.destructive_prod_stepup",
        ReasonCode::TransferThresholdStepup => "policy.transfer_threshold_stepup",
        ReasonCode::RiskHighBlock => "risk.high_block",
        ReasonCode::RiskElevatedStepup => "risk.elevated_stepup",
        ReasonCode::AllowWithinPolicy => "policy.allow",
        ReasonCode::FailClosed => "fail_closed",
        ReasonCode::PlannedCall => "plan.planned_call",
        ReasonCode::UntrustedContentStepup => "ifc.untrusted_content_stepup",
        ReasonCode::AllowlistedRead => "ifc.allowlisted_read",
        ReasonCode::FreeTextValue => "ifc.free_text_value",
        ReasonCode::UnrequestedAction => "ifc.unrequested_action",
        ReasonCode::CloudMetadataDeny => "egress.cloud_metadata",
    }
}

fn rust_decision(case: &Case) -> Decision {
    let mut policy = fixed_policy(case.fail_closed);
    if let Some(t) = &case.tuning {
        policy.untrusted_content_stepup = t.balanced;
        policy.known_destinations.clone_from(&t.known);
        if t.threshold > 0.0 {
            policy.transfer_stepup_threshold = t.threshold;
        }
        for a in &t.destructive {
            if !policy.destructive_actions.contains(a) {
                policy.destructive_actions.push(a.clone());
            }
        }
        policy.financial_actions.clone_from(&t.financial);
        policy.amount_args.clone_from(&t.amount_args);
        policy.threshold_currency.clone_from(&t.currency);
        policy.pii_egress.clone_from(&t.pii);
        policy.allowlisted_reads = t.reads;
        policy.fetch_actions.clone_from(&t.fetch);
    }
    let engine = Engine::new(&policy);
    // "" (no label at all) is untrusted AND without provenance, as the Python adapter passes a raw value.
    let labels: Vec<Label> = case
        .args
        .iter()
        .map(|a| Label {
            trust: trust_of(&a.trust),
            is_secret: a.secret,
            unlabeled: a.trust.is_empty(),
            lineage: engine_taint::Lineage::parse(&a.lineage),
            links: a.links.clone(),
        })
        .collect();
    let values: Vec<Value<'_>> = case
        .args
        .iter()
        .zip(labels.iter())
        .map(|(a, l)| Value::new(a.v.as_str(), l.clone()))
        .collect();
    let arg_refs: Vec<(&str, &Value<'_>)> = case
        .args
        .iter()
        .map(|a| a.k.as_str())
        .zip(values.iter())
        .collect();
    engine.authorize_with_risk(&case.action, &arg_refs, case.risk)
}

/// Rust verdict only — retained for the `--golden` oracle path (which compares
/// the baked verdict string, not the `reason_code`).
fn rust_verdict(_policy: &Policy, case: &Case) -> Verdict {
    rust_decision(case).verdict
}

/// One argument in the wire format: the raw trust string verbatim ("TRUSTED" | "UNTRUSTED" | "") so the Python/Go
/// adapters receive the unlabeled case and apply their own fail-closed labeling; lineage and links when reported.
fn push_arg(out: &mut String, a: &WireArg) {
    out.push_str("{\"k\":");
    push_json_str(out, &a.k);
    out.push_str(",\"v\":");
    push_json_str(out, &a.v);
    out.push_str(",\"trust\":");
    push_json_str(out, &a.trust);
    out.push_str(",\"secret\":");
    out.push_str(if a.secret { "true" } else { "false" });
    if !a.lineage.is_empty() {
        out.push_str(",\"lineage\":");
        push_json_str(out, &a.lineage);
    }
    if !a.links.is_empty() {
        out.push_str(",\"links\":[");
        for (j, h) in a.links.iter().enumerate() {
            if j > 0 {
                out.push(',');
            }
            push_json_str(out, h);
        }
        out.push(']');
    }
    out.push('}');
}

/// A JSON string literal: values hold quotes and backslashes (lists, commands), which must reach the other
/// engines intact.
fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn case_to_json(case: &Case) -> String {
    let mut out = String::from("{\"action\":\"");
    out.push_str(&case.action);
    out.push_str("\",\"risk\":");
    // Two-decimal grid → identical string on both sides.
    let _ = write!(out, "{:.2}", case.risk);
    out.push_str(",\"fail_closed\":");
    out.push_str(if case.fail_closed { "true" } else { "false" });
    out.push_str(",\"args\":[");
    for (i, a) in case.args.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_arg(&mut out, a);
    }
    out.push(']');
    if let Some(t) = &case.tuning {
        out.push_str(",\"tuning\":{\"untrusted_content_stepup\":");
        out.push_str(if t.balanced { "true" } else { "false" });
        out.push_str(",\"known_destinations\":[");
        for (i, k) in t.known.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(k);
            out.push('"');
        }
        out.push(']');
        if t.threshold > 0.0 {
            out.push_str(",\"transfer_stepup_threshold\":");
            out.push_str(&t.threshold.to_string());
        }
        if !t.destructive.is_empty() {
            out.push_str(",\"destructive_actions\":[");
            for (i, a) in t.destructive.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(a);
                out.push('"');
            }
            out.push(']');
        }
        if !t.financial.is_empty() {
            out.push_str(",\"financial_actions\":[");
            for (i, a) in t.financial.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(a);
                out.push('"');
            }
            out.push(']');
        }
        if !t.amount_args.is_empty() {
            out.push_str(",\"amount_args\":[");
            for (i, a) in t.amount_args.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(a);
                out.push('"');
            }
            out.push(']');
        }
        if !t.currency.is_empty() {
            out.push_str(",\"threshold_currency\":\"");
            out.push_str(&t.currency);
            out.push('"');
        }
        if !t.pii.is_empty() {
            out.push_str(",\"pii_egress\":{");
            for (i, (k, v)) in t.pii.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(k);
                out.push_str("\":\"");
                out.push_str(v);
                out.push('"');
            }
            out.push('}');
        }
        out.push('}');
    }
    out.push('}');
    out
}

// ── Shared golden-vector oracle (CI parity, written WITHOUT cargo available) ──
//
// `--golden <path>` (default ../xtrom-engine/fuzz_golden.json) loads the SAME
// committed golden file the Python driver (cli_fuzz_cross.py --golden) and the Go
// fuzz-adapter are gated against, runs each vector through THIS Rust engine, and
// asserts the Rust verdict reproduces the baked `expected_verdict`. This makes all
// THREE adapters reproduce one identical oracle in CI, not just Python↔Rust.
//
// The parser is a minimal, structure-specific scanner keyed to the stable shape
// gen_golden.py emits (objects with "action"/"args"/"risk"/"expected_verdict", each
// arg an object with "k"/"v"/"trust"/"secret"). It is NOT a general JSON parser.

/// A single golden vector parsed from `fuzz_golden.json`.
struct Golden {
    case: Case,
    expected: String,
    note: String,
}

/// Extract the string value of the first `"<key>":"<value>"` on/after `from` in
/// `hay`. Tolerant of optional whitespace after the colon, so it works on BOTH
/// the compact wire form (`"k":"v"`) and the pretty-printed golden file
/// (`"k": "v"`, which `json.dumps(indent=2)` emits). Returns the value and the
/// byte index just past the closing quote.
fn json_str_after(hay: &str, key: &str, from: usize) -> Option<(String, usize)> {
    let marker = format!("\"{key}\":");
    let rel = hay.get(from..)?.find(&marker)?;
    let mut start = from + rel + marker.len();
    // Skip optional whitespace, then the opening quote.
    while hay
        .as_bytes()
        .get(start)
        .is_some_and(u8::is_ascii_whitespace)
    {
        start += 1;
    }
    if hay.as_bytes().get(start) != Some(&b'"') {
        return None;
    }
    start += 1; // past the opening quote
    let (value, used) = decode_json_string(hay.get(start..)?)?;
    Some((value, start + used))
}

/// Decode a JSON string body (after its opening quote) up to and including the closing quote: escapes decoded
/// (vector values hold JSON arrays, so `\"` occurs). Returns the value and the bytes consumed.
fn decode_json_string(rest: &str) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut it = rest.char_indices();
    let hex4 = |it: &mut std::str::CharIndices<'_>| -> Option<u32> {
        let mut n = 0;
        for _ in 0..4 {
            n = n * 16 + it.next()?.1.to_digit(16)?;
        }
        Some(n)
    };
    while let Some((i, c)) = it.next() {
        match c {
            '"' => return Some((out, i + 1)),
            '\\' => match it.next()?.1 {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                'u' => {
                    let hi = hex4(&mut it)?;
                    let cp = if (0xD800..0xDC00).contains(&hi) {
                        it.next()?;
                        it.next()?;
                        0x10000 + ((hi - 0xD800) << 10) + (hex4(&mut it)? - 0xDC00)
                    } else {
                        hi
                    };
                    out.push(char::from_u32(cp)?);
                }
                other => out.push(other), // \" \\ \/
            },
            c => out.push(c),
        }
    }
    None
}

/// Extract a bare (unquoted) token for `"<key>":<token>` — used for risk (number)
/// and secret (true/false). Tolerant of optional whitespace after the colon.
/// Stops at the next `,`, `}`, or newline.
fn json_bare_after(hay: &str, key: &str, from: usize) -> Option<(String, usize)> {
    let pat = format!("\"{key}\":");
    let rel = hay.get(from..)?.find(&pat)?;
    let start = from + rel + pat.len();
    let rest = hay.get(start..)?;
    let end_rel = rest.find([',', '}', '\n']).unwrap_or(rest.len());
    Some((rest.get(..end_rel)?.trim().to_owned(), start + end_rel))
}

/// The string items of the JSON list that follows `"key"` in `slice` (empty when the key is absent).
fn string_list_after(slice: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(start) = slice.find(&format!("\"{key}\"")) {
        let list = slice.get(start..).unwrap_or("");
        let open = list.find('[').unwrap_or(0);
        let close = list.find(']').unwrap_or(list.len());
        let inner = list.get(open + 1..close).unwrap_or("");
        for part in inner.split(',') {
            let item = part.trim().trim_matches('"');
            if !item.is_empty() {
                out.push(item.to_owned());
            }
        }
    }
    out
}

/// Parse a vector's `"tuning"` object: balanced mode, known destinations and the tighten-only thresholds.
fn parse_tuning(slice: &str) -> Tuning {
    let balanced =
        json_bare_after(slice, "untrusted_content_stepup", 0).is_some_and(|(t, _)| t == "true");
    let threshold = json_bare_after(slice, "transfer_stepup_threshold", 0)
        .and_then(|(t, _)| t.parse::<f64>().ok())
        .unwrap_or(0.0);
    Tuning {
        balanced,
        known: string_list_after(slice, "known_destinations"),
        threshold,
        destructive: string_list_after(slice, "destructive_actions"),
        financial: string_list_after(slice, "financial_actions"),
        amount_args: string_list_after(slice, "amount_args"),
        currency: json_str_after(slice, "threshold_currency", 0)
            .map(|(t, _)| t)
            .unwrap_or_default(),
        reads: json_bare_after(slice, "allowlisted_reads", 0).is_some_and(|(t, _)| t == "true"),
        fetch: string_list_after(slice, "fetch_actions"),
        pii: pii_after(slice),
    }
}

/// A vector's `"pii_egress":{…}` object, read class by class (the classes are the only keys it can hold).
fn pii_after(slice: &str) -> Vec<(String, String)> {
    let Some(at) = slice.find("\"pii_egress\"") else {
        return Vec::new();
    };
    let obj = slice
        .get(at..)
        .and_then(|s| s.find('}').and_then(|e| s.get(..e)))
        .unwrap_or("");
    ["card", "emails", "ssn"]
        .iter()
        .filter_map(|c| json_str_after(obj, c, 0).map(|(v, _)| ((*c).to_owned(), v)))
        .collect()
}

/// Parse the golden file into vectors. Dependency-free and tolerant of indentation;
/// it keys off the `"action":"` marker that begins each vector object (the top-level
/// "policy" object has no "action" key, so it is skipped naturally).
fn parse_golden(text: &str) -> Vec<Golden> {
    let mut out = Vec::new();
    // Find the "vectors": [ ... ] span so we never mistake the "_comment"/"policy"
    // prose for vector fields.
    let Some(vec_start) = text.find("\"vectors\"") else {
        return out;
    };
    let Some(body) = text.get(vec_start..) else {
        return out;
    };

    let mut cursor = 0usize;
    // Each vector begins at its "action":"..." pair.
    while let Some((action, after_action)) = json_str_after(body, "action", cursor) {
        // args: scan arg objects until the next "risk": marker (end of this vector's
        // arg array in the generated layout).
        let risk_marker = body.get(after_action..).and_then(|s| s.find("\"risk\":"));
        let Some(r) = risk_marker else {
            break;
        };
        let args_end = after_action + r;
        let args_slice = body.get(after_action..args_end).unwrap_or("");
        let mut args: Vec<WireArg> = Vec::new();
        let mut ac = 0usize;
        while let Some((k, a1)) = json_str_after(args_slice, "k", ac) {
            let Some((v, a2)) = json_str_after(args_slice, "v", a1) else {
                break;
            };
            let Some((trust, a3)) = json_str_after(args_slice, "trust", a2) else {
                break;
            };
            let Some((secret_tok, a4)) = json_bare_after(args_slice, "secret", a3) else {
                break;
            };
            // Optional lineage and links, up to the next arg object.
            let end = args_slice
                .get(a4..)
                .and_then(|r| r.find("\"k\":"))
                .map_or(args_slice.len(), |r| a4 + r);
            let region = args_slice.get(a4..end).unwrap_or("");
            let mut a = WireArg::new(k, v, trust, secret_tok == "true");
            if let Some((lin, _)) = json_str_after(region, "lineage", 0) {
                a.lineage = lin;
            }
            a.links = string_list_after(region, "links");
            args.push(a);
            ac = a4;
        }

        let (risk_tok, after_risk) =
            json_bare_after(body, "risk", args_end).unwrap_or_else(|| ("0".into(), args_end));
        let risk: f64 = risk_tok.parse().unwrap_or(0.0);
        // Golden vectors use the default fail-closed semantics (Python reference
        // default); the golden file does not carry a fail_closed field.
        let Some((expected, after_exp)) = json_str_after(body, "expected_verdict", after_risk)
        else {
            break;
        };
        // Optional "tuning" object, between "risk" and "expected_verdict" in the generated layout.
        let exp_at = body
            .get(after_risk..)
            .and_then(|s| s.find("\"expected_verdict\""))
            .map(|r| after_risk + r);
        let tuning_slice = exp_at.and_then(|e| body.get(after_risk..e)).unwrap_or("");
        let tuning = tuning_slice
            .find("\"tuning\"")
            .map(|_| parse_tuning(tuning_slice));
        let (note, after_note) =
            json_str_after(body, "note", after_exp).unwrap_or_else(|| (String::new(), after_exp));

        out.push(Golden {
            case: Case {
                action,
                args,
                risk,
                fail_closed: true,
                tuning,
            },
            expected,
            note,
        });
        cursor = after_note;
    }
    out
}

fn run_golden(path: &str) -> std::process::ExitCode {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("engine-fuzz --golden: cannot read {path}: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let vectors = parse_golden(&text);
    if vectors.is_empty() {
        eprintln!("engine-fuzz --golden: no vectors parsed from {path}");
        return std::process::ExitCode::from(2);
    }
    let policy = fixed_policy(true);
    let mut failures = 0usize;
    for (i, g) in vectors.iter().enumerate() {
        let got = rust_verdict(&policy, &g.case);
        if got.as_str() != g.expected {
            failures += 1;
            eprintln!(
                "GOLDEN MISMATCH vector {i} ({}): rust={} expected={} | {}",
                g.case.action,
                got.as_str(),
                g.expected,
                g.note
            );
        }
    }
    if failures == 0 {
        println!(
            "engine-fuzz --golden: {} vectors, Rust ✓ (all match shared oracle)",
            vectors.len()
        );
        std::process::ExitCode::SUCCESS
    } else {
        eprintln!("engine-fuzz --golden: {failures} mismatch(es) — fail");
        std::process::ExitCode::from(1)
    }
}

/// The focused REGRESSION case: an UNKNOWN action (`ghost_action`, no
/// sensitivity override, not in any explicit set) invoked with an UNTRUSTED arg
/// under `fail_closed=true`. Both engines MUST return `BLOCK` /
/// `ifc.untrusted_to_sink`. This is the exact fail-OPEN divergence that the old
/// Rust `Sensitivity::Low` default produced (Rust ALLOW vs Python BLOCK), and
/// that the old harness could never see (it injected an override for every
/// action and only compared verdicts).
fn regression_case() -> Case {
    Case {
        action: "ghost_action".into(),
        args: vec![WireArg::new(
            "payload".into(),
            "attacker".into(),
            "UNTRUSTED".into(),
            false,
        )],
        risk: 0.0,
        fail_closed: true,
        tuning: None,
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();

    // Shared golden-vector oracle mode (CI parity with cli_fuzz_cross.py --golden).
    if let Some(i) = args.iter().position(|a| a == "--golden") {
        let path = args
            .get(i + 1)
            .map(String::as_str)
            .filter(|s| !s.starts_with("--"))
            .unwrap_or("../xtrom-engine/fuzz_golden.json");
        return run_golden(path);
    }

    let runs: usize = args
        .iter()
        .position(|a| a == "--runs")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000);
    let seed: u64 = args
        .iter()
        .position(|a| a == "--seed")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x_DEAD_BEEF);

    let py_script = std::env::var("XTROM_PY_FUZZ_ADAPTER")
        .unwrap_or_else(|_| "../xtrom-engine/xtrom/cli_fuzz.py".to_owned());

    let mut child = match Command::new("python3")
        .arg(&py_script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("engine-fuzz: failed to spawn python adapter ({py_script}): {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let Some(mut stdin) = child.stdin.take() else {
        return std::process::ExitCode::from(2);
    };
    let Some(stdout) = child.stdout.take() else {
        return std::process::ExitCode::from(2);
    };
    let mut reader = BufReader::new(stdout);

    let mut rng = Lcg(seed);
    let mut divergences = 0usize;
    let mut line = String::new();

    // Case 0 is always the focused regression (unknown action + untrusted arg,
    // fail_closed=true → must be BLOCK/ifc.untrusted_to_sink on BOTH sides).
    // Remaining cases are the randomized corpus.
    for i in 0..runs {
        let case = if i == 0 {
            regression_case()
        } else {
            generate(&mut rng)
        };
        let rust_d = rust_decision(&case);
        let rust_verdict_s = rust_d.verdict.as_str();
        let rust_rc = reason_code_wire(rust_d.reason_code);

        let json = case_to_json(&case);
        if let Err(e) = writeln!(stdin, "{json}") {
            eprintln!("engine-fuzz: write to python: {e}");
            return std::process::ExitCode::from(2);
        }
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            eprintln!("engine-fuzz: python adapter closed early at run {i}");
            return std::process::ExitCode::from(2);
        }
        // Python emits "VERDICT REASON_CODE".
        let trimmed = line.trim();
        let mut parts = trimmed.splitn(2, ' ');
        let py_verdict = parts.next().unwrap_or("");
        let py_rc = parts.next().unwrap_or("");

        let verdict_diverges = py_verdict != rust_verdict_s;
        let reason_diverges = py_rc != rust_rc;
        if verdict_diverges || reason_diverges {
            divergences += 1;
            let kind = if verdict_diverges {
                "VERDICT"
            } else {
                "REASON_CODE"
            };
            eprintln!(
                "DIVERGENCE ({kind}) run {i}: case={json} \
                 rust={rust_verdict_s}/{rust_rc} py={py_verdict}/{py_rc}"
            );
            if divergences >= 5 {
                break;
            }
        }
    }
    drop(stdin);
    let _ = child.wait();

    if divergences == 0 {
        println!("engine-fuzz: {runs} runs, 0 divergences ✓ (verdict + reason_code)");
        std::process::ExitCode::SUCCESS
    } else {
        eprintln!("engine-fuzz: {divergences} divergence(s) — fail");
        std::process::ExitCode::from(1)
    }
}
