//! Signed-policy-bundle loader for the Rust enforcement engine.
//!
//! Parses the signed bundle payload (`schemas/policy/bundle.json`, the exact bytes the control plane
//! signs) and translates it into an [`engine_core::Policy`], which the existing [`engine_core::Engine`]
//! can then adjudicate. This is the second differential-fuzz target
//! (the first is [`engine_core::Engine::authorize`]).
//!
//! ### Determinism
//!
//! The mapping bundle → Policy is a pure function of the bundle bytes. No
//! wall-clock, no random iteration, no hidden defaults. `sensitivity_overrides`
//! entries flagged `HIGH` become **destructive** actions (Rule 3 step-up
//! surface); egress-shaped verbs (`http_post`, `wire_transfer`, `send_email`)
//! become **egress** actions (Rule 2 secret-egress surface). This mapping is
//! documented and stable — a bundle produced today must produce the same
//! Policy struct at any point in the future.
#![forbid(unsafe_code)]

pub mod allowances;

use engine_core::Policy;
use serde::Deserialize;
use std::collections::BTreeMap;

use base64::Engine as _;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use p256::pkcs8::DecodePublicKey;

/// Errors from bundle parsing.
///
/// Never returned from the enforcement hot path — this crate runs at
/// bundle-load time. Enforcement fails closed via the standard
/// [`engine_core::Engine::authorize`] path.
#[derive(Debug)]
pub enum BundleError {
    Parse(String),
    UnsupportedSchema(String),
    InvalidField(&'static str, String),
    // Signed-bundle verification (ES256) — mirrors the gateway's policy_verify.go rejections.
    Unsigned,
    AlgMismatch(String),
    KidMismatch(String),
    Base64(&'static str),
    Key(String),
    SignatureInvalid,
    WrongTarget(String),
    Rollback(String),
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(msg) => write!(f, "bundle parse error: {msg}"),
            Self::UnsupportedSchema(v) => write!(f, "unsupported bundle schema_version: {v}"),
            Self::InvalidField(name, msg) => write!(f, "bundle field {name}: {msg}"),
            Self::Unsigned => write!(
                f,
                "policy bundle is unsigned but this engine requires signed policy"
            ),
            Self::AlgMismatch(a) => write!(f, "bundle alg {a:?} is not the expected ES256"),
            Self::KidMismatch(k) => write!(f, "bundle kid {k:?} is not the pinned key"),
            Self::Base64(what) => write!(f, "bundle {what} is not valid base64"),
            Self::Key(msg) => write!(f, "policy verify key: {msg}"),
            Self::SignatureInvalid => write!(f, "ES256 signature verification failed"),
            Self::WrongTarget(msg) => write!(f, "signed bundle is for {msg}"),
            Self::Rollback(msg) => {
                write!(f, "signed bundle is older than the policy in force: {msg}")
            }
        }
    }
}

impl std::error::Error for BundleError {}

/// The one signed bundle shape (`schemas/policy/bundle.json`; control plane `app/policy_bundle.payload_bytes`).
/// Every field is always present; a payload missing one is refused, except the tighten-only thresholds, whose
/// absence (a bundle signed before them) means the built-in holds.
#[derive(Debug, Deserialize)]
pub struct Bundle {
    pub schema_version: u32,
    pub tenant: String,
    pub agent: String,
    pub version: i64,
    pub env: String,
    pub capabilities: Vec<String>,
    pub allowlist_hosts: Vec<String>,
    pub sensitivity_overrides: BTreeMap<String, String>,
    pub signed_at: i64,
    // Tuning (design/CUSTOMER-TUNING.md): balanced mode and known destinations.
    pub untrusted_content_stepup: bool,
    pub known_destinations: Vec<String>,
    // Tighten-only approval thresholds (design/POLICY-THRESHOLDS.md).
    #[serde(default)]
    pub transfer_stepup_threshold: f64,
    #[serde(default)]
    pub destructive_actions: Vec<String>,
    // Money tools added to the built-in `wire_transfer` (tighten-only; GHSA-m6mv-vw65-x5h7).
    #[serde(default)]
    pub financial_actions: Vec<String>,
    // Money-rule reading: extra amount argument names, and the threshold's currency (ISO 4217).
    #[serde(default)]
    pub amount_args: Vec<String>,
    #[serde(default)]
    pub threshold_currency: String,
    // Personal data leaving to a destination off the allowlist, per class (tighten-only).
    #[serde(default)]
    pub pii_egress: BTreeMap<String, String>,
    // Plans (schema 3, docs/design/GATEWAY-PLANS.md): who may register plans (the gateway's concern) and the
    // read tools a plan may choose destinations from. Absent in schema 2.
    #[serde(default)]
    pub planners: Vec<String>,
    #[serde(default)]
    pub directory_tools: Vec<String>,
    // Known-site reads (schema 3): fetches of allowlisted sites aren't held for untrusted data; the fetch tools.
    #[serde(default)]
    pub allowlisted_reads: bool,
    #[serde(default)]
    pub fetch_actions: Vec<String>,
}

/// The newest bundle schema enforcers read, and the oldest. Same as the gateway's `bundleSchema`/`bundleSchemaMin`.
pub const SCHEMA_VERSION: u32 = 3;
/// Schema 2: the same bundle without plans.
pub const SCHEMA_VERSION_MIN: u32 = 2;

// The built-in action tables, identical to the gateway's and the Python reference's (xtrom.core
// DEFAULT_SENSITIVITY, EGRESS_ACTIONS, DESTRUCTIVE_ACTIONS, SINK_ACTIONS). The test
// `builtins_match_the_shared_tables` checks them against xtrom-engine/builtin_actions.json, which
// gen_golden.py writes from Python, so a bundle loaded here decides exactly as the gateway does.

/// Built-in sensitivity; a bundle's `sensitivity_overrides` take precedence, anything else is HIGH.
pub const DEFAULT_SENSITIVITY: &[(&str, engine_taint::Sensitivity)] = {
    use engine_taint::Sensitivity::{High, Low, Medium};
    &[
        ("read_file", Low),
        ("query_ledger", Low),
        ("list_dir", Low),
        ("git_commit", Medium),
        ("http_fetch", Medium),
        ("send_email", High),
        ("http_post", High),
        ("wire_transfer", High),
        ("kms_decrypt", High),
        ("execute_shell", High),
        ("rds_delete", High),
        ("kubectl_delete", High),
        ("terraform_apply", High),
    ]
};
/// Verbs that always constitute egress (Rule 2 secret egress).
pub const EGRESS_ACTIONS: &[&str] = &["http_post", "http_fetch", "send_email"];
/// Verbs that step up in a prod policy (Rule 3); a bundle's `destructive_actions` add to them.
pub const DESTRUCTIVE_ACTIONS: &[&str] = &[
    "rds_delete",
    "kubectl_delete",
    "terraform_apply",
    "execute_shell",
];
/// Durable sinks besides egress and destructive: untrusted data reaching them is gated.
const OTHER_SINKS: &[&str] = &["git_commit", "wire_transfer", "kms_decrypt"];

/// Parse a bundle payload from raw JSON bytes.
///
/// # Errors
/// Returns `BundleError::Parse` on malformed JSON or a missing field,
/// `BundleError::UnsupportedSchema` on any other `schema_version`, and
/// `BundleError::InvalidField` on an empty tenant/agent.
pub fn parse(bytes: &[u8]) -> Result<Bundle, BundleError> {
    let bundle: Bundle =
        serde_json::from_slice(bytes).map_err(|e| BundleError::Parse(e.to_string()))?;
    if !(SCHEMA_VERSION_MIN..=SCHEMA_VERSION).contains(&bundle.schema_version) {
        return Err(BundleError::UnsupportedSchema(
            bundle.schema_version.to_string(),
        ));
    }
    if bundle.tenant.is_empty() {
        return Err(BundleError::InvalidField("tenant", "empty".into()));
    }
    if bundle.agent.is_empty() {
        return Err(BundleError::InvalidField("agent", "empty".into()));
    }
    Ok(bundle)
}

/// Deterministically translate a parsed bundle into an `engine_core::Policy`. Stable and part of the
/// bundle contract.
#[must_use]
pub fn to_policy(bundle: &Bundle) -> Policy {
    let mut policy = build_policy(
        &bundle.capabilities,
        &bundle.allowlist_hosts,
        &bundle.env,
        &bundle.sensitivity_overrides,
    );
    policy.untrusted_content_stepup = bundle.untrusted_content_stepup;
    policy
        .known_destinations
        .clone_from(&bundle.known_destinations);
    policy.transfer_stepup_threshold = bundle.transfer_stepup_threshold;
    if bundle.schema_version >= 3 {
        policy.directory_tools.clone_from(&bundle.directory_tools);
        policy.allowlisted_reads = bundle.allowlisted_reads;
        policy.fetch_actions.clone_from(&bundle.fetch_actions);
    }
    for a in &bundle.destructive_actions {
        if !a.is_empty() && !policy.destructive_actions.contains(a) {
            policy.destructive_actions.push(a.clone());
        }
    }
    for a in &bundle.financial_actions {
        if !a.is_empty() && !policy.financial_actions.contains(a) {
            policy.financial_actions.push(a.clone());
        }
    }
    policy.amount_args.clone_from(&bundle.amount_args);
    policy
        .threshold_currency
        .clone_from(&bundle.threshold_currency);
    // Only the three classes the rule reads, in a fixed order.
    policy.pii_egress = ["card", "emails", "ssn"]
        .iter()
        .filter_map(|c| {
            bundle
                .pii_egress
                .get(*c)
                .map(|v| ((*c).to_owned(), v.clone()))
        })
        .collect();
    policy
}

/// The stable bundle→Policy mapping behind [`to_policy`].
fn build_policy(
    capabilities: &[String],
    allowlist_hosts: &[String],
    env: &str,
    overrides: &BTreeMap<String, String>,
) -> Policy {
    let owned = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<String>>();
    let egress = owned(EGRESS_ACTIONS);
    let destructive = owned(DESTRUCTIVE_ACTIONS);
    let sinks: Vec<String> = [EGRESS_ACTIONS, DESTRUCTIVE_ACTIONS, OTHER_SINKS]
        .concat()
        .into_iter()
        .map(String::from)
        .collect();

    // The bundle's levels first (the first match wins), then the built-ins, as the gateway's sensWith.
    let mut sensitivity_overrides: Vec<(String, engine_taint::Sensitivity)> = Vec::new();
    for (action, level) in overrides {
        let s = match level.to_ascii_uppercase().as_str() {
            "HIGH" => engine_taint::Sensitivity::High,
            "MEDIUM" => engine_taint::Sensitivity::Medium,
            _ => engine_taint::Sensitivity::Low,
        };
        sensitivity_overrides.push((action.clone(), s));
    }
    for (action, s) in DEFAULT_SENSITIVITY {
        sensitivity_overrides.push(((*action).to_string(), *s));
    }

    Policy {
        capabilities: capabilities.to_vec(),
        sink_actions: sinks,
        allowlist_hosts: allowlist_hosts.to_vec(),
        egress_actions: egress,
        destructive_actions: destructive,
        financial_actions: Vec::new(),
        amount_args: Vec::new(),
        threshold_currency: String::new(),
        pii_egress: Vec::new(),
        env: if env.is_empty() {
            "dev".to_string()
        } else {
            env.to_string()
        },
        sensitivity_overrides,
        // Fail-CLOSED, matching the Python reference `Policy.fail_closed` default
        // (True). An action the bundle does not assign a sensitivity to resolves
        // to HIGH → it is a sink → untrusted data at it BLOCKs. A production
        // bundle must never silently fail-OPEN on an unknown-but-invoked action.
        fail_closed: true,
        // A bundle carries no context-taint exemptions: nothing is declassified.
        context_taint_exempt: Vec::new(),
        // Set from the bundle's tuning by `to_policy`.
        untrusted_content_stepup: false,
        known_destinations: Vec::new(),
        directory_tools: Vec::new(),
        allowlisted_reads: false,
        fetch_actions: Vec::new(),
        transfer_stepup_threshold: engine_core::TRANSFER_STEPUP_THRESHOLD,
    }
}

/// The signed-bundle envelope the control plane serves as `policy.signed_bundle`
/// (`{payload, kid, alg, sig}`), identical to the gateway's `signedBundle`.
#[derive(Debug, Deserialize)]
pub struct SignedBundle {
    pub payload: String, // base64 of the EXACT JSON bytes that were signed
    #[serde(default)]
    pub kid: String,
    #[serde(default)]
    pub alg: String,
    pub sig: String, // base64 DER ECDSA signature
}

/// Verify an ES256-signed policy bundle against a PKIX P-256 public key (PEM) and return its Policy.
///
/// A faithful Rust port of the gateway's `policy_verify.go`: the signature is checked over the
/// EXACT base64-decoded payload bytes (no JSON re-canonicalisation), so nothing outside the
/// signature can influence enforcement. Fails closed on any mismatch — unsigned, wrong alg, wrong
/// pinned kid, bad signature, wrong schema, wrong tenant/agent (replay), or an older `signed_at`
/// than the policy in force (rollback).
///
/// `expected_kid` pins the key id when `Some(..)` and non-empty. `min_signed_at` is the rollback
/// floor (the `signed_at` of the policy currently enforced; `0` to accept any).
///
/// # Errors
/// Returns the matching [`BundleError`] variant for each rejection above.
pub fn load_verified(
    signed_json: &[u8],
    verify_key_pem: &str,
    expected_kid: Option<&str>,
    tenant: &str,
    agent: &str,
    min_signed_at: i64,
) -> Result<Policy, BundleError> {
    let payload = verify_envelope(signed_json, verify_key_pem, expected_kid)?;

    // Signature is valid — the payload is now authoritative. Apply the same replay/rollback guards
    // the gateway does before the policy is allowed to take effect.
    let bundle = parse(&payload)?;
    if bundle.tenant != tenant || bundle.agent != agent {
        return Err(BundleError::WrongTarget(format!(
            "{}/{}, not {tenant}/{agent}",
            bundle.tenant, bundle.agent
        )));
    }
    if bundle.signed_at < min_signed_at {
        return Err(BundleError::Rollback(format!(
            "{} < {min_signed_at}",
            bundle.signed_at
        )));
    }
    Ok(to_policy(&bundle))
}

/// Check a signed envelope (`{payload, kid, alg, sig}`) and return the EXACT payload bytes that were
/// signed: ES256 only, the pinned kid when given, signature over the decoded bytes. Shared by policy
/// and allowance bundles; each then applies its own schema, target and rollback checks.
pub(crate) fn verify_envelope(
    signed_json: &[u8],
    verify_key_pem: &str,
    expected_kid: Option<&str>,
) -> Result<Vec<u8>, BundleError> {
    let sb: SignedBundle =
        serde_json::from_slice(signed_json).map_err(|e| BundleError::Parse(e.to_string()))?;
    if sb.payload.is_empty() || sb.sig.is_empty() {
        return Err(BundleError::Unsigned);
    }
    if sb.alg != "ES256" {
        return Err(BundleError::AlgMismatch(sb.alg));
    }
    if let Some(kid) = expected_kid {
        if !kid.is_empty() && sb.kid != kid {
            return Err(BundleError::KidMismatch(sb.kid));
        }
    }
    let payload = base64::engine::general_purpose::STANDARD
        .decode(sb.payload.as_bytes())
        .map_err(|_| BundleError::Base64("payload"))?;
    let der = base64::engine::general_purpose::STANDARD
        .decode(sb.sig.as_bytes())
        .map_err(|_| BundleError::Base64("sig"))?;
    let vk = VerifyingKey::from_public_key_pem(verify_key_pem)
        .map_err(|e| BundleError::Key(e.to_string()))?;
    let sig = Signature::from_der(&der).map_err(|_| BundleError::SignatureInvalid)?;
    // ECDSA P-256 over SHA-256(payload); the verifier hashes the message internally (matches Go).
    vk.verify(&payload, &sig)
        .map_err(|_| BundleError::SignatureInvalid)?;
    Ok(payload)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// `schemas/policy/examples`, found by walking up from this crate: the repository root is two levels up in
    /// the public repository and three in Xtrom's private one.
    fn policy_examples() -> std::path::PathBuf {
        let here = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        here.ancestors()
            .map(|d| d.join("schemas/policy/examples"))
            .find(|p| p.is_dir())
            .unwrap_or_else(|| panic!("schemas/policy/examples not found above {here:?}"))
    }

    /// A complete payload with the given fields overriding the defaults.
    fn bundle(over: &str) -> String {
        let base = r#""schema_version":2,"tenant":"demo","agent":"svc","version":1,"env":"prod","capabilities":["read_file"],"allowlist_hosts":[],"sensitivity_overrides":{},"signed_at":100,"untrusted_content_stepup":false,"known_destinations":[]"#;
        let mut v: serde_json::Value = serde_json::from_str(&format!("{{{base}}}")).unwrap();
        let o: serde_json::Value = serde_json::from_str(over).unwrap();
        for (k, val) in o.as_object().unwrap() {
            v[k] = val.clone();
        }
        v.to_string()
    }

    #[test]
    fn parses_a_complete_bundle() {
        let b = parse(bundle("{}").as_bytes()).unwrap();
        assert_eq!(b.tenant, "demo");
        assert_eq!(b.version, 1);
    }

    #[test]
    fn rejects_any_other_schema_version() {
        for v in [1, 4] {
            let bad = bundle(&format!(r#"{{"schema_version":{v}}}"#));
            assert!(matches!(
                parse(bad.as_bytes()),
                Err(BundleError::UnsupportedSchema(_))
            ));
        }
    }

    #[test]
    fn rejects_a_missing_field_and_an_empty_tenant() {
        assert!(matches!(
            parse(br#"{"schema_version":2,"tenant":"a","agent":"b","version":1}"#),
            Err(BundleError::Parse(_))
        ));
        let bad = bundle(r#"{"tenant":""}"#);
        assert!(matches!(
            parse(bad.as_bytes()),
            Err(BundleError::InvalidField("tenant", _))
        ));
    }

    #[test]
    fn to_policy_marks_listed_tools_destructive_and_keeps_high_as_a_level() {
        let src = bundle(
            r#"{"capabilities":["refund_customer","http_post"],"allowlist_hosts":["api.stripe.com"],
            "sensitivity_overrides":{"refund_customer":"HIGH"},"destructive_actions":["refund_customer"]}"#,
        );
        let policy = to_policy(&parse(src.as_bytes()).unwrap());
        assert!(policy
            .destructive_actions
            .iter()
            .any(|a| a == "refund_customer"));
        assert_eq!(
            policy.sensitivity_of("refund_customer"),
            engine_taint::Sensitivity::High
        );
        assert!(policy.egress_actions.iter().any(|a| a == "http_post"));
        assert_eq!(policy.env, "prod");
    }

    #[test]
    fn to_policy_deterministic_across_runs() {
        let src = bundle(
            r#"{"capabilities":["a","b","c"],"allowlist_hosts":["h1","h2"],
            "sensitivity_overrides":{"x":"HIGH","y":"MEDIUM"}}"#,
        );
        let a = to_policy(&parse(src.as_bytes()).unwrap());
        let b = to_policy(&parse(src.as_bytes()).unwrap());
        assert_eq!(a.capabilities, b.capabilities);
        assert_eq!(a.destructive_actions, b.destructive_actions);
        assert_eq!(a.egress_actions, b.egress_actions);
        assert_eq!(a.allowlist_hosts, b.allowlist_hosts);
        assert_eq!(a.env, b.env);
    }

    #[test]
    fn to_policy_treats_an_empty_env_as_dev() {
        let p = to_policy(&parse(bundle(r#"{"env":""}"#).as_bytes()).unwrap());
        assert_eq!(p.env, "dev");
    }

    #[test]
    fn to_policy_carries_tuning() {
        let p = to_policy(&parse(bundle(r#"{"untrusted_content_stepup":true,"known_destinations":["bob@corp.example"]}"#).as_bytes()).unwrap());
        assert!(p.untrusted_content_stepup);
        assert_eq!(p.known_destinations, vec!["bob@corp.example".to_string()]);
    }

    #[test]
    fn tighten_only_thresholds_apply_and_default_to_the_built_ins() {
        let plain = to_policy(&parse(bundle("{}").as_bytes()).unwrap());
        assert!(
            (plain.transfer_threshold() - engine_core::TRANSFER_STEPUP_THRESHOLD).abs()
                < f64::EPSILON
        );
        let over = r#"{"transfer_stepup_threshold":1000,"destructive_actions":["drop_table"]}"#;
        let tuned = to_policy(&parse(bundle(over).as_bytes()).unwrap());
        assert!((tuned.transfer_threshold() - 1000.0).abs() < f64::EPSILON);
        assert!(
            tuned.is_destructive("drop_table")
                && tuned.is_destructive("rds_delete")
                && tuned.is_sink("drop_table")
        );
        let raised =
            to_policy(&parse(bundle(r#"{"transfer_stepup_threshold":50000}"#).as_bytes()).unwrap());
        assert!(
            (raised.transfer_threshold() - engine_core::TRANSFER_STEPUP_THRESHOLD).abs()
                < f64::EPSILON
        );
    }

    #[test]
    fn shipped_example_bundles_all_parse() {
        // The example payloads that ship with the schema (schema 2 and 3) parse with the Rust loader.
        let root = policy_examples();
        let mut count = 0usize;
        for entry in std::fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            let bundle = parse(&bytes)
                .unwrap_or_else(|e| panic!("bundle {:?} failed to parse: {e}", path.file_name()));
            let policy = to_policy(&bundle);
            assert_ne!(policy.env, "");
            count += 1;
        }
        assert_eq!(count, 7, "expected 7 shipped example bundles");
    }

    // ── Signed-bundle (ES256) verification ──────────────────────────────────────────────────────
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use p256::pkcs8::{EncodePublicKey, LineEnding};

    fn b64(x: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(x)
    }
    fn sign(payload: &[u8], sk: &SigningKey) -> String {
        let sig: Signature = sk.sign(payload); // deterministic (RFC6979), SHA-256 internal
        b64(sig.to_der().as_bytes())
    }
    fn envelope(payload: &[u8], kid: &str, alg: &str, sig_b64: &str) -> String {
        format!(
            r#"{{"payload":"{}","kid":"{}","alg":"{}","sig":"{}"}}"#,
            b64(payload),
            kid,
            alg,
            sig_b64
        )
    }

    const SIGNED: &str = r#"{"schema_version":2,"tenant":"demo","agent":"svc","version":7,"env":"prod","capabilities":["read_file"],"allowlist_hosts":["api.example"],"sensitivity_overrides":{"execute_sql":"HIGH"},"signed_at":100,"untrusted_content_stepup":false,"known_destinations":[]}"#;

    #[test]
    fn load_verified_accepts_a_valid_es256_bundle() {
        let sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let pem = sk
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let env = envelope(
            SIGNED.as_bytes(),
            "k1",
            "ES256",
            &sign(SIGNED.as_bytes(), &sk),
        );
        let pol = load_verified(env.as_bytes(), &pem, Some("k1"), "demo", "svc", 100).unwrap();
        assert_eq!(pol.env, "prod");
        assert!(pol.capabilities.contains(&"read_file".to_string()));
        assert!(pol.allowlist_hosts.contains(&"api.example".to_string()));
        assert_eq!(
            pol.sensitivity_of("execute_sql"),
            engine_taint::Sensitivity::High
        ); // a level, not destructive
        assert!(!pol.is_destructive("execute_sql"));
        assert!(pol.fail_closed);
    }

    #[test]
    fn load_verified_fails_closed_on_every_tamper() {
        let sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let pem = sk
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let good_sig = sign(SIGNED.as_bytes(), &sk);

        // wrong pinned kid
        let e = envelope(SIGNED.as_bytes(), "k1", "ES256", &good_sig);
        assert!(matches!(
            load_verified(e.as_bytes(), &pem, Some("other"), "demo", "svc", 0),
            Err(BundleError::KidMismatch(_))
        ));
        // replay for another tenant
        assert!(matches!(
            load_verified(e.as_bytes(), &pem, Some("k1"), "evil", "svc", 0),
            Err(BundleError::WrongTarget(_))
        ));
        // rollback: signed_at 100 < floor 101
        assert!(matches!(
            load_verified(e.as_bytes(), &pem, Some("k1"), "demo", "svc", 101),
            Err(BundleError::Rollback(_))
        ));
        // wrong alg
        let ha = envelope(SIGNED.as_bytes(), "k1", "HS256", &good_sig);
        assert!(matches!(
            load_verified(ha.as_bytes(), &pem, Some("k1"), "demo", "svc", 0),
            Err(BundleError::AlgMismatch(_))
        ));
        // tampered payload with the ORIGINAL signature → signature no longer matches
        let other = SIGNED.replace("\"version\":7", "\"version\":9");
        let t = envelope(other.as_bytes(), "k1", "ES256", &good_sig);
        assert!(matches!(
            load_verified(t.as_bytes(), &pem, Some("k1"), "demo", "svc", 0),
            Err(BundleError::SignatureInvalid)
        ));
        // signed by a DIFFERENT key
        let sk2 = SigningKey::from_slice(&[0x22u8; 32]).unwrap();
        let w = envelope(
            SIGNED.as_bytes(),
            "k1",
            "ES256",
            &sign(SIGNED.as_bytes(), &sk2),
        );
        assert!(matches!(
            load_verified(w.as_bytes(), &pem, Some("k1"), "demo", "svc", 0),
            Err(BundleError::SignatureInvalid)
        ));
        // unsigned (empty sig)
        let u = envelope(SIGNED.as_bytes(), "k1", "ES256", "");
        assert!(matches!(
            load_verified(u.as_bytes(), &pem, Some("k1"), "demo", "svc", 0),
            Err(BundleError::Unsigned)
        ));
    }

    #[test]
    fn load_verified_carries_tuning_and_refuses_other_schemas() {
        let sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let pem = sk
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let load = |payload: &str| {
            let e = envelope(
                payload.as_bytes(),
                "k1",
                "ES256",
                &sign(payload.as_bytes(), &sk),
            );
            load_verified(e.as_bytes(), &pem, Some("k1"), "demo", "svc", 0)
        };
        let tuned = SIGNED.replace(
            "\"untrusted_content_stepup\":false,\"known_destinations\":[]",
            "\"untrusted_content_stepup\":true,\"known_destinations\":[\"bob@corp.example\"]",
        );
        let pol = load(&tuned).unwrap();
        assert!(pol.untrusted_content_stepup);
        assert_eq!(pol.known_destinations, vec!["bob@corp.example".to_string()]);
        assert!(!load(SIGNED).unwrap().untrusted_content_stepup);
        for other in ["1", "4"] {
            let p = SIGNED.replace(
                "\"schema_version\":2",
                &format!("\"schema_version\":{other}"),
            );
            assert!(matches!(load(&p), Err(BundleError::UnsupportedSchema(_))));
        }
        // Schema 3 adds plans (docs/design/GATEWAY-PLANS.md): its directory tools reach the policy; a schema 2
        // bundle never carries them.
        let v3 = SIGNED.replace("\"schema_version\":2", "\"schema_version\":3").replace(
            "\"known_destinations\":[]}",
            "\"known_destinations\":[],\"planners\":[\"orchestrator\"],\"directory_tools\":[\"get_channels\"]}",
        );
        assert_eq!(
            load(&v3).unwrap().directory_tools,
            vec!["get_channels".to_string()]
        );
        let reads = v3.replace(
            "\"planners\"",
            "\"allowlisted_reads\":true,\"fetch_actions\":[\"get_webpage\"],\"planners\"",
        );
        let pol = load(&reads).unwrap();
        assert!(pol.allowlisted_reads && pol.is_fetch("get_webpage"));
        let v2_with = v3.replace("\"schema_version\":3", "\"schema_version\":2");
        assert_eq!(
            load(&v2_with).unwrap().directory_tools,
            Vec::<String>::new()
        );
    }

    /// The bundle loader's built-in tables equal the shared ones Python generates (and the gateway and the
    /// TypeScript SDK check), so a bundle enforced here decides as the gateway does.
    #[test]
    fn builtins_match_the_shared_tables() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../xtrom-engine/builtin_actions.json"
        );
        let want: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let names = |k: &str| -> Vec<String> {
            let mut v: Vec<String> = want[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap().to_string())
                .collect();
            v.sort();
            v
        };
        let sorted = |xs: &[String]| -> Vec<String> {
            let mut v = xs.to_vec();
            v.sort();
            v.dedup();
            v
        };
        let p = to_policy(&parse(bundle("{}").as_bytes()).unwrap());
        assert_eq!(sorted(&p.egress_actions), names("egress"));
        assert_eq!(sorted(&p.destructive_actions), names("destructive"));
        assert_eq!(sorted(&p.sink_actions), names("sinks"));
        let verbs: Vec<String> = engine_core::WRITE_VERBS
            .iter()
            .map(|v| (*v).to_owned())
            .collect();
        assert_eq!(sorted(&verbs), names("write_verbs"));
        let sens = want["sensitivity"].as_object().unwrap();
        assert_eq!(sens.len(), DEFAULT_SENSITIVITY.len());
        for (a, level) in sens {
            assert_eq!(p.sensitivity_of(a) as u64, level.as_u64().unwrap(), "{a}");
        }
        // A HIGH override raises sensitivity only; it does not make a tool destructive (the gateway's rule).
        let p = to_policy(
            &parse(bundle(r#"{"sensitivity_overrides":{"refund":"HIGH"}}"#).as_bytes()).unwrap(),
        );
        assert!(
            !p.is_destructive("refund")
                && p.sensitivity_of("refund") == engine_taint::Sensitivity::High
        );
    }
}
