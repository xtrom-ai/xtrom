//! Allowances: a human approval for a held call (`STEP_UP`), scoped so the same kind of call isn't
//! held again (`docs/design/APPROVAL-ALLOWANCES.md`). Parity with `xtrom-engine/xtrom/allowances.py`,
//! gated on `xtrom-engine/allowance_golden.json`.
//!
//! Consulted only after the engine returns `STEP_UP`, never for a `BLOCK`. Covers the same tool, the
//! same destination and the same or cleaner data, and always expires.

use crate::{verify_envelope, BundleError};
use serde::Deserialize;
use std::collections::BTreeSet;

/// Payload schema of a signed allowance bundle. A signed policy payload can't be replayed as one.
pub const SCHEMA: &str = "xtrom.allowances/1";
/// Reason code of a decision an allowance let through.
pub const REASON_CODE: &str = "approval.allowance";
/// Layer of a decision an allowance let through.
pub const LAYER: &str = "L4:approval";

/// One scoped approval.
#[derive(Debug, Clone, Deserialize)]
pub struct Allowance {
    pub id: String,
    pub action: String,
    pub scope: String,
    #[serde(default)]
    pub dest_fp: String,
    pub data: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub call_fp: String,
    pub expires_at: f64,
    #[serde(default)]
    pub revoked_at: Option<f64>,
    #[serde(default)]
    pub uses_left: Option<i64>,
}

/// What the engine's `STEP_UP` decision says about the call it held.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Hold {
    pub action: String,
    pub reason_code: String,
    #[serde(default)]
    pub dest_fp: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub call_fp: String,
    #[serde(default)]
    pub tainted: bool,
    #[serde(default)]
    pub context_tainted: bool,
    /// An untrusted deciding value other than the destination (docs/design/APPROVAL-INTEGRITY.md): only an approval
    /// of this exact call covers it, never a session or window approval.
    #[serde(default)]
    pub call_only: bool,
}

/// The scopes an allowance may take for a hold's reason; empty when it can't be covered (a
/// probabilistic score has no stable "same call" identity).
#[must_use]
pub fn coverable_scopes(reason_code: &str) -> &'static [&'static str] {
    match reason_code {
        "ifc.untrusted_content_stepup"
        | "ifc.context_tainted_stepup"
        | "policy.destructive_prod_stepup" => &["call", "session", "window"],
        "policy.transfer_threshold_stepup"
        | "egress.secret_to_durable_sink"
        | "egress.pii_stepup" => &["call"],
        _ => &[],
    }
}

fn data_rank(d: &str) -> Option<u8> {
    match d {
        "clean" => Some(0),
        "context" => Some(1),
        "untrusted" => Some(2),
        _ => None,
    }
}

fn scope_order(s: &str) -> u8 {
    match s {
        "call" => 0,
        "session" => 1,
        "window" => 2,
        _ => 9,
    }
}

/// How the held call was tainted.
#[must_use]
pub fn data_condition(h: &Hold) -> &'static str {
    if h.tainted {
        "untrusted"
    } else if h.context_tainted {
        "context"
    } else {
        "clean"
    }
}

/// The live allowance covering `hold`, narrowest scope first (ties by id), or `None`. `now` is epoch
/// seconds; `spent` holds `call` allowances already used locally since the last bundle.
#[must_use]
pub fn match_allowance<'a>(
    allowances: &'a [Allowance],
    hold: &Hold,
    now: f64,
    spent: &BTreeSet<String>,
) -> Option<&'a Allowance> {
    let scopes = coverable_scopes(&hold.reason_code);
    if scopes.is_empty() {
        return None;
    }
    let cond = data_rank(data_condition(hold)).unwrap_or(u8::MAX);
    let mut sorted: Vec<&Allowance> = allowances.iter().collect();
    sorted.sort_by(|a, b| {
        scope_order(&a.scope)
            .cmp(&scope_order(&b.scope))
            .then_with(|| a.id.cmp(&b.id))
    });
    for a in sorted {
        if a.revoked_at.is_some() || a.expires_at <= now {
            continue;
        }
        if a.action != hold.action || !scopes.contains(&a.scope.as_str()) {
            continue;
        }
        if hold.call_only && a.scope != "call" {
            continue;
        }
        match data_rank(&a.data) {
            Some(r) if r >= cond => {}
            _ => continue, // unknown class never matches; dirtier data is never covered
        }
        if a.scope == "call" {
            if !hold.call_fp.is_empty()
                && a.call_fp == hold.call_fp
                && !spent.contains(&a.id)
                && a.uses_left.unwrap_or(1) > 0
            {
                return Some(a);
            }
            continue;
        }
        if a.dest_fp.is_empty() || a.dest_fp != hold.dest_fp {
            continue; // a wider scope always names a destination
        }
        if a.scope == "session" && (a.session_id.is_empty() || a.session_id != hold.session_id) {
            continue;
        }
        return Some(a);
    }
    None
}

#[derive(Debug, Deserialize)]
struct Payload {
    schema: String,
    tenant: String,
    agent: String,
    #[serde(default)]
    signed_at: i64,
    #[serde(default)]
    allowances: Vec<Allowance>,
}

/// Verify an ES256-signed allowance bundle (same envelope and key as policy bundles) and return its
/// allowances. Fails closed on an unsigned or invalid envelope, a payload of another schema (a
/// signed policy can't be replayed here), another tenant/agent, or an older `signed_at`.
///
/// # Errors
/// The matching [`BundleError`] for each rejection above.
pub fn load_verified_allowances(
    signed_json: &[u8],
    verify_key_pem: &str,
    expected_kid: Option<&str>,
    tenant: &str,
    agent: &str,
    min_signed_at: i64,
) -> Result<Vec<Allowance>, BundleError> {
    let raw = verify_envelope(signed_json, verify_key_pem, expected_kid)?;
    let p: Payload = serde_json::from_slice(&raw).map_err(|e| BundleError::Parse(e.to_string()))?;
    if p.schema != SCHEMA {
        return Err(BundleError::UnsupportedSchema(p.schema));
    }
    if p.tenant != tenant || p.agent != agent {
        return Err(BundleError::WrongTarget(format!(
            "{}/{}, not {tenant}/{agent}",
            p.tenant, p.agent
        )));
    }
    if p.signed_at < min_signed_at {
        return Err(BundleError::Rollback(format!(
            "{} < {min_signed_at}",
            p.signed_at
        )));
    }
    Ok(p.allowances)
}
