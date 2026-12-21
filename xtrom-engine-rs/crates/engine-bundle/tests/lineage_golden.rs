//! Parity: value lineage reproduces every vector in `xtrom-engine/lineage_golden.json` (docs/design/VALUE-LINEAGE.md).
//! The Rust engine only decides: the SDKs and the gateway report lineage and links, and record list choices, so the
//! `extract` and `links` sections are pinned in those runtimes.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use engine_core::{Engine, PlanChoices, PlanSource, PlanStep, Policy, ReasonCode, Value};
use engine_taint::{Label, Lineage, Sensitivity};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Arg {
    value: serde_json::Value,
    trust: String,
    #[serde(default)]
    lineage: Option<String>,
    #[serde(default)]
    links: Vec<String>,
}

#[derive(Deserialize)]
struct Source {
    tool: String,
    #[serde(default)]
    field: String,
    #[serde(default)]
    declared: bool,
}

#[derive(Deserialize)]
struct Step {
    action: String,
    #[serde(default)]
    fixed: BTreeMap<String, String>,
    #[serde(default)]
    slots: BTreeMap<String, String>,
    #[serde(default)]
    choose_from: BTreeMap<String, Source>,
    #[serde(default)]
    open: Vec<String>,
}

#[derive(Deserialize)]
struct Vector {
    note: String,
    #[serde(default)]
    step: Option<Step>,
    action: String,
    args: BTreeMap<String, Arg>,
    #[serde(default)]
    context_tainted: bool,
    #[serde(default)]
    plan_actions: Option<Vec<String>>,
    #[serde(default)]
    choices: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    want: (String, String),
}

#[derive(Deserialize)]
struct GPolicy {
    capabilities: Vec<String>,
    allowlist_hosts: Vec<String>,
    env: String,
    untrusted_content_stepup: bool,
    #[serde(default)]
    sensitivity: BTreeMap<String, String>,
    #[serde(default)]
    destructive_actions: Vec<String>,
    #[serde(default)]
    known_destinations: Vec<String>,
}

#[derive(Deserialize)]
struct Golden {
    policy: GPolicy,
    vectors: Vec<Vector>,
}

fn wire(rc: ReasonCode) -> &'static str {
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
        ReasonCode::CloudMetadataDeny => "egress.cloud_metadata",
        ReasonCode::FreeTextValue => "ifc.free_text_value",
        ReasonCode::UnrequestedAction => "ifc.unrequested_action",
    }
}

fn policy(g: &GPolicy) -> Policy {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let mut destructive = s(&[
        "execute_shell",
        "kubectl_delete",
        "rds_delete",
        "terraform_apply",
    ]);
    destructive.extend(g.destructive_actions.iter().cloned());
    Policy {
        capabilities: g.capabilities.clone(),
        sink_actions: s(&[
            "execute_shell",
            "git_commit",
            "http_fetch",
            "http_post",
            "kms_decrypt",
            "kubectl_delete",
            "rds_delete",
            "send_email",
            "terraform_apply",
            "wire_transfer",
        ]),
        egress_actions: s(&["http_fetch", "http_post", "send_email"]),
        allowlist_hosts: g.allowlist_hosts.clone(),
        destructive_actions: destructive,
        financial_actions: Vec::new(),
        amount_args: Vec::new(),
        threshold_currency: String::new(),
        pii_egress: Vec::new(),
        env: g.env.clone(),
        sensitivity_overrides: [
            ("read_file".to_owned(), Sensitivity::Low),
            ("send_email".to_owned(), Sensitivity::High),
            ("http_post".to_owned(), Sensitivity::High),
            ("wire_transfer".to_owned(), Sensitivity::High),
            ("rds_delete".to_owned(), Sensitivity::High),
        ]
        .into_iter()
        .chain(g.sensitivity.iter().map(|(k, v)| {
            let level = match v.as_str() {
                "LOW" => Sensitivity::Low,
                "MEDIUM" => Sensitivity::Medium,
                _ => Sensitivity::High,
            };
            (k.clone(), level)
        }))
        .collect(),
        fail_closed: true,
        context_taint_exempt: Vec::new(),
        untrusted_content_stepup: g.untrusted_content_stepup,
        known_destinations: g.known_destinations.clone(),
        directory_tools: Vec::new(),
        allowlisted_reads: false,
        fetch_actions: Vec::new(),
        transfer_stepup_threshold: engine_core::TRANSFER_STEPUP_THRESHOLD,
    }
}

#[test]
fn lineage_golden_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../xtrom-engine/lineage_golden.json"
    );
    let g: Golden =
        serde_json::from_slice(&std::fs::read(path).expect("golden file")).expect("golden parse");
    assert!(g.vectors.len() >= 25, "parsed too few vectors");
    let p = policy(&g.policy);
    let engine = Engine::new(&p);
    for v in &g.vectors {
        // A list value reaches the engine as JSON text, as a gateway or SDK carries it.
        let texts: Vec<(String, String)> = v
            .args
            .iter()
            .map(|(k, a)| {
                let t = match &a.value {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                (k.clone(), t)
            })
            .collect();
        let values: Vec<(String, Value<'_>)> = texts
            .iter()
            .map(|(k, t)| {
                let a = &v.args[k];
                let label = if a.trust == "TRUSTED" {
                    Label::trusted()
                } else {
                    Label::untrusted()
                };
                let label = label
                    .with_lineage(a.lineage.as_deref().map_or(Lineage::Free, Lineage::parse))
                    .with_links(a.links.clone());
                (k.clone(), Value::new(t.as_str(), label))
            })
            .collect();
        let args: Vec<(&str, &Value<'_>)> = values.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let step = v.step.as_ref().map(|s| PlanStep {
            action: s.action.clone(),
            fixed: s
                .fixed
                .iter()
                .map(|(a, b)| (a.clone(), b.clone()))
                .collect(),
            slots: s
                .slots
                .iter()
                .map(|(a, b)| (a.clone(), b.clone()))
                .collect(),
            choose_from: s
                .choose_from
                .iter()
                .map(|(a, src)| {
                    (
                        a.clone(),
                        PlanSource {
                            tool: src.tool.clone(),
                            field: src.field.clone(),
                            declared: src.declared,
                        },
                    )
                })
                .collect(),
            open: s.open.clone(),
        });
        let choices: PlanChoices = v
            .choices
            .iter()
            .map(|(t, fs)| {
                (
                    t.clone(),
                    fs.iter()
                        .map(|(f, vals)| (f.clone(), vals.iter().cloned().collect::<BTreeSet<_>>()))
                        .collect(),
                )
            })
            .collect();
        let plan_actions: Option<BTreeSet<String>> = v
            .plan_actions
            .as_ref()
            .map(|xs| xs.iter().cloned().collect());
        let d = engine.authorize_full(
            &v.action,
            &args,
            0.0,
            v.context_tainted,
            step.as_ref(),
            Some(&choices),
            plan_actions.as_ref(),
        );
        assert_eq!(
            (d.verdict.as_str(), wire(d.reason_code)),
            (v.want.0.as_str(), v.want.1.as_str()),
            "{}",
            v.note
        );
    }
}
