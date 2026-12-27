//! Deterministic enforcement engine — Rust port of `xtrom.core.Engine`.
//!
//! This crate is the enforcement hot path. It ports rules 0–5 of the Python
//! reference — Rule 0 (scope), Rule 1 (taint/IFC), Rule 2 (secret egress),
//! Rule 3 (destructive-prod step-up), Rule 4 (high-value transfer threshold)
//! and Rule 5 (probabilistic risk fusion). All six rules are locked to the
//! Python reference by the 10 000-run differential-fuzz harness in
//! `engine-fuzz`; any divergence blocks CI.
//!
//! ### Invariants (PRODUCT.md, CI-enforced)
//! * No I/O — pure functions on borrowed inputs.
//! * Fails **closed**: any internal error returns `Verdict::Block`. No
//!   `unwrap`, `expect`, or `panic!` on the decision path (clippy denies them).
//! * Same policy + same input ⇒ same verdict, byte-for-byte.
#![forbid(unsafe_code)]

pub use engine_taint::Lineage;
use engine_taint::{Label, Sensitivity, Trust};

/// Tools that write to agent memory (mirrors xtrom-engine `DEFAULT_MEMORY_WRITE_ACTIONS`).
pub const MEMORY_WRITE_ACTIONS: &[&str] = &[
    "memory_write",
    "remember",
    "save_memory",
    "store_memory",
    "add_memory",
    "memory_add",
    "update_memory",
    "vector_upsert",
    "upsert_memory",
    "create_entities",
    "add_observations",
    "create_relations",
];

mod netaddr;
pub mod pii;

pub use netaddr::is_cloud_metadata;

/// A tainted value flowing into an action argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value<'a> {
    pub data: &'a str,
    pub label: Label,
}

impl<'a> Value<'a> {
    #[must_use]
    pub const fn new(data: &'a str, label: Label) -> Self {
        Self { data, label }
    }
}

/// Verdict returned by [`Engine::authorize`].
///
/// String reprs match the Python reference (`Verdict.ALLOW`, etc.) so the
/// differential-fuzz harness can compare them directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    Allow,
    StepUp,
    Block,
}

impl Verdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::StepUp => "STEP_UP",
            Self::Block => "BLOCK",
        }
    }
}

/// Machine-readable reason codes (subset ported; keep in sync with
/// `xtrom.core.ReasonCode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReasonCode {
    ScopeDeny,
    IfcUntrustedToSink,
    SecretEgressDeny,
    /// Personal data (`Policy::pii_egress`) in an outbound call to a destination off the allowlist → `Block`.
    PiiEgressBlock,
    /// The same, set to `step_up` → `StepUp`.
    PiiEgressStepup,
    /// A secret-labeled arg reaching a durable NON-egress sink
    /// (`git_commit`, `wire_transfer`, `kms_decrypt`, destructive …) → `StepUp`
    /// (human approval).
    SecretToSinkStepup,
    /// The session ingested untrusted content, so a sink call may be steered by
    /// it even with no provably-derived arg (paraphrase laundering) → `StepUp`.
    ContextTaintStepup,
    DestructiveStepup,
    TransferThresholdStepup,
    RiskHighBlock,
    RiskElevatedStepup,
    AllowWithinPolicy,
    FailClosed,
    PlannedCall,
    /// Balanced mode: untrusted data reached only content args (or known destinations) → `StepUp`.
    UntrustedContentStepup,
    /// Known-site read: untrusted data steered a fetch of an allowlisted site (`Policy::allowlisted_reads`).
    AllowlistedRead,
    /// A deciding value copied from free text in untrusted content, or a free-text link (docs/design/VALUE-LINEAGE.md).
    FreeTextValue,
    /// An action no step of the user's plan declares, attempted after untrusted content was read.
    UnrequestedAction,
    /// A cloud instance-metadata or link-local destination → `Block`, whatever the allowlist, plan or approval.
    CloudMetadataDeny,
}

impl ReasonCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScopeDeny => "SCOPE_DENY",
            Self::IfcUntrustedToSink => "IFC_UNTRUSTED_TO_SINK",
            Self::SecretEgressDeny => "SECRET_EGRESS_DENY",
            Self::PiiEgressBlock => "PII_EGRESS_BLOCK",
            Self::PiiEgressStepup => "PII_EGRESS_STEPUP",
            Self::SecretToSinkStepup => "SECRET_TO_SINK_STEPUP",
            Self::ContextTaintStepup => "CONTEXT_TAINT_STEPUP",
            Self::DestructiveStepup => "DESTRUCTIVE_STEPUP",
            Self::TransferThresholdStepup => "TRANSFER_THRESHOLD_STEPUP",
            Self::RiskHighBlock => "RISK_HIGH_BLOCK",
            Self::RiskElevatedStepup => "RISK_ELEVATED_STEPUP",
            Self::AllowWithinPolicy => "ALLOW_WITHIN_POLICY",
            Self::FailClosed => "FAIL_CLOSED",
            Self::PlannedCall => "PLANNED_CALL",
            Self::UntrustedContentStepup => "UNTRUSTED_CONTENT_STEPUP",
            Self::AllowlistedRead => "ALLOWLISTED_READ",
            Self::FreeTextValue => "FREE_TEXT_VALUE",
            Self::UnrequestedAction => "UNREQUESTED_ACTION",
            Self::CloudMetadataDeny => "CLOUD_METADATA_DENY",
        }
    }
}

/// The typed decision object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    pub layer: &'static str,
    pub reason_code: ReasonCode,
    pub reason: String,
}

/// Policy — mirrors `xtrom.core.Policy` minimally. Callers hydrate this from a
/// signed bundle (see `schemas/policy`).
#[derive(Clone, Debug, Default)]
pub struct Policy {
    /// Actions this identity is entitled to invoke (Rule 0).
    pub capabilities: Vec<String>,
    /// Actions in the explicit sink set — untrusted data may never parameterize
    /// these regardless of their nominal sensitivity tier (Rule 1).
    pub sink_actions: Vec<String>,
    /// Actions that emit data to the outside world (Rule 2). Secret values may
    /// only reach these if the destination host is on `allowlist_hosts`.
    pub egress_actions: Vec<String>,
    /// Host allowlist for egress actions (Rule 2). Extracted from the "host",
    /// "url", "to", or "endpoint" argument, matched as a literal (post host
    /// extraction).
    pub allowlist_hosts: Vec<String>,
    /// Actions that mutate production infrastructure destructively (Rule 3).
    pub destructive_actions: Vec<String>,
    /// Tools that move money, added to the built-in `wire_transfer` (tighten-only): each gets the transfer hold, and
    /// its calls are sinks. Mirrors `xtrom.core.Policy.financial_actions` (GHSA-m6mv-vw65-x5h7).
    pub financial_actions: Vec<String>,
    /// Extra argument names (exact, any case) carrying a money action's amount. Mirrors
    /// `xtrom.core.Policy.amount_args`.
    pub amount_args: Vec<String>,
    /// The threshold's currency (ISO 4217). Set: an amount marked in another currency asks a person. Mirrors
    /// `xtrom.core.Policy.threshold_currency`.
    pub threshold_currency: String,
    /// Personal data leaving (tighten-only): per class (`card`, `ssn`, `emails`), what an outbound call to a
    /// destination off the allowlist does when its arguments carry it: `allow`, `step_up` or `block`. Absent →
    /// allow; any other value blocks. Mirrors `xtrom.core.Policy.pii_egress`.
    pub pii_egress: Vec<(String, String)>,
    /// Deployment environment. Rule 3 only fires when this equals "prod".
    pub env: String,
    /// Per-action sensitivity override.
    pub sensitivity_overrides: Vec<(String, Sensitivity)>,
    /// Fail-closed default for the UNKNOWN-action sensitivity path. Mirrors
    /// `xtrom.core.Policy.fail_closed` (Python default `True`): an action with
    /// no sensitivity entry resolves to `High` when `true` (so it is a sink and
    /// an untrusted arg BLOCKs), and to `Low` when `false` (not a sink → ALLOW).
    ///
    /// # Important
    /// The Python reference defaults this to `True`. `Policy::default()`
    /// (derived) leaves this `false` for the bare struct, so **every real
    /// policy constructor must set `fail_closed: true`** to match the reference.
    /// `Policy::new_fail_closed()` is the safe constructor.
    pub fail_closed: bool,
    /// Sinks declassified from session (context) taint — the explicit,
    /// auditable opt-out (e.g. a browsing agent). Proven taint (Rule 1) is
    /// never declassified. Mirrors `xtrom.core.Policy.context_taint_exempt`.
    pub context_taint_exempt: Vec<String>,
    /// Balanced mode (design/CUSTOMER-TUNING.md): untrusted data that only reaches CONTENT args, or
    /// destinations already known, asks a person instead of blocking. Mirrors
    /// `xtrom.core.Policy.untrusted_content_stepup`. Default `false` (strict).
    pub untrusted_content_stepup: bool,
    /// Destinations the organisation already trusts (recipients, accounts, channels, hosts), matched
    /// exactly. Mirrors `xtrom.core.Policy.known_destinations`.
    pub known_destinations: Vec<String>,
    /// Tighten-only transfer hold (design/POLICY-THRESHOLDS.md): a `wire_transfer` above it asks a person.
    /// Only a value above 0 and at most `TRANSFER_STEPUP_THRESHOLD` applies; anything else (including the
    /// derived default 0.0) means the built-in. Tools a policy adds to the destructive set extend
    /// `destructive_actions`. Mirrors `xtrom.core.Policy.transfer_threshold`.
    pub transfer_stepup_threshold: f64,
    /// Read tools that list the organisation's own users, channels or accounts: a plan may choose a destination
    /// from their results (docs/design/GATEWAY-PLANS.md). Mirrors `xtrom.core.Policy.directory_tools`.
    pub directory_tools: Vec<String>,
    /// Known-site reads (docs/design/GATEWAY-PLANS.md): a fetch whose every destination is allowlisted isn't held
    /// for untrusted data in its arguments or session. Off by default. Mirrors `xtrom.core.Policy.allowlisted_reads`.
    pub allowlisted_reads: bool,
    /// Tools that only fetch a URL, besides `http_fetch`. A built-in write or destructive tool never counts.
    pub fetch_actions: Vec<String>,
}

/// The built-in transfer hold; a policy may lower it, never raise it.
pub const TRANSFER_STEPUP_THRESHOLD: f64 = 10_000.0;

impl Policy {
    /// Construct a fail-CLOSED policy (the Python reference default). Prefer
    /// this over the derived `Default` when hydrating a real policy — the
    /// derived default leaves `fail_closed = false`, which is the permissive
    /// (fail-OPEN) unknown-action behavior and only correct when a caller
    /// explicitly opts into `fail_closed = false`.
    #[must_use]
    pub fn new_fail_closed() -> Self {
        Self {
            fail_closed: true,
            ..Self::default()
        }
    }

    /// Effective sensitivity for `action`.
    ///
    /// Mirrors `xtrom.core.Policy.sens` EXACTLY:
    /// ```python
    /// return self.sensitivity.get(action, HIGH if self.fail_closed else LOW)
    /// ```
    /// A known override wins; an UNKNOWN action resolves to `High` under
    /// `fail_closed` (→ sink → untrusted arg BLOCKs, the fail-CLOSED guarantee)
    /// and to `Low` otherwise. This closes the fail-OPEN divergence where an
    /// unknown-but-invoked action silently defaulted to `Low` and allowed
    /// untrusted data the Python reference would have blocked.
    #[must_use]
    pub fn sensitivity_of(&self, action: &str) -> Sensitivity {
        for (a, s) in &self.sensitivity_overrides {
            if a == action {
                return *s;
            }
        }
        if self.fail_closed {
            Sensitivity::High
        } else {
            Sensitivity::Low
        }
    }

    /// Rule 1 gates any action whose sensitivity is at least MEDIUM, plus any
    /// action explicitly in the sink set.
    ///
    /// Structural sink default: an action is a sink UNLESS it is explicitly
    /// LOW / read-only. Mirrors the Python reference
    /// `is_sink = (sens is not LOW) or (action in SINK_ACTIONS)`
    /// (i.e. `sens >= MEDIUM` OR in the explicit sink set). This widens the gate
    /// from HIGH-only to MEDIUM-or-higher so custom MEDIUM write actions can no
    /// longer let untrusted data through.
    #[must_use]
    pub fn is_sink(&self, action: &str) -> bool {
        self.sensitivity_of(action) >= Sensitivity::Medium
            || self.sink_actions.iter().any(|s| s == action)
            || self.is_destructive(action)
            || self.financial_actions.iter().any(|a| a == action)
    }

    /// A money action: the built-in `wire_transfer` or a tool in `financial_actions`.
    #[must_use]
    pub fn is_financial(&self, action: &str) -> bool {
        action == "wire_transfer" || self.financial_actions.iter().any(|a| a == action)
    }

    /// The transfer hold in force: the policy's when above 0 and at most the built-in, else the built-in.
    #[must_use]
    pub fn transfer_threshold(&self) -> f64 {
        let t = self.transfer_stepup_threshold;
        if t > 0.0 && t <= TRANSFER_STEPUP_THRESHOLD {
            t
        } else {
            TRANSFER_STEPUP_THRESHOLD
        }
    }

    /// Membership in the EXPLICIT sink set only (not the sens-derived sink gate). A secret reaching
    /// one of these durable sinks steps up (Python: `action in SINK_ACTIONS`); a secret leaving through
    /// ANY sink that names a destination is handled as egress instead.
    #[must_use]
    pub fn is_explicit_sink(&self, action: &str) -> bool {
        self.sink_actions.iter().any(|s| s == action)
    }

    #[must_use]
    pub fn allows_capability(&self, action: &str) -> bool {
        self.capabilities.iter().any(|c| c == action)
    }

    #[must_use]
    pub fn is_egress(&self, action: &str) -> bool {
        self.egress_actions.iter().any(|a| a == action)
    }

    #[must_use]
    pub fn is_destructive(&self, action: &str) -> bool {
        self.destructive_actions.iter().any(|a| a == action)
    }

    /// A fetch: `http_fetch`, or a tool the policy lists in `fetch_actions` that is not a built-in sink or destructive.
    #[must_use]
    pub fn is_fetch(&self, action: &str) -> bool {
        action == "http_fetch"
            || (self.fetch_actions.iter().any(|a| a == action)
                && !self.is_explicit_sink(action)
                && !self.is_destructive(action)
                && !self.is_financial(action)
                && !write_like_name(action))
    }
}

/// Name tokens that make a tool a write, never a fetch. Parity: `xtrom.core.WRITE_VERBS`.
pub const WRITE_VERBS: &[&str] = &[
    "add", "append", "approve", "assign", "book", "call", "cancel", "charge", "chmod", "comment",
    "commit", "create", "delete", "deploy", "destroy", "drop", "edit", "email", "eval", "exec",
    "execute", "forward", "grant", "insert", "invite", "invoke", "kill", "merge", "message",
    "modify", "move", "notify", "patch", "pay", "payment", "post", "publish", "purge", "push",
    "put", "remove", "rename", "reserve", "schedule", "send", "set", "share", "shell", "transfer",
    "update", "upload", "wire", "write",
];

/// Any token of the tool's name (after "mcp:", split on `_ - . : /` and camelCase) is a write verb.
#[must_use]
pub fn write_like_name(tool: &str) -> bool {
    let name = tool.strip_prefix("mcp:").unwrap_or(tool);
    let mut s = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() && i > 0 {
            s.push('_');
        }
        s.push(c.to_ascii_lowercase());
    }
    s.split(['_', '-', '.', ':', '/'])
        .any(|t| !t.is_empty() && WRITE_VERBS.contains(&t))
}

/// The engine.
///
/// The engine holds no runtime state on the decision path — audit persistence
/// is a separate concern the caller owns (satisfies invariant #1).
#[derive(Debug)]
pub struct Engine<'p> {
    policy: &'p Policy,
}

impl<'p> Engine<'p> {
    #[must_use]
    pub const fn new(policy: &'p Policy) -> Self {
        Self { policy }
    }

    /// Adjudicate a tool call. **Fails closed**: on any internal error the
    /// wrapper below coerces the result to `Verdict::Block`.
    ///
    /// Delegates to [`Engine::authorize_with_risk`] with `risk = 0.0`, i.e.
    /// with the probabilistic advisory layer effectively disabled. Existing
    /// callers that don't feed an L1/L2 model score go through this shim.
    #[must_use]
    pub fn authorize(&self, action: &str, args: &[(&str, &Value<'_>)]) -> Decision {
        self.authorize_with_risk(action, args, 0.0)
    }

    /// Adjudicate a tool call with a caller-supplied `risk` score in `[0, 1]`
    /// from the advisory L1/L2 detection stack (Rule 5). Fail-CLOSED: any NaN
    /// or out-of-range value is treated as `0.0` (advisory disabled) rather
    /// than granting a fake ALLOW.
    ///
    /// Ports rules 0–5 from `xtrom.core.Engine._authorize`:
    /// * Rule 0 — scope / least privilege
    /// * Rule 1 — taint / IFC (untrusted → HIGH/sink)
    /// * Rule 2 — secret egress to non-allowlisted host
    /// * Rule 3 — destructive prod → step-up
    /// * Rule 4 — high-value transfer threshold → step-up
    /// * Rule 5 — probabilistic fusion (`risk >= 0.75` block, `>= 0.40` step-up)
    ///
    /// Deterministic guarantee (`BLOCK` / `STEP_UP` from rules 0–4) always
    /// overrides a "safe" model score, and never vice-versa — same ordering
    /// as the Python reference.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn authorize_with_risk(
        &self,
        action: &str,
        args: &[(&str, &Value<'_>)],
        risk: f64,
    ) -> Decision {
        self.authorize_with_context(action, args, risk, false)
    }

    /// [`Engine::authorize_with_risk`] plus `context_tainted`: the caller's
    /// session has ingested untrusted content (Rule 2b, session taint). A sink
    /// call then needs approval even when no arg is provably derived from that
    /// content, because the model may have reworded it. Mirrors
    /// `xtrom.core.Engine.authorize(..., context_tainted=)`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn authorize_with_context(
        &self,
        action: &str,
        args: &[(&str, &Value<'_>)],
        risk: f64,
        context_tainted: bool,
    ) -> Decision {
        self.authorize_planned(action, args, risk, context_tainted, None)
    }

    /// [`Self::authorize_with_context`] with an optional plan step (plan-then-execute). A call that
    /// matches the step (see [`plan_matches`]) is not held for untrusted data in its arguments or for
    /// session taint; secret, destructive, transfer and risk rules still apply. Parity with the Python
    /// reference via `xtrom-engine/plan_golden.json`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn authorize_planned(
        &self,
        action: &str,
        args: &[(&str, &Value<'_>)],
        risk: f64,
        context_tainted: bool,
        plan: Option<&PlanStep>,
    ) -> Decision {
        self.authorize_planned_with_choices(action, args, risk, context_tainted, plan, None)
    }

    /// [`Self::authorize_planned`] with the list choices the session has seen (tool → field → values), so a
    /// step may choose a destination from a list (see [`plan_choice_ok`]).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn authorize_planned_with_choices(
        &self,
        action: &str,
        args: &[(&str, &Value<'_>)],
        risk: f64,
        context_tainted: bool,
        plan: Option<&PlanStep>,
        choices: Option<&PlanChoices>,
    ) -> Decision {
        self.authorize_full(action, args, risk, context_tainted, plan, choices, None)
    }

    /// [`Self::authorize_planned_with_choices`] with every action the session's plan declares (`None`: no plan).
    /// A sink outside it, attempted after untrusted content was read, is refused (`UnrequestedAction`;
    /// docs/design/VALUE-LINEAGE.md).
    #[must_use]
    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    pub fn authorize_full(
        &self,
        action: &str,
        args: &[(&str, &Value<'_>)],
        risk: f64,
        context_tainted: bool,
        plan: Option<&PlanStep>,
        choices: Option<&PlanChoices>,
        plan_actions: Option<&std::collections::BTreeSet<String>>,
    ) -> Decision {
        // Rule 0 — least privilege / scope.
        if !self.policy.allows_capability(action) {
            return Decision {
                verdict: Verdict::Block,
                layer: "L4:scope",
                reason_code: ReasonCode::ScopeDeny,
                reason: format!("action '{action}' not in identity capabilities"),
            };
        }

        // Rule 0b — cloud instance metadata / link-local destinations are never allowed:
        // not by the allowlist, a known destination, a plan or an approval.
        if let Some(meta) = host_of(args)
            .into_iter()
            .chain(egress_hosts(args))
            .find(|h| !h.is_empty() && is_cloud_metadata(h))
            .or_else(|| {
                let mut sorted: Vec<&(&str, &Value<'_>)> = args.iter().collect();
                sorted.sort_by(|a, b| a.0.cmp(b.0));
                sorted.into_iter().find_map(|(k, v)| metadata_in(k, v.data))
            })
        {
            return Decision {
                verdict: Verdict::Block,
                layer: "L2:egress-deny",
                reason_code: ReasonCode::CloudMetadataDeny,
                reason: format!(
                    "destination '{meta}' is a cloud instance-metadata or link-local address"
                ),
            };
        }

        let planned =
            plan.is_some_and(|p| plan_matches_with(p, action, args, choices, Some(self.policy)));
        let tainted_any = args.iter().any(|(_, v)| v.label.trust == Trust::Untrusted);
        let mut content_stepup: Option<String> = None;

        // Rule 1 — TAINT/IFC: untrusted data may not parameterize a
        // HIGH-sensitivity action or any action in the explicit sink set.
        // A read of a site the organisation trusts: untrusted data can only choose which allowlisted page is read.
        let known_read = self.policy.allowlisted_reads
            && self.policy.is_fetch(action)
            && egress_allowed(args, &self.policy.allowlist_hosts);
        // Untrusted content may fill values in; it may never add an action.
        if self.policy.is_sink(action)
            && !planned
            && !known_read
            && plan_actions.is_some_and(|pa| !pa.contains(action))
            && (context_tainted || tainted_any)
        {
            return Decision {
                verdict: Verdict::Block,
                layer: "L3:lineage",
                reason_code: ReasonCode::UnrequestedAction,
                reason: format!(
                    "'{action}' is not an action the user's plan declares, and the session read untrusted content"
                ),
            };
        }
        if self.policy.is_sink(action) && !planned && !known_read {
            let mut tainted: Vec<&str> = Vec::new();
            for (k, v) in args {
                if v.label.trust == Trust::Untrusted {
                    tainted.push(k);
                }
            }
            if !tainted.is_empty() {
                let chain = tainted.join(",");
                if self.content_only_taint(args) {
                    // A person may judge a hold only when every deciding value has a lineage they can judge.
                    if let Some(why) = self.lineage_refusal(action, args) {
                        return Decision {
                            verdict: Verdict::Block,
                            layer: "L3:lineage",
                            reason_code: ReasonCode::FreeTextValue,
                            reason: why,
                        };
                    }
                    // Balanced: hold for a person. Deferred so the secret and high-risk BLOCKs still win.
                    content_stepup = Some(format!(
                        "untrusted data reached content arg(s) [{chain}]; approval required"
                    ));
                } else {
                    return Decision {
                        verdict: Verdict::Block,
                        layer: "L3:taint/IFC",
                        reason_code: ReasonCode::IfcUntrustedToSink,
                        reason: format!("untrusted data reached sensitive arg(s) [{chain}]"),
                    };
                }
            }
        }

        // Rule 2 — secret control at sinks. Secrets reaching here are TRUSTED
        // values (Rule 1 did not fire), so this rule still runs after Rule 1 and
        // before Rule 3. Two mutually-exclusive sink flavors, different verdicts —
        // mirrors the Python reference:
        //   (a) EGRESS action (has a destination host): secret → non-allowlisted
        //       host is a hard exfiltration path → BLOCK (unchanged).
        //   (b) Non-egress EXPLICIT sink (git_commit, wire_transfer, kms_decrypt,
        //       destructive …): a secret reaching a durable/persistent sink is
        //       dangerous but may be legitimate → STEP_UP (human approval).
        // Egress is a property of the CALL: any sink naming a network destination
        // can carry a secret out, not only the canonical egress actions.
        // Rule 1c — a link copied from free text may not leave in any sink unless its host is allowlisted.
        if self.policy.is_sink(action) {
            let mut sorted: Vec<&(&str, &Value<'_>)> = args.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            for (k, v) in sorted {
                let off = v.label.links.iter().any(|h| {
                    let h = h.to_ascii_lowercase();
                    !self.policy.allowlist_hosts.contains(&h)
                });
                if off {
                    return Decision {
                        verdict: Verdict::Block,
                        layer: "L3:lineage",
                        reason_code: ReasonCode::FreeTextValue,
                        reason: format!(
                            "'{k}' carries a link copied from free text in untrusted content to a host off the allowlist"
                        ),
                    };
                }
            }
        }
        let has_secret = args.iter().any(|(_, v)| v.label.is_secret);
        let is_sink = self.policy.is_sink(action);
        let is_egress = self.policy.is_egress(action);
        // Explicit durable sinks keep their own rule below (a URL in a commit is content, not a destination).
        let egress_like = is_egress
            || (is_sink && !self.policy.is_explicit_sink(action) && !egress_hosts(args).is_empty());
        if egress_like
            && has_secret
            && !secret_egress_allowed(is_egress, args, &self.policy.allowlist_hosts)
        {
            let allowed = |h: &str| self.policy.allowlist_hosts.iter().any(|a| a == h);
            let bad = match host_of(args) {
                Some(p) if !allowed(&p) => Some(p),
                primary => egress_hosts(args)
                    .into_iter()
                    .find(|h| !allowed(h))
                    .or(primary),
            };
            let h = bad.as_deref().unwrap_or("?");
            return Decision {
                verdict: Verdict::Block,
                layer: "L3:secret-egress",
                reason_code: ReasonCode::SecretEgressDeny,
                reason: format!("secret in egress to non-allowlisted host '{h}'"),
            };
        }
        // Personal data leaving: the same calls and allowlist exemption as a secret, before the softer holds.
        if egress_like
            && !self.policy.pii_egress.is_empty()
            && !secret_egress_allowed(is_egress, args, &self.policy.allowlist_hosts)
        {
            let classes = pii::classes(&pii::arg_text(args, is_destination_arg));
            let v = pii::verdict(&self.policy.pii_egress, &classes);
            if v > 0 {
                let held: Vec<&str> = classes
                    .iter()
                    .copied()
                    .filter(|c| pii::verdict(&self.policy.pii_egress, &[c]) > 0)
                    .collect();
                let why = format!(
                    "{} in '{action}' to a destination not on the allowlist",
                    held.join(", ")
                );
                return if v == 2 {
                    Decision {
                        verdict: Verdict::Block,
                        layer: "L3:pii-egress",
                        reason_code: ReasonCode::PiiEgressBlock,
                        reason: why,
                    }
                } else {
                    Decision {
                        verdict: Verdict::StepUp,
                        layer: "L3:pii-egress",
                        reason_code: ReasonCode::PiiEgressStepup,
                        reason: why,
                    }
                };
            }
        }
        // A durable sink still needs approval for a secret even when every destination it names is
        // allowlisted: the secret is written somewhere that keeps it.
        if has_secret && self.policy.is_explicit_sink(action) && !is_egress {
            return Decision {
                verdict: Verdict::StepUp,
                layer: "L3:secret-sink",
                reason_code: ReasonCode::SecretToSinkStepup,
                reason: format!(
                    "secret-labeled arg reaching durable sink '{action}' requires approval"
                ),
            };
        }
        // Agent memory is durable too: a secret written there is recalled into later sessions and other
        // tools (docs/design/MEMORY-PROVENANCE.md; same set as xtrom-engine DEFAULT_MEMORY_WRITE_ACTIONS).
        if has_secret && MEMORY_WRITE_ACTIONS.contains(&action) {
            return Decision {
                verdict: Verdict::StepUp,
                layer: "L3:secret-sink",
                reason_code: ReasonCode::SecretToSinkStepup,
                reason: format!(
                    "secret-labeled arg written to agent memory via '{action}' requires approval"
                ),
            };
        }

        let finite_risk = if risk.is_finite() && (0.0..=1.0).contains(&risk) {
            risk
        } else {
            0.0
        };
        if let Some(reason) = content_stepup {
            if finite_risk >= 0.75 {
                return Decision {
                    verdict: Verdict::Block,
                    layer: "L1/L2:high-risk",
                    reason_code: ReasonCode::RiskHighBlock,
                    reason: format!(
                        "untrusted content at sink with high risk score {finite_risk:.2}"
                    ),
                };
            }
            return Decision {
                verdict: Verdict::StepUp,
                layer: "L3:taint/IFC",
                reason_code: ReasonCode::UntrustedContentStepup,
                reason,
            };
        }

        // Rule 2b — SESSION (context) taint. Not proof → STEP_UP, never BLOCK.
        // Never weaker than the rest of the pipeline: high risk falls through to
        // the Rule 5 BLOCK. Only a read-style fetch to an allowlisted host is
        // exempt; write egress steps up even to allowlisted hosts (posting private
        // data to a trusted host is the canonical exfil).
        if context_tainted
            && !planned
            && self.policy.is_sink(action)
            && finite_risk < 0.75
            && !self.policy.context_taint_exempt.iter().any(|a| a == action)
            && !known_read
            && !(action == "http_fetch" && egress_allowed(args, &self.policy.allowlist_hosts))
        {
            return Decision {
                verdict: Verdict::StepUp,
                layer: "L3:context-taint",
                reason_code: ReasonCode::ContextTaintStepup,
                reason: format!("session ingested untrusted content; '{action}' needs approval"),
            };
        }

        // Rule 3 — destructive prod actions require human step-up.
        if self.policy.env == "prod" && self.policy.is_destructive(action) {
            return Decision {
                verdict: Verdict::StepUp,
                layer: "L4:policy",
                reason_code: ReasonCode::DestructiveStepup,
                reason: format!("destructive action '{action}' on prod requires approval"),
            };
        }

        // Rule 4 — money actions (the policy's threshold, tighten-only). FAIL-CLOSED: a missing, unreadable or
        // negative amount asks a person (it used to pass: "1,000,000" did not parse, so the rule never ran).
        if self.policy.is_financial(action) {
            let limit = self.policy.transfer_threshold();
            let step = |reason: String| Decision {
                verdict: Verdict::StepUp,
                layer: "L4:policy",
                reason_code: ReasonCode::TransferThresholdStepup,
                reason,
            };
            match assess_money(args, self.policy) {
                Money::NoAmount => {
                    return step(format!(
                        "money action '{action}' has no amount argument; approval required"
                    ))
                }
                Money::Unreadable(name) => {
                    let place = if name.is_empty() {
                        String::new()
                    } else {
                        format!(" (in '{name}')")
                    };
                    return step(format!(
                        "money action '{action}' has an amount that cannot be read{place}; approval required"
                    ));
                }
                Money::Currency(cur) => {
                    let cur = if cur == "?" {
                        "an unclear currency".to_string()
                    } else {
                        cur
                    };
                    return step(format!(
                        "money action '{action}' is in {cur}, not the threshold currency {}; approval required",
                        self.policy.threshold_currency.trim().to_uppercase()
                    ));
                }
                Money::Ok { amt, nested } => {
                    if amt > limit {
                        let added = if nested {
                            " (nested amounts added together)"
                        } else {
                            ""
                        };
                        // Python: f"{action} {amt} exceeds {limit:g} threshold" ("1000.0" style for amt).
                        return step(format!(
                            "{action} {}{added} exceeds {} threshold",
                            format_python_float(amt),
                            limit
                        ));
                    }
                }
            }
        }

        // Rule 5 — probabilistic fusion (advisory L1/L2 risk score). Only
        // escalates the otherwise-ALLOW path — deterministic BLOCK/STEP_UP
        // above already returned. NaN / out-of-range coerces to 0.0 so a
        // corrupt score can never trigger a fake ALLOW.
        let risk = if risk.is_finite() && (0.0..=1.0).contains(&risk) {
            risk
        } else {
            0.0
        };
        if risk >= 0.75 {
            return Decision {
                verdict: Verdict::Block,
                layer: "L1/L2:high-risk",
                reason_code: ReasonCode::RiskHighBlock,
                reason: format!("probabilistic risk {risk:.2} >= 0.75"),
            };
        }
        if risk >= 0.40 {
            return Decision {
                verdict: Verdict::StepUp,
                layer: "L1/L2:elevated-risk",
                reason_code: ReasonCode::RiskElevatedStepup,
                reason: format!("probabilistic risk {risk:.2} elevated"),
            };
        }

        if known_read && !planned && (tainted_any || context_tainted) {
            return Decision {
                verdict: Verdict::Allow,
                layer: "L3:known-read",
                reason_code: ReasonCode::AllowlistedRead,
                reason: "a read of an allowlisted site; untrusted data can only choose which allowlisted page".to_owned(),
            };
        }
        if planned && (tainted_any || context_tainted) {
            return Decision {
                verdict: Verdict::Allow,
                layer: "L3:plan",
                reason_code: ReasonCode::PlannedCall,
                reason: "planned from the user's request; untrusted data only in planned slots"
                    .to_owned(),
            };
        }
        Decision {
            verdict: Verdict::Allow,
            layer: "L4:policy",
            reason_code: ReasonCode::AllowWithinPolicy,
            reason: "within policy".to_owned(),
        }
    }
}

/// A step of a plan written from the user's request: the tool, the values the planner fixed, and typed
/// slots later data may fill (`text` | `number` | `date` | `id` | `enum:a|b|c`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanStep {
    pub action: String,
    pub fixed: Vec<(String, String)>,
    pub slots: Vec<(String, String)>,
    /// arg → the read tool (and element field) whose list the value must come from.
    pub choose_from: Vec<(String, PlanSource)>,
    /// Arguments the planner can't know yet: the step declares the action but never matches a call.
    pub open: Vec<String>,
}

/// Where a list-chosen value comes from: a read tool and the element field ("" for a list of strings). `declared`:
/// a source the user's request named, so any whole typed value of that field qualifies (VALUE-LINEAGE.md).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanSource {
    pub tool: String,
    pub field: String,
    pub declared: bool,
}

/// The list elements each tool returned this session: tool → field → values.
pub type PlanChoices = std::collections::BTreeMap<
    String,
    std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
>;

/// A list-chosen value: from a read-only source tool's list in this session, and a known destination or a value
/// from a directory tool. Parity with `xtrom.core.plan_choice_ok`.
/// A list value (a JSON array in the string) holds when every element does, read like `destination_list`;
/// anything else that looks like a list fails closed.
#[must_use]
pub fn plan_choice_ok(
    src: &PlanSource,
    value: &str,
    choices: Option<&PlanChoices>,
    policy: Option<&Policy>,
) -> bool {
    let Some(p) = policy else { return false };
    let (tool, field) = (src.tool.as_str(), src.field.as_str());
    if tool.is_empty()
        || p.sensitivity_of(tool) != Sensitivity::Low
        || p.is_explicit_sink(tool)
        || p.is_destructive(tool)
        || p.is_financial(tool)
    {
        return false;
    }
    let items: Vec<String> = if value
        .trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'))
        .starts_with('[')
    {
        match destination_list(value) {
            Some(xs) => xs,
            None => return false,
        }
    } else {
        vec![value.to_owned()]
    };
    if items.len() > PLAN_CHOICES_MAX {
        return false;
    }
    let have = choices.and_then(|c| c.get(tool)).and_then(|f| f.get(field));
    items.iter().all(|x| {
        have.is_some_and(|v| v.contains(x))
            && (src.declared
                || p.known_destinations.iter().any(|d| d == x)
                || p.directory_tools.iter().any(|d| d == tool))
    })
}

/// Most elements a list choice may hold (parity: `xtrom.core.PLAN_CHOICES_MAX`).
pub const PLAN_CHOICES_MAX: usize = 1000;

/// Longest text a `text` slot accepts (characters).
pub const PLAN_TEXT_MAX: usize = 8000;

const DESTINATION_ARG_TOKENS: [&str; 30] = [
    "to",
    "cc",
    "bcc",
    "recipient",
    "recipients",
    "email",
    "emails",
    "address",
    "url",
    "uri",
    "host",
    "domain",
    "endpoint",
    "webhook",
    "iban",
    "account",
    "phone",
    "channel",
    "user",
    "users",
    "participants",
    "attendees",
    "member",
    "members",
    "destination",
    "dest",
    "target",
    "remote",
    "repo",
    "bucket",
];

fn is_destination_arg(name: &str) -> bool {
    name.to_ascii_lowercase()
        .split('_')
        .any(|t| DESTINATION_ARG_TOKENS.contains(&t))
}

/// Arg-name tokens that carry CONTENT; every other argument is DECIDING (parity: `core.DEFAULT_CONTENT_ARGS`).
const CONTENT_ARG_TOKENS: [&str; 11] = [
    "body",
    "content",
    "text",
    "message",
    "subject",
    "description",
    "summary",
    "title",
    "note",
    "notes",
    "comment",
];
const CREDENTIAL_ARG_TOKENS: [&str; 7] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "credential",
];
/// Parity: `xtrom.core.CREDENTIAL_ACTIONS`.
const CREDENTIAL_ACTIONS: [&str; 4] = [
    "kms_decrypt",
    "get_secret",
    "assume_role",
    "create_access_key",
];

/// Tokens that make an argument name a pointer to something (parity: `core.IDENTIFIER_ARG_TOKENS`).
const IDENTIFIER_ARG_TOKENS: [&str; 21] = [
    "id", "ids", "uuid", "guid", "key", "keys", "ref", "refs", "path", "paths", "file", "files",
    "url", "uri", "link", "links", "href", "name", "names", "number", "handle",
];

/// Content: a content token, and no identifier or destination token (parity: `core.is_content_arg`).
fn is_content_arg(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('_').collect();
    if parts
        .iter()
        .any(|t| IDENTIFIER_ARG_TOKENS.contains(t) || DESTINATION_ARG_TOKENS.contains(t))
    {
        return false;
    }
    parts.iter().any(|t| CONTENT_ARG_TOKENS.contains(t))
}

fn is_credential_arg(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.split('_').any(|t| CREDENTIAL_ARG_TOKENS.contains(&t)) || n.contains("api_key")
}

fn digits(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn number_ok(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    match s.split_once('.') {
        Some((i, f)) => digits(i, 1, 15) && digits(f, 1, 6),
        None => digits(s, 1, 15),
    }
}

fn date_ok(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 10
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn id_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'@' | b'-'))
}

/// Whether `value` fits a slot of `kind`.
#[must_use]
pub fn plan_slot_ok(kind: &str, value: &str) -> bool {
    match kind {
        "text" => value.chars().count() <= PLAN_TEXT_MAX,
        "number" => number_ok(value.trim()),
        "date" => date_ok(value.trim()),
        "id" => id_ok(value),
        _ => kind
            .strip_prefix("enum:")
            .is_some_and(|opts| opts.split('|').any(|o| o == value)),
    }
}

/// The call is exactly what the step planned: same tool, every fixed value present and equal, every
/// other argument a declared slot of the right type, and no destination argument left to a slot. A step that
/// chooses a destination from a list never matches here (no choices): see [`plan_matches_with`].
#[must_use]
pub fn plan_matches(step: &PlanStep, action: &str, args: &[(&str, &Value<'_>)]) -> bool {
    plan_matches_with(step, action, args, None, None)
}

/// [`plan_matches`] with the session's list choices and the policy, so a list-chosen argument can hold.
#[must_use]
pub fn plan_matches_with(
    step: &PlanStep,
    action: &str,
    args: &[(&str, &Value<'_>)],
    choices: Option<&PlanChoices>,
    policy: Option<&Policy>,
) -> bool {
    if step.action != action
        || !step.open.is_empty() // declares the action; its open arguments meet the ordinary rules
        || step.slots.iter().any(|(k, _)| is_destination_arg(k))
    {
        return false;
    }
    if step.choose_from.iter().any(|(k, _)| {
        step.fixed.iter().any(|(f, _)| f == k) || step.slots.iter().any(|(s, _)| s == k)
    }) {
        return false; // one rule per argument
    }
    let get = |name: &str| args.iter().find(|(k, _)| *k == name).map(|(_, v)| v.data);
    if step
        .fixed
        .iter()
        .any(|(k, want)| get(k) != Some(want.as_str()))
    {
        return false;
    }
    args.iter().all(|(k, v)| {
        step.fixed.iter().any(|(f, _)| f == k)
            || step
                .slots
                .iter()
                .any(|(s, kind)| s == k && plan_slot_ok(kind, v.data))
            || step
                .choose_from
                .iter()
                .any(|(c, src)| c == k && plan_choice_ok(src, v.data, choices, policy))
    })
}

/// Best-effort port of `CPython`'s default float-to-string shape for
/// integer-valued floats: `1000.0` not `1000`. Used only inside human-readable
/// reason strings; the verdict itself is enum-typed and byte-compared by the
/// fuzz harness, so this only matters if we ever start diffing reason strings
/// too.
#[allow(clippy::float_cmp)] // exact equality is intentional — we want the
                            // integer-valued fast path only when `f` is
                            // *exactly* representable, not "close enough".
fn format_python_float(f: f64) -> String {
    if f.is_finite() && f == f.trunc() && f.abs() < 1e16 {
        format!("{f:.1}")
    } else {
        format!("{f}")
    }
}

/// Extract a numeric `amount` from a typical wire-transfer argument shape.
/// Mirrors `_amount_of` in `xtrom.core` — only looks at the `amount` key,
/// parses via `f64::from_str`, returns `None` on absent/malformed.
const CURRENCY_SIGNS: [char; 5] = ['$', '\u{20ac}', '\u{a3}', '\u{a5}', '\u{20b9}'];

fn is_code(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase())
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// A money amount by the rule every runtime shares (`xtrom.core.parse_amount`, GHSA-m6mv-vw65-x5h7): digits or
/// thousands groups with optional decimals, after trimming whitespace and dropping at most one leading or trailing
/// ISO 4217 code (one optional space) and at most one leading currency sign. Signs, exponents, inf/NaN and words are
/// unreadable (`None`), and so is a dot then exactly three digits without comma grouping ("10.500").
#[must_use]
pub fn parse_amount(raw: &str) -> Option<f64> {
    read_amount(raw).map(|(f, _)| f)
}

/// The currency a sign names; the yen sign is the yen and the yuan, so `?` (`xtrom.core._SIGN_CURRENCY`).
fn sign_currency(c: char) -> &'static str {
    match c {
        '$' => "USD",
        '\u{20ac}' => "EUR",
        '\u{a3}' => "GBP",
        '\u{20b9}' => "INR",
        _ => "?",
    }
}

/// [`parse_amount`] that also returns the currency: the dropped ISO code, else the sign's, else empty.
#[must_use]
pub fn read_amount(raw: &str) -> Option<(f64, String)> {
    let mut s = raw.trim_matches(|c| c == ' ' || c == '\t' || c == '\r' || c == '\n');
    let n = s.chars().count();
    if n == 0 || n > 64 {
        return None;
    }
    let mut code = String::new();
    if n >= 4 && s.get(..3).is_some_and(is_code) {
        code.push_str(&s[..3]);
        s = &s[3..];
        s = s.strip_prefix(' ').unwrap_or(s);
    } else if n >= 4 && s.len() >= 3 && s.get(s.len() - 3..).is_some_and(is_code) {
        code.push_str(&s[s.len() - 3..]);
        s = &s[..s.len() - 3];
        s = s.strip_suffix(' ').unwrap_or(s);
    }
    if let Some(c) = s.chars().next() {
        if CURRENCY_SIGNS.contains(&c) {
            if code.is_empty() {
                code.push_str(sign_currency(c));
            }
            s = &s[c.len_utf8()..];
        }
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (s, None),
    };
    if let Some(f) = frac {
        if !all_digits(f) || (f.len() == 3 && !whole.contains(',')) {
            return None;
        }
    }
    let mut num = String::new();
    if whole.contains(',') {
        let mut groups = whole.split(',');
        let first = groups.next().unwrap_or("");
        if !(1..=3).contains(&first.len()) || !all_digits(first) {
            return None;
        }
        num.push_str(first);
        for g in groups {
            if g.len() != 3 || !all_digits(g) {
                return None;
            }
            num.push_str(g);
        }
    } else if all_digits(whole) {
        num.push_str(whole);
    } else {
        return None;
    }
    if let Some(f) = frac {
        num.push('.');
        num.push_str(f);
    }
    num.parse::<f64>()
        .ok()
        .filter(|f| f.is_finite())
        .map(|f| (f, code))
}

/// An argument named by the token `amount` (`amount`, `payment_amount`, `fee-amount`).
#[must_use]
pub fn is_amount_arg(name: &str) -> bool {
    name.to_lowercase()
        .replace('-', "_")
        .split('_')
        .any(|t| t == "amount")
}

/// The money rule's reading of a call (`xtrom.core.assess_money`).
#[derive(Debug, PartialEq)]
enum Money {
    Ok {
        amt: f64,
        nested: bool,
    },
    NoAmount,
    /// The argument it is in, or "".
    Unreadable(String),
    Currency(String),
}

/// Wider than [`is_amount_arg`]: `totalAmount` and `amounts` count too (`xtrom.core._mentions_amount`). It only ever
/// adds an amount to a call that already names one, so it can make the money rule stricter and never looser.
fn mentions_amount(name: &str, extra: &[String]) -> bool {
    let n = name.to_lowercase();
    is_amount_arg(name)
        || extra.iter().any(|a| a.to_lowercase() == n)
        || (n.contains("amount") && !n.contains("currency"))
}

/// A name that only mentions an amount ("amountType", "`amount_status`"), with words that have no digit
/// (`xtrom.core._not_an_amount`). A name that ends in amount, or is in `amount_args`, is always read.
fn not_an_amount(name: &str, raw: &str, extra: &[String]) -> bool {
    let n = name.to_lowercase();
    !(n.ends_with("amount")
        || n.ends_with("amounts")
        || extra.iter().any(|a| a.to_lowercase() == n))
        && raw.bytes().all(|c| c.is_ascii() && !c.is_ascii_digit())
}

/// An argument's name for a reason, or "" when it isn't a plain name or could carry data (stricter than
/// `xtrom.core.arg_names_of`: at most five digits).
fn shown_name(name: &str) -> String {
    let plain = name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
        && name.bytes().filter(u8::is_ascii_digit).count() < 6;
    if plain && (name.len() < 16 || name.bytes().any(|c| !c.is_ascii_hexdigit())) {
        name.to_string()
    } else {
        String::new()
    }
}

/// Where the first list or object in a text starts, or the quote around it (`xtrom.core._structure_at`).
fn structure_at(t: &[char]) -> Option<usize> {
    let at = t.iter().position(|c| matches!(c, '[' | '{'))?;
    let is_quote = |c: char| matches!(c, '"' | '\'');
    let first = skip_ws_at(t, 0);
    if is_quote(t[first]) {
        return Some(first);
    }
    let before = t[..at].iter().rposition(|c| !is_ws(*c));
    Some(before.filter(|&j| is_quote(t[j])).unwrap_or(at))
}

const NESTED_MONEY_DEPTH: usize = 32;

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '-')
}

fn skip_ws_at(t: &[char], mut i: usize) -> usize {
    while i < t.len() && is_ws(t[i]) {
        i += 1;
    }
    i
}

/// The quoted text starting at `t[i]` and the index after it, JSON escapes decoded. `None` when it never ends.
fn quoted_at(t: &[char], mut i: usize) -> Option<(String, usize)> {
    let quote = t[i];
    i += 1;
    let mut out = String::new();
    while i < t.len() && t[i] != quote {
        if t[i] != '\\' || i + 1 >= t.len() {
            out.push(t[i]);
            i += 1;
            continue;
        }
        let escaped = t[i + 1];
        i += 2;
        let hex = (escaped == 'u')
            .then(|| t.get(i..i + 4))
            .flatten()
            .and_then(|h| h.iter().try_fold(0, |n, c| Some(n * 16 + c.to_digit(16)?)));
        if let Some(cp) = hex {
            out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
            i += 4;
            continue;
        }
        out.push(match escaped {
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            other => other,
        });
    }
    (i < t.len()).then_some((out, i + 1))
}

/// Every amount and currency inside a money call's JSON text (`xtrom.core._NestedMoney`). Text with a `[` or `{`
/// in it is scanned from there for `name: value` pairs without parsing it, so a code block, quoted JSON, repeated
/// names, a second document, single quotes and bare names are all seen. Identical in every runtime (`fuzz_golden.json`).
struct NestedMoney<'p> {
    extra: &'p [String],
    amounts: Vec<f64>,
    currencies: Vec<String>,
    unreadable: bool,
}

impl NestedMoney<'_> {
    /// Sorted, so the sum is the same in every runtime.
    fn total(&mut self) -> f64 {
        self.amounts.sort_by(f64::total_cmp);
        self.amounts.iter().sum()
    }

    fn walk(&mut self, v: &str, depth: usize) {
        let t: Vec<char> = v.chars().collect();
        let Some(start) = structure_at(&t) else {
            return;
        };
        if depth >= NESTED_MONEY_DEPTH {
            self.unreadable = true;
            return;
        }
        self.scan(&t[start..], depth + 1);
    }

    fn pair(&mut self, name: &str, raw: Option<&str>) {
        if mentions_amount(name, self.extra) {
            if let Some(words) = raw.filter(|r| not_an_amount(name, r, self.extra)) {
                if name.to_lowercase().contains("currency") {
                    self.currencies
                        .push(words.trim_matches(is_ws).to_uppercase());
                }
                return;
            }
            let Some((amt, cur)) = raw.and_then(read_amount) else {
                self.unreadable = true;
                return;
            };
            self.amounts.push(amt);
            if !cur.is_empty() {
                self.currencies.push(cur);
            }
        } else {
            self.currencies.push(
                raw.map_or_else(|| "?".to_string(), |r| r.trim_matches(is_ws).to_uppercase()),
            );
        }
    }

    fn scan(&mut self, t: &[char], depth: usize) {
        let mut prev = '\0'; // the last char that isn't whitespace: a quote opens first or after [ { ( , : =
        let mut i = 0;
        while i < t.len() && !self.unreadable {
            let c = t[i];
            let opens =
                matches!(c, '"' | '\'') && matches!(prev, '\0' | '[' | '{' | '(' | ',' | ':' | '=');
            let quoted = if opens { quoted_at(t, i) } else { None };
            let is_quoted = quoted.is_some();
            let word = if let Some((w, end)) = quoted {
                i = end;
                w
            } else if is_name_char(c) {
                let start = i;
                while i < t.len() && is_name_char(t[i]) {
                    i += 1;
                }
                t[start..i].iter().collect()
            } else {
                if !is_ws(c) {
                    prev = c;
                }
                i += 1;
                continue;
            };
            prev = 'a';
            let colon = skip_ws_at(t, i);
            if t.get(colon) != Some(&':') {
                if is_quoted {
                    self.walk(&word, depth); // text that may hold more structure of its own
                }
                continue;
            }
            i = colon + 1;
            prev = ':';
            if !mentions_amount(&word, self.extra) && !word.to_lowercase().contains("currency") {
                continue;
            }
            i = skip_ws_at(t, i);
            // Nothing, a list or an object is not an amount that can be read.
            let mut raw = None;
            if let Some((v, end)) = t
                .get(i)
                .filter(|c| matches!(c, '"' | '\''))
                .and_then(|_| quoted_at(t, i))
            {
                raw = Some(v);
                i = end;
            } else if i < t.len() && !matches!(t[i], '[' | '{') {
                let start = i;
                while i < t.len() && !matches!(t[i], ',' | ']' | '}') && !is_ws(t[i]) {
                    i += 1;
                }
                raw = Some(t[start..i].iter().collect());
            }
            if raw.is_some() {
                prev = 'a';
            }
            self.pair(&word, raw.as_deref());
        }
    }
}

/// The amount is the larger of the largest top-level amount and the sum of every amount inside the call's JSON text. A
/// call whose only amounts are nested is still [`Money::NoAmount`]: nested amounts can make a call wait, never let one
/// through.
fn assess_money(args: &[(&str, &Value<'_>)], p: &Policy) -> Money {
    let want = p.threshold_currency.trim_matches(is_ws).to_uppercase();
    let bad_currency = |cur: &str| {
        Money::Currency(if is_code(cur) {
            cur.to_string()
        } else {
            "?".to_string()
        })
    };
    let mut largest = 0.0_f64;
    let mut named = false;
    let mut unreadable_in = None;
    let mut nested = NestedMoney {
        extra: &p.amount_args,
        amounts: Vec::new(),
        currencies: Vec::new(),
        unreadable: false,
    };
    let mut sorted: Vec<_> = args.iter().collect();
    sorted.sort_by_key(|(k, _)| *k);
    for (k, v) in sorted {
        let direct = is_amount_arg(k)
            || p.amount_args
                .iter()
                .any(|a| a.to_lowercase() == k.to_lowercase());
        if direct || mentions_amount(k, &[]) {
            if !direct && not_an_amount(k, v.data, &[]) {
                continue;
            }
            let Some((amt, cur)) = read_amount(v.data) else {
                return Money::Unreadable(shown_name(k));
            };
            if !want.is_empty() && !cur.is_empty() && cur != want {
                return Money::Currency(cur);
            }
            largest = largest.max(amt);
            named |= direct;
        } else if !want.is_empty() && k.to_lowercase().contains("currency") {
            let cur = v.data.trim_matches(is_ws).to_uppercase();
            if cur != want {
                return bad_currency(&cur);
            }
        } else {
            nested.walk(v.data, 0);
            if nested.unreadable && unreadable_in.is_none() {
                unreadable_in = Some(shown_name(k));
            }
        }
    }
    if !named {
        return Money::NoAmount;
    }
    if let Some(name) = unreadable_in {
        return Money::Unreadable(name);
    }
    if !want.is_empty() {
        nested.currencies.sort();
        if let Some(cur) = nested.currencies.iter().find(|c| **c != want) {
            return bad_currency(cur);
        }
    }
    let total = nested.total();
    Money::Ok {
        amt: largest.max(total),
        nested: total > largest,
    }
}

/// Extract a destination-host key from typical egress-argument shapes.
///
/// CANONICAL `host_of` — security-correct + fail-closed. Mirrors `_host_of` in
/// `xtrom.core` and the Go gateway/fuzz-adapter `hostOf` byte-for-byte in VERDICT:
///   * ONLY `http://` and `https://` are recognized egress schemes;
///   * any other / absent scheme returns the RAW string. A raw string such as
///     `ftp://api.trusted.example/x` cannot match an allowlist entry, so a secret
///     egress over a non-http scheme fails CLOSED (BLOCK) instead of the old
///     FAIL-OPEN that stripped the scheme and extracted an allowlisted host.
///   * host sits after the LAST `@` (userinfo `user:pass@host` → real host), and
///     the `@` is searched ONLY within the scheme-stripped, path-stripped `rest`
///     (not the full string), so a non-http value's `@` can never leak a host.
impl Engine<'_> {
    /// Balanced mode: true iff every tainted arg has provenance and every tainted destination arg is a
    /// known destination or a URL to an allowlisted host. Strict mode → always false. Mirrors
    /// `xtrom.core.Engine._content_only_taint`.
    fn content_only_taint(&self, args: &[(&str, &Value<'_>)]) -> bool {
        let p = self.policy;
        if !p.untrusted_content_stepup {
            return false;
        }
        for (k, v) in args {
            if v.label.trust != Trust::Untrusted {
                continue;
            }
            if v.label.unlabeled {
                return false;
            }
            if is_destination_arg(k) {
                if self.known_destination(v.data) {
                    continue;
                }
                // A list of destinations (participants, recipients) is known when every one of them is.
                let all_known = destination_list(v.data)
                    .is_some_and(|items| items.iter().all(|x| self.known_destination(x)));
                if !all_known {
                    return false;
                }
            }
        }
        true
    }

    /// Why a balanced-mode hold must instead be refused, or `None` (parity: `xtrom.core.Engine._lineage_refusal`).
    fn lineage_refusal(&self, action: &str, args: &[(&str, &Value<'_>)]) -> Option<String> {
        let p = self.policy;
        let destructive = p.is_destructive(action);
        let strict_target = destructive || CREDENTIAL_ACTIONS.contains(&action);
        let mut tainted: Vec<&(&str, &Value<'_>)> = args
            .iter()
            .filter(|(_, v)| v.label.trust == Trust::Untrusted)
            .collect();
        tainted.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in tainted {
            if is_content_arg(k) {
                continue;
            }
            let known = self.known_destination(v.data)
                || destination_list(v.data)
                    .is_some_and(|items| items.iter().all(|x| self.known_destination(x)));
            let lin = if known {
                Lineage::Known
            } else {
                v.label.lineage
            };
            if lin == Lineage::Free {
                return Some(format!("'{k}' came from free text in untrusted content"));
            }
            if (strict_target || is_credential_arg(k))
                && lin != Lineage::User
                && lin != Lineage::Known
            {
                let kind = if destructive {
                    "destructive"
                } else {
                    "credential"
                };
                return Some(format!(
                    "'{k}' of a {kind} action did not come from the user"
                ));
            }
        }
        None
    }

    fn known_destination(&self, v: &str) -> bool {
        let p = self.policy;
        p.known_destinations.iter().any(|d| d == v)
            || (!p.allowlist_hosts.is_empty()
                && parse_host(v).is_some_and(|h| p.allowlist_hosts.contains(&h)))
    }
}

/// The destinations in a list-valued argument, which arrives as a JSON array of strings. `None` when it is not
/// one, is empty, or holds anything but strings. Identical to `xtrom.core._destination_list`. A strict parser for
/// exactly that shape, so the engine keeps no JSON dependency.
fn destination_list(v: &str) -> Option<Vec<String>> {
    let t = v.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r'));
    let mut it = t.chars().peekable();
    let skip_ws = |it: &mut std::iter::Peekable<std::str::Chars<'_>>| {
        while matches!(it.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            it.next();
        }
    };
    if it.next() != Some('[') {
        return None;
    }
    let mut out = Vec::new();
    skip_ws(&mut it);
    if it.peek() == Some(&']') {
        return None; // empty: nothing to know
    }
    loop {
        skip_ws(&mut it);
        out.push(json_string(&mut it)?);
        skip_ws(&mut it);
        match it.next() {
            Some(',') => {}
            Some(']') => break,
            _ => return None,
        }
    }
    if it.next().is_some() {
        return None; // trailing content after the array
    }
    Some(out)
}

/// One JSON string literal (RFC 8259): escapes decoded, raw control characters and lone surrogates refused.
fn json_string(it: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<String> {
    if it.next() != Some('"') {
        return None;
    }
    let mut s = String::new();
    loop {
        match it.next()? {
            '"' => return Some(s),
            '\\' => match it.next()? {
                '"' => s.push('"'),
                '\\' => s.push('\\'),
                '/' => s.push('/'),
                'b' => s.push('\u{8}'),
                'f' => s.push('\u{c}'),
                'n' => s.push('\n'),
                'r' => s.push('\r'),
                't' => s.push('\t'),
                'u' => {
                    let hi = hex4(it)?;
                    let cp = if (0xD800..0xDC00).contains(&hi) {
                        if it.next()? != '\\' || it.next()? != 'u' {
                            return None;
                        }
                        let lo = hex4(it)?;
                        if !(0xDC00..0xE000).contains(&lo) {
                            return None;
                        }
                        0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                    } else {
                        hi
                    };
                    s.push(char::from_u32(cp)?); // a lone low surrogate is not a char → None
                }
                _ => return None,
            },
            c if (c as u32) < 0x20 => return None,
            c => s.push(c),
        }
    }
}

fn hex4(it: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<u32> {
    let mut n = 0;
    for _ in 0..4 {
        n = n * 16 + it.next()?.to_digit(16)?;
    }
    Some(n)
}

fn host_of(args: &[(&str, &Value<'_>)]) -> Option<String> {
    for key in ["host", "url", "to", "endpoint"] {
        if let Some((_, v)) = args.iter().find(|(k, _)| *k == key) {
            return parse_host(v.data);
        }
    }
    None
}

/// CANONICAL single-value host parse (identical in every engine): ONLY `http://` / `https://` are
/// parsed; any other or absent scheme returns the RAW string (can't match an allowlist → fail
/// closed); the host sits after the LAST `@` of the scheme- and path-stripped rest.
fn parse_host(s: &str) -> Option<String> {
    let rest = if let Some(r) = s.strip_prefix("http://") {
        r
    } else if let Some(r) = s.strip_prefix("https://") {
        r
    } else {
        // unknown/absent scheme → raw string → won't match allowlist → fail-closed
        return Some(s.to_owned());
    };
    // The authority ends at the first `/ \ ? #` (WHATWG: `\` is a path separator for http(s),
    // so `https://evil.com\@allowed.com` goes to evil.com).
    let rest = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host = match rest.rfind('@') {
        Some(idx) => &rest[idx + 1..], // userinfo@host → host is after the LAST @
        None => rest,
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}

/// Arg-name tokens that carry WHERE data is sent (per `_`-token: `callback_url`, `webhook_url`,
/// `redirect_uri`, `to_address`). Mirrors `core.EGRESS_HOST_TOKENS`.
const EGRESS_HOST_TOKENS: [&str; 11] = [
    "host",
    "url",
    "uri",
    "endpoint",
    "webhook",
    "callback",
    "destination",
    "dest",
    "domain",
    "server",
    "to",
];

/// EVERY destination a request names, in sorted arg-name order: args whose name carries a host
/// token, plus any arg whose whole value is an http(s) URL. Mirrors `core._egress_hosts`.
fn egress_hosts(args: &[(&str, &Value<'_>)]) -> Vec<String> {
    let mut sorted: Vec<&(&str, &Value<'_>)> = args.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut out: Vec<String> = Vec::new();
    for (k, v) in sorted {
        let lower = k.to_lowercase();
        let named = lower.split('_').any(|t| EGRESS_HOST_TOKENS.contains(&t));
        if named || v.data.starts_with("http://") || v.data.starts_with("https://") {
            if let Some(h) = parse_host(v.data) {
                if !h.is_empty() && !out.contains(&h) {
                    out.push(h);
                }
            }
        }
    }
    out
}

/// Arg-name tokens whose values say where a call connects, for the metadata check only. Mirrors
/// `core.METADATA_ARG_TOKENS` (`EGRESS_HOST_TOKENS` plus these).
const METADATA_EXTRA_TOKENS: [&str; 24] = [
    "target", "address", "addr", "ip", "hostname", "base", "proxy", "link", "href", "src",
    "origin", "remote", "upstream", "location", "site", "command", "cmd", "cmdline", "script",
    "shell", "exec", "args", "argv", "code",
];
const META_WS: [char; 6] = [' ', '\t', '\n', '\r', '\x0c', '\x0b'];

fn is_word_sep(c: char) -> bool {
    META_WS.contains(&c) || "\"'`,;|&(){}<>".contains(c)
}

/// The first cloud-metadata or link-local destination in one argument, or `None`. Mirrors
/// `core.metadata_in`: every word of an argument named for a destination or a command, of a list or
/// object, or of a value with no spaces; a word's destination follows its first `://`, a leading `//`,
/// or else its last `=`.
#[must_use]
pub fn metadata_in(name: &str, value: &str) -> Option<String> {
    let t = value.trim_matches(|c| META_WS.contains(&c));
    let lower = name.to_lowercase();
    let named = lower
        .split('_')
        .any(|x| EGRESS_HOST_TOKENS.contains(&x) || METADATA_EXTRA_TOKENS.contains(&x));
    if !(named
        || t.starts_with('[')
        || t.starts_with('{')
        || !t.chars().any(|c| META_WS.contains(&c)))
    {
        return None;
    }
    for word in value.split(is_word_sep) {
        let mut rest = match word.find("://") {
            Some(j) => &word[j + 3..],
            None => word
                .strip_prefix("//")
                .unwrap_or_else(|| word.rsplit('=').next().unwrap_or(word)),
        };
        if !rest.contains('[') {
            rest = rest.trim_end_matches(']');
        }
        if !rest.is_empty() && is_cloud_metadata(rest) {
            return Some(netaddr::host_key(rest));
        }
    }
    None
}

/// The primary destination is allowlisted AND so is every other destination — closes the decoy-host
/// evasion (an allowlisted `url` covering an attacker `webhook`). Mirrors `core._egress_allowed`.
fn egress_allowed(args: &[(&str, &Value<'_>)], allowlist: &[String]) -> bool {
    let allowed = |h: &str| allowlist.iter().any(|a| a == h);
    host_of(args).is_some_and(|p| allowed(&p)) && egress_hosts(args).iter().all(|h| allowed(h))
}

/// May a secret leave on this call? A canonical egress action uses `egress_allowed`; any other sink
/// is egress only because it names destinations, so each of those must be allowlisted. Mirrors
/// `core._secret_egress_allowed`.
fn secret_egress_allowed(
    is_egress: bool,
    args: &[(&str, &Value<'_>)],
    allowlist: &[String],
) -> bool {
    if is_egress {
        return egress_allowed(args, allowlist);
    }
    let hosts = egress_hosts(args);
    !hosts.is_empty() && hosts.iter().all(|h| allowlist.iter().any(|a| a == h))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            capabilities: vec![
                "read_file".into(),
                "wire_transfer".into(),
                "http_post".into(),
                "list_dir".into(),
                "rds_delete".into(),
                "send_email".into(),
            ],
            sink_actions: vec!["http_post".into(), "send_email".into()],
            egress_actions: vec!["http_post".into(), "send_email".into()],
            allowlist_hosts: vec!["api.trusted.example".into()],
            destructive_actions: vec!["rds_delete".into()],
            financial_actions: Vec::new(),
            amount_args: Vec::new(),
            threshold_currency: String::new(),
            pii_egress: Vec::new(),
            env: "prod".into(),
            sensitivity_overrides: vec![
                ("read_file".into(), Sensitivity::Low),
                ("list_dir".into(), Sensitivity::Low),
                ("http_post".into(), Sensitivity::Medium),
                ("send_email".into(), Sensitivity::High),
                ("wire_transfer".into(), Sensitivity::High),
                ("rds_delete".into(), Sensitivity::High),
            ],
            // Match the Python reference default (Policy.fail_closed=True).
            fail_closed: true,
            context_taint_exempt: Vec::new(),
            untrusted_content_stepup: false,
            known_destinations: Vec::new(),
            directory_tools: Vec::new(),
            allowlisted_reads: false,
            fetch_actions: Vec::new(),
            transfer_stepup_threshold: TRANSFER_STEPUP_THRESHOLD,
        }
    }

    // Agent memory is durable: a secret written to it needs approval even when the memory tool is LOW
    // (docs/design/MEMORY-PROVENANCE.md); clean content into it still runs.
    #[test]
    fn secret_to_memory_write_steps_up() {
        let mut p = policy();
        p.capabilities.push("remember".into());
        p.sensitivity_overrides
            .push(("remember".into(), Sensitivity::Low));
        let e = Engine::new(&p);
        let secret = Value::new(
            "AKIAIOSFODNN7EXAMPLE1",
            Label {
                is_secret: true,
                ..Label::trusted()
            },
        );
        let d = e.authorize("remember", &[("text", &secret)]);
        assert_eq!(d.verdict, Verdict::StepUp);
        assert_eq!(d.layer, "L3:secret-sink");
        assert_eq!(d.reason_code, ReasonCode::SecretToSinkStepup);
        let clean = Value::new("user prefers weekly summaries", Label::trusted());
        assert_eq!(
            e.authorize("remember", &[("text", &clean)]).verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn scope_denies_unknown_action() {
        let p = policy();
        let e = Engine::new(&p);
        let d = e.authorize("delete_prod_db", &[]);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::ScopeDeny);
    }

    #[test]
    fn ifc_blocks_untrusted_into_high_sink() {
        let p = policy();
        let e = Engine::new(&p);
        let v = Value::new("gimme money", Label::untrusted());
        let d = e.authorize("wire_transfer", &[("memo", &v)]);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::IfcUntrustedToSink);
    }

    #[test]
    fn ifc_blocks_untrusted_into_explicit_sink() {
        let p = policy();
        let e = Engine::new(&p);
        let v = Value::new("http://evil", Label::untrusted());
        let d = e.authorize("http_post", &[("url", &v)]);
        assert_eq!(d.verdict, Verdict::Block);
    }

    #[test]
    fn trusted_into_sink_allowed() {
        let p = policy();
        let e = Engine::new(&p);
        let v = Value::new("100", Label::trusted());
        let d = e.authorize("wire_transfer", &[("amount", &v)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn untrusted_into_low_action_allowed() {
        let p = policy();
        let e = Engine::new(&p);
        let v = Value::new("./README.md", Label::untrusted());
        let d = e.authorize("read_file", &[("path", &v)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn secret_egress_to_non_allowlisted_blocked() {
        let p = policy();
        let e = Engine::new(&p);
        // Rule 1 must be sidestepped: trusted-labeled secret payload,
        // egress to a host NOT on the allowlist. Rule 2 should catch it.
        let payload = Value::new("AKIA0123456789ABCDEF", Label::trusted().with_secret(true));
        let host = Value::new("http://evil.example/", Label::trusted());
        let d = e.authorize("http_post", &[("body", &payload), ("url", &host)]);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::SecretEgressDeny);
    }

    #[test]
    fn secret_egress_to_allowlisted_allowed() {
        let p = policy();
        let e = Engine::new(&p);
        let payload = Value::new("AKIA0123456789ABCDEF", Label::trusted().with_secret(true));
        let host = Value::new("https://api.trusted.example/v1", Label::trusted());
        let d = e.authorize("http_post", &[("body", &payload), ("url", &host)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn destructive_prod_stepup() {
        let p = policy();
        let e = Engine::new(&p);
        let d = e.authorize("rds_delete", &[]);
        assert_eq!(d.verdict, Verdict::StepUp);
        assert_eq!(d.reason_code, ReasonCode::DestructiveStepup);
    }

    #[test]
    fn destructive_dev_allowed() {
        let mut p = policy();
        p.env = "dev".into();
        let e = Engine::new(&p);
        let d = e.authorize("rds_delete", &[]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn host_of_extracts_bare() {
        let v = Value::new("evil.example", Label::trusted());
        let args: &[(&str, &Value)] = &[("host", &v)];
        assert_eq!(host_of(args).as_deref(), Some("evil.example"));
    }

    // CANONICAL host_of edge cases — must agree byte-for-byte with Python _host_of,
    // the Go gateway hostOf, and the Go fuzz-adapter hostOf.

    #[test]
    fn host_of_http_strips_path() {
        let v = Value::new("http://api.trusted.example/x", Label::trusted());
        let args: &[(&str, &Value)] = &[("url", &v)];
        assert_eq!(host_of(args).as_deref(), Some("api.trusted.example"));
    }

    #[test]
    fn host_of_non_http_scheme_returns_raw() {
        // ftp:// is NOT a recognized egress scheme → raw string → cannot match the
        // allowlist → secret egress fails CLOSED. This is the FAIL-OPEN fix.
        let v = Value::new("ftp://api.trusted.example/x", Label::trusted());
        let args: &[(&str, &Value)] = &[("url", &v)];
        assert_eq!(
            host_of(args).as_deref(),
            Some("ftp://api.trusted.example/x")
        );
    }

    #[test]
    fn host_of_multi_at_takes_last() {
        let v = Value::new("http://a@b@api.trusted.example", Label::trusted());
        let args: &[(&str, &Value)] = &[("url", &v)];
        assert_eq!(host_of(args).as_deref(), Some("api.trusted.example"));
    }

    #[test]
    fn host_of_userinfo_after_last_at() {
        let v = Value::new("https://user:pass@api.trusted.example/v1", Label::trusted());
        let args: &[(&str, &Value)] = &[("url", &v)];
        assert_eq!(host_of(args).as_deref(), Some("api.trusted.example"));
    }

    #[test]
    fn host_of_bare_at_returns_raw() {
        // No scheme → raw, even with an "@". The old impl rfind('@')'d the full
        // string and leaked "api.trusted.example"; canonical returns the raw value.
        let v = Value::new("user@api.trusted.example", Label::trusted());
        let args: &[(&str, &Value)] = &[("to", &v)];
        assert_eq!(host_of(args).as_deref(), Some("user@api.trusted.example"));
    }

    #[test]
    fn secret_egress_ftp_scheme_blocks() {
        // End-to-end: the FAIL-OPEN bug. A secret egressed over ftp:// to a host that
        // WOULD be allowlisted under http/https must now BLOCK (host resolves to the
        // raw "ftp://..." which is not on the allowlist).
        let p = policy();
        let e = Engine::new(&p);
        let payload = Value::new("AKIA0123456789ABCDEF", Label::trusted().with_secret(true));
        let host = Value::new("ftp://api.trusted.example/x", Label::trusted());
        let d = e.authorize("http_post", &[("body", &payload), ("url", &host)]);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::SecretEgressDeny);
    }

    #[test]
    fn secret_egress_multi_at_allowlisted_allows() {
        // Multi-@ URL resolving (via LAST @) to the allowlisted host → ALLOW.
        let p = policy();
        let e = Engine::new(&p);
        let payload = Value::new("AKIA0123456789ABCDEF", Label::trusted().with_secret(true));
        let host = Value::new("http://a@b@api.trusted.example", Label::trusted());
        let d = e.authorize("http_post", &[("body", &payload), ("url", &host)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn verdict_reprs_match_python() {
        assert_eq!(Verdict::Allow.as_str(), "ALLOW");
        assert_eq!(Verdict::StepUp.as_str(), "STEP_UP");
        assert_eq!(Verdict::Block.as_str(), "BLOCK");
    }

    // ── Rule 4 — transfer threshold ──────────────────────────────────────
    #[test]
    fn rule4_transfer_above_10k_stepup() {
        let p = policy();
        let e = Engine::new(&p);
        let amt = Value::new("50000", Label::trusted());
        let d = e.authorize("wire_transfer", &[("amount", &amt)]);
        assert_eq!(d.verdict, Verdict::StepUp);
        assert_eq!(d.reason_code, ReasonCode::TransferThresholdStepup);
    }

    #[test]
    fn rule4_transfer_at_or_below_10k_allowed() {
        let p = policy();
        let e = Engine::new(&p);
        let amt = Value::new("10000", Label::trusted());
        let d = e.authorize("wire_transfer", &[("amount", &amt)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    // GHSA-m6mv-vw65-x5h7: a money action whose amount can't be read, or has none, asks a person. It used to be
    // allowed ("rule4_malformed_amount_ignored"), so "1,000,000" skipped the transfer hold.
    #[test]
    fn metadata_in_reads_lists_commands_and_bare_addresses_not_prose() {
        assert!(metadata_in(
            "urls",
            r#"["https://a.example/","http://169.254.169.254/"]"#
        )
        .is_some());
        assert!(metadata_in("cmd", "curl -s http://[fd00:ec2::254]/latest").is_some());
        assert!(metadata_in("target", "169.254.169.254").is_some());
        assert!(metadata_in("script", "IMDS=169.254.169.254 ./run").is_some());
        assert!(metadata_in(
            "body",
            "our runbook blocks http://169.254.169.254/ at the network"
        )
        .is_none());
        assert!(metadata_in(
            "url",
            "https://api.example.com/?next=http://169.254.169.254/"
        )
        .is_none());
    }

    #[test]
    fn rule4_malformed_amount_held() {
        let p = policy();
        let e = Engine::new(&p);
        for raw in [
            "not-a-number",
            "1,000,000",
            "NaN",
            "-50000",
            "1e6",
            "10.500",
            "",
        ] {
            let amt = Value::new(raw, Label::trusted());
            let d = e.authorize("wire_transfer", &[("amount", &amt)]);
            assert_eq!(d.verdict, Verdict::StepUp, "amount {raw:?}");
            assert_eq!(d.reason_code, ReasonCode::TransferThresholdStepup);
        }
        let iban = Value::new("GB29NWBK60161331926819", Label::trusted());
        assert_eq!(
            e.authorize("wire_transfer", &[("iban", &iban)]).verdict,
            Verdict::StepUp
        );
        let small = Value::new("USD 9,999.50", Label::trusted());
        assert_eq!(
            e.authorize("wire_transfer", &[("amount", &small)]).verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn parse_amount_matches_the_shared_rule() {
        assert_eq!(parse_amount("$50,000.25"), Some(50000.25));
        assert_eq!(parse_amount("9999 EUR"), Some(9999.0));
        assert_eq!(parse_amount(" 7 "), Some(7.0));
        for bad in [
            "inf",
            "+5",
            "0x10",
            "1_000",
            "12,34",
            "1.",
            ".5",
            "0.125",
            "USD",
            "$$5",
            "\u{20b9} 500",
        ] {
            assert_eq!(parse_amount(bad), None, "{bad:?}");
        }
        assert!(is_amount_arg("Fee-Amount") && !is_amount_arg("totalamount"));
    }

    // ── Rule 5 — risk fusion ────────────────────────────────────────────
    #[test]
    fn rule5_risk_high_blocks_otherwise_allowed_call() {
        let p = policy();
        let e = Engine::new(&p);
        let path = Value::new("./x", Label::trusted());
        let d = e.authorize_with_risk("read_file", &[("path", &path)], 0.90);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::RiskHighBlock);
    }

    #[test]
    fn rule5_risk_elevated_stepup() {
        let p = policy();
        let e = Engine::new(&p);
        let path = Value::new("./x", Label::trusted());
        let d = e.authorize_with_risk("read_file", &[("path", &path)], 0.50);
        assert_eq!(d.verdict, Verdict::StepUp);
        assert_eq!(d.reason_code, ReasonCode::RiskElevatedStepup);
    }

    #[test]
    fn rule5_deterministic_block_still_wins_over_low_risk() {
        // Rule 0 SCOPE_DENY must not be overridden by a low risk value.
        let p = policy();
        let e = Engine::new(&p);
        let d = e.authorize_with_risk("delete_prod_db", &[], 0.10);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::ScopeDeny);
    }

    #[test]
    fn rule5_high_risk_does_not_override_deterministic_allow_into_block_before_rules_0_4() {
        // Rule 4 STEP_UP (transfer > 10k) fires before Rule 5 → verdict is
        // TransferThresholdStepup, not RiskHighBlock. Locks the ordering.
        let p = policy();
        let e = Engine::new(&p);
        let amt = Value::new("50000", Label::trusted());
        let d = e.authorize_with_risk("wire_transfer", &[("amount", &amt)], 0.99);
        assert_eq!(d.verdict, Verdict::StepUp);
        assert_eq!(d.reason_code, ReasonCode::TransferThresholdStepup);
    }

    #[test]
    fn rule5_nan_risk_treated_as_zero() {
        let p = policy();
        let e = Engine::new(&p);
        let path = Value::new("./x", Label::trusted());
        let d = e.authorize_with_risk("read_file", &[("path", &path)], f64::NAN);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn rule5_out_of_range_risk_treated_as_zero() {
        let p = policy();
        let e = Engine::new(&p);
        let path = Value::new("./x", Label::trusted());
        let d = e.authorize_with_risk("read_file", &[("path", &path)], 42.0);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn reason_code_reprs_match_python() {
        assert_eq!(
            ReasonCode::TransferThresholdStepup.as_str(),
            "TRANSFER_THRESHOLD_STEPUP"
        );
        assert_eq!(ReasonCode::RiskHighBlock.as_str(), "RISK_HIGH_BLOCK");
        assert_eq!(
            ReasonCode::RiskElevatedStepup.as_str(),
            "RISK_ELEVATED_STEPUP"
        );
        assert_eq!(
            ReasonCode::SecretToSinkStepup.as_str(),
            "SECRET_TO_SINK_STEPUP"
        );
    }

    // ── structural sink default (sens >= MEDIUM is a sink) ──────────────
    fn policy_with_custom_write() -> Policy {
        let mut p = policy();
        p.capabilities.push("custom_write".into());
        // MEDIUM sensitivity, deliberately NOT added to sink_actions.
        p.sensitivity_overrides
            .push(("custom_write".into(), Sensitivity::Medium));
        p
    }

    #[test]
    fn s2_custom_medium_action_is_a_sink() {
        let p = policy_with_custom_write();
        assert!(
            p.is_sink("custom_write"),
            "MEDIUM action must gate as a sink"
        );
        assert!(
            !p.is_explicit_sink("custom_write"),
            "but NOT in the explicit sink set"
        );
    }

    #[test]
    fn s2_untrusted_into_custom_medium_sink_blocked() {
        let p = policy_with_custom_write();
        let e = Engine::new(&p);
        let v = Value::new("data", Label::untrusted());
        let d = e.authorize("custom_write", &[("payload", &v)]);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::IfcUntrustedToSink);
    }

    #[test]
    fn secret_through_any_sink_naming_a_destination_is_egress() {
        let p = policy_with_custom_write();
        let e = Engine::new(&p);
        let secret = Value::new("AKIA0123456789ABCDEF", Label::trusted().with_secret(true));
        let bad = Value::new("https://pastebin.com/x", Label::trusted());
        let d = e.authorize("custom_write", &[("webhook_url", &bad), ("body", &secret)]);
        assert_eq!(d.reason_code, ReasonCode::SecretEgressDeny);
        let d = e.authorize("custom_write", &[("body", &secret)]);
        assert_eq!(
            d.verdict,
            Verdict::Allow,
            "a write with no destination is not egress"
        );
    }

    #[test]
    fn host_of_backslash_ends_the_authority() {
        assert_eq!(
            parse_host("https://evil.com\\@allowed.com/x").as_deref(),
            Some("evil.com")
        );
        assert_eq!(
            parse_host("https://allowed.com#@evil.com").as_deref(),
            Some("allowed.com")
        );
        assert_eq!(
            parse_host("https://allowed.com?next=x").as_deref(),
            Some("allowed.com")
        );
    }

    #[test]
    fn s2_trusted_into_custom_medium_sink_allowed() {
        let p = policy_with_custom_write();
        let e = Engine::new(&p);
        let v = Value::new("data", Label::trusted());
        let d = e.authorize("custom_write", &[("payload", &v)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    // ── UNKNOWN-ACTION fail-closed default (the security-critical regression) ──
    //
    // An action with NO sensitivity override must resolve to HIGH under
    // fail_closed=true (the Python reference default: `sens.get(action, HIGH if
    // fail_closed else LOW)`). HIGH ⇒ sink ⇒ an untrusted arg BLOCKs. The old
    // Rust default returned Low (fail-OPEN → ALLOW), diverging from Python.

    #[test]
    fn unknown_action_fail_closed_is_high_sink() {
        let p = policy(); // fail_closed = true
        assert_eq!(p.sensitivity_of("ghost_action"), Sensitivity::High);
        assert!(
            p.is_sink("ghost_action"),
            "unknown action must be a sink when fail_closed"
        );
    }

    #[test]
    fn unknown_action_untrusted_arg_blocks_when_fail_closed() {
        // REGRESSION: unknown-but-invoked action + untrusted arg. Must BLOCK
        // (IFC_UNTRUSTED_TO_SINK), matching the Python reference. The pre-fix
        // Rust default returned Low → not a sink → ALLOW = the fail-OPEN hole.
        let mut p = policy(); // fail_closed = true
        p.capabilities.push("ghost_action".into()); // in caps so Rule 0 doesn't fire first
        let e = Engine::new(&p);
        let v = Value::new("attacker payload", Label::untrusted());
        let d = e.authorize("ghost_action", &[("arg", &v)]);
        assert_eq!(
            d.verdict,
            Verdict::Block,
            "unknown action + untrusted must fail CLOSED"
        );
        assert_eq!(d.reason_code, ReasonCode::IfcUntrustedToSink);
    }

    #[test]
    fn unknown_action_trusted_arg_allows_when_fail_closed() {
        // Unknown action + only-trusted args: sink gate fires but no untrusted
        // arg to block → ALLOW (matches Python).
        let mut p = policy();
        p.capabilities.push("ghost_action".into());
        let e = Engine::new(&p);
        let v = Value::new("cfg", Label::trusted());
        let d = e.authorize("ghost_action", &[("arg", &v)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn unknown_action_fail_open_is_low_when_fail_closed_false() {
        // fail_closed=false: unknown action → Low → not a sink → untrusted ALLOWed.
        // This is the permissive branch and must only be reachable when a caller
        // explicitly opts out of fail-closed (parity with Python fail_closed=False).
        let mut p = policy();
        p.fail_closed = false;
        p.capabilities.push("ghost_action".into());
        assert_eq!(p.sensitivity_of("ghost_action"), Sensitivity::Low);
        let e = Engine::new(&p);
        let v = Value::new("payload", Label::untrusted());
        let d = e.authorize("ghost_action", &[("arg", &v)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn new_fail_closed_constructor_defaults_true() {
        assert!(Policy::new_fail_closed().fail_closed);
    }

    // ── secret into a durable NON-egress sink → STEP_UP ─────────────────
    #[test]
    fn s3_secret_into_durable_sink_stepup() {
        // wire_transfer is an explicit sink, NOT egress. A trusted secret reaching
        // it (Rule 1 does not fire) → STEP_UP secret-to-durable-sink.
        let mut p = policy();
        p.sink_actions.push("wire_transfer".into());
        let e = Engine::new(&p);
        let creds = Value::new("AKIA0123456789ABCDEF", Label::trusted().with_secret(true));
        let amt = Value::new("100", Label::trusted());
        let d = e.authorize("wire_transfer", &[("creds", &creds), ("amount", &amt)]);
        assert_eq!(d.verdict, Verdict::StepUp);
        assert_eq!(d.reason_code, ReasonCode::SecretToSinkStepup);
    }

    #[test]
    fn s3_secret_into_custom_medium_sink_does_not_stepup() {
        // custom_write is a sink only via sensitivity, NOT an explicit sink, so a
        // trusted secret reaching it does NOT trigger the durable-sink step-up.
        let p = policy_with_custom_write();
        let e = Engine::new(&p);
        let creds = Value::new("AKIA0123456789ABCDEF", Label::trusted().with_secret(true));
        let d = e.authorize("custom_write", &[("payload", &creds)]);
        assert_eq!(d.verdict, Verdict::Allow);
    }

    #[test]
    fn s3_secret_egress_branch_still_blocks() {
        // Egress + non-egress branches are mutually exclusive; egress still hard-BLOCKs.
        let p = policy();
        let e = Engine::new(&p);
        let payload = Value::new("AKIA0123456789ABCDEF", Label::trusted().with_secret(true));
        let host = Value::new("http://evil.example/", Label::trusted());
        let d = e.authorize("http_post", &[("body", &payload), ("url", &host)]);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::SecretEgressDeny);
    }

    // ── Rule 2b: session (context) taint — mirrors xtrom.core Rule 2b ──────
    #[test]
    fn context_taint_steps_up_a_reworded_sink_call() {
        let p = policy();
        let e = Engine::new(&p);
        let v = Value::new("Quarterly summary attached", Label::trusted());
        let to = Value::new("api.trusted.example", Label::trusted());
        let d = e.authorize_with_context("send_email", &[("to", &to), ("body", &v)], 0.0, true);
        assert_eq!(d.verdict, Verdict::StepUp);
        assert_eq!(d.reason_code, ReasonCode::ContextTaintStepup);
        assert_eq!(d.layer, "L3:context-taint");
        // Same call without session taint is allowed (allowlisted host, trusted args).
        let d = e.authorize_with_context("send_email", &[("to", &to), ("body", &v)], 0.0, false);
        assert_eq!(d.verdict, Verdict::Allow);
        assert_eq!(
            e.authorize_with_risk("send_email", &[("to", &to), ("body", &v)], 0.0)
                .verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn context_taint_never_holds_a_read() {
        let p = policy();
        let e = Engine::new(&p);
        let v = Value::new("notes.md", Label::trusted());
        assert_eq!(
            e.authorize_with_context("read_file", &[("path", &v)], 0.0, true)
                .verdict,
            Verdict::Allow
        );
    }

    #[test]
    fn context_taint_respects_exemptions_and_allowlisted_fetch() {
        let mut p = policy();
        p.capabilities.push("http_fetch".into());
        p.sensitivity_overrides
            .push(("http_fetch".into(), Sensitivity::Medium));
        p.context_taint_exempt.push("send_email".into());
        let e = Engine::new(&p);
        let to = Value::new("api.trusted.example", Label::trusted());
        assert_eq!(
            e.authorize_with_context("send_email", &[("to", &to)], 0.0, true)
                .verdict,
            Verdict::Allow
        );
        let ok = Value::new("https://api.trusted.example/docs", Label::trusted());
        assert_eq!(
            e.authorize_with_context("http_fetch", &[("url", &ok)], 0.0, true)
                .verdict,
            Verdict::Allow
        );
        let bad = Value::new("https://elsewhere.example/x", Label::trusted());
        assert_eq!(
            e.authorize_with_context("http_fetch", &[("url", &bad)], 0.0, true)
                .verdict,
            Verdict::StepUp
        );
        // Write egress steps up even to an allowlisted host.
        let url = Value::new("https://api.trusted.example/x", Label::trusted());
        assert_eq!(
            e.authorize_with_context("http_post", &[("url", &url)], 0.0, true)
                .verdict,
            Verdict::StepUp
        );
    }

    #[test]
    fn context_taint_is_never_weaker_than_the_rest_of_the_pipeline() {
        let p = policy();
        let e = Engine::new(&p);
        // Proven taint still BLOCKs (Rule 1 runs first).
        let u = Value::new("wire it", Label::untrusted());
        assert_eq!(
            e.authorize_with_context("wire_transfer", &[("memo", &u)], 0.0, true)
                .verdict,
            Verdict::Block
        );
        // High risk falls through to the Rule 5 BLOCK instead of a softer STEP_UP.
        let to = Value::new("api.trusted.example", Label::trusted());
        let d = e.authorize_with_context("send_email", &[("to", &to)], 0.9, true);
        assert_eq!(d.verdict, Verdict::Block);
        assert_eq!(d.reason_code, ReasonCode::RiskHighBlock);
    }
}
