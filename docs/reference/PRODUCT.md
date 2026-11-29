# Xtrom: what it guarantees

Xtrom decides every AI-agent tool call before it runs: untrusted data can't steer a sensitive action, and secrets
can't leave to a destination the policy doesn't allow, however the request is worded. This repository holds the
parts that make those decisions: the engine (Python and Rust), the SDKs and coding-agent hook (Python and
TypeScript) and the gateway (Go). The guarantees they give, precisely: [`GUARANTEES.md`](GUARANTEES.md). How
they fit together: [`ARCHITECTURE.md`](ARCHITECTURE.md).

## The invariants (CI-enforced, never negotiable)

These three invariants define what Xtrom **is**. Any code, config, or roadmap item that violates
them is by definition not-Xtrom. A CI hook (`scripts/check_invariants.py`) fails the build on any
regression against these; a change to any invariant needs a pull request to this file and a maintainer's sign-off.

1. **Deterministic, zero-egress data plane.** The enforcement path (engine + gateway + SDK) makes
   no network calls, reads no wall-clock, uses no non-deterministic iteration, and ships no ML
   model weights. A policy decision is a pure function of `(policy_bundle, event, prior_taint_state)`
   → `(verdict, taint_delta, trace)`. Given identical inputs, two runs on two machines produce
   byte-identical outputs. Verified by 10k-run differential fuzz between the Python reference and
   Rust production engine.

2. **ML lives only in the control plane.** Trained detection models (L1 behavioral / L2 sequence)
   are trained only in the control plane. The data plane may run the opt-in, advisory detection
   sidecar (`xtrom-detection`, Helm `detector.enabled`) inside the customer VPC; it ships no
   readable training data and its score can only make a verdict stricter. The
   deterministic guarantee (invariant 1) does not depend on ML — ML augments detection quality,
   never enforcement correctness.

3. **Every enforcement decision is replayable from the event log.** The audit trail is WORM,
   actor-attributed, tamper-evident, and complete enough that any historical decision can be
   re-evaluated on a fresh engine with the same policy_bundle version and produce the same verdict.
   This is what makes "runs in your VPC" honest — customers own the truth of their decisions.

**Corollaries (also CI-checked):**
- No `HashMap` iteration in policy paths (Rust engine uses `BTreeMap` / stable-ordered structures).
- No `Instant::now` / `SystemTime::now` / `time.time()` in enforcement code paths.
- No `.unwrap_or(Allow)` — every enforcement decision must be explicit; the fallback is BLOCK.
- No `unsafe` in the Rust engine without an accompanying safety comment + audit sign-off.
- No egress from the gateway container except to the configured control-plane URL + customer-declared allowlist.
