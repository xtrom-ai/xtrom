# xtrom-engine-rs

Deterministic runtime enforcement engine for AI agents — the Rust port of
`product/xtrom-engine`. Owns the core enforcement hot path in the customer VPC.

## Scoped parity

Rust implements the core deterministic rules, context taint (Rule 2b) via `Engine::authorize_with_context`, and the bundle parsing/fuzzing surface. The `engine-inspect` crate adds tool-result inspection (`inspect_result`, gated on `../xtrom-engine/result_golden.json` like the Python, Go and TS engines), truncation taint (`result_taints_context` → pass it as `context_tainted`), and strict-ingress anti-laundering (`Ingress`). Encoded-form matching of registered secrets is not yet ported; secret egress is label-based. See docs/reference/GUARANTEES.md for the parity matrix.

## Invariants (from `docs/reference/PRODUCT.md`, CI-enforced)

1. **Deterministic zero-egress data plane.** No network I/O from the enforcement
   crates. No wall-clock reads. No non-determinism in decision logic.
2. **ML lives in the control plane only.** These crates never load a model.
3. **Every decision is replayable from the event log.** Same policy + same
   input ⇒ same verdict, byte-for-byte.

Corollaries (also CI-enforced via `scripts/check_invariants.py` + clippy):

* No `unsafe` without a `// SAFETY:` comment within 3 lines.
* No `.unwrap()`, `.expect()`, `panic!()` in library code — every fallible
  path returns a typed error and enforcement fails **closed**.
* No `std::time`, `std::env`, `std::net`, `std::fs` in `engine-core` or
  `engine-taint`. Callers inject any needed side-effects.

## Crates

| crate           | role                                                             |
| --------------- | ---------------------------------------------------------------- |
| `engine-core`   | verdicts, labels, policy struct, `Engine::authorize` entry point |
| `engine-taint`  | lattice + information-flow-control (IFC) propagation             |
| `engine-fuzz`   | differential fuzz harness vs the Python reference (`xtrom.core`) |

## Verify

```bash
cd product/xtrom-engine-rs
cargo build --workspace --release
cargo test  --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## Differential fuzz

`engine-fuzz` generates randomized `(action, args, policy)` triples and asserts
that the Rust verdict equals the Python reference verdict for every input.
Zero divergence in 10 000 runs is the gate for shipping.

```bash
cargo run -p engine-fuzz --release -- --runs 10000
```
