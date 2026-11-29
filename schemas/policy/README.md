# Xtrom policy bundle

[`bundle.json`](./bundle.json) (JSON Schema 2020-12) is the exact payload the control plane signs and every
enforcer verifies before enforcing it. There is one shape: every field is always present, and
`schema_version` is `2`. An enforcer refuses any other version, a bundle for another tenant or agent, and a
bundle signed earlier than the one in force.

| Role | Code |
|---|---|
| Produce and sign | the Xtrom control plane (its policy bundle signer) |
| Verify and enforce (production) | `xtrom-gateway/cmd/gateway/policy_verify.go` |
| Verify and enforce (Rust engine) | `xtrom-engine-rs/crates/engine-bundle` (`parse`, `load_verified`) |

## Signing

The control plane serves the bundle as `policy.signed_bundle`:

```json
{
  "payload": "<base64 of the exact JSON bytes that were signed>",
  "kid":     "<KMS key id>",
  "alg":     "ES256",
  "sig":     "<base64 DER ECDSA P-256 signature over SHA-256(payload bytes)>"
}
```

- **Production:** an AWS KMS ECC_NIST_P256 key (`ECDSA_SHA_256`). Anyone can verify with the public key
  from `GET /v1/signing-keys`.
- **Local runs only:** HS256 (HMAC-SHA256) with `XTROM_LOCAL_DEV=1`; the gateway refuses it otherwise.
- The verifier checks the signature over the payload bytes and then parses those bytes, so nothing
  outside the signature influences enforcement and nothing is re-canonicalised.

## Examples: one per shipped rule

Each file in [`examples/`](./examples) is a valid payload. `scripts/validate_policy_schema.py` (CI) checks
them against the schema, and the Rust engine's end-to-end tests enforce each one and assert its rule.

| # | Rule | Example | What it shows |
|---|---|---|---|
| 1 | Least-privilege capabilities | `01-least-privilege.json` | A tool not in `capabilities` → BLOCK (L4:scope) |
| 2 | Prod-destructive step-up | `02-prod-destructive-stepup.json` | `env=prod` + a destructive tool → STEP_UP, including one the policy adds (`destructive_actions`); a lower `transfer_stepup_threshold` |
| 3 | Secret-egress allowlist | `03-secret-egress-allowlist.json` | A secret sent to a host outside `allowlist_hosts` → BLOCK (L3:secret-egress) |
| 4 | Deterministic taint/IFC | `04-taint-ifc.json` | Untrusted data can't reach a HIGH-sensitivity tool (`wire_transfer`) |
| 5 | Human approval | `05-human-approval.json` | A tool the policy marks destructive (`refund_customer`) → STEP_UP in prod → approvals queue |

```python
import json
from jsonschema import Draft202012Validator

validator = Draft202012Validator(json.load(open("schemas/policy/bundle.json")))
assert not list(validator.iter_errors(json.load(open("schemas/policy/examples/01-least-privilege.json"))))
```
