// Signed policy bundles — the gateway verifies what the control plane signed before enforcing it.
//
// The control plane serves `policy.signed_bundle = {payload, kid, alg, sig}` where `payload` is the
// base64 of the exact JSON bytes it signed. We verify the signature over those bytes and then parse
// the PAYLOAD as the authoritative policy, so nothing outside the signature can influence enforcement
// and there is no JSON re-canonicalisation on this side.
//
//	ES256 (production): ECDSA P-256 over SHA-256(payload); sig = base64 DER. Public key from
//	                    XTROM_POLICY_VERIFY_KEY (PEM, inline or a file path) — the KMS key's public half.
//	HS256 (local dev):  HMAC-SHA256(key, SHA-256(payload)); key from XTROM_POLICY_HMAC_KEY, accepted
//	                    ONLY with XTROM_LOCAL_DEV=1 so a shared secret can't silently become prod trust.
//
// With a verifier configured the cache is STRICT: an unsigned, mis-signed, wrong-tenant/agent or
// older-than-current bundle is rejected; the last good policy stays in force and, if nothing valid
// arrives within max_stale, the gateway fails closed.
package main

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

type signedBundle struct {
	Payload string `json:"payload"`
	Kid     string `json:"kid"`
	Alg     string `json:"alg"`
	Sig     string `json:"sig"`
}

// bundlePayload is the signed wire bundle (control plane: app/policy_bundle.payload_bytes).
type bundlePayload struct {
	SchemaVersion        int               `json:"schema_version"`
	Tenant               string            `json:"tenant"`
	Agent                string            `json:"agent"`
	Version              int64             `json:"version"`
	Capabilities         []string          `json:"capabilities"`
	AllowlistHosts       []string          `json:"allowlist_hosts"`
	Env                  string            `json:"env"`
	SensitivityOverrides map[string]string `json:"sensitivity_overrides"`
	SignedAt             int64             `json:"signed_at"`
	// Tuning (design/CUSTOMER-TUNING.md): balanced mode and known destinations.
	UntrustedContentStepup bool     `json:"untrusted_content_stepup"`
	KnownDestinations      []string `json:"known_destinations"`
	// Tighten-only approval thresholds (design/POLICY-THRESHOLDS.md). Absent → the built-in holds.
	TransferStepupThreshold float64  `json:"transfer_stepup_threshold"`
	DestructiveActions      []string `json:"destructive_actions"`
	// Tools that move money, added to the built-in set (tighten-only; GHSA-m6mv-vw65-x5h7).
	FinancialActions []string `json:"financial_actions"`
	// Money-rule reading (GHSA-m6mv-vw65-x5h7): extra amount argument names, and the threshold's currency.
	AmountArgs        []string `json:"amount_args"`
	ThresholdCurrency string   `json:"threshold_currency"`
	// Personal data leaving to a destination off the allowlist, per class (tighten-only).
	PIIEgress map[string]string `json:"pii_egress"`
	// Data protection on the way to the model (docs/design/PROMPT-DLP.md): an action per class of what a prompt
	// carries, the customer's dictionaries, and whether user messages after the first are untrusted (RAG).
	PromptDLP            map[string]string  `json:"prompt_dlp"`
	DLPDictionaries      []policyDictionary `json:"dlp_dictionaries"`
	UntrustedUserContent string             `json:"untrusted_user_content"`
	// How long this bundle may be enforced after the last successful refresh while the control plane is
	// unreachable (design/OUTAGE-RESILIENCE.md). Absent (0) → only maxStale, as before.
	MaxOfflineSeconds int64 `json:"max_offline_seconds"`
	// Plans (schema 3, docs/design/GATEWAY-PLANS.md): who may register plans for this agent, and the read tools
	// that list the organisation's own users, channels or accounts. Absent in schema 2 → no plans.
	Planners       []string `json:"planners"`
	DirectoryTools []string `json:"directory_tools"`
	// Known-site reads (schema 3): fetches of allowlisted sites aren't held for untrusted data; the fetch tools.
	AllowlistedReads bool     `json:"allowlisted_reads"`
	FetchActions     []string `json:"fetch_actions"`
}

// The signed-bundle shapes this gateway reads (schemas/policy/bundle.json). It announces the newest on its policy
// pull (bundleSchemaHeader); the control plane serves an older gateway the shape it reads.
const (
	bundleSchema       = 3
	bundleSchemaMin    = 2
	bundleSchemaHeader = "X-Xtrom-Bundle-Schema"
)

var errUnsignedBundle = errors.New("policy bundle is unsigned but this gateway requires signed policy")

type policyVerifier interface {
	Alg() string
	Verify(payload []byte, sig string) error
}

type ecdsaVerifier struct {
	pub *ecdsa.PublicKey
	kid string // optional pin (XTROM_POLICY_VERIFY_KID)
}

func (v *ecdsaVerifier) Alg() string { return "ES256" }

func (v *ecdsaVerifier) Verify(payload []byte, sig string) error {
	der, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return errors.New("signature is not base64")
	}
	d := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(v.pub, d[:], der) {
		return errors.New("ES256 signature verification failed")
	}
	return nil
}

type hmacVerifier struct{ key []byte }

func (v *hmacVerifier) Alg() string { return "HS256" }

func (v *hmacVerifier) Verify(payload []byte, sig string) error {
	got, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return errors.New("signature is not base64")
	}
	d := sha256.Sum256(payload)
	m := hmac.New(sha256.New, v.key)
	m.Write(d[:])
	if !hmac.Equal(m.Sum(nil), got) {
		return errors.New("HS256 signature verification failed")
	}
	return nil
}

func parseECPublicKeyPEM(pemText string) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode([]byte(pemText))
	if blk == nil {
		return nil, errors.New("XTROM_POLICY_VERIFY_KEY is not PEM")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("XTROM_POLICY_VERIFY_KEY: %w", err)
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok || ec.Curve.Params().Name != "P-256" {
		return nil, errors.New("XTROM_POLICY_VERIFY_KEY must be an ECDSA P-256 public key")
	}
	return ec, nil
}

// unsignedPolicyAllowed: a gateway pulling policy from a control plane must verify it, except in an
// explicit local-dev run (XTROM_LOCAL_DEV=1, which the Helm chart and Terraform module never set).
func unsignedPolicyAllowed(getenv func(string, string) string) bool {
	return getenv("XTROM_LOCAL_DEV", "") == "1"
}

// loadPolicyVerifier builds the verifier from env. (nil, nil) → none configured (local dev only).
func loadPolicyVerifier(getenv func(string, string) string) (policyVerifier, error) {
	if raw := strings.TrimSpace(getenv("XTROM_POLICY_VERIFY_KEY", "")); raw != "" {
		if !strings.Contains(raw, "-----BEGIN") {
			b, err := os.ReadFile(raw) // #nosec G304 -- operator-supplied key path from the pod env, not request input
			if err != nil {
				return nil, fmt.Errorf("XTROM_POLICY_VERIFY_KEY: not PEM and not a readable file: %w", err)
			}
			raw = string(b)
		}
		pub, err := parseECPublicKeyPEM(raw)
		if err != nil {
			return nil, err
		}
		return &ecdsaVerifier{pub: pub, kid: getenv("XTROM_POLICY_VERIFY_KID", "")}, nil
	}
	if k := getenv("XTROM_POLICY_HMAC_KEY", ""); k != "" {
		if getenv("XTROM_LOCAL_DEV", "") != "1" {
			return nil, errors.New("XTROM_POLICY_HMAC_KEY is dev-only — set XTROM_LOCAL_DEV=1 or use XTROM_POLICY_VERIFY_KEY")
		}
		return &hmacVerifier{key: []byte(k)}, nil
	}
	return nil, nil
}

// verifyBundle checks sb against v and returns the authoritative payload.
func verifyBundle(v policyVerifier, sb *signedBundle, tenant, agent string, minSignedAt int64) (*bundlePayload, error) {
	if sb == nil || sb.Payload == "" || sb.Sig == "" {
		return nil, errUnsignedBundle
	}
	if sb.Alg != v.Alg() {
		return nil, fmt.Errorf("bundle alg %q does not match verifier %q", sb.Alg, v.Alg())
	}
	if ev, ok := v.(*ecdsaVerifier); ok && ev.kid != "" && sb.Kid != ev.kid {
		return nil, fmt.Errorf("bundle kid %q is not the pinned key", sb.Kid)
	}
	raw, err := base64.StdEncoding.DecodeString(sb.Payload)
	if err != nil {
		return nil, errors.New("bundle payload is not base64")
	}
	if err := v.Verify(raw, sb.Sig); err != nil {
		return nil, err
	}
	var p bundlePayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("signed payload: %w", err)
	}
	if p.SchemaVersion < bundleSchemaMin || p.SchemaVersion > bundleSchema {
		return nil, fmt.Errorf("unsupported bundle schema_version %d", p.SchemaVersion)
	}
	// A valid signature for ANOTHER tenant/agent must not be replayable here.
	if p.Tenant != tenant || p.Agent != agent {
		return nil, fmt.Errorf("signed bundle is for %s/%s, not %s/%s", p.Tenant, p.Agent, tenant, agent)
	}
	// Rollback guard: never replace the current policy with an older signed one.
	if p.SignedAt < minSignedAt {
		return nil, fmt.Errorf("signed bundle is older than the policy in force (%d < %d)", p.SignedAt, minSignedAt)
	}
	return &p, nil
}

// sensLevels maps LOW|MEDIUM|HIGH overrides to decide()'s 0..2 scale; unknown levels → HIGH (fail-closed).
func sensLevels(ov map[string]string) map[string]int {
	out := make(map[string]int, len(ov))
	for tool, lvl := range ov {
		switch strings.ToUpper(lvl) {
		case "LOW":
			out[tool] = 0
		case "MEDIUM":
			out[tool] = 1
		default:
			out[tool] = 2
		}
	}
	return out
}

// verifyEnvelope checks a signed envelope like a policy bundle's (alg, pinned kid, signature over the exact
// payload bytes) and returns the payload. v nil (local dev): the payload is returned unverified.
func verifyEnvelope(v policyVerifier, sb *signedBundle) ([]byte, error) {
	if sb == nil || sb.Payload == "" {
		return nil, errUnsignedBundle
	}
	raw, err := base64.StdEncoding.DecodeString(sb.Payload)
	if err != nil {
		return nil, errors.New("signed payload is not base64")
	}
	if v == nil {
		return raw, nil
	}
	if sb.Sig == "" {
		return nil, errUnsignedBundle
	}
	if sb.Alg != v.Alg() {
		return nil, fmt.Errorf("envelope alg %q does not match verifier %q", sb.Alg, v.Alg())
	}
	if ev, ok := v.(*ecdsaVerifier); ok && ev.kid != "" && sb.Kid != ev.kid {
		return nil, fmt.Errorf("envelope kid %q is not the pinned key", sb.Kid)
	}
	if err := v.Verify(raw, sb.Sig); err != nil {
		return nil, err
	}
	return raw, nil
}
