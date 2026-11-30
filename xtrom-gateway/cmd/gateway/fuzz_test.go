package main

// Native Go fuzz targets for the parsers that read untrusted input. `go test` runs each seed corpus on every
// test run; `go test -fuzz=FuzzX -fuzztime=…` explores further (CI: the fuzz job). Each target checks a
// property, not only the absence of a panic.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"testing"
	"unicode/utf8"
)

// Every key parseJWKS accepts is P-256 or RSA of at least 2048 bits.
func FuzzParseJWKS(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","kid":"a","x":"AA","y":"AA"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"RSA","kid":"r","n":"AQAB","e":"AQAB"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"RSA","kid":"z","e":"AQAB","n":"` + base64.RawURLEncoding.EncodeToString(append(make([]byte, 255), 1)) + `"}]}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		keys, err := parseJWKS(b)
		if err != nil {
			return
		}
		for kid, k := range keys {
			switch pk := k.(type) {
			case *ecdsa.PublicKey:
				if pk.Curve != elliptic.P256() {
					t.Fatalf("key %q: accepted a %s key", kid, pk.Curve.Params().Name)
				}
			case *rsa.PublicKey:
				if pk.N.BitLen() < 2048 {
					t.Fatalf("key %q: accepted a %d-bit RSA modulus", kid, pk.N.BitLen())
				}
			default:
				t.Fatalf("key %q: accepted a %T", kid, k)
			}
		}
	})
}

// With a real key, no envelope that key didn't sign is ever accepted.
func FuzzVerifyEnvelope(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	v := &ecdsaVerifier{pub: &key.PublicKey}
	f.Add("eyJhIjoxfQ==", "", "ES256", "MEUCIQ==")
	f.Add("", "k", "none", "")
	f.Fuzz(func(t *testing.T, payload, kid, alg, sig string) {
		if out, err := verifyEnvelope(v, &signedBundle{Payload: payload, Kid: kid, Alg: alg, Sig: sig}); err == nil {
			t.Fatalf("accepted an envelope the key never signed: %q", out)
		}
	})
}

// canonical never writes more than limit bytes plus one character.
func FuzzCanonical(f *testing.F) {
	f.Add("Hello\u200bWorld", 8)
	f.Add("ＡＢＣ", 2)
	f.Fuzz(func(t *testing.T, s string, limit int) {
		if limit < 0 || limit > 1<<16 {
			return
		}
		if out := canonical(nil, s, limit); len(out) > limit+utf8.UTFMax {
			t.Fatalf("canonical(%q, %d) wrote %d bytes", s, limit, len(out))
		}
	})
}

// The configuration and request parsers never panic on any input.
func FuzzParsers(f *testing.F) {
	f.Add("https://user:pw@Example.COM:8443/path?q=1")
	f.Add("[::1]:80")
	f.Add("caller-a=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	f.Add(`{"agent":{"reader":{"role_arn":"arn:aws:iam::123456789012:role/r","max_ttl":900}}}`)
	f.Fuzz(func(t *testing.T, s string) {
		_ = parseHost(s)
		_, _ = parseInboundTokens(s)
		_, _ = parseJITRoles(s)
		_ = parseAgentMap(s)
		_ = normalizeForcedEgress(s)
	})
}
