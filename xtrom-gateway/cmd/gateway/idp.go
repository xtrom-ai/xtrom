package main

// Agents sign in with the company's identity provider (design/IDP-AGENT-IDENTITY.md). A caller presents an
// access token its IdP issued (Okta, Entra ID, any OIDC provider); the gateway verifies it and maps the calling
// application to an Xtrom agent. This is the transport shell (who may call), not the decision engine: the
// verdict stays a pure function of policy, event and taint.
//
// Rules (all must hold, else 401): algorithm RS256 / PS256 / ES256 only (never none or HS*, so no symmetric-key
// confusion); a key ID the issuer publishes; issuer equal to a configured one; this gateway's audience in aud;
// exp in the future, nbf/iat not, 60 s skew; lifetime at most 24 h; an access token, never an ID token; an
// application's own token, never a person's (below); and a client claim that maps to an agent.
//
// A person signed in to the agent's application gets a token naming that application too. It must not act as
// the agent: anyone who can sign in to the app would become it. Agents use client credentials, so a delegated
// token is refused: Okta marks a person with uid; Entra, Okta and others put delegated scopes in scp, whose
// subject is then the person, not the client (an Okta client-credentials token carries scp with sub = cid).
//
// Amazon Cognito (AgentCore's default sign-in) issues access tokens with no aud. For a Cognito user-pool issuer
// the audience is checked the way AWS documents: the token's scope names this gateway's resource server
// ("<audience>/<scope>") or its client_id is the configured audience; token_use must be "access"; and sub must
// be the client itself (client credentials), since a person's Cognito token has their user ID as sub.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	idpSkew        = 60 * time.Second
	idpMaxLifetime = 24 * time.Hour
	idpMaxKeys     = 64
	idpMaxToken    = 16 << 10
)

var (
	errIdPUnknownKey = errors.New("token signed with a key the issuer doesn't publish")
	errIdPRefused    = errors.New("token refused")
)

// idpIssuer is one trusted identity provider and the agents its clients map to.
type idpIssuer struct {
	Issuer   string            // exact iss
	Audience string            // this gateway's resource identifier; must be in aud
	Claims   []string          // client claim, first present wins (Entra: azp then appid; Okta: cid)
	Agents   map[string]string // client claim value → Xtrom agent identity
	keys     map[string]crypto.PublicKey
}

// idpVerifier holds the issuers in force. Keys and mappings are replaced wholesale when a newer configuration
// arrives (signed directive, or a JWKS refresh); a verification never sees a half-updated set.
type idpVerifier struct {
	mu      sync.RWMutex
	issuers map[string]*idpIssuer
	now     func() time.Time
	// refetch asks for fresh keys after an unknown kid (key rotation). nil → none. Rate-limited by the caller.
	refetch func(issuer string)
}

func newIdPVerifier() *idpVerifier {
	return &idpVerifier{issuers: map[string]*idpIssuer{}, now: time.Now}
}

// set replaces the configuration for one issuer.
func (v *idpVerifier) set(is *idpIssuer) {
	v.mu.Lock()
	v.issuers[is.Issuer] = is
	v.mu.Unlock()
}

// replaceAll swaps every issuer at once (a new signed directive).
func (v *idpVerifier) replaceAll(list []*idpIssuer) {
	m := make(map[string]*idpIssuer, len(list))
	for _, is := range list {
		m[is.Issuer] = is
	}
	v.mu.Lock()
	v.issuers = m
	v.mu.Unlock()
}

func (v *idpVerifier) configured() bool {
	if v == nil {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.issuers) > 0
}

// issuerList is the issuers in force, for the protected-resource metadata.
func (v *idpVerifier) issuerList() (issuers []string, audience string) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	for iss, is := range v.issuers {
		issuers = append(issuers, iss)
		if audience == "" {
			audience = is.Audience
		}
	}
	return issuers, audience
}

// looksLikeJWT: three base64url segments. A bearer that looks like a JWT is judged only as one.
func looksLikeJWT(tok string) bool {
	return strings.Count(tok, ".") == 2 && len(tok) <= idpMaxToken && !strings.ContainsAny(tok, " \t")
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// verify returns the agent and issuer for a valid token, or an error. Never panics on hostile input.
func (v *idpVerifier) verify(tok string) (agent, issuer string, err error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", "", errIdPRefused
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return "", "", errIdPRefused
	}
	var h jwtHeader
	if json.Unmarshal(hb, &h) != nil || h.Kid == "" {
		return "", "", errIdPRefused
	}
	switch h.Alg {
	case "RS256", "PS256", "ES256":
	default:
		return "", "", fmt.Errorf("%w: algorithm %q not accepted", errIdPRefused, h.Alg)
	}
	if t := strings.ToLower(h.Typ); t != "" && t != "jwt" && t != "at+jwt" && t != "application/at+jwt" {
		return "", "", fmt.Errorf("%w: token type %q", errIdPRefused, h.Typ)
	}
	var c map[string]any
	if json.Unmarshal(pb, &c) != nil {
		return "", "", errIdPRefused
	}
	iss, _ := c["iss"].(string)
	v.mu.RLock()
	is := v.issuers[iss]
	var key crypto.PublicKey
	if is != nil {
		key = is.keys[h.Kid]
	}
	v.mu.RUnlock()
	if is == nil {
		return "", "", fmt.Errorf("%w: issuer not trusted", errIdPRefused)
	}
	if key == nil {
		if v.refetch != nil {
			v.refetch(iss)
		}
		return "", "", errIdPUnknownKey
	}
	if !jwsVerify(h.Alg, key, []byte(parts[0]+"."+parts[1]), sig) {
		return "", "", fmt.Errorf("%w: bad signature", errIdPRefused)
	}
	// Claims are read only after the signature holds.
	cognito := cognitoIssuer.MatchString(iss)
	if cognito {
		if use, _ := c["token_use"].(string); use != "access" {
			return "", "", fmt.Errorf("%w: a Cognito %q token, not an access token", errIdPRefused, use)
		}
		cid, _ := c["client_id"].(string)
		if sub, _ := c["sub"].(string); cid == "" || sub != cid {
			return "", "", fmt.Errorf("%w: a person's Cognito token, not the application's own", errIdPRefused)
		}
	}
	if !audienceHas(c["aud"], is.Audience) && !(cognito && c["aud"] == nil && cognitoAudience(c, is.Audience)) {
		return "", "", fmt.Errorf("%w: audience is not this gateway", errIdPRefused)
	}
	now := v.now()
	exp, okExp := numClaim(c, "exp")
	if !okExp || now.After(exp.Add(idpSkew)) {
		return "", "", fmt.Errorf("%w: expired or no expiry", errIdPRefused)
	}
	if nbf, ok := numClaim(c, "nbf"); ok && now.Add(idpSkew).Before(nbf) {
		return "", "", fmt.Errorf("%w: not yet valid", errIdPRefused)
	}
	start := now
	if iat, ok := numClaim(c, "iat"); ok {
		if now.Add(idpSkew).Before(iat) {
			return "", "", fmt.Errorf("%w: issued in the future", errIdPRefused)
		}
		start = iat
	}
	if exp.Sub(start) > idpMaxLifetime {
		return "", "", fmt.Errorf("%w: lifetime over 24 h", errIdPRefused)
	}
	if _, isIDToken := c["nonce"]; isIDToken {
		return "", "", fmt.Errorf("%w: an ID token, not an access token", errIdPRefused)
	}
	for _, claim := range is.Claims {
		if s, ok := c[claim].(string); ok && s != "" {
			if delegated(c, s) {
				return "", "", fmt.Errorf("%w: a person's token for client %q, not the application's own", errIdPRefused, s)
			}
			if a := is.Agents[s]; a != "" {
				return a, iss, nil
			}
			return "", "", fmt.Errorf("%w: client %q is not linked to an agent", errIdPRefused, s)
		}
	}
	return "", "", fmt.Errorf("%w: no client claim", errIdPRefused)
}

// cognitoIssuer matches an Amazon Cognito user pool's issuer.
var cognitoIssuer = regexp.MustCompile(`^https://cognito-idp\.[a-z0-9-]+\.amazonaws\.com/[A-Za-z0-9-]+_[A-Za-z0-9]+$`)

// cognitoAudience: a Cognito access token is for this gateway when one of its scopes belongs to the configured
// resource server ("<audience>/…"), or its client_id is the configured audience.
func cognitoAudience(c map[string]any, want string) bool {
	if want == "" {
		return false
	}
	if cid, _ := c["client_id"].(string); cid == want {
		return true
	}
	scope, _ := c["scope"].(string)
	for _, s := range strings.Fields(scope) {
		if strings.HasPrefix(s, want+"/") {
			return true
		}
	}
	return false
}

// delegated reports a token issued to a person through the client, rather than to the client itself.
func delegated(c map[string]any, client string) bool {
	if _, person := c["uid"]; person {
		return true
	}
	if _, scoped := c["scp"]; scoped {
		sub, _ := c["sub"].(string)
		return sub != client
	}
	return false
}

func audienceHas(aud any, want string) bool {
	if want == "" {
		return false
	}
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func numClaim(c map[string]any, k string) (time.Time, bool) {
	f, ok := c[k].(float64)
	if !ok || f <= 0 || f > 1e11 {
		return time.Time{}, false
	}
	return time.Unix(int64(f), 0), true
}

// jwsVerify checks a JWS signature for the three accepted algorithms.
func jwsVerify(alg string, key crypto.PublicKey, signed, sig []byte) bool {
	d := sha256.Sum256(signed)
	switch k := key.(type) {
	case *rsa.PublicKey:
		switch alg {
		case "RS256":
			return rsa.VerifyPKCS1v15(k, crypto.SHA256, d[:], sig) == nil
		case "PS256":
			return rsa.VerifyPSS(k, crypto.SHA256, d[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
	case *ecdsa.PublicKey:
		if alg != "ES256" || len(sig) != 64 || k.Curve != elliptic.P256() {
			return false
		}
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(k, d[:], r, s)
	}
	return false
}

// parseJWKS reads an RFC 7517 key set: RSA (2048+ bits) and EC P-256 signing keys with a kid. Others are skipped.
func parseJWKS(b []byte) (map[string]crypto.PublicKey, error) {
	var set struct {
		Keys []struct {
			Kty, Kid, Use, Crv, N, E, X, Y string
		} `json:"keys"`
	}
	if err := json.Unmarshal(b, &set); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	out := map[string]crypto.PublicKey{}
	for _, k := range set.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") || len(out) >= idpMaxKeys {
			continue
		}
		switch k.Kty {
		case "RSA":
			n, err1 := base64.RawURLEncoding.DecodeString(k.N)
			e, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 != nil || err2 != nil || len(n) < 256 || len(e) == 0 || len(e) > 4 {
				continue
			}
			ei := 0
			for _, x := range e {
				ei = ei<<8 | int(x)
			}
			// The byte length alone isn't the key size: leading zero bytes make a 256-byte modulus as small as
			// 1 bit. Require a real 2048-bit modulus and an odd public exponent of at least 3.
			mod := new(big.Int).SetBytes(n)
			if mod.BitLen() < 2048 || ei < 3 || ei%2 == 0 {
				continue
			}
			out[k.Kid] = &rsa.PublicKey{N: mod, E: ei}
		case "EC":
			if k.Crv != "P-256" {
				continue
			}
			x, err1 := base64.RawURLEncoding.DecodeString(k.X)
			y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 != nil || err2 != nil || len(x) != 32 || len(y) != 32 { // RFC 7518: exactly the curve size
				continue
			}
			// The uncompressed point; ParseUncompressedPublicKey rejects anything not on the curve.
			pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
			if err != nil {
				continue
			}
			out[k.Kid] = pk
		}
	}
	if len(out) == 0 {
		return nil, errors.New("jwks: no usable signing keys")
	}
	return out, nil
}

// defaultClaims: the claim naming the calling application, per provider family.
var defaultClaims = []string{"azp", "appid", "cid", "client_id"}

// parseAgentMap reads "client=agent,client2=agent2".
func parseAgentMap(s string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// jwksFetcher fetches an issuer's key set itself (a standalone gateway: XTROM_INBOUND_JWKS_URL, a customer-
// declared destination). https only, no redirects, bounded body; refetches at most once a minute.
type jwksFetcher struct {
	url    string
	client *http.Client
	mu     sync.Mutex
	last   time.Time
}

func (f *jwksFetcher) fetch() (map[string]crypto.PublicKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = time.Now()
	resp, err := f.client.Get(f.url)
	if err != nil {
		return nil, err
	}
	defer drainClose(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: %s returned %s", f.url, resp.Status)
	}
	b, err := readCPBody(resp)
	if err != nil {
		return nil, err
	}
	return parseJWKS(b)
}

func (f *jwksFetcher) due() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return time.Since(f.last) > time.Minute
}

// loadEnvIdP builds a verifier from the standalone environment (XTROM_INBOUND_ISSUER, _AUDIENCE, _CLAIM,
// _JWKS_URL, _MAP). Returns nil when no issuer is set. Keys are fetched now (a gateway configured for sign-in
// must be able to verify at start) and every 15 minutes, and once a minute at most after an unknown kid.
func loadEnvIdP(getenv func(k, d string) string, stop <-chan struct{}) (*idpVerifier, error) {
	iss := strings.TrimSpace(getenv("XTROM_INBOUND_ISSUER", ""))
	if iss == "" {
		return nil, nil
	}
	aud, jwks := strings.TrimSpace(getenv("XTROM_INBOUND_AUDIENCE", "")), strings.TrimSpace(getenv("XTROM_INBOUND_JWKS_URL", ""))
	if aud == "" || !strings.HasPrefix(jwks, "https://") || !strings.HasPrefix(iss, "https://") {
		return nil, errors.New("XTROM_INBOUND_ISSUER needs https XTROM_INBOUND_JWKS_URL and XTROM_INBOUND_AUDIENCE")
	}
	agents := parseAgentMap(getenv("XTROM_INBOUND_MAP", ""))
	if len(agents) == 0 {
		return nil, errors.New("XTROM_INBOUND_MAP must link at least one client to an agent (client=agent,…)")
	}
	claims := defaultClaims
	if c := strings.TrimSpace(getenv("XTROM_INBOUND_CLAIM", "")); c != "" {
		claims = []string{c}
	}
	f := &jwksFetcher{url: jwks, client: newCPClient(5 * time.Second)}
	keys, err := f.fetch()
	if err != nil {
		return nil, err
	}
	v := newIdPVerifier()
	base := idpIssuer{Issuer: iss, Audience: aud, Claims: claims, Agents: agents}
	apply := func(k map[string]crypto.PublicKey) {
		is := base
		is.keys = k
		v.set(&is)
	}
	apply(keys)
	refresh := func() {
		if k, err := f.fetch(); err == nil {
			apply(k)
		}
	}
	v.refetch = func(string) {
		if f.due() {
			go refresh()
		}
	}
	go func() {
		t := time.NewTicker(15 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				refresh()
			}
		}
	}()
	return v, nil
}
