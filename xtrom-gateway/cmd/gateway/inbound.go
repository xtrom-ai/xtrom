package main

// Inbound authentication (design/GATEWAY-INBOUND-AUTH.md, audit finding G). Without it /v1/authorize and
// /mcp trust network placement and the identity in the request body. With XTROM_INBOUND_TOKENS_FILE, every
// call must carry a per-agent bearer token, and the token decides which agent the decision belongs to.
//
// File format, one agent per line:  <identity> <sha256 hex of the token>   (# comments, blank lines ok)
// Only hashes are stored, so the file (a mounted Secret) never holds a usable credential.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	inboundReloadEvery = 5 * time.Second
	maxInboundIdentity = 128
)

type inboundAuth struct {
	path string
	// idp verifies access tokens the customer's identity provider issued (design/IDP-AGENT-IDENTITY.md).
	// nil → hashed Xtrom tokens only. resourceMetadata is the URL MCP clients discover sign-in from.
	idp              *idpVerifier
	resourceMetadata string

	mu        sync.RWMutex
	byHash    map[[32]byte]string // sha256(token) → agent identity
	modTime   time.Time
	lastCheck time.Time
}

type inboundKey struct{}

// inboundMethodKey carries how the caller authenticated: "idp" or "token".
type inboundMethodKey struct{}

// inboundOffAllowed: running without caller authentication needs XTROM_INBOUND_AUTH=off (or local dev). Any
// other value, or none, refuses to start without a tokens file.
func inboundOffAllowed(getenv func(k, def string) string) bool {
	return strings.EqualFold(getenv("XTROM_INBOUND_AUTH", ""), "off") || getenv("XTROM_LOCAL_DEV", "") == "1"
}

// loadInboundAuth reads the token file. An empty or unreadable file is an error: the operator asked for
// authentication, so the gateway must not start without it (fail closed, like signed policy).
func loadInboundAuth(path string) (*inboundAuth, error) {
	a := &inboundAuth{path: path}
	if err := a.reload(true); err != nil {
		return nil, err
	}
	return a, nil
}

// loadInboundAuthInline takes the same lines from XTROM_INBOUND_TOKENS, for platforms that hand secrets to a
// container as environment variables, not files (ECS). Fixed for the process's life: rotate by restarting.
func loadInboundAuthInline(text string) (*inboundAuth, error) {
	m, err := parseInboundTokens(text)
	if err != nil {
		return nil, fmt.Errorf("XTROM_INBOUND_TOKENS: %w", err)
	}
	return &inboundAuth{byHash: m}, nil
}

func parseInboundTokens(text string) (map[[32]byte]string, error) {
	out := map[[32]byte]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || len(f[0]) > maxInboundIdentity {
			return nil, fmt.Errorf("line %d: want `<identity> <sha256 hex>`", n)
		}
		raw, err := hex.DecodeString(strings.ToLower(f[1]))
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("line %d: token hash must be 64 hex characters (sha256)", n)
		}
		var h [32]byte
		copy(h[:], raw)
		out[h] = f[0]
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no tokens")
	}
	return out, nil
}

// reload re-reads the file when it changed. A bad file after start keeps the last good set (rotation
// mistakes must not open the gateway or take it down).
func (a *inboundAuth) reload(first bool) error {
	if a.path == "" { // inline tokens: nothing to re-read
		return nil
	}
	st, err := os.Stat(a.path)
	if err != nil {
		return fmt.Errorf("inbound tokens: %w", err)
	}
	a.mu.RLock()
	same := !first && st.ModTime().Equal(a.modTime)
	a.mu.RUnlock()
	if same {
		return nil
	}
	b, err := os.ReadFile(a.path)
	if err != nil {
		return fmt.Errorf("inbound tokens: %w", err)
	}
	m, err := parseInboundTokens(string(b))
	if err != nil {
		return fmt.Errorf("inbound tokens %s: %w", a.path, err)
	}
	a.mu.Lock()
	a.byHash, a.modTime = m, st.ModTime()
	a.mu.Unlock()
	return nil
}

// identify returns the agent a request's bearer token belongs to, and how it authenticated. A token shaped
// like a JWT, with an identity provider configured, is judged only as an IdP token: a JWT that fails
// verification never falls through to the hashed list. Hashed tokens are looked up by hash, so their bytes are
// never compared directly.
func (a *inboundAuth) identify(r *http.Request) (ident, method string, ok bool) {
	now := time.Now()
	a.mu.RLock()
	due := now.Sub(a.lastCheck) >= inboundReloadEvery
	a.mu.RUnlock()
	if due {
		a.mu.Lock()
		a.lastCheck = now
		a.mu.Unlock()
		_ = a.reload(false)
	}
	h := r.Header.Get("Authorization")
	if len(h) < 8 || !strings.EqualFold(h[:7], "bearer ") {
		return "", "", false
	}
	tok := strings.TrimSpace(h[7:])
	if a.idp.configured() && looksLikeJWT(tok) {
		agent, _, err := a.idp.verify(tok)
		if err != nil {
			idpRejected.Inc()
			return "", "", false
		}
		return agent, "idp", true
	}
	sum := sha256.Sum256([]byte(tok))
	a.mu.RLock()
	ident, ok = a.byHash[sum]
	a.mu.RUnlock()
	return ident, "token", ok
}

// requireInbound gates a handler: no or unknown token → 401 before anything is decided. The caller's
// agent travels in the request context for the handler to stamp. nil auth → the handler unchanged.
func requireInbound(a *inboundAuth, next http.Handler) http.Handler {
	if a == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ident, method, ok := a.identify(r)
		if !ok {
			inboundRejected.Inc()
			challenge := `Bearer realm="xtrom-gateway"`
			if a.resourceMetadata != "" { // MCP clients discover where to sign in (RFC 9728)
				challenge += `, resource_metadata="` + a.resourceMetadata + `"`
			}
			w.Header().Set("WWW-Authenticate", challenge)
			writeJSON(w, 401, map[string]string{"error": "authentication required"})
			return
		}
		ctx := context.WithValue(r.Context(), inboundKey{}, ident)
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, inboundMethodKey{}, method)))
	})
}

func inboundIdentity(r *http.Request) string {
	s, _ := r.Context().Value(inboundKey{}).(string)
	return s
}

// inboundMethod is how the caller authenticated ("idp", "token"), or "" without inbound auth.
func inboundMethod(r *http.Request) string {
	s, _ := r.Context().Value(inboundMethodKey{}).(string)
	return s
}

// protectedResourceMetadata serves RFC 9728 metadata, so MCP clients that implement the MCP authorization spec
// (and Okta Cross App Access) learn which identity providers this gateway trusts.
func protectedResourceMetadata(v *idpVerifier) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		issuers, audience := v.issuerList()
		sort.Strings(issuers)
		w.Header().Set("cache-control", "max-age=300")
		writeJSON(w, http.StatusOK, map[string]any{"resource": audience, "authorization_servers": issuers,
			"bearer_methods_supported": []string{"header"}})
	}
}
