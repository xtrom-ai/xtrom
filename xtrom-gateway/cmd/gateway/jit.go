// Just-in-time AWS credentials, brokered by the gateway (design/JIT-BROKER.md).
//
// A signed-in agent asks POST /v1/credentials for one of the roles the customer configured for it (XTROM_JIT_ROLES,
// set in the customer's own Terraform or Helm values: the control plane can never hand an agent a role). The
// gateway assumes the role with a session named after the grant, narrowed by the configured session policy,
// returns the credentials once, and reports a token-free grant event to the control plane's ledger.
//
// Revoking stops ONE session: the session's assumed-role id is added to a deny-all inline policy on the role,
// conditioned on aws:userid, so other agents on the same role keep working. Revocations come
// from the ledger (revoke-now, containment, quarantine), pulled every 15 s, and from the gateway itself when a
// grant's requested lifetime is shorter than the STS minimum. Credentials also simply expire.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

const (
	jitStsFloor        = 15 * time.Minute // STS never issues shorter
	jitMaxTTL          = 12 * time.Hour
	jitPullEvery       = 15 * time.Second
	jitRevokePolicy    = "XtromRevokedSessions"
	jitPolicyMaxBytes  = 8000 // of IAM's 10,240-character inline-policy budget per role
	jitDoneMemory      = 10 * time.Minute
	jitWriteAttempts   = 5
	jitSessionIDPrefix = "xtrom-"
)

var (
	jitRoleArnRx = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	jitNameRx    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	jitSessionRx = regexp.MustCompile(`^AROA[A-Z0-9]{8,32}:xtrom-[A-Za-z0-9_+=,.@-]{1,58}$`)
)

// jitRole is one role an agent may be issued, from the customer's configuration.
type jitRole struct {
	Agent         string `json:"agent"`
	Name          string `json:"name"`
	RoleArn       string `json:"role_arn"`
	SessionPolicy string `json:"session_policy,omitempty"` // narrows the role further (JSON)
	MaxTTL        int    `json:"max_ttl"`                  // seconds, ≤ 12 h
}

// parseJITRoles validates XTROM_JIT_ROLES. Any invalid entry refuses the whole configuration.
func parseJITRoles(raw string) (map[string]map[string]jitRole, error) {
	var list []jitRole
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, fmt.Errorf("XTROM_JIT_ROLES: %w", err)
	}
	out := map[string]map[string]jitRole{}
	for i, r := range list {
		switch {
		case r.Agent == "" || len(r.Agent) > 128:
			return nil, fmt.Errorf("XTROM_JIT_ROLES[%d]: agent is required", i)
		case !jitNameRx.MatchString(r.Name):
			return nil, fmt.Errorf("XTROM_JIT_ROLES[%d]: name must be lowercase letters, digits, . _ -", i)
		case !jitRoleArnRx.MatchString(r.RoleArn):
			return nil, fmt.Errorf("XTROM_JIT_ROLES[%d]: role_arn must be an exact IAM role ARN", i)
		case r.MaxTTL < 60 || time.Duration(r.MaxTTL)*time.Second > jitMaxTTL:
			return nil, fmt.Errorf("XTROM_JIT_ROLES[%d]: max_ttl must be 60–43200 seconds", i)
		case r.SessionPolicy != "" && (!json.Valid([]byte(r.SessionPolicy)) || len(r.SessionPolicy) > 2048):
			return nil, fmt.Errorf("XTROM_JIT_ROLES[%d]: session_policy must be a JSON policy of at most 2048 characters", i)
		}
		if out[r.Agent] == nil {
			out[r.Agent] = map[string]jitRole{}
		}
		if _, dup := out[r.Agent][r.Name]; dup {
			return nil, fmt.Errorf("XTROM_JIT_ROLES[%d]: %s already has a role named %s", i, r.Agent, r.Name)
		}
		out[r.Agent][r.Name] = r
	}
	return out, nil
}

type stsAPI interface {
	AssumeRole(ctx context.Context, in *sts.AssumeRoleInput, opts ...func(*sts.Options)) (*sts.AssumeRoleOutput, error)
}

type iamAPI interface {
	GetRolePolicy(ctx context.Context, in *iam.GetRolePolicyInput, opts ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	PutRolePolicy(ctx context.Context, in *iam.PutRolePolicyInput, opts ...func(*iam.Options)) (*iam.PutRolePolicyOutput, error)
}

type jitLocal struct {
	agent, role, session  string
	requestedEnd, realEnd time.Time
	revoked               bool
}

type jitBroker struct {
	roles  map[string]map[string]jitRole
	sts    stsAPI
	iam    iamAPI
	emit   func(map[string]any)      // grant events → ingest (token-free)
	held   func(agent string) string // quarantine / SOC hold from the signed directive
	lock   func(role string) func()  // serialises edits of a role's revoke policy across replicas (nil → local only)
	cpURL  string
	token  string
	client *http.Client
	now    func() time.Time

	mu    sync.Mutex
	local map[string]*jitLocal   // grants this gateway issued, until they truly expire
	done  map[string]time.Time   // revocations applied recently (the ledger may lag a poll)
	roleL map[string]*sync.Mutex // per-role edit lock within this process
	rate  map[string][]time.Time // recent issues per agent (jitIssuePerMin)
}

// jitIssuePerMin bounds how fast one agent can mint sessions on this gateway: a compromised agent can't flood
// STS, the ledger or the revoke lists. Generous for real use (a task asks once per credential lifetime).
const jitIssuePerMin = 30

func (b *jitBroker) allowIssue(agent string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rate == nil {
		b.rate = map[string][]time.Time{}
	}
	keep := b.rate[agent][:0]
	for _, t := range b.rate[agent] {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= jitIssuePerMin {
		b.rate[agent] = keep
		return false
	}
	b.rate[agent] = append(keep, now)
	return true
}

func newJITBroker(roles map[string]map[string]jitRole, s stsAPI, i iamAPI, emit func(map[string]any),
	held func(string) string, cpURL, token string) *jitBroker {
	return &jitBroker{roles: roles, sts: s, iam: i, emit: emit, held: held, cpURL: cpURL, token: token,
		client: newCPClient(10 * time.Second), now: time.Now,
		local: map[string]*jitLocal{}, done: map[string]time.Time{}, roleL: map[string]*sync.Mutex{}}
}

// configured reports whether role is one this gateway may assume (only those revocations are ours to apply).
func (b *jitBroker) configured(roleArn string) bool {
	for _, rs := range b.roles {
		for _, r := range rs {
			if r.RoleArn == roleArn {
				return true
			}
		}
	}
	return false
}

func newGrantID() string {
	var x [10]byte
	if _, err := rand.Read(x[:]); err != nil {
		panic("jit: no randomness: " + err.Error())
	}
	return "grant_" + hex.EncodeToString(x[:])
}

// handler serves POST /v1/credentials. Mounted behind requireInbound: the caller is a signed-in agent.
func (b *jitBroker) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
			return
		}
		agent := inboundIdentity(r)
		if agent == "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "jit.caller_authentication_required",
				"message": "credentials are issued only to a signed-in agent"})
			return
		}
		var req struct {
			Role string `json:"role"`
			TTL  int    `json:"ttl"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "jit.bad_request"})
			return
		}
		if b.held != nil && b.held(agent) != "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "jit.agent_held",
				"message": "the agent is stopped, quarantined or held: no credentials are issued"})
			return
		}
		role, ok := b.roles[agent][req.Role]
		if !ok {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "jit.role_not_configured",
				"message": "this agent has no role by that name"})
			return
		}
		if req.TTL == 0 {
			req.TTL = min(role.MaxTTL, int(jitStsFloor/time.Second))
		}
		if req.TTL < 60 || req.TTL > role.MaxTTL {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "jit.bad_ttl",
				"message": "ttl must be 60–" + strconv.Itoa(role.MaxTTL) + " seconds"})
			return
		}
		if !b.allowIssue(agent, b.now()) {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "jit.rate_limited",
				"message": "too many credential requests from this agent; reuse credentials until they expire"})
			return
		}
		creds, status, err := b.issue(r.Context(), agent, role, time.Duration(req.TTL)*time.Second)
		if err != nil {
			// The cause (STS/IAM text with ARNs and account ids) stays in the gateway log, not with the agent.
			log.Printf("JIT-ISSUE-FAILED agent=%s role=%s err=%v", agent, role.Name, err)
			writeJSON(w, status, map[string]string{"error": "jit.issue_failed",
				"message": "the credential could not be issued; the gateway log has the cause"})
			return
		}
		writeJSON(w, http.StatusOK, creds)
	}
}

// issue assumes the role for one grant and reports the grant (never the credentials).
func (b *jitBroker) issue(ctx context.Context, agent string, role jitRole, ttl time.Duration) (map[string]any, int, error) {
	grant := newGrantID()
	// STS takes 900–43200 s; ttl is already bounded by the role's max_ttl (≤ 12 h), clamped again here so the
	// conversion can't overflow whatever reaches it.
	secs := min(max(ttl, jitStsFloor), 12*time.Hour) / time.Second
	in := &sts.AssumeRoleInput{
		RoleArn:         aws.String(role.RoleArn),
		RoleSessionName: aws.String(jitSessionIDPrefix + grant),
		DurationSeconds: aws.Int32(int32(secs)), // #nosec G115 -- clamped to 900–43200 just above
		Tags: []ststypes.Tag{{Key: aws.String("xtrom-agent"), Value: aws.String(tagValue(agent))},
			{Key: aws.String("xtrom-grant"), Value: aws.String(grant)}},
	}
	if role.SessionPolicy != "" {
		in.Policy = aws.String(role.SessionPolicy)
	}
	out, err := b.sts.AssumeRole(ctx, in)
	if err != nil || out.Credentials == nil || out.AssumedRoleUser == nil {
		log.Printf("JIT-ISSUE-FAILED agent=%s role=%s: %v", agent, role.Name, err)
		return nil, http.StatusBadGateway, errors.New("the role could not be assumed (check its trust policy names the gateway's task role)")
	}
	now := b.now()
	realEnd := now.Add(secs * time.Second)
	if out.Credentials.Expiration != nil {
		realEnd = *out.Credentials.Expiration
	}
	session := aws.ToString(out.AssumedRoleUser.AssumedRoleId)
	keyFP := sha256.Sum256([]byte(aws.ToString(out.Credentials.AccessKeyId)))
	b.mu.Lock()
	b.local[grant] = &jitLocal{agent: agent, role: role.RoleArn, session: session,
		requestedEnd: now.Add(ttl), realEnd: realEnd}
	b.mu.Unlock()
	if b.emit != nil {
		b.emit(map[string]any{"kind": "grant", "action": "issue", "grant": grant, "identity": agent,
			"backend": "aws-sts", "scope": role.Name, "ttl": int(realEnd.Sub(now) / time.Second),
			"expires_at": float64(realEnd.Unix()), "role_arn": role.RoleArn,
			"key_fp": hex.EncodeToString(keyFP[:])[:32], "session_id": session,
			"ts": now.UTC().Format(time.RFC3339)})
	}
	log.Printf("JIT-ISSUE grant=%s agent=%s role=%s ttl=%s", grant, agent, role.Name, ttl)
	return map[string]any{"grant": grant, "role": role.Name, "expires_at": now.Add(ttl).UTC().Format(time.RFC3339),
		"credentials": map[string]string{
			"AccessKeyId":     aws.ToString(out.Credentials.AccessKeyId),
			"SecretAccessKey": aws.ToString(out.Credentials.SecretAccessKey),
			"SessionToken":    aws.ToString(out.Credentials.SessionToken),
			"Expiration":      realEnd.UTC().Format(time.RFC3339),
		}}, http.StatusOK, nil
}

// tagValue keeps a session-tag value within STS's character set and length.
func tagValue(s string) string {
	var b strings.Builder
	for _, c := range s {
		if strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:/=+-@ ", c) {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() > 256 {
		return b.String()[:256]
	}
	return b.String()
}

// ── revoking one session ──

type iamPolicy struct {
	Version   string         `json:"Version"`
	Statement []iamStatement `json:"Statement"`
}

type iamStatement struct {
	Sid       string                         `json:"Sid"`
	Effect    string                         `json:"Effect"`
	Action    string                         `json:"Action"`
	Resource  string                         `json:"Resource"`
	Condition map[string]map[string][]string `json:"Condition"`
}

const jitBucketSid = "XtromRevokedUntil" // + the unix hour after which every session in it has expired anyway

// revokeSession denies one assumed-role session: its id joins the deny list of the hour its credential expires
// in; hours already past are pruned. Over the size budget, the gateway falls back to denying every session of the
// role issued until now (the old, whole-role revoke), loudly. Each write is read back.
func (b *jitBroker) revokeSession(ctx context.Context, roleArn, session string, expires time.Time) error {
	if !jitSessionRx.MatchString(session) {
		return fmt.Errorf("not a broker session: %q", session)
	}
	roleName := roleArn[strings.LastIndex(roleArn, "/")+1:]
	unlock := b.lockRole(roleArn)
	defer unlock()
	for attempt := 0; attempt < jitWriteAttempts; attempt++ {
		pol, err := b.readRevokePolicy(ctx, roleName)
		if err != nil {
			return err
		}
		if policyDenies(pol, session) {
			return nil
		}
		now := b.now()
		addSession(pol, session, expires, now)
		doc, _ := json.Marshal(pol)
		if len(doc) > jitPolicyMaxBytes {
			log.Printf("JIT-REVOKE-FALLBACK role=%s: the per-session deny list is full; denying every session issued until now", roleName)
			pol = &iamPolicy{Version: "2012-10-17", Statement: []iamStatement{{Sid: "XtromRevokedIssuedBefore",
				Effect: "Deny", Action: "*", Resource: "*", Condition: map[string]map[string][]string{
					"DateLessThanEquals": {"aws:TokenIssueTime": {now.UTC().Format(time.RFC3339)}}}}}}
			doc, _ = json.Marshal(pol)
		}
		if _, err := b.iam.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String(roleName),
			PolicyName: aws.String(jitRevokePolicy), PolicyDocument: aws.String(string(doc))}); err != nil {
			return err
		}
		if back, err := b.readRevokePolicy(ctx, roleName); err == nil && (policyDenies(back, session) || deniesAllUntilNow(back)) {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
	}
	return errors.New("the revoke policy did not hold the session after retries")
}

func (b *jitBroker) lockRole(roleArn string) func() {
	b.mu.Lock()
	m := b.roleL[roleArn]
	if m == nil {
		m = &sync.Mutex{}
		b.roleL[roleArn] = m
	}
	b.mu.Unlock()
	m.Lock()
	release := func() {}
	if b.lock != nil {
		release = b.lock(roleArn)
	}
	return func() { release(); m.Unlock() }
}

func (b *jitBroker) readRevokePolicy(ctx context.Context, roleName string) (*iamPolicy, error) {
	out, err := b.iam.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(roleName),
		PolicyName: aws.String(jitRevokePolicy)})
	if err != nil {
		if strings.Contains(err.Error(), "NoSuchEntity") {
			return &iamPolicy{Version: "2012-10-17"}, nil
		}
		return nil, err
	}
	raw, err := url.QueryUnescape(aws.ToString(out.PolicyDocument)) // IAM returns the document URL-encoded
	if err != nil {
		raw = aws.ToString(out.PolicyDocument)
	}
	var p iamPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return &iamPolicy{Version: "2012-10-17"}, nil // not ours to keep: rewrite it with our statements
	}
	if p.Version == "" {
		p.Version = "2012-10-17"
	}
	return &p, nil
}

func policyDenies(p *iamPolicy, session string) bool {
	for _, s := range p.Statement {
		for _, id := range s.Condition["StringEquals"]["aws:userid"] {
			if id == session {
				return true
			}
		}
	}
	return false
}

func deniesAllUntilNow(p *iamPolicy) bool {
	for _, s := range p.Statement {
		if s.Sid == "XtromRevokedIssuedBefore" {
			return true
		}
	}
	return false
}

// addSession prunes expired hour buckets and adds session to the bucket of the hour its credential expires.
func addSession(p *iamPolicy, session string, expires, now time.Time) {
	kept := p.Statement[:0]
	for _, s := range p.Statement {
		if h, err := strconv.ParseInt(strings.TrimPrefix(s.Sid, jitBucketSid), 10, 64); err == nil &&
			strings.HasPrefix(s.Sid, jitBucketSid) && time.Unix(h*3600, 0).Before(now) {
			continue // every session in it has expired anyway
		}
		if s.Sid == "XtromRevokedIssuedBefore" {
			if t, err := time.Parse(time.RFC3339, firstOf(s.Condition["DateLessThanEquals"]["aws:TokenIssueTime"])); err == nil &&
				t.Add(jitMaxTTL).Before(now) {
				continue // nothing issued before it is still valid
			}
		}
		kept = append(kept, s)
	}
	p.Statement = kept
	hour := (expires.Unix() + 3599) / 3600
	sid := jitBucketSid + strconv.FormatInt(hour, 10)
	for i := range p.Statement {
		if p.Statement[i].Sid == sid {
			ids := append(p.Statement[i].Condition["StringEquals"]["aws:userid"], session)
			sort.Strings(ids)
			p.Statement[i].Condition["StringEquals"]["aws:userid"] = ids
			return
		}
	}
	p.Statement = append(p.Statement, iamStatement{Sid: sid, Effect: "Deny", Action: "*", Resource: "*",
		Condition: map[string]map[string][]string{"StringEquals": {"aws:userid": {session}}}})
}

func firstOf(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// ── the revoke loop ──

type jitRevocation struct {
	Grant     string  `json:"grant"`
	Identity  string  `json:"identity"`
	RoleArn   string  `json:"role_arn"`
	SessionID string  `json:"session_id"`
	ExpiresAt float64 `json:"expires_at"`
}

// pullRevocations returns the grants the ledger marks revoking.
func (b *jitBroker) pullRevocations(ctx context.Context) ([]jitRevocation, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(b.cpURL, "/")+"/v1/gateway/revocations", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	req.Header.Set("x-xtrom-api-version", apiVersion)
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer drainClose(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("revocations: control plane returned " + resp.Status)
	}
	body, err := readCPBody(resp)
	if err != nil {
		return nil, err
	}
	var out struct {
		Revocations []jitRevocation `json:"revocations"`
	}
	return out.Revocations, json.Unmarshal(body, &out)
}

// tick applies the ledger's revocations for our roles and revokes our grants whose requested lifetime ended.
func (b *jitBroker) tick(ctx context.Context) {
	now := b.now()
	if b.cpURL != "" {
		list, err := b.pullRevocations(ctx)
		if err != nil {
			log.Printf("JIT: revocations pull failed: %v", err)
		}
		for _, r := range list {
			if !b.configured(r.RoleArn) || b.recentlyDone(r.Grant, now) {
				continue
			}
			b.revokeAndReport(ctx, r.Grant, r.Identity, r.RoleArn, r.SessionID, time.Unix(int64(r.ExpiresAt), 0), "ledger")
		}
	}
	b.mu.Lock()
	var due []string
	for id, g := range b.local {
		switch {
		case now.After(g.realEnd):
			delete(b.local, id)
		case !g.revoked && now.After(g.requestedEnd):
			due = append(due, id)
		}
	}
	for id, at := range b.done {
		if now.Sub(at) > jitDoneMemory {
			delete(b.done, id)
		}
	}
	b.mu.Unlock()
	for _, id := range due {
		b.mu.Lock()
		g := b.local[id]
		b.mu.Unlock()
		if g != nil {
			b.revokeAndReport(ctx, id, g.agent, g.role, g.session, g.realEnd, "requested lifetime ended")
		}
	}
}

func (b *jitBroker) recentlyDone(grant string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	at, ok := b.done[grant]
	return ok && now.Sub(at) < jitDoneMemory
}

func (b *jitBroker) revokeAndReport(ctx context.Context, grant, agent, role, session string, expires time.Time, why string) {
	if err := b.revokeSession(ctx, role, session, expires); err != nil {
		log.Printf("JIT-REVOKE-FAILED grant=%s (%s): %v — retried next tick", grant, why, err)
		return
	}
	now := b.now()
	b.mu.Lock()
	b.done[grant] = now
	if g := b.local[grant]; g != nil {
		g.revoked = true
	}
	b.mu.Unlock()
	if b.emit != nil {
		b.emit(map[string]any{"kind": "grant", "action": "revoke", "grant": grant, "identity": agent,
			"backend": "aws-sts", "role_arn": role, "session_id": session, "ts": now.UTC().Format(time.RFC3339)})
	}
	log.Printf("JIT-REVOKE grant=%s agent=%s (%s)", grant, agent, why)
}

func (b *jitBroker) start(stop <-chan struct{}) {
	go func() {
		t := time.NewTicker(jitPullEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				ctx, cancel := context.WithTimeout(context.Background(), jitPullEvery)
				b.tick(ctx)
				cancel()
			}
		}
	}()
}

// sharedRoleLock serialises edits of one role's revoke policy across replicas through the session store, so two
// gateways' read-modify-write never drop each other's entry. Waits up to 5 s, then proceeds (the read-back still
// checks the result).
func sharedRoleLock(st *sharedState) func(role string) func() {
	return func(role string) func() {
		key := st.crypto.nameIn("jit", "revoke-lock", role)
		mine := newGrantID()
		for i := 0; i < 50 && st.up(); i++ {
			ctx, cancel := st.ctx()
			got, err := st.store.putIfAbsent(ctx, key, []byte(mine), 20*time.Second)
			cancel()
			if err == nil && string(got) == mine {
				return func() {
					ctx, cancel := st.ctx()
					_, _ = st.store.take(ctx, key)
					cancel()
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		return func() {}
	}
}
