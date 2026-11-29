package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

// Just-in-time credentials (design/JIT-BROKER.md).

type fakeSTS struct {
	mu   sync.Mutex
	last *sts.AssumeRoleInput
	fail bool
}

func (f *fakeSTS) AssumeRole(_ context.Context, in *sts.AssumeRoleInput, _ ...func(*sts.Options)) (*sts.AssumeRoleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = in
	if f.fail {
		return nil, errors.New("AccessDenied")
	}
	exp := time.Now().Add(time.Duration(aws.ToInt32(in.DurationSeconds)) * time.Second)
	return &sts.AssumeRoleOutput{
		Credentials: &ststypes.Credentials{AccessKeyId: aws.String("ASIAEXAMPLEKEY"), SecretAccessKey: aws.String("SECRET-VALUE"),
			SessionToken: aws.String("SESSION-TOKEN"), Expiration: &exp},
		AssumedRoleUser: &ststypes.AssumedRoleUser{AssumedRoleId: aws.String("AROAEXAMPLEROLEID:" + aws.ToString(in.RoleSessionName))},
	}, nil
}

type fakeIAM struct {
	mu   sync.Mutex
	docs map[string]string // role → URL-encoded policy, as IAM returns it
	puts int
}

func (f *fakeIAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.docs[aws.ToString(in.RoleName)]
	if !ok {
		return nil, errors.New("NoSuchEntity: The role policy cannot be found")
	}
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(d)}, nil
}

func (f *fakeIAM) PutRolePolicy(_ context.Context, in *iam.PutRolePolicyInput, _ ...func(*iam.Options)) (*iam.PutRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.docs == nil {
		f.docs = map[string]string{}
	}
	f.docs[aws.ToString(in.RoleName)] = url.QueryEscape(aws.ToString(in.PolicyDocument))
	f.puts++
	return &iam.PutRolePolicyOutput{}, nil
}

const jitTestRole = "arn:aws:iam::123456789012:role/xtrom-jit-reader"

func testBroker(t *testing.T) (*jitBroker, *fakeSTS, *fakeIAM, *[]map[string]any) {
	t.Helper()
	roles, err := parseJITRoles(`[{"agent":"svc-a","name":"reader","role_arn":"` + jitTestRole + `","max_ttl":3600,
		"session_policy":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}"}]`)
	if err != nil {
		t.Fatal(err)
	}
	s, i := &fakeSTS{}, &fakeIAM{}
	var events []map[string]any
	var mu sync.Mutex
	b := newJITBroker(roles, s, i, func(e map[string]any) { mu.Lock(); events = append(events, e); mu.Unlock() }, nil, "", "")
	return b, s, i, &events
}

func askAs(t *testing.T, b *jitBroker, agent, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	r := authedAs(agent, body)
	r.URL.Path = "/v1/credentials"
	w := httptest.NewRecorder()
	b.handler()(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestAnAgentGetsItsConfiguredRoleAndTheLedgerNeverSeesTheSecret(t *testing.T) {
	b, s, _, events := testBroker(t)
	w, out := askAs(t, b, "svc-a", `{"role":"reader","ttl":600}`)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("issue: %d %s", w.Code, w.Body.String())
	}
	creds := out["credentials"].(map[string]any)
	if creds["SecretAccessKey"] != "SECRET-VALUE" || !strings.HasPrefix(out["grant"].(string), "grant_") {
		t.Fatalf("the caller gets the credentials once: %+v", out)
	}
	in := s.last
	if aws.ToString(in.RoleArn) != jitTestRole || aws.ToString(in.RoleSessionName) != "xtrom-"+out["grant"].(string) ||
		aws.ToInt32(in.DurationSeconds) != 900 || !strings.Contains(aws.ToString(in.Policy), "s3:GetObject") {
		t.Fatalf("one session per grant, the STS floor, narrowed by the session policy: %+v", in)
	}
	if len(*events) != 1 {
		t.Fatalf("one grant event: %v", *events)
	}
	e := (*events)[0]
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "SECRET-VALUE") || strings.Contains(string(raw), "SESSION-TOKEN") || strings.Contains(string(raw), "ASIAEXAMPLEKEY") {
		t.Fatalf("a grant event must never carry a credential: %s", raw)
	}
	if e["kind"] != "grant" || e["action"] != "issue" || e["identity"] != "svc-a" || e["role_arn"] != jitTestRole ||
		!strings.HasPrefix(e["session_id"].(string), "AROAEXAMPLEROLEID:xtrom-grant_") || len(e["key_fp"].(string)) != 32 {
		t.Fatalf("the ledger gets the grant's binding: %+v", e)
	}
}

func TestCredentialsAreRefusedOutsideTheConfiguration(t *testing.T) {
	b, _, _, events := testBroker(t)
	for name, c := range map[string]struct {
		agent, body string
		code        int
	}{
		"no sign-in":            {"", `{"role":"reader"}`, 403},
		"another agent":         {"svc-b", `{"role":"reader"}`, 403},
		"a role not configured": {"svc-a", `{"role":"admin"}`, 403},
		"past the max lifetime": {"svc-a", `{"role":"reader","ttl":7200}`, 400},
	} {
		if w, _ := askAs(t, b, c.agent, c.body); w.Code != c.code {
			t.Fatalf("%s: want %d, got %d %s", name, c.code, w.Code, w.Body.String())
		}
	}
	b.held = func(a string) string { return map[string]string{"svc-a": "block"}[a] }
	if w, _ := askAs(t, b, "svc-a", `{"role":"reader"}`); w.Code != 403 {
		t.Fatalf("a quarantined agent gets nothing: %d", w.Code)
	}
	if len(*events) != 0 {
		t.Fatalf("nothing issued, nothing reported: %v", *events)
	}
}

func TestBadJITConfigurationIsRefused(t *testing.T) {
	for _, raw := range []string{
		`[{"agent":"a","name":"r","role_arn":"arn:aws:iam::123456789012:role/*","max_ttl":900}]`,
		`[{"agent":"a","name":"r","role_arn":"` + jitTestRole + `","max_ttl":86400}]`,
		`[{"agent":"","name":"r","role_arn":"` + jitTestRole + `","max_ttl":900}]`,
		`[{"agent":"a","name":"r","role_arn":"` + jitTestRole + `","max_ttl":900,"session_policy":"not json"}]`,
		`[{"agent":"a","name":"r","role_arn":"` + jitTestRole + `","max_ttl":900},{"agent":"a","name":"r","role_arn":"` + jitTestRole + `","max_ttl":900}]`,
	} {
		if _, err := parseJITRoles(raw); err == nil {
			t.Fatalf("must refuse %s", raw)
		}
	}
}

// Revoking stops ONE session: other agents' sessions on the same role keep working.
func TestRevokeDeniesOnlyThatSessionAndPrunesExpiredOnes(t *testing.T) {
	b, _, i, _ := testBroker(t)
	ctx := context.Background()
	now := time.Now()
	one, two := "AROAEXAMPLEROLEID:xtrom-grant_aaaa", "AROAEXAMPLEROLEID:xtrom-grant_bbbb"
	if err := b.revokeSession(ctx, jitTestRole, one, now.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := b.revokeSession(ctx, jitTestRole, two, now.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	pol, _ := b.readRevokePolicy(ctx, "xtrom-jit-reader")
	if !policyDenies(pol, one) || !policyDenies(pol, two) || policyDenies(pol, "AROAEXAMPLEROLEID:xtrom-grant_other") || deniesAllUntilNow(pol) {
		t.Fatalf("exactly the revoked sessions are denied: %+v", pol)
	}
	puts := i.puts
	if err := b.revokeSession(ctx, jitTestRole, one, now.Add(30*time.Minute)); err != nil || i.puts != puts {
		t.Fatal("revoking again is a no-op")
	}
	b.now = func() time.Time { return now.Add(3 * time.Hour) } // both credentials have expired since
	if err := b.revokeSession(ctx, jitTestRole, "AROAEXAMPLEROLEID:xtrom-grant_cccc", now.Add(4*time.Hour)); err != nil {
		t.Fatal(err)
	}
	pol, _ = b.readRevokePolicy(ctx, "xtrom-jit-reader")
	if policyDenies(pol, one) || len(pol.Statement) != 1 {
		t.Fatalf("expired entries are pruned: %+v", pol)
	}
	if err := b.revokeSession(ctx, jitTestRole, "not-a-broker-session", now); err == nil {
		t.Fatal("only broker sessions are revoked")
	}
}

func TestAFullDenyListFallsBackToTheWholeRoleLoudly(t *testing.T) {
	b, _, _, _ := testBroker(t)
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)
	var err error
	for n := 0; n < 300 && err == nil; n++ {
		err = b.revokeSession(ctx, jitTestRole, "AROAEXAMPLEROLEID:xtrom-grant_"+strings.Repeat("x", 10)+strings.Repeat("0", 3)+string(rune('a'+n%26))+string(rune('a'+n/26)), exp)
	}
	pol, _ := b.readRevokePolicy(ctx, "xtrom-jit-reader")
	if err != nil || !deniesAllUntilNow(pol) {
		t.Fatalf("past the size budget every session issued until now is denied: err=%v", err)
	}
}

func TestTheLedgersRevocationsAreAppliedAndReported(t *testing.T) {
	b, _, _, events := testBroker(t)
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/gateway/revocations" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revocations": []map[string]any{
			{"grant": "grant_led", "identity": "svc-a", "role_arn": jitTestRole, "session_id": "AROAEXAMPLEROLEID:xtrom-grant_led",
				"expires_at": float64(time.Now().Add(time.Hour).Unix())},
			{"grant": "grant_not_ours", "identity": "svc-z", "role_arn": "arn:aws:iam::123456789012:role/someone-else",
				"session_id": "AROAOTHERROLEIDXX:xtrom-grant_not_ours", "expires_at": float64(time.Now().Add(time.Hour).Unix())},
		}})
	}))
	defer cp.Close()
	b.cpURL, b.token = cp.URL, "tok"
	b.tick(context.Background())
	b.tick(context.Background()) // the ledger lags a poll: not reported twice
	var revokes []map[string]any
	for _, e := range *events {
		if e["action"] == "revoke" {
			revokes = append(revokes, e)
		}
	}
	if len(revokes) != 1 || revokes[0]["grant"] != "grant_led" {
		t.Fatalf("only our role's revocation, once: %+v", revokes)
	}
}

func TestAShortGrantIsRevokedWhenItsRequestedLifetimeEnds(t *testing.T) {
	b, _, _, events := testBroker(t)
	_, out := askAs(t, b, "svc-a", `{"role":"reader","ttl":120}`)
	grant := out["grant"].(string)
	start := time.Now()
	b.now = func() time.Time { return start.Add(3 * time.Minute) } // past 120 s, inside STS's 900 s
	b.tick(context.Background())
	last := (*events)[len(*events)-1]
	if last["action"] != "revoke" || last["grant"] != grant {
		t.Fatalf("the credential must not outlive the lifetime asked for: %+v", last)
	}
}

func TestIssuanceIsRateLimitedPerAgentAndFailuresDontLeakAWSDetail(t *testing.T) {
	b, s, _, _ := testBroker(t)
	now := time.Unix(1_800_000_000, 0)
	b.now = func() time.Time { return now }
	for i := 0; i < jitIssuePerMin; i++ {
		if w, _ := askAs(t, b, "svc-a", `{"role":"reader"}`); w.Code != 200 {
			t.Fatalf("issue %d: %d", i, w.Code)
		}
	}
	if w, _ := askAs(t, b, "svc-a", `{"role":"reader"}`); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Fatalf("past the limit: want 429, got %d", w.Code)
	}
	now = now.Add(61 * time.Second)
	s.fail = true
	w, out := askAs(t, b, "svc-a", `{"role":"reader"}`)
	if w.Code == 200 || strings.Contains(w.Body.String(), "AccessDenied") || out["error"] != "jit.issue_failed" {
		t.Fatalf("a failure is reported without STS's text: %d %s", w.Code, w.Body.String())
	}
}
