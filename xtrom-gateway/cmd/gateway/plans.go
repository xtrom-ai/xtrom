// Plans at the gateway (docs/design/GATEWAY-PLANS.md).
//
// A planner (the part of the customer's app that saw the user's request, not the agent loop that reads tool
// output) registers a plan for an agent with POST /v1/plans, signed in as itself. The agent's signed policy
// names who may plan for it. The agent only carries the plan's id (header X-Xtrom-Plan, or plan_id on
// /v1/authorize): it can't create, change or extend a plan.
//
// A call that matches an unused step is decided like an SDK plan step: not held for untrusted data or session
// taint; secret, destructive, transfer and risk rules still apply. Each step runs once. The first session that
// presents a plan owns it. A missing, unknown, expired or foreign plan never blocks: the call simply gets the
// ordinary rules. A plan only ever turns a hold into an allow.
//
// Plan matching is parity with xtrom.core.plan_matches (plan_golden.json), including destinations chosen from
// a list a read tool returned in this session (extractChoices).
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	planTTLDefault   = 15 * time.Minute
	planTTLMin       = time.Minute
	planTTLMax       = time.Hour
	planStepsMax     = 32
	planArgsMax      = 32
	planTextMax      = 8000
	planChoicesMax   = 1000
	planChoiceLenMax = 256
	plannersMax      = 8
	planMemMax       = 10_000 // live plans one in-memory gateway holds
	planBodyMax      = 64 << 10

	layerPlan    = "L3:plan"
	rcPlanned    = "plan.planned_call"
	planHeader   = "X-Xtrom-Plan"
	planIDPrefix = "pln_"

	// Why a presented plan was not applied (Decision.PlanNote). The call got the ordinary rules.
	planNoteUnknown     = "plan.unknown"
	planNoteOtherAgent  = "plan.other_agent"
	planNoteForeign     = "plan.foreign_session"
	planNoteUnavailable = "plan.unavailable"
	planNoteRevoked     = "plan.revoked" // its planner is no longer in the agent's signed policy
)

type planSource struct {
	Tool  string `json:"tool"`
	Field string `json:"field"`
	// Declared: a source the user's request named; any whole typed value of the field qualifies (VALUE-LINEAGE.md).
	Declared bool `json:"declared,omitempty"`
}

// planStep: the tool, the values the planner fixed, typed slots later data may fill, and arguments chosen from
// a list. On the MCP path tools are named "mcp:<tool>", as in the policy.
type planStep struct {
	Action     string                `json:"action"`
	Fixed      map[string]string     `json:"fixed,omitempty"`
	Slots      map[string]string     `json:"slots,omitempty"`
	ChooseFrom map[string]planSource `json:"choose_from,omitempty"`
	// Open: arguments the planner can't know yet. The step declares the action but never matches a call.
	Open []string `json:"open,omitempty"`
}

type planRec struct {
	ID      string     `json:"id"`
	Agent   string     `json:"agent"`
	Planner string     `json:"planner"`
	Steps   []planStep `json:"steps"`
	Expires int64      `json:"expires"` // unix seconds
}

// planChoices: tool → field → the list elements that tool returned in the plan's session.
type planChoices map[string]map[string]map[string]bool

// planEnv is what a list choice is checked against: the session's lists and the policy.
type planEnv struct {
	choices   planChoices
	readOnly  func(tool string) bool
	known     map[string]bool
	directory map[string]bool
}

var (
	planNumRx  = regexp.MustCompile(`^-?\d{1,15}(\.\d{1,6})?$`)
	planDateRx = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}(:\d{2})?)?`)
	planIDRx   = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,128}$`)
	planIDWire = regexp.MustCompile(`^pln_[0-9a-f]{32}$`)
)

func planSlotOk(kind, v string) bool {
	switch {
	case kind == "text":
		return utf8.RuneCountInString(v) <= planTextMax
	case kind == "number":
		return planNumRx.MatchString(strings.TrimSpace(v))
	case kind == "date":
		return planDateRx.MatchString(strings.TrimSpace(v))
	case kind == "id":
		return planIDRx.MatchString(v)
	case strings.HasPrefix(kind, "enum:"):
		for _, o := range strings.Split(kind[5:], "|") {
			if o == v {
				return true
			}
		}
	}
	return false
}

func planSlotKindValid(kind string) bool {
	switch kind {
	case "text", "number", "date", "id":
		return true
	}
	return strings.HasPrefix(kind, "enum:") && len(kind) > 5
}

// planChoiceOk: a list-chosen value came from a read-only source tool's list in this session, and is a known
// destination or comes from a directory tool.
func planChoiceOk(src planSource, v string, env planEnv) bool {
	if src.Tool == "" || env.readOnly == nil || !env.readOnly(src.Tool) {
		return false
	}
	// A list (a JSON array in the value) holds when every element does, read like destinationList; anything else
	// that looks like a list fails closed (parity: core.plan_choice_ok).
	items := []string{v}
	if strings.HasPrefix(strings.Trim(v, " \t\n\r"), "[") {
		xs, ok := destinationList(v)
		if !ok {
			return false
		}
		items = xs
	}
	if len(items) > planChoicesMax {
		return false
	}
	for _, x := range items {
		if !env.choices[src.Tool][src.Field][x] {
			return false
		}
		if !src.Declared && !env.known[x] && !env.directory[src.Tool] {
			return false
		}
	}
	return true
}

// planMatches: the call is exactly what the step planned (parity with xtrom.core.plan_matches).
func planMatches(step planStep, action string, args map[string]Arg, env planEnv) bool {
	if step.Action != action || len(step.Open) > 0 {
		return false // an open step declares the action; its open arguments meet the ordinary rules
	}
	for k := range step.Slots {
		if isDestinationArg(k) {
			return false // untrusted data must never choose who or where
		}
	}
	for k := range step.ChooseFrom {
		if _, ok := step.Fixed[k]; ok {
			return false
		}
		if _, ok := step.Slots[k]; ok {
			return false
		}
	}
	for k, want := range step.Fixed {
		a, ok := args[k]
		if !ok || a.Value != want {
			return false
		}
	}
	for k, a := range args {
		if _, ok := step.Fixed[k]; ok {
			continue
		}
		if kind, ok := step.Slots[k]; ok {
			if !planSlotOk(kind, a.Value) {
				return false
			}
			continue
		}
		if src, ok := step.ChooseFrom[k]; ok {
			if !planChoiceOk(src, a.Value, env) {
				return false
			}
			continue
		}
		return false
	}
	return true
}

// extractChoices: the values a list-chosen destination may take from one result (parity with
// xtrom.core.extract_choices). Whole elements only; a one-key object is unwrapped; a string is parsed as JSON.
func extractChoices(result any, field string) []string {
	v := result
	if s, ok := v.(string); ok {
		t := strings.TrimSpace(s)
		if !strings.HasPrefix(t, "[") && !strings.HasPrefix(t, "{") {
			return nil
		}
		if json.Unmarshal([]byte(t), &v) != nil {
			return nil
		}
	}
	if m, ok := v.(map[string]any); ok && len(m) == 1 {
		for _, x := range m {
			v = x
		}
	}
	list, ok := v.([]any)
	if !ok {
		return nil
	}
	if len(list) > planChoicesMax {
		list = list[:planChoicesMax]
	}
	var out []string
	for _, e := range list {
		var x any = e
		if field != "" {
			m, ok := e.(map[string]any)
			if !ok {
				continue
			}
			x = m[field]
		}
		items := []any{x}
		if xs, ok := x.([]any); ok && field != "" { // a field holding a list of strings offers each of them
			items = xs
			if len(items) > planChoicesMax {
				items = items[:planChoicesMax]
			}
		}
		for _, y := range items {
			if s, ok := y.(string); ok && s != "" && utf8.RuneCountInString(s) <= planChoiceLenMax && len(out) < planChoicesMax {
				out = append(out, s)
			}
		}
	}
	return out
}

// validatePlanSteps refuses a plan the matcher could never honour safely: a destination left to a slot, an
// argument under two rules, an unknown slot kind, or sizes past the caps. A plan with no steps is valid and the
// strictest: a request that implies no action declares none, so any sink after untrusted content is refused
// (ifc.unrequested_action), as an empty plan is in the SDKs. The steps field itself is required.
func validatePlanSteps(steps []planStep) error {
	if steps == nil {
		return fmt.Errorf("a plan needs steps (an empty list when the request implies no action)")
	}
	if len(steps) > planStepsMax {
		return fmt.Errorf("a plan has at most %d steps", planStepsMax)
	}
	for i, s := range steps {
		if s.Action == "" || len(s.Action) > 128 {
			return fmt.Errorf("step %d: action is required (at most 128 characters)", i)
		}
		if len(s.Fixed)+len(s.Slots)+len(s.ChooseFrom)+len(s.Open) > planArgsMax {
			return fmt.Errorf("step %d: at most %d arguments", i, planArgsMax)
		}
		for _, k := range s.Open {
			if k == "" || len(k) > 128 {
				return fmt.Errorf("step %d: an open argument needs a name (at most 128 characters)", i)
			}
			if _, dup := s.Fixed[k]; dup {
				return fmt.Errorf("step %d: %q is both fixed and open", i, k)
			}
			if _, dup := s.Slots[k]; dup {
				return fmt.Errorf("step %d: %q is both a slot and open", i, k)
			}
			if _, dup := s.ChooseFrom[k]; dup {
				return fmt.Errorf("step %d: %q is both chosen and open", i, k)
			}
		}
		for k, kind := range s.Slots {
			if isDestinationArg(k) {
				return fmt.Errorf("step %d: destination %q can't be a slot (fix it, or choose it from a list)", i, k)
			}
			if !planSlotKindValid(kind) {
				return fmt.Errorf("step %d: slot %q has unknown kind %q", i, k, kind)
			}
		}
		for k, v := range s.Fixed {
			if len(v) > planTextMax {
				return fmt.Errorf("step %d: fixed %q is too long", i, k)
			}
		}
		for k, src := range s.ChooseFrom {
			if _, dup := s.Fixed[k]; dup {
				return fmt.Errorf("step %d: %q is both fixed and chosen", i, k)
			}
			if _, dup := s.Slots[k]; dup {
				return fmt.Errorf("step %d: %q is both a slot and chosen", i, k)
			}
			if src.Tool == "" || len(src.Tool) > 128 || len(src.Field) > 128 {
				return fmt.Errorf("step %d: %q needs a source tool", i, k)
			}
		}
	}
	return nil
}

// actions: every action the plan's steps declare (open steps included): untrusted content may never add another.
func (r planRec) actions() map[string]bool {
	out := make(map[string]bool, len(r.Steps))
	for _, s := range r.Steps {
		out[s.Action] = true
	}
	return out
}

// planSources: the tools whose list results this plan may choose from (recorded after each of their calls).
func (r planRec) sources() map[string][]string {
	out := map[string][]string{}
	for _, s := range r.Steps {
		for _, src := range s.ChooseFrom {
			out[src.Tool] = append(out[src.Tool], src.Field)
		}
	}
	return out
}

func newPlanID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("plans: no randomness: " + err.Error())
	}
	return planIDPrefix + hex.EncodeToString(b)
}

// ── storage ──

// planStore keeps plans, which session owns each, which steps ran and the session's list choices.
type planStore interface {
	create(rec planRec, ttl time.Duration) error
	load(id string) (planRec, bool, error)
	// bind makes sess the plan's session if it has none; true when sess owns it.
	bind(id, sess string, ttl time.Duration) (bool, error)
	// claim takes a step; true only for the one call that took it.
	claim(id string, step int, ttl time.Duration) (bool, error)
	used(id string, step int) (bool, error)
	addChoices(id, tool, field string, vals []string, ttl time.Duration) error
	choices(id string) (planChoices, error)
}

type memPlan struct {
	rec     planRec
	sess    string
	used    map[int]bool
	choices planChoices
}

type memPlans struct {
	mu    sync.Mutex
	plans map[string]*memPlan
	now   func() time.Time
}

func newMemPlans() *memPlans { return &memPlans{plans: map[string]*memPlan{}, now: time.Now} }

func (m *memPlans) live(id string) *memPlan {
	p := m.plans[id]
	if p != nil && m.now().Unix() >= p.rec.Expires {
		delete(m.plans, id)
		return nil
	}
	return p
}

func (m *memPlans) create(rec planRec, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.plans) >= planMemMax {
		for id := range m.plans {
			m.live(id) // drop expired ones before refusing
		}
		if len(m.plans) >= planMemMax {
			return errors.New("too many live plans")
		}
	}
	m.plans[rec.ID] = &memPlan{rec: rec, used: map[int]bool{}, choices: planChoices{}}
	return nil
}

func (m *memPlans) load(id string) (planRec, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.live(id); p != nil {
		return p.rec, true, nil
	}
	return planRec{}, false, nil
}

func (m *memPlans) bind(id, sess string, _ time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.live(id)
	if p == nil {
		return false, nil
	}
	if p.sess == "" {
		p.sess = sess
	}
	return p.sess == sess, nil
}

func (m *memPlans) claim(id string, step int, _ time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.live(id)
	if p == nil || p.used[step] {
		return false, nil
	}
	p.used[step] = true
	return true, nil
}

func (m *memPlans) used(id string, step int) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.live(id)
	return p == nil || p.used[step], nil
}

func (m *memPlans) addChoices(id, tool, field string, vals []string, _ time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.live(id)
	if p == nil {
		return nil
	}
	byField := p.choices[tool]
	if byField == nil {
		byField = map[string]map[string]bool{}
		p.choices[tool] = byField
	}
	set := byField[field]
	if set == nil {
		set = map[string]bool{}
		byField[field] = set
	}
	for _, v := range vals {
		if len(set) >= planChoicesMax {
			break
		}
		set[v] = true
	}
	return nil
}

func (m *memPlans) choices(id string) (planChoices, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.live(id)
	if p == nil {
		return planChoices{}, nil
	}
	out := planChoices{}
	for t, fs := range p.choices {
		out[t] = map[string]map[string]bool{}
		for f, vs := range fs {
			out[t][f] = map[string]bool{}
			for v := range vs {
				out[t][f][v] = true
			}
		}
	}
	return out, nil
}

// sharedPlans keeps plan state in the shared session store, sealed like session taint, so a step used on one
// replica is used on all. Any store error fails closed: the plan is not applied.
type sharedPlans struct {
	st     *sharedState
	tenant string
}

func (s *sharedPlans) key(kind, id string) string {
	return s.st.crypto.nameIn(s.tenant+"\x00"+id, kind, id)
}

func (s *sharedPlans) op() (context.Context, context.CancelFunc, error) {
	if !s.st.up() {
		return nil, nil, errors.New("session store unavailable")
	}
	ctx, cancel := s.st.ctx()
	return ctx, cancel, nil
}

func (s *sharedPlans) create(rec planRec, ttl time.Duration) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	ctx, cancel, err := s.op()
	if err != nil {
		return err
	}
	defer cancel()
	k := s.key("plan", rec.ID)
	err = s.st.store.put(ctx, k, s.st.crypto.seal(k, b), ttl)
	s.st.failed(err)
	return err
}

func (s *sharedPlans) load(id string) (planRec, bool, error) {
	ctx, cancel, err := s.op()
	if err != nil {
		return planRec{}, false, err
	}
	defer cancel()
	k := s.key("plan", id)
	b, err := s.st.store.get(ctx, k)
	if err != nil {
		s.st.failed(err)
		return planRec{}, false, err
	}
	if b == nil {
		return planRec{}, false, nil
	}
	raw, err := s.st.crypto.open(k, b)
	if err != nil {
		return planRec{}, false, err
	}
	var rec planRec
	if err := json.Unmarshal(raw, &rec); err != nil {
		return planRec{}, false, err
	}
	if time.Now().Unix() >= rec.Expires {
		return planRec{}, false, nil
	}
	return rec, true, nil
}

func (s *sharedPlans) bind(id, sess string, ttl time.Duration) (bool, error) {
	ctx, cancel, err := s.op()
	if err != nil {
		return false, err
	}
	defer cancel()
	mine := []byte(s.st.crypto.name("plan-owner", s.tenant+"\x00"+sess)) // an HMAC, never the session itself
	got, err := s.st.store.putIfAbsent(ctx, s.key("plan-sess", id), mine, ttl)
	if err != nil {
		s.st.failed(err)
		return false, err
	}
	return string(got) == string(mine), nil
}

func (s *sharedPlans) claim(id string, step int, ttl time.Duration) (bool, error) {
	ctx, cancel, err := s.op()
	if err != nil {
		return false, err
	}
	defer cancel()
	nonce := []byte(newPlanID())
	got, err := s.st.store.putIfAbsent(ctx, s.key("plan-step", fmt.Sprintf("%s#%d", id, step)), nonce, ttl)
	if err != nil {
		s.st.failed(err)
		return false, err
	}
	return string(got) == string(nonce), nil
}

func (s *sharedPlans) used(id string, step int) (bool, error) {
	ctx, cancel, err := s.op()
	if err != nil {
		return true, err
	}
	defer cancel()
	b, err := s.st.store.get(ctx, s.key("plan-step", fmt.Sprintf("%s#%d", id, step)))
	if err != nil {
		s.st.failed(err)
		return true, err
	}
	return b != nil, nil
}

type choiceEntry struct {
	Tool   string   `json:"t"`
	Field  string   `json:"f"`
	Values []string `json:"v"`
}

func (s *sharedPlans) addChoices(id, tool, field string, vals []string, ttl time.Duration) error {
	if len(vals) == 0 {
		return nil
	}
	b, _ := json.Marshal(choiceEntry{Tool: tool, Field: field, Values: vals})
	ctx, cancel, err := s.op()
	if err != nil {
		return err
	}
	defer cancel()
	k := s.key("plan-choices", id)
	_, err = s.st.store.appendLog(ctx, k, s.st.crypto.seal(k, b), ttl)
	s.st.failed(err)
	return err
}

func (s *sharedPlans) choices(id string) (planChoices, error) {
	ctx, cancel, err := s.op()
	if err != nil {
		return nil, err
	}
	defer cancel()
	k := s.key("plan-choices", id)
	entries, _, err := s.st.store.readLog(ctx, k, 0, planTTLMax)
	if err != nil {
		s.st.failed(err)
		return nil, err
	}
	out := planChoices{}
	for _, b := range entries {
		raw, err := s.st.crypto.open(k, b)
		if err != nil {
			return nil, err
		}
		var e choiceEntry
		if json.Unmarshal(raw, &e) != nil {
			return nil, errors.New("unreadable choice entry")
		}
		if out[e.Tool] == nil {
			out[e.Tool] = map[string]map[string]bool{}
		}
		set := out[e.Tool][e.Field]
		if set == nil {
			set = map[string]bool{}
			out[e.Tool][e.Field] = set
		}
		for _, v := range e.Values {
			if len(set) < planChoicesMax {
				set[v] = true
			}
		}
	}
	return out, nil
}

// ── the plan registry: registration and lookup ──

// planRegistry registers plans and finds the step a call matches.
type planRegistry struct {
	store planStore
	// planners returns who may plan for agent (from its signed policy); ok=false when no verified policy.
	planners func(agent string) ([]string, bool)
	// limiter: the gateway's per-identity rate limit, so one identity can't fill the plan store. nil → none.
	limiter *Limiter
}

// planRef is the plan a call presented, once it is known to be this agent's and this session's.
type planRef struct {
	id      string
	rec     planRec
	sess    string
	expires time.Duration
}

// resolve checks a presented plan id for a call by agent in session sess. note says why it isn't applied.
func (g *planRegistry) resolve(id, agent, sess string) (*planRef, string) {
	if g == nil || id == "" {
		return nil, ""
	}
	if !planIDWire.MatchString(id) {
		return nil, planNoteUnknown
	}
	rec, ok, err := g.store.load(id)
	if err != nil {
		return nil, planNoteUnavailable
	}
	if !ok {
		return nil, planNoteUnknown
	}
	if rec.Agent != agent {
		return nil, planNoteOtherAgent
	}
	// Removing a planner from the policy ends its live plans at once, not when they expire.
	if g.planners != nil {
		if allowed, ok := g.planners(agent); !ok || !contains(allowed, rec.Planner) {
			return nil, planNoteRevoked
		}
	}
	ttl := time.Until(time.Unix(rec.Expires, 0))
	mine, err := g.store.bind(id, sess, ttl)
	if err != nil {
		return nil, planNoteUnavailable
	}
	if !mine {
		return nil, planNoteForeign
	}
	return &planRef{id: id, rec: rec, sess: sess, expires: ttl}, ""
}

// stepFor returns the first unused step the call matches (-1 when none).
func (g *planRegistry) stepFor(ref *planRef, action string, args map[string]Arg, env planEnv) int {
	if ref == nil {
		return -1
	}
	ch, err := g.store.choices(ref.id)
	if err != nil {
		return -1
	}
	env.choices = ch
	for i, st := range ref.rec.Steps {
		if !planMatches(st, action, args, env) {
			continue
		}
		if used, err := g.store.used(ref.id, i); err != nil || used {
			continue
		}
		return i
	}
	return -1
}

// recordChoices remembers the list elements a source tool of the plan returned (results: the tool's output
// values: structuredContent, or each text block).
func (g *planRegistry) recordChoices(ref *planRef, tool string, results []any) {
	if g == nil || ref == nil {
		return
	}
	for _, field := range dedupe(ref.rec.sources()[tool]) {
		var vals []string
		for _, r := range results {
			vals = append(vals, extractChoices(r, field)...)
		}
		if len(vals) > planChoicesMax {
			vals = vals[:planChoicesMax]
		}
		_ = g.store.addChoices(ref.id, tool, field, vals, ref.expires) // a lost write only means fewer choices
	}
}

func dedupe(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

type planRequest struct {
	Agent string     `json:"agent"`
	Steps []planStep `json:"steps"`
	TTL   int        `json:"ttl_s"`
}

// handler is POST /v1/plans. The caller must be signed in, must be one of the agent's planners, and can never
// plan for itself.
func (g *planRegistry) handler(tenant string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST only"})
			return
		}
		planner := inboundIdentity(r)
		if planner == "" {
			writeJSON(w, 401, map[string]string{"error": "plans need a signed-in planner (enable caller sign-in)"})
			return
		}
		if ok, wait := g.limiter.Allow(tenant, planner); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(max(1, int(wait.Seconds()))))
			writeJSON(w, 429, map[string]string{"error": "too many plans; retry later"})
			return
		}
		var req planRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, planBodyMax))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "invalid plan body"})
			return
		}
		if req.Agent == "" || req.Agent == planner {
			writeJSON(w, 403, map[string]string{"error": "a planner can't plan for itself"})
			return
		}
		allowed, ok := g.planners(req.Agent)
		if !ok {
			writeJSON(w, 403, map[string]string{"error": "no verified policy for this agent yet"})
			return
		}
		if !contains(allowed, planner) {
			writeJSON(w, 403, map[string]string{"error": "this identity is not a planner for the agent"})
			return
		}
		if err := validatePlanSteps(req.Steps); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		ttl := planTTLDefault
		if req.TTL != 0 {
			ttl = time.Duration(req.TTL) * time.Second
			if ttl < planTTLMin || ttl > planTTLMax {
				writeJSON(w, 400, map[string]string{"error": "ttl_s is 60 to 3600"})
				return
			}
		}
		rec := planRec{ID: newPlanID(), Agent: req.Agent, Planner: planner, Steps: req.Steps,
			Expires: time.Now().Add(ttl).Unix()}
		if err := g.store.create(rec, ttl); err != nil {
			writeJSON(w, 503, map[string]string{"error": "plan not stored; the agent gets the ordinary rules"})
			return
		}
		logPlanRegistered(tenant, rec)
		writeJSON(w, 201, map[string]any{"plan_id": rec.ID, "expires_at": time.Unix(rec.Expires, 0).UTC().Format(time.RFC3339),
			"steps": len(rec.Steps)})
	}
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// logPlanRegistered records who planned what for whom (metadata only: never the fixed values or slots).
func logPlanRegistered(tenant string, rec planRec) {
	actions := make([]string, 0, len(rec.Steps))
	for _, s := range rec.Steps {
		actions = append(actions, s.Action)
	}
	log.Printf("PLAN-REGISTERED tenant=%s agent=%s planner=%s plan=%s steps=%d tools=%s expires=%d",
		logSafe(tenant), logSafe(rec.Agent), logSafe(rec.Planner), logSafe(rec.ID), len(rec.Steps),
		logSafe(strings.Join(dedupe(actions), ",")), rec.Expires)
}

// resultValues: what a tools/call returned, as values list extraction reads: the structured content, and each
// text block (parsed as JSON by extractChoices when it is a list).
func resultValues(resp upstreamResp) []any {
	var out []any
	mapRPC(resp, func(msg []byte) ([]byte, bool) {
		var rm rpcMsg
		if json.Unmarshal(msg, &rm) != nil || len(rm.Result) == 0 {
			return msg, true
		}
		var whole map[string]any
		if json.Unmarshal(rm.Result, &whole) == nil {
			if sc, ok := whole["structuredContent"]; ok {
				out = append(out, sc)
			}
		}
		var res toolResult
		if json.Unmarshal(rm.Result, &res) == nil {
			for _, c := range res.Content {
				if c.Text != "" {
					out = append(out, c.Text)
				}
			}
		}
		return msg, true
	})
	return out
}
