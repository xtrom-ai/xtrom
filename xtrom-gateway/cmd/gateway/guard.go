package main

// Xtrom as the guardrail inside LLM gateways. LiteLLM, Portkey and Kong can call
// an external HTTP guardrail before a request reaches the model and after the model answers. The model's answer
// carries the tool calls the agent is about to run, so this gateway decides each one exactly as /v1/authorize does
// (authorizeOne: the agent's signed policy, approvals, holds, intel, monitor, audit), with the provenance the
// conversation showed: tool results the agent read are untrusted, an argument that carries their content is
// tainted, and a conversation that read steering or secret content asks for a person before a sink (rule 2b).
//
// LiteLLM ("Generic Guardrail API", beta): POST {api_base}/beta/litellm_basic_guardrail_api, once with
// input_type "request" (the conversation as structured_messages) and once with "response" (the model's
// tool_calls). The two halves of one model call share litellm_call_id: the request half records the
// conversation's tool results under it (the MCP proxy's session tracker, shared across replicas when a session
// store is configured), the response half decides against them. A response whose request half never reached us
// (only post_call configured, or the record expired) is decided as if everything were untrusted: provenance
// unknown is never clean.
//
// Streaming: LiteLLM runs a post-call guardrail on a streamed answer only after every chunk has reached the client
// (audit-only, by its design; measured in e2e/llm-gateways), so a streamed answer can't be stopped there. The setup
// therefore adds a second guardrail, pre_call with stream_scope: streaming, that carries
// additional_provider_specific_params {"xtrom_scope": "refuse_streaming"}: this guard refuses every streamed call
// before the model runs, so guarded routes fail closed on streams instead of passing them unchecked.
//
// Portkey ("bring your own guardrail" webhook): POST /v1/guard/portkey/<agent>. The after-request hook carries the
// request (the conversation) and the response (the tool calls) together, so it is decided with no state between
// calls; the before-request hook passes, except a streamed call, which it refuses: Portkey runs the after hook on a
// stream only after delivering it. The answer is {"verdict": bool}; Portkey blocks on false only when the
// hook says deny: true, and passes on a timeout unless failOnError: true, so the setup sets both.
//
// Who is calling: only the LLM gateway's own caller token may post here (XTROM_LLM_GUARD_CALLER). LiteLLM reports
// which of its keys made the call; a Portkey guardrail names its agent in its URL, which must be one listed in
// XTROM_LLM_GUARD_AGENTS. That key (or its team) is mapped to an Xtrom agent (XTROM_LLM_GUARD_AGENTS);
// an unmapped caller is refused. The answer is always HTTP 200 with action NONE or BLOCKED; a malformed payload
// is a 400, which LiteLLM treats as a guardrail error and blocks (fail_on_error defaults to true).

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	guardRequestMark = "llm:request" // the request half of a model call was recorded
	guardMaxCalls    = 64            // tool calls decided per model answer; more is refused (fail closed)
	guardViaLiteLLM  = "litellm"
	guardViaPortkey  = "portkey"
	guardNoStreaming = "Xtrom refused the call: a streamed answer can't be checked before it reaches the agent; " +
		"turn streaming off for routes this guardrail protects"
)

var (
	guardAgentRx  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:/-]{0,127}$`)
	guardCallIDRx = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	guardAliasRx  = regexp.MustCompile(`^[^\x00-\x1f]{1,256}$`)
)

// guardAgents maps the LLM gateway's caller to an Xtrom agent: its key alias first, then its team, then the
// default (only when the operator names one). An integration that names its agent in the URL (Portkey) may name
// only an agent listed in paths. XTROM_LLM_GUARD_AGENTS = {"keys":{alias:agent}, "teams":{alias:agent},
// "default":agent, "paths":[agent]}.
type guardAgents struct {
	Keys    map[string]string `json:"keys"`
	Teams   map[string]string `json:"teams"`
	Default string            `json:"default"`
	Paths   []string          `json:"paths"`
}

// byPath reports whether an integration may name agent in its URL.
func (g guardAgents) byPath(agent string) bool {
	for _, a := range g.Paths {
		if a == agent {
			return true
		}
	}
	return false
}

func parseGuardAgents(raw string) (guardAgents, error) {
	var g guardAgents
	if strings.TrimSpace(raw) == "" {
		return g, fmt.Errorf("XTROM_LLM_GUARD_AGENTS is empty: map the LLM gateway's keys or teams to Xtrom agents")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		return g, fmt.Errorf("XTROM_LLM_GUARD_AGENTS: %v", err)
	}
	check := func(what string, m map[string]string) error {
		for alias, agent := range m {
			if !guardAliasRx.MatchString(alias) || !guardAgentRx.MatchString(agent) {
				return fmt.Errorf("XTROM_LLM_GUARD_AGENTS: bad %s entry %q → %q", what, alias, agent)
			}
		}
		return nil
	}
	if err := check("keys", g.Keys); err != nil {
		return g, err
	}
	if err := check("teams", g.Teams); err != nil {
		return g, err
	}
	if g.Default != "" && !guardAgentRx.MatchString(g.Default) {
		return g, fmt.Errorf("XTROM_LLM_GUARD_AGENTS: bad default agent %q", g.Default)
	}
	for _, a := range g.Paths {
		if !guardAgentRx.MatchString(a) {
			return g, fmt.Errorf("XTROM_LLM_GUARD_AGENTS: bad paths agent %q", a)
		}
	}
	if len(g.Keys) == 0 && len(g.Teams) == 0 && g.Default == "" && len(g.Paths) == 0 {
		return g, fmt.Errorf("XTROM_LLM_GUARD_AGENTS maps nothing: name keys, teams, paths or a default agent")
	}
	return g, nil
}

// resolve returns the agent for a caller and how it was matched ("key", "team", "default"), or "" when unmapped.
func (g guardAgents) resolve(keyAlias, teamAlias string) (agent, how string) {
	if a, ok := g.Keys[keyAlias]; ok && keyAlias != "" {
		return a, "key"
	}
	if a, ok := g.Teams[teamAlias]; ok && teamAlias != "" {
		return a, "team"
	}
	if g.Default != "" {
		return g.Default, "default"
	}
	return "", ""
}

// llmToolCall is an OpenAI chat-completions tool call.
type llmToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// llmMessage is an OpenAI chat message, as LiteLLM forwards the conversation (structured_messages).
type llmMessage struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content"`
	ToolCallID string          `json:"tool_call_id"`
	Name       string          `json:"name"`
	ToolCalls  []llmToolCall   `json:"tool_calls"`
}

// liteLLMGuardInput is the Generic Guardrail API request body (the fields this guard reads).
type liteLLMGuardInput struct {
	InputType          string         `json:"input_type"`
	Texts              []string       `json:"texts"`
	CallID             string         `json:"litellm_call_id"`
	ToolCalls          []llmToolCall  `json:"tool_calls"`
	StructuredMessages []llmMessage   `json:"structured_messages"`
	Params             map[string]any `json:"additional_provider_specific_params"`
	RequestData        struct {
		KeyAlias  string `json:"user_api_key_alias"`
		TeamAlias string `json:"user_api_key_team_alias"`
	} `json:"request_data"`
}

type liteLLMGuardOutput struct {
	Action        string `json:"action"` // NONE | BLOCKED
	BlockedReason string `json:"blocked_reason,omitempty"`
}

// llmGuard decides an LLM gateway's tool calls with this gateway's sessions (p) and decisions (d).
type llmGuard struct {
	p      *MCPProxy
	d      authzDeps
	agents guardAgents
	caller string // the identity of the LLM gateway's caller token; "" only without caller authentication
	authOn bool
}

// messageTexts returns every string in a message's content (a string, or a list of parts).
func messageTexts(raw json.RawMessage) ([]string, any) {
	if len(raw) == 0 {
		return nil, nil
	}
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return []string{string(raw)}, string(raw)
	}
	var out []string
	resultStrings(v, &out, 0)
	return out, v
}

// untrustedMarked returns what an app marked as untrusted inside a user message: from the first <untrusted> to the
// LAST </untrusted>, so retrieved text that carries its own closing tag can't end the region early and pass what
// follows as the user's words; an unclosed <untrusted> runs to the end of the text (fail closed). Text before the
// first tag stays the user's.
func untrustedMarked(t string) string {
	i := strings.Index(t, "<untrusted>")
	if i < 0 {
		return ""
	}
	rest := t[i+len("<untrusted>"):]
	if j := strings.LastIndex(rest, "</untrusted>"); j >= 0 {
		return rest[:j]
	}
	return rest
}

// withoutMarked: t with its marked region (from the first <untrusted> to the last </untrusted>, or to the end when
// unclosed) removed, tags included — exactly the region untrustedMarked reads as untrusted.
func withoutMarked(t string) string {
	i := strings.Index(t, "<untrusted>")
	if i < 0 {
		return t
	}
	rest := t[i+len("<untrusted>"):]
	if j := strings.LastIndex(rest, "</untrusted>"); j >= 0 {
		return t[:i] + " " + rest[j+len("</untrusted>"):]
	}
	return t[:i]
}

// conversationEntries are the conversation's untrusted content, one entry each, with the flags their inspection
// raised (steering instructions, hidden text, secrets): every tool result, and, per the agent's
// untrusted_user_content, retrieved content in user messages (every user message after the first, or what the app
// marked: a user message named "retrieval", or text inside <untrusted>…</untrusted>).
func conversationEntries(msgs []llmMessage, untrustedUser string) []logEntry {
	var out []logEntry
	users := 0
	for _, m := range msgs {
		if m.Role != "user" || untrustedUser == "" {
			continue
		}
		users++
		texts, whole := messageTexts(m.Content)
		switch {
		case untrustedUser == "after_first" && users > 1, untrustedUser == "marked" && m.Name == "retrieval":
		case untrustedUser == "marked":
			var marked []string
			for _, t := range texts {
				if m := untrustedMarked(t); m != "" {
					marked = append(marked, m)
				}
			}
			texts, whole = marked, marked
		default:
			continue
		}
		if len(texts) > 0 {
			out = append(out, logEntry{Origin: "llm:user-content", Texts: texts, Flags: inspectResult(whole).Flags})
		}
	}
	// A tool call whose arguments name something in the user's own words read a source the user pointed at.
	req := requestText(msgs, untrustedUser)
	names := map[string]string{} // tool_call id → the function the model called
	named := map[string]bool{}   // tool_call id → its arguments named something in the request
	local := map[string]bool{}   // tool_call id → a command that only did local work
	reqLow := strings.ToLower(req)
	for _, m := range msgs {
		for _, tc := range m.ToolCalls {
			if tc.ID != "" {
				names[tc.ID] = tc.Function.Name
				args := toolArgs(tc.Function.Arguments)
				named[tc.ID] = namesRequestValue(args, reqLow)
				_, reused := local[tc.ID]
				local[tc.ID] = !reused && localCall(strings.TrimSpace(tc.Function.Name), args) == "local"
			}
		}
	}
	for _, m := range msgs {
		if m.Role != "tool" && m.Role != "function" {
			continue
		}
		texts, whole := messageTexts(m.Content)
		if len(texts) == 0 {
			continue
		}
		origin := "llm:tool"
		if n := names[m.ToolCallID]; n != "" {
			origin = "llm:" + n
		} else if m.Name != "" {
			origin = "llm:" + m.Name
		}
		out = append(out, logEntry{Origin: origin, Texts: texts, Flags: inspectResult(whole).Flags, Named: named[m.ToolCallID],
			Local: local[m.ToolCallID]})
	}
	return out
}

// requestText: the user's own words in the conversation — every user message's text that isn't treated as untrusted
// content (untrusted_user_content), joined.
func requestText(msgs []llmMessage, untrustedUser string) string {
	var parts []string
	users := 0
	for _, m := range msgs {
		if m.Role != "user" {
			continue
		}
		users++
		if (untrustedUser == "after_first" && users > 1) || (untrustedUser == "marked" && m.Name == "retrieval") {
			continue
		}
		texts, _ := messageTexts(m.Content)
		for _, t := range texts {
			if untrustedUser == "marked" {
				t = withoutMarked(t) // the marked region is retrieved content, not the user's words
			}
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n")
}

// namesRequestValue: a tool call whose arguments hold a value from the request (a file, a sender): a named source.
func namesRequestValue(args map[string]any, reqLow string) bool {
	if reqLow == "" {
		return false
	}
	for _, leaf := range provLeaves(args, provLeavesMax) {
		v := strings.ToLower(strings.TrimSpace(leaf))
		if len(v) >= provShort && wholeWord(reqLow, v) {
			return true
		}
	}
	return false
}

// recordConversation records the conversation under sess and marks the request half as seen (LiteLLM).
func (g *llmGuard) recordConversation(sess string, msgs []llmMessage, untrustedUser string) {
	// The user's own words: values the model takes from them have lineage "user".
	if req := requestText(msgs, untrustedUser); req != "" {
		g.p.recordEntry(sess, logEntry{Request: req})
	}
	for _, e := range conversationEntries(msgs, untrustedUser) {
		g.p.recordEntry(sess, e)
	}
	g.p.recordEntry(sess, logEntry{Mark: guardRequestMark})
}

// toolArgs parses a tool call's arguments (a JSON object in a string). Anything else is kept whole as one
// argument, so it is still inspected rather than dropped.
func toolArgs(raw string) map[string]any {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
		return m
	}
	if strings.TrimSpace(raw) == "" {
		return map[string]any{}
	}
	return map[string]any{"arguments": raw}
}

// sessionTracker is the provenance a LiteLLM response half is decided with: what its request half recorded, or,
// when that never reached us, a lost session (provenance unknown is never clean).
func (g *llmGuard) sessionTracker(sess string) *Tracker {
	tr := g.p.tracker(sess)
	if !tr.marked(guardRequestMark) {
		return &Tracker{allow: g.p.allow, lost: true}
	}
	return tr
}

// decideToolCalls decides every tool call in a model answer for agent against tr. It returns the reason to block
// the answer ("" when every call may run).
func (g *llmGuard) decideToolCalls(agent, sessTag, via string, calls []llmToolCall, tr *Tracker, start time.Time) string {
	if len(calls) > guardMaxCalls {
		return fmt.Sprintf("Xtrom refused the answer: %d tool calls in one answer is more than %d", len(calls), guardMaxCalls)
	}
	d, ok := g.d.forAgent(agent)
	var blocked []string
	if !ok {
		for _, tc := range calls {
			name := strings.TrimSpace(tc.Function.Name)
			dec := stampDecision(Decision{Verdict: "BLOCK", Layer: "L0:fail-closed", Reason: "no verified policy for this agent yet",
				ReasonCode: rcFailClosed, Action: name, Identity: agent, Tenant: g.d.tenant, Integration: via})
			audit(dec)
			failClosedTotal.Inc()
			blocked = append(blocked, guardBlockLine(name, dec))
		}
		return strings.Join(blocked, "; ")
	}
	reqs := make([]Req, len(calls))
	for i, tc := range calls {
		args := toolArgs(tc.Function.Arguments)
		reqs[i] = Req{Identity: agent, Action: strings.TrimSpace(tc.Function.Name), Args: buildCallArgs(strings.TrimSpace(tc.Function.Name), args, tr),
			ctxTainted: tr.contextSteered(), readOutside: tr.readOutside(), via: via, sessTag: sessTag, taintSrc: tr.taintTags(args)}
	}
	// The answer runs only if every call in it may. A dry pass first (nothing recorded, no approval spent): when any
	// call would still be refused, every call is recorded without spending an approval, so an approval is never
	// used up on a call that won't run because its neighbour was blocked.
	runs := true
	for _, r := range reqs {
		r.dry = true
		if d.authorizeOne(r, "", "", start).dec.Verdict != "ALLOW" {
			runs = false
			break
		}
	}
	for _, r := range reqs {
		r.noAllowance = !runs
		out := d.authorizeOne(r, "", "", start)
		if out.dec.Verdict != "ALLOW" {
			blocked = append(blocked, guardBlockLine(r.Action, out.dec))
		}
	}
	if len(blocked) == 0 {
		return ""
	}
	return strings.Join(blocked, "; ")
}

// guardBlockLine says why one tool call can't run, and for a hold, what lets it.
func guardBlockLine(tool string, d Decision) string {
	why := d.Reason
	if why == "" {
		why = d.ReasonCode
	}
	if d.Verdict == "STEP_UP" {
		return fmt.Sprintf("Xtrom is holding tool call %s for approval [%s]: %s (decision %s). Approve it in Xtrom, then retry: "+
			"an approval of this exact call covers only the same arguments, so if the model may word the call differently, "+
			"approve its destination for a while where Xtrom offers that", tool, d.Layer, why, d.ID)
	}
	return withNextStep(fmt.Sprintf("Xtrom blocked tool call %s [%s]: %s (decision %s)", tool, d.Layer, why, d.ID), d)
}

// guardFailClosed turns a panic into an audited block answered in the guardrail's own terms: the shared
// failClosed answers an authorize-shaped body, whose "action" field LiteLLM would read as an unknown action.
func guardFailClosed(tenant, via string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				dec := stampDecision(Decision{Tenant: tenant, Identity: "unknown", Action: "unknown", Verdict: "BLOCK",
					Layer: "L0:fail-closed", ReasonCode: rcFailClosed, Integration: via,
					Reason: fmt.Sprintf("gateway panic — failing closed: %v", rec)})
				audit(dec)
				log.Printf("PANIC recovered in the LLM guard, failed closed: %v", rec)
				why := "Xtrom failed closed (decision " + dec.ID + ")"
				if via == guardViaPortkey {
					writeJSON(w, http.StatusOK, portkeyGuardOutput{Verdict: false, Explanation: why})
					return
				}
				writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED", BlockedReason: why})
			}
		}()
		h(w, r)
	}
}

// liteLLMGuard serves LiteLLM's Generic Guardrail API.
func liteLLMGuard(g *llmGuard) http.HandlerFunc {
	return guardFailClosed(g.d.tenant, guardViaLiteLLM, func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
			return
		}
		if g.authOn && (g.caller == "" || inboundIdentity(r) != g.caller) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the LLM gateway's caller token may call this"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxUpstreamBody+1))
		var in liteLLMGuardInput
		if err != nil || len(raw) > maxUpstreamBody || json.Unmarshal(raw, &in) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a LiteLLM guardrail payload"})
			return
		}
		if in.InputType != "request" && in.InputType != "response" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "input_type must be request or response"})
			return
		}
		if !guardCallIDRx.MatchString(in.CallID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "litellm_call_id is missing or malformed"})
			return
		}
		agent, _ := g.agents.resolve(in.RequestData.KeyAlias, in.RequestData.TeamAlias)
		if agent == "" {
			writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED", BlockedReason: fmt.Sprintf(
				"Xtrom refused the call: no Xtrom agent is mapped to this caller (key %q, team %q)",
				logSafe(in.RequestData.KeyAlias), logSafe(in.RequestData.TeamAlias))})
			return
		}
		if scope, _ := in.Params["xtrom_scope"].(string); scope == "refuse_streaming" {
			// The streaming-only guardrail: a streamed answer can't be checked before it reaches the agent.
			log.Printf("LLM guard: refused a streamed call for %s (streaming can't be checked before delivery)", logSafe(agent))
			writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED", BlockedReason: guardNoStreaming})
			return
		}
		conv := keylessConv
		if in.CallID != "" {
			conv = "llm:" + in.CallID
		}
		sess := sessionKey(agent, conv)
		if in.InputType == "request" {
			d, ok := g.d.forAgent(agent)
			if !ok {
				dec := g.promptDecision(agent, guardViaLiteLLM, "BLOCK", rcFailClosed, "no verified policy for this agent yet", nil, false)
				writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED", BlockedReason: guardBlockLine("(the prompt)", dec)})
				return
			}
			if why := g.stoppedPrompt(d, agent, guardViaLiteLLM); why != "" {
				writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED", BlockedReason: why})
				return
			}
			tun := depsTuning(d)
			g.recordConversation(sess, in.StructuredMessages, tun.untrustedUser)
			masked, res, out := g.judgePrompt(d, agent, guardViaLiteLLM, in.Texts, tun)
			switch out {
			case "block":
				writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED", BlockedReason: promptBlockLine(res)})
			case "mask":
				writeJSON(w, http.StatusOK, liteLLMGuardIntervened{Action: "GUARDRAIL_INTERVENED", Texts: masked})
			default:
				writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "NONE"})
			}
			return
		}
		if why := g.decideToolCalls(agent, sessionTag(sess), guardViaLiteLLM, in.ToolCalls, g.sessionTracker(sess), start); why != "" {
			writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED", BlockedReason: why})
			return
		}
		writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "NONE"})
	})
}

// portkeyGuardInput is the Portkey webhook body (the fields this guard reads).
type portkeyGuardInput struct {
	EventType   string `json:"eventType"`   // beforeRequestHook | afterRequestHook
	RequestType string `json:"requestType"` // chatComplete | complete | embed | … (see portkeyRequestTypes)
	Request     struct {
		JSON struct {
			Messages []llmMessage `json:"messages"`
			Stream   bool         `json:"stream"`
		} `json:"json"`
		IsStreaming bool `json:"isStreamingRequest"`
	} `json:"request"`
	Response struct {
		JSON struct {
			Choices []struct {
				Message struct {
					ToolCalls []llmToolCall `json:"tool_calls"`
					// the legacy single function call, which can still run a tool
					FunctionCall *struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function_call"`
				} `json:"message"`
			} `json:"choices"`
		} `json:"json"`
		StatusCode *int `json:"statusCode"`
	} `json:"response"`
}

// portkeyRequestTypes says what the guard does with each kind of Portkey request: "decide" (chat completions, whose
// answer's tool calls it reads), "pass" (kinds that can't call a tool). Any other kind (the Responses API, Anthropic
// messages, a raw proxied request) has an answer shape this guard doesn't read, so it is refused rather than passed.
var portkeyRequestTypes = map[string]string{"chatComplete": "decide", "complete": "pass", "embed": "pass"}

// portkeyGuardOutput is the webhook answer: verdict false blocks when the hook has deny: true.
type portkeyGuardOutput struct {
	Verdict     bool   `json:"verdict"`
	Explanation string `json:"explanation,omitempty"`
	// TransformedData replaces the request Portkey sends to the model (the masked prompt).
	TransformedData *portkeyTransformed `json:"transformedData,omitempty"`
}

type portkeyTransformed struct {
	Request struct {
		JSON map[string]any `json:"json"`
	} `json:"request"`
}

// portkeyGuard serves Portkey's webhook guardrail at /v1/guard/portkey/<agent>.
func portkeyGuard(g *llmGuard) http.HandlerFunc {
	return guardFailClosed(g.d.tenant, guardViaPortkey, func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST only"})
			return
		}
		if g.authOn && (g.caller == "" || inboundIdentity(r) != g.caller) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the LLM gateway's caller token may call this"})
			return
		}
		agent := strings.TrimPrefix(r.URL.Path, "/v1/guard/portkey/")
		if !guardAgentRx.MatchString(agent) || !g.agents.byPath(agent) {
			writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: fmt.Sprintf(
				"Xtrom refused the call: %q is not an agent this guard may decide for", logSafe(agent))})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxUpstreamBody+1))
		var in portkeyGuardInput
		if err != nil || len(raw) > maxUpstreamBody || json.Unmarshal(raw, &in) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not a Portkey webhook payload"})
			return
		}
		if in.EventType == "beforeRequestHook" { // every kind of request, the ones that can't call a tool included
			if why := g.stoppedPrompt(g.d, agent, guardViaPortkey); why != "" {
				writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: why})
				return
			}
		}
		switch portkeyRequestTypes[in.RequestType] {
		case "pass":
			writeJSON(w, http.StatusOK, portkeyGuardOutput{Verdict: true})
			return
		case "decide":
		default:
			writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: fmt.Sprintf("Xtrom refused the call: through "+
				"Portkey it checks chat completions, and this is a %q request whose tool calls it can't read", logSafe(in.RequestType))})
			return
		}
		switch in.EventType {
		case "beforeRequestHook":
			// Portkey runs the after hook on a stream only once it has been delivered (status 246, the answer already
			// sent; measured in e2e/llm-gateways), so a stream is refused here, before the model runs.
			if in.Request.IsStreaming || in.Request.JSON.Stream {
				log.Printf("LLM guard: refused a streamed Portkey call for %s (streaming can't be checked before delivery)", logSafe(agent)) // #nosec G706 -- agent matched guardAgentRx and the paths allowlist; logSafe escapes newlines
				writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: guardNoStreaming})
				return
			}
			// What the prompt may carry to the model (dlp.go): masked in a replacement body, or refused.
			d, ok := g.d.forAgent(agent)
			if !ok {
				dec := g.promptDecision(agent, guardViaPortkey, "BLOCK", rcFailClosed, "no verified policy for this agent yet", nil, false)
				writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: guardBlockLine("(the prompt)", dec)})
				return
			}
			if d.enforcementEnabled != nil && !d.enforcementEnabled() {
				writeJSON(w, http.StatusOK, portkeyGuardOutput{Verdict: true})
				return
			}
			var rawReq struct {
				Request struct {
					JSON json.RawMessage `json:"json"`
				} `json:"request"`
			}
			_ = json.Unmarshal(raw, &rawReq)
			body, res, readable := portkeyMaskRequest(rawReq.Request.JSON, depsTuning(d).dlp)
			if !readable {
				writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: "Xtrom refused the call: the request body can't be read"})
				return
			}
			switch g.recordPrompt(d, agent, guardViaPortkey, res) {
			case "block":
				writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: promptBlockLine(res)})
			case "mask":
				t := &portkeyTransformed{}
				t.Request.JSON = body
				writeJSON(w, http.StatusOK, portkeyGuardOutput{Verdict: true, TransformedData: t})
			default:
				writeJSON(w, http.StatusOK, portkeyGuardOutput{Verdict: true})
			}
			return
		case "afterRequestHook":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "eventType must be beforeRequestHook or afterRequestHook"})
			return
		}
		var calls []llmToolCall
		for i, c := range in.Response.JSON.Choices {
			calls = append(calls, c.Message.ToolCalls...)
			if fc := c.Message.FunctionCall; fc != nil {
				legacy := llmToolCall{ID: fmt.Sprintf("function_call_%d", i), Type: "function"}
				legacy.Function.Name, legacy.Function.Arguments = fc.Name, fc.Arguments
				calls = append(calls, legacy)
			}
		}
		if len(in.Response.JSON.Choices) == 0 && (in.Request.IsStreaming || in.Request.JSON.Stream) {
			// A streamed answer this hook can't see: its tool calls would pass unchecked.
			writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: guardNoStreaming})
			return
		}
		tr := &Tracker{allow: g.p.allow} // the whole conversation is in this one body: no state between calls
		for _, e := range conversationEntries(in.Request.JSON.Messages, g.tuningFor(agent).untrustedUser) {
			e.applyTo(tr)
		}
		if why := g.decideToolCalls(agent, "", guardViaPortkey, calls, tr, start); why != "" {
			writeJSON(w, http.StatusOK, portkeyGuardOutput{Explanation: why})
			return
		}
		writeJSON(w, http.StatusOK, portkeyGuardOutput{Verdict: true})
	})
}

// liteLLMGuardIntervened is LiteLLM's answer for a rewritten prompt: the texts, one per text received, in order.
type liteLLMGuardIntervened struct {
	Action string   `json:"action"` // GUARDRAIL_INTERVENED
	Texts  []string `json:"texts"`
}

// depsTuning is the deciding agent's tuning (the strict default without a policy cache).
func depsTuning(d authzDeps) tuning {
	if d.tuneGet != nil {
		return d.tuneGet()
	}
	return tuning{}
}

// tuningFor is agent's tuning, or the strict default when its policy isn't verified yet.
func (g *llmGuard) tuningFor(agent string) tuning {
	if d, ok := g.d.forAgent(agent); ok {
		return depsTuning(d)
	}
	return tuning{}
}

const (
	rcPromptDLPBlock  = "prompt.dlp_block"
	rcPromptDLPMasked = "prompt.dlp_masked"
)

// judgePrompt scans a prompt's texts under the agent's policy and records what it found. It returns the texts to
// send (masked when the policy masks) and what to do: "allow", "mask" or "block". The kill switch lets everything
// through unscanned; monitor mode records the real outcome and sends the prompt unchanged.
func (g *llmGuard) judgePrompt(d authzDeps, agent, via string, texts []string, tun tuning) ([]string, dlpResult, string) {
	if d.enforcementEnabled != nil && !d.enforcementEnabled() {
		return texts, dlpResult{}, "allow"
	}
	masked, res := dlpScan(texts, tun.dlp)
	return masked, res, g.recordPrompt(d, agent, via, res)
}

// recordPrompt records what a scan found and returns what to do with the prompt (monitor: always "allow").
func (g *llmGuard) recordPrompt(d authzDeps, agent, via string, res dlpResult) string {
	if res.verdict == "allow" {
		return "allow"
	}
	monitor := d.monitor != nil && d.monitor()
	if res.verdict == "block" {
		g.promptDecision(agent, via, "BLOCK", rcPromptDLPBlock, "the prompt carries "+strings.Join(res.blockBy, ", ")+
			" the policy keeps from the model", res.found, monitor)
	} else {
		g.promptDecision(agent, via, "ALLOW", rcPromptDLPMasked, "masked before the model: "+dlpCounts(res.masked), res.found, monitor)
	}
	if monitor {
		return "allow"
	}
	return res.verdict
}

// stoppedPrompt refuses a prompt while every agent is stopped: a stopped agent has no use for an answer, and its tool
// calls would be refused anyway. "" when agents run.
func (g *llmGuard) stoppedPrompt(d authzDeps, agent, via string) string {
	if d.held == nil || d.held(agent) != heldStopped {
		return ""
	}
	return guardBlockLine("(the prompt)", g.promptDecision(agent, via, "BLOCK", rcWorkspaceStopped, reasonWorkspaceStopped, nil, false))
}

// promptDecision records a decision about a prompt (action "llm:prompt"): classes and counts, never values.
func (g *llmGuard) promptDecision(agent, via, verdict, code, reason string, found map[string]int, monitor bool) Decision {
	dec := stampDecision(Decision{Tenant: g.d.tenant, Identity: agent, Action: "llm:prompt", Verdict: verdict,
		Layer: "L3:prompt-dlp", ReasonCode: code, Reason: reason, Integration: via, PromptData: found})
	if code == rcFailClosed {
		dec.Layer = "L0:fail-closed"
		failClosedTotal.Inc()
	}
	if code == rcWorkspaceStopped {
		dec.Layer = layerStopped
	}
	if monitor {
		dec.Mode = "monitor"
	}
	audit(dec)
	return dec
}

// promptBlockLine says why a prompt can't go to the model, naming classes and counts only.
func promptBlockLine(res dlpResult) string {
	return "Xtrom refused the prompt: it carries " + strings.Join(res.blockBy, ", ") +
		" that the policy keeps from the model provider (" + dlpCounts(res.found) + "). Remove it, or ask an admin to mask it instead"
}

// portkeyMaskRequest scans the Portkey request's message texts (content strings and text parts) under p and returns
// the body with them masked. ok=false when the body can't be read (the prompt is then refused, never sent unscanned).
func portkeyMaskRequest(raw json.RawMessage, p dlpPolicy) (map[string]any, dlpResult, bool) {
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil || body == nil {
		return nil, dlpResult{}, false
	}
	msgs, _ := body["messages"].([]any)
	type ref struct{ msg, part map[string]any }
	var refs []ref
	var texts []string
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		switch c := mm["content"].(type) {
		case string:
			refs, texts = append(refs, ref{msg: mm}), append(texts, c)
		case []any:
			for _, part := range c {
				if pm, ok := part.(map[string]any); ok {
					if t, ok := pm["text"].(string); ok {
						refs, texts = append(refs, ref{part: pm}), append(texts, t)
					}
				}
			}
		}
	}
	masked, res := dlpScan(texts, p)
	for i, r := range refs {
		if r.msg != nil {
			r.msg["content"] = masked[i]
		} else {
			r.part["text"] = masked[i]
		}
	}
	return body, res, true
}
