package main

// Xtrom as the guardrail inside LLM gateways (docs/design/LLM-GATEWAY-GUARD.md). LiteLLM, Portkey and Kong can call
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
// Who is calling: only the LLM gateway's own caller token may post here (XTROM_LLM_GUARD_CALLER), and it reports
// which of its keys made the call. That key (or its team) is mapped to an Xtrom agent (XTROM_LLM_GUARD_AGENTS);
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
)

var (
	guardAgentRx  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:/-]{0,127}$`)
	guardCallIDRx = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	guardAliasRx  = regexp.MustCompile(`^[^\x00-\x1f]{1,256}$`)
)

// guardAgents maps the LLM gateway's caller to an Xtrom agent: its key alias first, then its team, then the
// default (only when the operator names one). XTROM_LLM_GUARD_AGENTS = {"keys":{alias:agent},
// "teams":{alias:agent},"default":agent}.
type guardAgents struct {
	Keys    map[string]string `json:"keys"`
	Teams   map[string]string `json:"teams"`
	Default string            `json:"default"`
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
	if len(g.Keys) == 0 && len(g.Teams) == 0 && g.Default == "" {
		return g, fmt.Errorf("XTROM_LLM_GUARD_AGENTS maps nothing: name keys, teams or a default agent")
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
	InputType          string        `json:"input_type"`
	CallID             string        `json:"litellm_call_id"`
	ToolCalls          []llmToolCall `json:"tool_calls"`
	StructuredMessages []llmMessage  `json:"structured_messages"`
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

// recordConversation records the conversation's tool results as untrusted under sess, with the flags their
// inspection raised (steering instructions, hidden text, secrets), and marks the request half as seen.
func (g *llmGuard) recordConversation(sess string, msgs []llmMessage) {
	names := map[string]string{} // tool_call id → the function the model called
	for _, m := range msgs {
		for _, tc := range m.ToolCalls {
			if tc.ID != "" {
				names[tc.ID] = tc.Function.Name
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
		g.p.recordEntry(sess, logEntry{Origin: origin, Texts: texts, Flags: inspectResult(whole).Flags})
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

// decideToolCalls decides every tool call in a model answer for agent. It returns the reason to block the answer
// ("" when every call may run).
func (g *llmGuard) decideToolCalls(agent, sess, via string, calls []llmToolCall, start time.Time) string {
	if len(calls) > guardMaxCalls {
		return fmt.Sprintf("Xtrom refused the answer: %d tool calls in one answer is more than %d", len(calls), guardMaxCalls)
	}
	tr := g.p.tracker(sess)
	if !tr.marked(guardRequestMark) {
		// The request half never reached us: provenance unknown is never clean.
		tr = &Tracker{allow: g.p.allow, lost: true}
	}
	d, ok := g.d.forAgent(agent)
	var blocked []string
	for _, tc := range calls {
		name := strings.TrimSpace(tc.Function.Name)
		if !ok {
			dec := stampDecision(Decision{Verdict: "BLOCK", Layer: "L0:fail-closed", Reason: "no verified policy for this agent yet",
				ReasonCode: rcFailClosed, Action: name, Identity: agent, Tenant: g.d.tenant, Integration: via})
			audit(dec)
			failClosedTotal.Inc()
			blocked = append(blocked, guardBlockLine(name, dec))
			continue
		}
		args := toolArgs(tc.Function.Arguments)
		req := Req{Identity: agent, Action: name, Args: buildArgs(args, tr),
			ctxTainted: tr.contextSteered(), via: via, sessTag: sessionTag(sess), taintSrc: tr.taintTags(args)}
		out := d.authorizeOne(req, "", "", start)
		if out.dec.Verdict != "ALLOW" {
			blocked = append(blocked, guardBlockLine(name, out.dec))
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
		return fmt.Sprintf("Xtrom is holding tool call %s for approval [%s]: %s (decision %s; approve it in Xtrom, then retry)",
			tool, d.Layer, why, d.ID)
	}
	return fmt.Sprintf("Xtrom blocked tool call %s [%s]: %s (decision %s)", tool, d.Layer, why, d.ID)
}

// guardFailClosed turns a panic into an audited block answered in the guardrail's own terms: the shared
// failClosed answers an authorize-shaped body, whose "action" field LiteLLM would read as an unknown action.
func guardFailClosed(tenant string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				dec := stampDecision(Decision{Tenant: tenant, Identity: "unknown", Action: "unknown", Verdict: "BLOCK",
					Layer: "L0:fail-closed", ReasonCode: rcFailClosed, Integration: guardViaLiteLLM,
					Reason: fmt.Sprintf("gateway panic — failing closed: %v", rec)})
				audit(dec)
				log.Printf("PANIC recovered in the LLM guard, failed closed: %v", rec)
				writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED",
					BlockedReason: "Xtrom failed closed (decision " + dec.ID + ")"})
			}
		}()
		h(w, r)
	}
}

// liteLLMGuard serves LiteLLM's Generic Guardrail API.
func liteLLMGuard(g *llmGuard) http.HandlerFunc {
	return guardFailClosed(g.d.tenant, func(w http.ResponseWriter, r *http.Request) {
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
		sess := agent + mcpSessSep + "llm:" + in.CallID
		if in.InputType == "request" {
			g.recordConversation(sess, in.StructuredMessages)
			writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "NONE"})
			return
		}
		if why := g.decideToolCalls(agent, sess, guardViaLiteLLM, in.ToolCalls, start); why != "" {
			writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "BLOCKED", BlockedReason: why})
			return
		}
		writeJSON(w, http.StatusOK, liteLLMGuardOutput{Action: "NONE"})
	})
}
