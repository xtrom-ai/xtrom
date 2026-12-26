// Xtrom gateway — inline data-plane enforcement (Go, single static binary).
// Full parity with the Python enforcement engine: deterministic taint/IFC + scope +
// secret-egress + destructive/step-up + transfer thresholds, plus probabilistic risk
// fusion (advisory). Emits an audit line per decision. Framework-agnostic: agents/SDKs
// POST /v1/authorize per tool call. Health at /healthz.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/xtrom/xtrom-gateway/internal/netaddr"
)

// Wire-level DoS caps for the data-plane. All overridable via env, never
// unbounded. Documented so the ops team can raise/lower per-deployment.
//
//	XTROM_MAX_BODY_BYTES     — cap on the /v1/authorize request body (default 256 KiB)
//	XTROM_READ_TIMEOUT_MS    — full request read timeout (default 5s) — Slowloris defense
//	XTROM_READ_HEADER_MS     — header read timeout (default 2s)       — Slowloris defense
//	XTROM_WRITE_TIMEOUT_MS   — write timeout (default 10s)
//	XTROM_IDLE_TIMEOUT_MS    — keep-alive idle timeout (default 60s)
//	XTROM_MAX_HEADER_BYTES   — max sum of request-line + headers (default 32 KiB)
//	XTROM_MAX_DETECTOR_BYTES — cap on the detector's advisory response body (default 8 KiB)
var (
	maxBodyBytes      = envInt64("XTROM_MAX_BODY_BYTES", 256*1024)
	readTimeout       = envDuration("XTROM_READ_TIMEOUT_MS", 5*time.Second)
	readHeaderTimeout = envDuration("XTROM_READ_HEADER_MS", 2*time.Second)
	writeTimeout      = envDuration("XTROM_WRITE_TIMEOUT_MS", 10*time.Second)
	idleTimeout       = envDuration("XTROM_IDLE_TIMEOUT_MS", 60*time.Second)
	maxHeaderBytes    = envInt("XTROM_MAX_HEADER_BYTES", 32*1024)
	maxDetectorBytes  = envInt64("XTROM_MAX_DETECTOR_BYTES", 8*1024)
)

func envInt64(k string, def int64) int64 {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return def
}
func envInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}
func envDuration(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Millisecond
		}
	}
	return def
}

type Arg struct {
	Trust  string `json:"trust"` // TRUSTED | UNTRUSTED
	Secret bool   `json:"secret"`
	Value  string `json:"value"`
	Host   string `json:"host"`
	// Raw is the argument as decoded from an MCP call (string, number, object, list), never serialized. Signals that
	// walk an argument's strings use it, as the SDKs walk theirs: no second parse, and a number is not text.
	Raw any `json:"-"`
	// Lineage: where an UNTRUSTED value came from (docs/design/VALUE-LINEAGE.md): user | known | delegated | typed |
	// free; absent or unknown reads as free. Links: hosts of links it carries copied from free text.
	Lineage string   `json:"lineage,omitempty"`
	Links   []string `json:"links,omitempty"`
}

type Req struct {
	Identity string         `json:"identity"`
	Action   string         `json:"action"`
	Args     map[string]Arg `json:"args"`
	Risk     float64        `json:"risk"`
	// PlanID: a plan a planner registered for this agent (plans.go); Session scopes it (one session owns a plan).
	PlanID  string `json:"plan_id,omitempty"`
	Session string `json:"session,omitempty"`
	// planned: the call matched an unused step of that plan (set by the handler, never by the caller).
	planned bool
	// hasPlan, planActions: the presented plan resolved, and every action its steps declare (set by the handler).
	hasPlan     bool
	planActions map[string]bool
	// Set only by the LLM-gateway guard (guard.go), never from a request body: ctxTainted, the conversation
	// carried steering or secret content (rule 2b, as on the MCP path); via, the gateway it came through
	// ("litellm"); sessTag and taintSrc, the conversation's session tag and the origins its arguments came from.
	ctxTainted bool
	// readUntrusted (guard only): the conversation carried tool output at all; with a plan, an undeclared sink is
	// refused whether or not that output looked like instructions.
	readUntrusted bool
	via           string
	sessTag       string
	taintSrc      []string
	// dry: decide only (no rate-limit token, no audit, approvals checked but never spent); noAllowance: decide and
	// record without spending any approval. The guard uses both so an answer it refuses never spends one.
	dry, noAllowance bool
}

// annotate stamps what the guard knows on a decision about req (a no-op for /v1/authorize).
func (r Req) annotate(d Decision) Decision {
	if r.via != "" {
		d.Integration = r.via
	}
	if r.sessTag != "" {
		d.SessionID = r.sessTag
	}
	if len(r.taintSrc) > 0 && d.Tainted {
		d.TaintSources = r.taintSrc
	}
	if r.ctxTainted {
		d.ContextTainted = true
	}
	return d
}

type Decision struct {
	// Steer, SteerArg: which value-lineage refusal decided and the argument it names (steer.go); in the answer to the
	// caller only, never in the audit or ingest record.
	Steer         string `json:"-"`
	SteerArg      string `json:"-"`
	ID            string `json:"id"`
	Ts            string `json:"ts"`
	Tenant        string `json:"tenant"`
	Identity      string `json:"identity"`
	Action        string `json:"action"`
	Verdict       string `json:"verdict"`
	Layer         string `json:"layer"`
	Reason        string `json:"reason,omitempty"`         // local audit only; stripped on the control-plane ingest path
	ReasonCode    string `json:"reason_code,omitempty"`    // Stable machine key
	PolicyVersion string `json:"policy_version,omitempty"` // Bundle revision that produced this decision
	// PolicyOffline: decided on the last-known-good signed bundle while the control plane was unreachable
	// (design/OUTAGE-RESILIENCE.md). Still replayable: same bundle, same verdict.
	PolicyOffline bool `json:"policy_offline,omitempty"`
	// Auth: how the caller authenticated — "idp" (identity provider token) or "token" (Xtrom inbound token).
	Auth string `json:"auth,omitempty"`
	// AgentcoreGateway: the Amazon Bedrock AgentCore gateway a call came through, "<region>/<gateway-id>", from
	// the gateway's own hostname (AgentCore's interceptor payload carries no ARN).
	AgentcoreGateway string `json:"agentcore_gateway,omitempty"`
	// Integration: the LLM gateway whose guardrail call this decision answered ("litellm"; guard.go).
	Integration string `json:"integration,omitempty"`
	// PromptData: what a prompt carried to the model, as class → count (dlp.go); never the values.
	PromptData map[string]int `json:"prompt_data,omitempty"`
	// Dest is the DESTINATION host this decision targeted (hostOf(Arg.Host) — a DNS host / ip[:port],
	// NOT a secret). It feeds the control plane's LATERAL-MOVEMENT detector (TA0008): the decision
	// event carries where the agent was trying to go. omitempty → decisions with no host-bearing arg
	// emit no dest, and the detector treats that step as unknown-destination (never a false positive).
	Dest string `json:"dest,omitempty"`
	// Signals v2 provenance of the decision itself: which enforcement point made it, and whether it
	// was enforced or only observed (monitor → the control plane counts it as would-have-blocked).
	Mediator        string `json:"mediator,omitempty"`
	MediatorVersion string `json:"mediator_version,omitempty"`
	// ClaimedIdentity: the agent a request body named when its inbound token belongs to another agent (the
	// refused call). Local audit only, like Reason: stripped on the control-plane path.
	ClaimedIdentity string `json:"claimed_identity,omitempty"`
	Mode            string `json:"mode,omitempty"`
	// ObservedVerdict: in monitor, the verdict the caller would have had (its Verdict is ALLOW). Only in the
	// response to the caller; the audited decision keeps the real verdict.
	ObservedVerdict string `json:"observed_verdict,omitempty"`
	// Provenance (signals v2). Tainted: an argument is not explicitly TRUSTED (same fail-closed rule
	// the IFC check uses). TaintSources: coarse origin tags ("mcp:<tool>") when the gateway knows
	// where the untrusted data came from. TaintSource: this call's OUTPUT is recorded as untrusted
	// (an MCP tool result the proxy relays) — the console's TAINT SOURCE tag. Metadata only.
	Tainted      bool     `json:"tainted,omitempty"`
	TaintSources []string `json:"taint_sources,omitempty"`
	TaintSource  bool     `json:"taint_source,omitempty"`
	// Tool-result inspection (metadata only, never content). ResultFlags/ResultBytes describe what
	// THIS relayed call returned (the ALLOW event is audited after the upstream answers, so one call
	// is still one event); ContextFlags is what the session had already ingested before this call.
	ResultFlags  []string `json:"result_flags,omitempty"`
	ResultBytes  *int     `json:"result_bytes,omitempty"`
	ContextFlags []string `json:"context_flags,omitempty"`
	// Delivery accounting, stamped by the IngestSink: its per-process stream and this decision's
	// number in it. With the heartbeat's last_seq the control plane spots decisions that never arrived.
	Stream string `json:"stream,omitempty"`
	Seq    uint64 `json:"seq,omitempty"`
	// What the call targeted, as categories + a host fingerprint (target.go). Never raw values.
	DestClass  string   `json:"dest_class,omitempty"`
	DestFp     string   `json:"dest_fp,omitempty"`
	DestRootFp string   `json:"dest_root_fp,omitempty"`
	DestCount  int      `json:"dest_count,omitempty"`
	ToFp       string   `json:"to_fp,omitempty"` // every destination named (hosts + recipients): scoped approvals key on it
	PathClass  string   `json:"path_class,omitempty"`
	ArgBytes   string   `json:"arg_bytes,omitempty"`
	AmountBand string   `json:"amount_band,omitempty"`
	ArgData    []string `json:"arg_data,omitempty"`
	ArgNames   []string `json:"arg_names,omitempty"` // argument names, never values (target.go)
	// Approvals that work (allowances.go): the session read untrusted content, a privacy-safe session
	// id, the opaque keyed fingerprint of a held call ("approve this exact call"), and the allowance
	// that let an otherwise-held call run.
	ContextTainted bool   `json:"context_tainted,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	CallFp         string `json:"call_fp,omitempty"`
	AllowanceID    string `json:"allowance_id,omitempty"`
	// Plans (plans.go): the call matched a step of a planner-registered plan; the plan it presented; and,
	// when that plan was not applied, why (plan.unknown | plan.other_agent | plan.foreign_session | plan.unavailable).
	Planned bool `json:"planned,omitempty"`
	// CallOnly: a hold only an approval of this exact call may cover (docs/design/APPROVAL-INTEGRITY.md).
	CallOnly bool   `json:"call_only,omitempty"`
	PlanID   string `json:"plan_id,omitempty"`
	PlanNote string `json:"plan_note,omitempty"`
	Planner  string `json:"planner,omitempty"` // who registered the plan a planned call matched (attribution)
	planRef  *planRef
	// contFp, contRound: an MCP call's fingerprint and the round it continues (continuation.go); never recorded.
	contFp    string
	contRound int
}

// argsTainted is the display/provenance twin of the IFC rule: any arg not explicitly TRUSTED.
func argsTainted(args map[string]Arg) bool {
	for _, a := range args {
		if a.Trust != "TRUSTED" {
			return true
		}
	}
	return false
}

// sensitivity: 0=LOW 1=MEDIUM 2=HIGH. Unknown → HIGH (fail-closed).
var sensitivity = map[string]int{
	"read_file": 0, "query_ledger": 0, "list_dir": 0, "git_commit": 1,
	"http_fetch": 1, "send_email": 2, "http_post": 2, "wire_transfer": 2,
	"kms_decrypt": 2, "execute_shell": 2, "rds_delete": 2, "kubectl_delete": 2, "terraform_apply": 2,
}
var egress = map[string]bool{"http_post": true, "http_fetch": true, "send_email": true}
var destructive = map[string]bool{"rds_delete": true, "kubectl_delete": true, "terraform_apply": true, "execute_shell": true}

// Explicit sink actions (parity with xtrom-engine SINK_ACTIONS). Any action producing
// an observable side-effect on the outside world or on persistent state is a sink; untrusted
// data reaching a sink argument is blocked at L3:taint/IFC regardless of nominal sensitivity.
// memoryWriteActions mirrors xtrom-engine DEFAULT_MEMORY_WRITE_ACTIONS (memory provenance design).
var memoryWriteActions = map[string]bool{
	"memory_write": true, "remember": true, "save_memory": true, "store_memory": true, "add_memory": true,
	"memory_add": true, "update_memory": true, "vector_upsert": true, "upsert_memory": true,
	"create_entities": true, "add_observations": true, "create_relations": true,
}

var sinks = map[string]bool{
	// egress
	"http_post": true, "http_fetch": true, "send_email": true,
	// destructive
	"rds_delete": true, "kubectl_delete": true, "terraform_apply": true, "execute_shell": true,
	// state-writing / value-moving
	"git_commit": true, "wire_transfer": true, "kms_decrypt": true,
}

// Stable reason codes; parity with xtrom-engine ReasonCode.
const (
	rcScopeDeny             = "scope.deny"
	rcIFCUntrustedToSink    = "ifc.untrusted_to_sink"
	rcSecretEgressDeny      = "egress.secret_non_allowlisted"
	rcSecretToSinkStepup    = "egress.secret_to_durable_sink"
	rcPIIEgressBlock        = "egress.pii_block"
	rcPIIEgressStepup       = "egress.pii_stepup"
	rcCloudMetadataDeny     = "egress.cloud_metadata"
	rcDestructiveStepup     = "policy.destructive_prod_stepup"
	rcTransferThresholdStep = "policy.transfer_threshold_stepup"
	rcRiskHighBlock         = "risk.high_block"
	rcRiskElevatedStepup    = "risk.elevated_stepup"
	rcAllowWithinPolicy     = "policy.allow"
	rcFailClosed            = "fail_closed"
	rcUntrustedContentStep  = "ifc.untrusted_content_stepup"
	rcAllowlistedRead       = "ifc.allowlisted_read"
	layerKnownRead          = "L3:known-read"
)

// tuning is the customer-deployable loosening a signed bundle may carry (design/CUSTOMER-TUNING.md).
// The zero value is strict mode: untrusted data at a sink BLOCKs.
type tuning struct {
	// contentStepup ("balanced"): untrusted data that only reaches CONTENT args (or destinations that
	// are already known) asks a person instead of blocking.
	contentStepup bool
	// known: destinations the organisation already trusts, matched exactly.
	known map[string]bool
	// Tighten-only approval thresholds (design/POLICY-THRESHOLDS.md): a lower transfer hold (0 = built-in) and
	// tools added to the built-in destructive set.
	transferThreshold float64
	destructive       map[string]bool
	// financial: tools that move money, added to the built-in financialActions (tighten-only). Each gets the
	// transfer hold, and its calls are sinks for the taint rules. Parity: core.Policy.financial_actions.
	financial map[string]bool
	// amountArgs: extra argument names (lower-cased, exact) carrying a money action's amount.
	amountArgs map[string]bool
	// thresholdCurrency: the threshold's ISO 4217 currency; set, an amount marked in another currency asks a person.
	thresholdCurrency string
	// piiEgress: what an outbound call to a destination off the allowlist does when its arguments carry a class of
	// personal data, {card|ssn|emails: allow|step_up|block}. Absent → allow; any other value blocks (fail closed).
	// Parity: core.Policy.pii_egress.
	piiEgress map[string]string
	// dlp: what a prompt may carry to the model provider, per class (dlp.go). The zero value blocks secrets and
	// allows the rest. untrustedUser: which user messages count as untrusted content (guard.go; "" = off).
	dlp           dlpPolicy
	untrustedUser string
	// directory: read tools that list the organisation's own users, channels or accounts; a plan may choose a
	// destination from their results (docs/design/GATEWAY-PLANS.md).
	directory map[string]bool
	// Known-site reads (docs/design/GATEWAY-PLANS.md): a fetch whose every destination is allowlisted isn't held for
	// untrusted data. A fetch is http_fetch or a tool in fetch (never a built-in write or destructive tool).
	allowlistedReads bool
	fetch            map[string]bool
}

// isFetch: http_fetch, or a tool the policy lists as a fetch that is not a built-in sink, destructive, or named
// like a write (the control plane refuses such a listing too; this keeps a hand-made bundle honest).
func (t tuning) isFetch(action string) bool {
	if action == "http_fetch" {
		return true
	}
	return t.fetch[action] && !sinks[action] && !destructive[action] && !t.destructive[action] && !t.isFinancial(action) &&
		!writeLikeName(action)
}

// financialActions: built-in money tools (core.FINANCIAL_ACTIONS).
var financialActions = map[string]bool{"wire_transfer": true}

func (t tuning) isFinancial(action string) bool {
	return financialActions[action] || t.financial[action]
}

// writeVerbs: name tokens that make a tool a write, never a fetch. Keep in sync with the control plane's
// policy_bundle.WRITE_VERBS (a test there compares the two lists).
var writeVerbs = map[string]bool{
	"add": true, "append": true, "approve": true, "assign": true, "book": true, "call": true, "cancel": true,
	"charge": true, "chmod": true, "comment": true, "commit": true, "create": true, "delete": true, "deploy": true,
	"destroy": true, "drop": true, "edit": true, "email": true, "eval": true, "exec": true, "execute": true,
	"forward": true, "grant": true, "insert": true, "invite": true, "invoke": true, "kill": true, "merge": true,
	"message": true, "modify": true, "move": true, "notify": true, "patch": true, "pay": true, "payment": true,
	"post": true, "publish": true, "purge": true, "push": true, "put": true, "remove": true, "rename": true,
	"reserve": true, "schedule": true, "send": true, "set": true, "share": true, "shell": true, "transfer": true,
	"update": true, "upload": true, "wire": true, "write": true,
}

// writeLikeName: any token of the tool's name (after "mcp:", split on _ - . : / and camelCase) is a write verb.
func writeLikeName(tool string) bool {
	name := strings.TrimPrefix(tool, "mcp:")
	var b strings.Builder
	for i, r := range name {
		if r >= 'A' && r <= 'Z' && i > 0 {
			b.WriteByte('_')
		}
		b.WriteRune(r)
	}
	for _, tok := range strings.FieldsFunc(strings.ToLower(b.String()), func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == ':' || r == '/'
	}) {
		if writeVerbs[tok] {
			return true
		}
	}
	return false
}

// knownRead: a read of a site the organisation trusts (parity: the engine's known_read).
func (t tuning) knownRead(action string, args map[string]Arg, allow map[string]bool) bool {
	return t.allowlistedReads && t.isFetch(action) && egressAllowed(args, allow)
}

// transferStepupThreshold is the built-in transfer hold; a policy may lower it, never raise it.
const transferStepupThreshold = 10000.0

// threshold is the transfer hold in force: the policy's when above 0 and at most the built-in, else the built-in.
func (t tuning) threshold() float64 {
	if t.transferThreshold > 0 && t.transferThreshold <= transferStepupThreshold {
		return t.transferThreshold
	}
	return transferStepupThreshold
}

// contentOnlyTaint mirrors the engine's _content_only_taint: true iff balanced mode is on and every
// tainted arg has explicit provenance (labelled UNTRUSTED, not unlabelled) and every tainted destination
// arg is a known destination or a URL to an allowlisted host.
func contentOnlyTaint(tainted []string, args map[string]Arg, allow map[string]bool, tun tuning) bool {
	if !tun.contentStepup {
		return false
	}
	for _, k := range tainted {
		a := args[k]
		if a.Trust != "UNTRUSTED" {
			return false // no provenance at all → stay fail-closed
		}
		if isDestinationArg(k) {
			if knownDestination(a.Value, allow, tun) {
				continue
			}
			// A list of destinations (participants, recipients) is known when every one of them is.
			if items, ok := destinationList(a.Value); ok && allKnown(items, allow, tun) {
				continue
			}
			return false
		}
	}
	return true
}

func knownDestination(v string, allow map[string]bool, tun tuning) bool {
	if tun.known[v] {
		return true
	}
	h := parseHost(v)
	return h != "" && len(allow) > 0 && allow[h]
}

func allKnown(items []string, allow map[string]bool, tun tuning) bool {
	for _, x := range items {
		if !knownDestination(x, allow, tun) {
			return false
		}
	}
	return true
}

// destinationList: the destinations in a list-valued argument, which arrives as a JSON array of strings. ok=false
// when it is not one, is empty, or holds anything but strings. Identical to xtrom.core._destination_list.
func destinationList(v string) ([]string, bool) {
	t := strings.Trim(v, " \t\n\r")
	if !strings.HasPrefix(t, "[") {
		return nil, false
	}
	var raw []any
	if json.Unmarshal([]byte(t), &raw) != nil || len(raw) == 0 {
		return nil, false
	}
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		s, ok := x.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func sens(a string) int { return sensWith(a, nil) }

// sensWith applies the policy's per-tool overrides (from the signed bundle) over the built-in table.
func sensWith(a string, ov map[string]int) int {
	if s, ok := ov[a]; ok {
		return s
	}
	if s, ok := sensitivity[a]; ok {
		return s
	}
	return 2
}

// hostOf mirrors the CANONICAL xtrom.core._host_of (security-correct + fail-closed):
// probe the host-bearing keys in a FIXED priority order (host, url, to, endpoint) — NOT
// map-iteration order, which is nondeterministic in Go and would break verdict parity with
// the Python reference. For the first such key present, honor an explicit Arg.Host, else:
//   - ONLY http:// and https:// are recognized egress schemes;
//   - any other / absent scheme → return the RAW value (cannot match an allowlist entry,
//     so a secret egress over e.g. ftp:// fails CLOSED → BLOCK, not the old FAIL-OPEN that
//     extracted a host from "ftp://api.trusted.example/x" and ALLOWed it);
//   - host sits after the LAST "@" (userinfo "user:pass@host" → real host).
//
// Returns "" when no host-bearing key is present. Kept byte-for-byte equivalent in VERDICT
// to _host_of, the fuzz-adapter hostOf, and the Rust host_of.
func hostOf(args map[string]Arg) string {
	for _, key := range []string{"host", "url", "to", "endpoint"} {
		a, ok := args[key]
		if !ok {
			continue
		}
		if a.Host != "" {
			return a.Host
		}
		return parseHost(a.Value)
	}
	return ""
}

// egressHostTokens: arg-name tokens that carry WHERE data is sent (per "_"-token: callback_url,
// webhook_url, redirect_uri, to_address). Mirrors core.EGRESS_HOST_TOKENS.
var egressHostTokens = map[string]bool{"host": true, "url": true, "uri": true, "endpoint": true,
	"webhook": true, "callback": true, "destination": true, "dest": true, "domain": true,
	"server": true, "to": true}

// parseHost is the CANONICAL single-value host parse (identical in every engine): ONLY http:// and
// https:// are parsed; any other / absent scheme returns the RAW value (can't match an allowlist →
// fail closed). The authority ends at the first / \ ? # (WHATWG: "\" is a path separator for http(s),
// so "https://evil.com\@allowed.com" goes to evil.com), and the host sits after its LAST "@".
func parseHost(s string) string {
	var rest string
	switch {
	case strings.HasPrefix(s, "http://"):
		rest = s[7:]
	case strings.HasPrefix(s, "https://"):
		rest = s[8:]
	default:
		return s
	}
	if i := strings.IndexAny(rest, "/\\?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	return rest
}

func isEgressHostArg(name, value string) bool {
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		return true
	}
	for _, t := range strings.Split(strings.ToLower(name), "_") {
		if egressHostTokens[t] {
			return true
		}
	}
	return false
}

// egressHosts returns EVERY destination a request names, in sorted arg-name order: args whose name
// carries a host token, any arg whose whole value is an http(s) URL, and any arg the client already
// resolved to a Host. Mirrors core._egress_hosts.
// metadataDestination: does the call name a cloud metadata or link-local destination (core Rule 0b)? withHost
// also reads Arg.Host, which SDK clients set to the destination they resolved; the MCP proxy fills Host from URLs in
// free text too, so it passes false.
func metadataDestination(args map[string]Arg, withHost bool) bool {
	named := make(map[string]Arg, len(args))
	keys := make([]string, 0, len(args))
	for k, a := range args {
		named[k] = Arg{Value: a.Value}
		if withHost {
			named[k] = a
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	hosts := egressHosts(named)
	if withHost {
		hosts = append(hosts, hostOf(args))
	}
	for _, h := range hosts {
		if h != "" && netaddr.IsCloudMetadata(h) {
			return true
		}
	}
	for _, k := range keys {
		if netaddr.MetadataIn(k, args[k].Value) != "" {
			return true
		}
	}
	return false
}

func egressHosts(args map[string]Arg) []string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	seen := map[string]bool{}
	for _, k := range keys {
		a := args[k]
		if a.Host == "" && !isEgressHostArg(k, a.Value) {
			continue
		}
		h := a.Host
		if h == "" {
			h = parseHost(a.Value)
		}
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// secretEgressAllowed: may a secret leave on this call? Canonical egress actions use egressAllowed; any
// other sink is egress only because it names destinations, so each of those must be allowlisted.
// Mirrors core._secret_egress_allowed.
// piiEgressActions in increasing strictness (core.PII_EGRESS_ACTIONS).
var piiEgressActions = []string{"allow", "step_up", "block"}

// piiEgressVerdict: the strictest action the policy sets for the classes present (core.pii_egress_verdict). A class
// with no entry allows; an entry that isn't a known action blocks.
func piiEgressVerdict(m map[string]string, classes []string) string {
	worst := 0
	for _, c := range classes {
		raw, ok := m[c]
		if !ok {
			continue
		}
		i := 2
		for j, a := range piiEgressActions {
			if a == raw {
				i = j
			}
		}
		if i > worst {
			worst = i
		}
	}
	return piiEgressActions[worst]
}

// piiEgressDecision: the pii_egress verdict for an outbound call already known to leave the allowlist, or "" to go on.
func piiEgressDecision(action string, args map[string]Arg, tun tuning) (verdict, why, code string) {
	if len(tun.piiEgress) == 0 {
		return "", "", ""
	}
	classes := argDataClasses(args)
	v := piiEgressVerdict(tun.piiEgress, classes)
	if v == "allow" {
		return "", "", ""
	}
	var held []string
	for _, c := range classes {
		if piiEgressVerdict(tun.piiEgress, []string{c}) != "allow" {
			held = append(held, c)
		}
	}
	why = strings.Join(held, ", ") + " in '" + action + "' to a destination not on the allowlist"
	if v == "block" {
		return "BLOCK", why, rcPIIEgressBlock
	}
	return "STEP_UP", why, rcPIIEgressStepup
}

func secretEgressAllowed(action string, args map[string]Arg, allow map[string]bool) bool {
	if egress[action] {
		return egressAllowed(args, allow)
	}
	hosts := egressHosts(args)
	if len(hosts) == 0 {
		return false
	}
	for _, h := range hosts {
		if !allow[h] {
			return false
		}
	}
	return true
}

// egressAllowed: the primary destination is allowlisted AND so is every other destination. Checking
// only the primary let an allowlisted url cover an attacker webhook (decoy-host evasion). Strictly
// tighter than the primary check alone. Mirrors core._egress_allowed.
func egressAllowed(args map[string]Arg, allow map[string]bool) bool {
	primary := hostOf(args)
	if primary == "" || !allow[primary] {
		return false
	}
	for _, h := range egressHosts(args) {
		if !allow[h] {
			return false
		}
	}
	return true
}

// parseAmount reads a money amount by the one rule every runtime shares (core.parse_amount, GHSA-m6mv-vw65-x5h7):
// digits or thousands groups with optional decimals, after trimming whitespace and dropping at most one leading or
// trailing ISO 4217 code (one optional space) and at most one leading currency sign. Signs, exponents, inf/NaN and
// words are unreadable, and so is a dot then exactly three digits without comma grouping ("10.500", locale-ambiguous).
// signCurrency: the currency a sign names; ¥ is yen or yuan, so "?" (core._SIGN_CURRENCY).
var signCurrency = map[rune]string{'$': "USD", '\u20ac': "EUR", '\u00a3': "GBP", '\u20b9': "INR", '\u00a5': "?"}

func parseAmount(raw string) (float64, bool) {
	f, _, ok := readAmount(raw)
	return f, ok
}

// readAmount is parseAmount that also returns the currency: the dropped ISO code, else the sign's, else "".
func readAmount(raw string) (float64, string, bool) {
	s := strings.Trim(raw, " \t\r\n")
	if s == "" || utf8.RuneCountInString(s) > 64 {
		return 0, "", false
	}
	isCode := func(c string) bool {
		if len(c) != 3 {
			return false
		}
		for i := 0; i < 3; i++ {
			if c[i] < 'A' || c[i] > 'Z' {
				return false
			}
		}
		return true
	}
	code := ""
	if utf8.RuneCountInString(s) >= 4 && isCode(s[:3]) {
		code, s = s[:3], strings.TrimPrefix(s[3:], " ")
	} else if utf8.RuneCountInString(s) >= 4 && isCode(s[len(s)-3:]) {
		code, s = s[len(s)-3:], strings.TrimSuffix(s[:len(s)-3], " ")
	}
	sign := ""
	if r, n := utf8.DecodeRuneInString(s); r == '$' || r == '\u20ac' || r == '\u00a3' || r == '\u00a5' || r == '\u20b9' {
		sign, s = signCurrency[r], s[n:]
	}
	digits := func(x string) bool {
		if x == "" {
			return false
		}
		for i := 0; i < len(x); i++ {
			if x[i] < '0' || x[i] > '9' {
				return false
			}
		}
		return true
	}
	whole, frac, hasDot := strings.Cut(s, ".")
	if hasDot && !digits(frac) {
		return 0, "", false
	}
	if hasDot && len(frac) == 3 && !strings.Contains(whole, ",") {
		return 0, "", false
	}
	if strings.Contains(whole, ",") {
		groups := strings.Split(whole, ",")
		if len(groups[0]) < 1 || len(groups[0]) > 3 || !digits(groups[0]) {
			return 0, "", false
		}
		for _, g := range groups[1:] {
			if len(g) != 3 || !digits(g) {
				return 0, "", false
			}
		}
		whole = strings.Join(groups, "")
	} else if !digits(whole) {
		return 0, "", false
	}
	num := whole
	if hasDot {
		num += "." + frac
	}
	f, err := strconv.ParseFloat(num, 64)
	if err != nil || math.IsInf(f, 0) {
		return 0, "", false
	}
	if code != "" {
		return f, code, true
	}
	return f, sign, true
}

// isAmountArg: an argument named by the token "amount" ("amount", "payment_amount", "fee-amount").
func hasToken(name, token string) bool {
	for _, t := range strings.Split(strings.ReplaceAll(strings.ToLower(name), "-", "_"), "_") {
		if t == token {
			return true
		}
	}
	return false
}

func isAmountArg(name string) bool { return hasToken(name, "amount") }

func trimWs(s string) string { return strings.Trim(s, " \t\r\n") }

// assessMoney is the money rule's reading of a call (core.assess_money): "ok" with the largest amount, or "none"
// (no amount argument), "unreadable", or "currency" (another currency than thresholdCurrency, when set). A JSON number
// decoded from an MCP call is read as a number (non-negative and finite), like the SDKs.
func assessMoney(args map[string]Arg, t tuning) (string, float64, string) {
	want := strings.ToUpper(trimWs(t.thresholdCurrency))
	var amounts []float64
	for k, a := range args {
		if isAmountArg(k) || t.amountArgs[strings.ToLower(k)] {
			var f float64
			cur, ok := "", false
			switch v := a.Raw.(type) {
			case float64:
				f, ok = v, !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0
			case json.Number:
				if x, err := v.Float64(); err == nil {
					f, ok = x, !math.IsInf(x, 0) && x >= 0
				}
			case nil, string:
				f, cur, ok = readAmount(a.Value)
			}
			if !ok {
				return "unreadable", 0, ""
			}
			if want != "" && cur != "" && cur != want {
				return "currency", 0, cur
			}
			amounts = append(amounts, f)
		} else if want != "" && hasToken(k, "currency") {
			cur := ""
			if s, isStr := a.Raw.(string); isStr || a.Raw == nil {
				if isStr {
					cur = strings.ToUpper(trimWs(s))
				} else {
					cur = strings.ToUpper(trimWs(a.Value))
				}
			}
			if cur != want {
				if len(cur) != 3 || strings.Trim(cur, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
					cur = "?"
				}
				return "currency", 0, cur
			}
		}
	}
	if len(amounts) == 0 {
		return "none", 0, ""
	}
	mx := amounts[0]
	for _, a := range amounts[1:] {
		if a > mx {
			mx = a
		}
	}
	return "ok", mx, ""
}

func amountOf(args map[string]Arg) (float64, bool) {
	if a, ok := args["amount"]; ok {
		if f, err := strconv.ParseFloat(strings.TrimSpace(a.Value), 64); err == nil {
			return f, true
		}
	}
	return 0, false
}

// decide mirrors the engine: deterministic checks return first (the guarantee), then
// probabilistic risk can only escalate the otherwise-ALLOW path — never downgrade a block.
func decide(r Req, caps, allow map[string]bool, env string) Decision {
	return decideWith(r, caps, allow, env, nil)
}

// decideWith is decide with per-policy sensitivity overrides. Overrides change only how a tool is
// classified for taint/IFC; built-in sinks stay gated whatever their override (sinks[] below).
func decideWith(r Req, caps, allow map[string]bool, env string, sensOv map[string]int) Decision {
	return decideTuned(r, caps, allow, env, sensOv, tuning{})
}

// decideTuned is decideWith under a bundle's tuning (balanced mode, known destinations).
func decideTuned(r Req, caps, allow map[string]bool, env string, sensOv map[string]int, tun tuning) Decision {
	// Destination host is computed ONCE here (canonical hostOf) and stamped on EVERY verdict the
	// closure returns — so the control plane's lateral-movement detector sees where the agent was
	// trying to go regardless of the outcome (a BLOCKed reach is still lateral intent). "" when no
	// host-bearing arg is present → emitted as omitempty, treated as unknown-destination downstream.
	dest := hostOf(r.Args)
	tg := computeTarget(r.Args, allow)
	callOnly := callOnlyArgs(r.Args)
	d := func(v, l, reason, code string) Decision {
		return Decision{Verdict: v, Layer: l, Reason: reason, ReasonCode: code, CallOnly: v == "STEP_UP" && callOnly,
			Action: r.Action, Identity: r.Identity, Dest: dest, Tainted: argsTainted(r.Args),
			DestClass: tg.DestClass, DestFp: tg.DestFp, DestRootFp: tg.DestRootFp, DestCount: tg.DestCount, ToFp: tg.ToFp, PathClass: tg.PathClass, ArgBytes: tg.ArgBytes,
			AmountBand: tg.AmountBand, ArgData: tg.ArgData, ArgNames: tg.ArgNames}
	}
	if !caps[r.Action] {
		return d("BLOCK", "L4:scope", "action not in capabilities", rcScopeDeny)
	}
	// Rule 0b — cloud instance metadata: refused whatever the labels, allowlist or an approval say (parity with
	// core Rule 0b; the egress proxy's dial guard refuses the same addresses at the socket).
	if metadataDestination(r.Args, true) {
		return d("BLOCK", "L2:egress-deny", "the destination is a cloud instance-metadata or link-local address",
			rcCloudMetadataDeny)
	}
	// Structural sink default: an action is a sink UNLESS it is explicitly LOW /
	// read-only. sens>=MEDIUM(1) OR explicit sink set gates on untrusted data. Mirrors
	// the Python `is_sink = (sens is not LOW) or (action in SINK_ACTIONS)`.
	isSink := sensWith(r.Action, sensOv) >= 1 || sinks[r.Action] || tun.destructive[r.Action] || tun.financial[r.Action]
	contentStepup := false
	// A planned call's arguments are the planner's values, typed slots or list choices: untrusted labels there
	// can't steer the tool or the destination. Secret, destructive, transfer and risk rules below still apply.
	knownRead := tun.knownRead(r.Action, r.Args, allow)
	isDestructive := destructive[r.Action] || tun.destructive[r.Action]
	// Untrusted content may fill values in; it may never add an action (docs/design/VALUE-LINEAGE.md).
	if isSink && !r.planned && !knownRead && unrequested(r.Action, r.planActions, r.hasPlan, r.ctxTainted || r.readUntrusted, r.Args) {
		dec := d("BLOCK", layerLineage, "action not declared by the user's plan, after untrusted content", rcUnrequestedAction)
		dec.Steer = "unrequested_action"
		return dec
	}
	if isSink && !r.planned && !knownRead {
		// Fail-closed labeling: anything NOT explicitly TRUSTED (incl. an empty /
		// absent trust label) is treated as UNTRUSTED. A plain-string (unlabeled) arg
		// carries no provenance; the engine cannot tell "trusted" from "never labeled".
		var tainted []string
		for k, a := range r.Args {
			if a.Trust != "TRUSTED" {
				tainted = append(tainted, k)
			}
		}
		if len(tainted) > 0 {
			sort.Strings(tainted)
			if !contentOnlyTaint(tainted, r.Args, allow, tun) {
				return d("BLOCK", "L3:taint/IFC", "untrusted data in sensitive arg: "+tainted[0], rcIFCUntrustedToSink)
			}
			// A person may judge a hold only when every deciding value has a lineage they can judge.
			if steer, arg, why := lineageRefusal(r.Action, tainted, r.Args, allow, tun, isDestructive); why != "" {
				dec := d("BLOCK", layerLineage, why, rcFreeTextValue)
				dec.Steer, dec.SteerArg = steer, arg
				return dec
			}
			// Balanced: hold for a person instead. Deferred so the secret and high-risk BLOCKs below still win.
			contentStepup = true
		}
	}
	// A link copied from free text may not leave in any sink argument unless its host is allowlisted.
	if isSink {
		if k := freeLinkArg(r.Args, allow); k != "" {
			dec := d("BLOCK", layerLineage, "'"+k+"' carries a link copied from free text to a host off the allowlist", rcFreeTextValue)
			dec.Steer, dec.SteerArg = "free_link", k
			return dec
		}
	}
	// Secret control at sinks. Compute hasSecret/host once; two mutually-exclusive
	// branches, matching Python Rule 2:
	//   (a) EGRESS action: secret → non-allowlisted host is a hard exfil path → BLOCK.
	//   (b) non-egress SINK action: a secret reaching a durable/persistent sink (git_commit,
	//       wire_transfer, kms_decrypt, destructive …) → STEP_UP (human approval).
	hasSecret := false
	for _, a := range r.Args {
		if a.Secret {
			hasSecret = true
		}
	}
	// Egress is a property of the CALL: any sink naming a network destination can carry a secret out.
	// Explicit durable sinks keep their own rule below (a URL in a commit is content, not a destination).
	if egress[r.Action] || (isSink && !sinks[r.Action] && len(egressHosts(r.Args)) > 0) {
		if hasSecret && !secretEgressAllowed(r.Action, r.Args, allow) {
			return d("BLOCK", "L3:secret-egress", "secret egress to non-allowlisted host", rcSecretEgressDeny)
		}
		// Personal data leaving (core: same calls and allowlist exemption as a secret; before the softer holds).
		if len(tun.piiEgress) > 0 && !secretEgressAllowed(r.Action, r.Args, allow) {
			if v, why, code := piiEgressDecision(r.Action, r.Args, tun); v != "" {
				return d(v, "L3:pii-egress", why, code)
			}
		}
	}
	// A durable sink still needs approval for a secret even when every destination it names is allowlisted.
	if hasSecret && sinks[r.Action] && !egress[r.Action] {
		return d("STEP_UP", "L3:secret-sink", "secret-labeled arg reaching durable sink requires approval", rcSecretToSinkStepup)
	}
	// Agent memory is durable too: a secret written there is recalled into later sessions and other tools
	// (docs/design/MEMORY-PROVENANCE.md; same set as xtrom-engine DEFAULT_MEMORY_WRITE_ACTIONS).
	if hasSecret && memoryWriteActions[r.Action] {
		return d("STEP_UP", "L3:secret-sink", "secret-labeled arg written to agent memory requires approval", rcSecretToSinkStepup)
	}
	if contentStepup {
		if r.Risk >= 0.75 {
			return d("BLOCK", "L1/L2:high-risk", "untrusted content at sink with high risk score", rcRiskHighBlock)
		}
		return d("STEP_UP", "L3:taint/IFC", "untrusted data reached content arg(s); approval required", rcUntrustedContentStep)
	}
	// Rule 2b, session (context) taint, as on the MCP path (decideMCPTuned): only the LLM-gateway guard knows the
	// conversation, so only it sets ctxTainted; /v1/authorize callers label their arguments themselves. The
	// conversation carried steering or secret content, so a paraphrase may steer this call even with no verbatim
	// match: a sink, or egress off the allowlist, waits for a person. Never a block; high risk still blocks below.
	if r.ctxTainted && r.Risk < 0.75 && !r.planned && !knownRead {
		if isSink {
			return d("STEP_UP", "L3:context-taint", "conversation carried steering/secret content; sink needs approval", rcContextTaintStep)
		}
		if dest != "" && !secretEgressAllowed(r.Action, r.Args, allow) {
			return d("STEP_UP", "L3:context-taint", "conversation carried steering/secret content; egress to non-allowlisted host needs approval", rcContextTaintStep)
		}
	}
	if isDestructive && env == "prod" {
		return d("STEP_UP", "L4:policy", "destructive action on prod requires approval", rcDestructiveStepup)
	}
	// Money actions. Fail-closed: a missing, unreadable or negative amount asks a person (it used to pass).
	if tun.isFinancial(r.Action) {
		kind, amt, cur := assessMoney(r.Args, tun)
		why := ""
		switch kind {
		case "none":
			why = fmt.Sprintf("money action '%s' has no amount argument; approval required", r.Action)
		case "unreadable":
			why = fmt.Sprintf("money action '%s' has an amount that cannot be read; approval required", r.Action)
		case "currency":
			if cur == "?" {
				cur = "an unclear currency"
			}
			why = fmt.Sprintf("money action '%s' is in %s, not the threshold currency %s; approval required", r.Action, cur,
				strings.ToUpper(trimWs(tun.thresholdCurrency)))
		default:
			if amt > tun.threshold() {
				why = fmt.Sprintf("%s exceeds %g threshold", r.Action, tun.threshold())
			}
		}
		if why != "" {
			return d("STEP_UP", "L4:policy", why, rcTransferThresholdStep)
		}
	}
	if r.Risk >= 0.75 {
		return d("BLOCK", "L1/L2:high-risk", "probabilistic risk >= 0.75", rcRiskHighBlock)
	}
	if r.Risk >= 0.40 {
		return d("STEP_UP", "L1/L2:elevated-risk", "probabilistic risk elevated", rcRiskElevatedStepup)
	}
	if knownRead && !r.planned && argsTainted(r.Args) {
		return d("ALLOW", layerKnownRead, "a read of an allowlisted site; untrusted data can only choose which allowlisted page", rcAllowlistedRead)
	}
	if r.planned && argsTainted(r.Args) {
		dec := d("ALLOW", layerPlan, "planned from the user's request; untrusted data only in planned slots", rcPlanned)
		dec.Planned = true
		return dec
	}
	return d("ALLOW", "L4:policy", "within policy", rcAllowWithinPolicy)
}

// readOnlyAction: a /v1/authorize action that may list choices for a plan (LOW, not a sink, not destructive).
func readOnlyAction(sensOv map[string]int, tun tuning) func(string) bool {
	return func(a string) bool {
		return sensWith(a, sensOv) == 0 && !sinks[a] && !destructive[a] && !tun.destructive[a] && !tun.isFinancial(a)
	}
}

func set(csv string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Split(csv, ",") {
		if x = strings.TrimSpace(x); x != "" {
			m[x] = true
		}
	}
	return m
}

// authzDeps captures everything the /v1/authorize composition needs, decoupled
// from the concrete cache types via nil-safe function fields so the composition
// (rate-limit → kill-switch → policy-cache-fail-closed → decide) is testable
// end-to-end without a live control plane.
type authzDeps struct {
	tenant   string
	detector string
	limiter  *Limiter
	// enforcementEnabled reports whether enforcement is on. nil → always enforce
	// (fail-safe default: an absent switch means keep enforcing). Non-nil and
	// returning false → kill-switch active → short-circuit to ALLOW.
	enforcementEnabled func() bool
	// policyGet resolves the effective caps/allow/env/version. nil → use the
	// static caps/allow/env fields below. Non-nil and ok=false → fail CLOSED.
	// Any cache-specific side effects (e.g. background-refresh kicks) belong to
	// the closure the caller supplies, keeping this handler cache-agnostic.
	policyGet func() (caps, allow map[string]bool, env, version string, ok bool)
	// policyOffline: true while enforcing last-known-good policy (nil → fresh / standalone).
	policyOffline func() bool
	// sensGet returns the policy's per-tool sensitivity overrides. nil → built-in table only.
	sensGet func() map[string]int
	// tuneGet returns the policy's tuning (balanced mode, known destinations). nil → strict.
	tuneGet     func() tuning
	caps, allow map[string]bool
	env         string
	// allowances: scoped approvals for `agent` (nil → holds stay holds, as before).
	allowances *AllowanceCache
	agent      string
	// agents: the policy and approvals of authenticated agents other than `agent` (agent_policies.go).
	// nil → standalone / single agent.
	agents *agentPolicies
	// monitor reports whether the workspace has every agent in monitor (docs/design/WORKSPACE-MODE.md).
	// nil → enforce. In monitor the full decision is computed and recorded, and the call goes through.
	monitor func() bool
	// held: how the signed directive holds an agent, "block" | "hold" | "" (design/CONTAINMENT-ENFORCEMENT.md).
	held func(agent string) string
	// intel: the workspace's signed destination intel, enforced inline (intel.go). nil → none.
	intel *IntelCache
	// plans: planner-registered plans (plans.go). nil → plan ids are ignored.
	plans *planRegistry
}

const (
	layerQuarantine     = "L0:quarantine"
	rcAgentQuarantined  = "agent.quarantined"
	rcAgentHeld         = "agent.held"
	reasonAgentHeld     = "the agent is held by the SOC: every call waits for a person"
	reasonAgentQuarantd = "the agent is quarantined"
)

// bindIdentity settles whose decision this is. An authenticated caller (inbound token) IS its agent: a body
// naming another agent is refused (ok=false, the claim returned for the audit). Without inbound auth the
// body's identity stands, as before: one gateway serves many agents, and the per-tenant rate limit bounds
// a caller rotating names (design/GATEWAY-INBOUND-AUTH.md).
func bindIdentity(r *http.Request, req *Req) (claimed string, ok bool) {
	authed := inboundIdentity(r)
	if authed == "" {
		return "", true
	}
	if req.Identity != "" && req.Identity != authed {
		identityMismatch.Inc()
		return req.Identity, false
	}
	req.Identity = authed
	return "", true
}

// newAuthorizeHandler builds the /v1/authorize handler from d. The body is the
// exact composition the gateway runs in production, preserved ordering and all:
// method-check → readAuthorizeBody → limiter → kill-switch → scoreRisk →
// policyGet/fail-closed → decide → audit → writeJSON. Wrapped in failClosed so a
// panic anywhere becomes an audited BLOCK.
func newAuthorizeHandler(base authzDeps) http.HandlerFunc {
	return failClosed(base.tenant, func(w http.ResponseWriter, r *http.Request) {
		d := base // per request: an authenticated agent's own policy replaces the gateway agent's below
		start := time.Now()
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST only"})
			return
		}
		var req Req
		if ok := readAuthorizeBody(w, r, &req); !ok {
			return
		}
		claimed, bound := bindIdentity(r, &req)
		if !bound {
			dec := Decision{
				Verdict: "BLOCK", Layer: "L0:inbound-auth",
				Reason:     "the request names a different agent than its inbound token",
				ReasonCode: "inbound.identity_mismatch",
				Action:     req.Action, Identity: inboundIdentity(r), ClaimedIdentity: claimed,
			}
			dec.ID = newDecisionID(time.Now())
			dec.Ts = time.Now().UTC().Format(time.RFC3339)
			dec.Tenant = d.tenant
			audit(dec)
			recordAuthorize(dec.Verdict, start)
			writeJSON(w, 403, dec)
			return
		}
		// Rate limit check. Rejection is a 429 with Retry-After (seconds)
		// so a well-behaved SDK backs off; we audit the reject too so operators
		// see limit-hit events in the same feed as enforcement events.
		// Whose policy decides (design/GATEWAY-FLEET.md §2). An authenticated agent other than the gateway's is
		// decided under its own policy and approvals; without caller authentication the gateway serves one agent,
		// and the name in the body is only a claim (kept in the local audit).
		if authed := inboundIdentity(r); authed == "" && d.agent != "" && req.Identity != d.agent {
			if req.Identity != "" {
				claimed = req.Identity
			}
			req.Identity = d.agent
		} else if authed != "" && authed != d.agent && d.agents != nil {
			scoped, ok := d.forAgent(authed)
			if !ok {
				dec := Decision{
					Verdict: "BLOCK", Layer: "L0:fail-closed",
					Reason:     "no verified policy for this agent yet",
					ReasonCode: rcFailClosed, Action: req.Action, Identity: authed,
				}
				dec.Tenant = d.tenant
				dec = stampDecision(dec) // the caller and the audit see the same decision id
				audit(dec)
				failClosedTotal.Inc()
				recordAuthorize(dec.Verdict, start)
				writeJSON(w, 200, dec)
				return
			}
			d = scoped
		}
		out := d.authorizeOne(req, claimed, inboundMethod(r), start)
		if out.retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(out.retryAfter))
		}
		writeJSON(w, out.status, newAuthorizeResponse(out.dec))
	})
}

// authorizeOutcome is a decision and how to answer it: the HTTP status and, for a rate-limit refusal, Retry-After.
type authorizeOutcome struct {
	dec        Decision
	status     int
	retryAfter int
}

// forAgent is d deciding for `agent`: the same deps for the gateway's own agent, an authenticated agent's own policy
// and approvals otherwise (design/GATEWAY-FLEET.md §2). ok=false: no verified policy for that agent yet.
func (d authzDeps) forAgent(agent string) (authzDeps, bool) {
	if agent == "" || agent == d.agent || d.agents == nil {
		return d, true
	}
	sc, ok := d.agents.scope(agent)
	if !ok {
		return d, false
	}
	d.policyGet, d.policyOffline, d.sensGet, d.tuneGet = sc.policyGet, sc.policyOffline, sc.sensGet, sc.tuneGet
	d.allowances, d.agent = sc.allowances, sc.agent
	return d, true
}

// authorizeOne decides one call for d's agent, in the order /v1/authorize has always used: rate limit →
// kill switch → hold → ML risk → policy (fail closed) → plan → decide → intel → allowance → monitor → audit.
// Every path is audited here; the caller only writes the answer. Shared by /v1/authorize and the LLM-gateway
// guard (guard.go), so a tool call is decided the same way whichever door it came through.
func (d authzDeps) authorizeOne(req Req, claimed, authMethod string, start time.Time) authorizeOutcome {
	if d.limiter != nil && !req.dry {
		if ok, wait := d.limiter.Allow(d.tenant, req.Identity); !ok {
			secs := int(wait.Seconds())
			if secs < 1 {
				secs = 1
			}
			dec := Decision{
				Verdict: "BLOCK", Layer: "L0:rate-limit",
				Reason:     "rate limit exceeded",
				ReasonCode: "rate_limit.exceeded",
				Action:     req.Action, Identity: req.Identity, ClaimedIdentity: claimed,
			}
			dec.ID = newDecisionID(time.Now())
			dec.Ts = time.Now().UTC().Format(time.RFC3339)
			dec.Tenant = d.tenant
			dec = req.annotate(dec)
			if !req.dry {
				audit(dec)
			}
			rateLimitTotal.Inc()
			if !req.dry {
				recordAuthorize(dec.Verdict, start)
			}
			return authorizeOutcome{dec: dec, status: 429, retryAfter: secs}
		}
	}
	// Kill-switch short-circuit. If the tenant has flipped
	// enforcement_enabled=false, every request is ALLOWED, but STILL
	// audited so operators can see exactly what would have been blocked
	// while the switch was off. The layer/reason_code make the bypass
	// unmistakable in the audit trail: no L3/L4 decision was reached.
	if d.enforcementEnabled != nil && !d.enforcementEnabled() {
		dec := Decision{
			Verdict: "ALLOW", Layer: "L0:enforcement-disabled",
			Reason:     "kill-switch active: enforcement_enabled=false",
			ReasonCode: "enforcement.disabled",
			Action:     req.Action, Identity: req.Identity, ClaimedIdentity: claimed,
		}
		dec.ID = newDecisionID(time.Now())
		dec.Ts = time.Now().UTC().Format(time.RFC3339)
		dec.Tenant = d.tenant
		dec = req.annotate(dec)
		if !req.dry {
			audit(dec)
		}
		killSwitchAllow.Inc()
		if !req.dry {
			recordAuthorize(dec.Verdict, start)
		}
		return authorizeOutcome{dec: dec, status: 200}
	}
	// A held agent (quarantine, SOC hold) is held in monitor mode too: only the kill switch above outranks it.
	holdAll := false
	if d.held != nil {
		switch d.held(req.Identity) {
		case "block":
			dec := stampDecision(Decision{
				Verdict: "BLOCK", Layer: layerQuarantine, Reason: reasonAgentQuarantd,
				ReasonCode: rcAgentQuarantined, Action: req.Action, Identity: req.Identity, ClaimedIdentity: claimed,
			})
			dec.Tenant = d.tenant
			dec = req.annotate(dec)
			if !req.dry {
				audit(dec)
			}
			if !req.dry {
				recordAuthorize(dec.Verdict, start)
			}
			return authorizeOutcome{dec: dec, status: 200}
		case "hold":
			holdAll = true
		}
	}
	if s := scoreRisk(d.detector, req); s > req.Risk { // fuse advisory ML risk (only ever raises it)
		req.Risk = s
	}
	// Resolve effective caps + allow + env + policy_version.
	// When a policy bundle is loaded, the bundle's allowlist_hosts and env
	// override the boot-time env vars (a customer flipping their prod flag
	// or adding a Stripe host reaches enforcement within TTL, no restart).
	// Fail-CLOSED with rcFailClosed if the cache is stale beyond maxStale.
	effCaps, effAllow, effEnv, policyVersion := d.caps, d.allow, d.env, ""
	if d.policyGet != nil {
		c, a, e, v, ok := d.policyGet()
		if !ok {
			dec := Decision{
				Verdict: "BLOCK", Layer: "L0:fail-closed",
				Reason:     "policy cache stale past max_stale — control plane unreachable",
				ReasonCode: rcFailClosed,
				Action:     req.Action, Identity: req.Identity, ClaimedIdentity: claimed,
				PolicyVersion: v,
			}
			dec.ID = newDecisionID(time.Now())
			dec.Ts = time.Now().UTC().Format(time.RFC3339)
			dec.Tenant = d.tenant
			dec = req.annotate(dec)
			if !req.dry {
				audit(dec)
			}
			failClosedTotal.Inc()
			if !req.dry {
				recordAuthorize(dec.Verdict, start)
			}
			return authorizeOutcome{dec: dec, status: 200}
		}
		effCaps = c
		effAllow = a
		if e != "" {
			effEnv = e
		}
		policyVersion = v
	}
	var sensOv map[string]int
	if d.sensGet != nil {
		sensOv = d.sensGet()
	}
	var tun tuning
	if d.tuneGet != nil {
		tun = d.tuneGet()
	}
	// A plan the agent's planner registered (plans.go): a call matching an unused step is decided as planned.
	var plan *planRef
	planNote, step := "", -1
	if req.PlanID != "" && d.plans != nil {
		plan, planNote = d.plans.resolve(req.PlanID, req.Identity, req.Identity+mcpSessSep+"authorize"+mcpSessSep+req.Session)
		step = d.plans.stepFor(plan, req.Action, req.Args,
			planEnv{readOnly: readOnlyAction(sensOv, tun), known: tun.known, directory: tun.directory})
	}
	decideNow := func() Decision {
		dec := decideTuned(req, effCaps, effAllow, effEnv, sensOv, tun)
		dec = applyIntel(dec, d.intel, callHosts(req.Args), effAllow) // known-bad destinations, inline
		if holdAll && dec.Verdict == "ALLOW" {
			dec.Verdict, dec.Layer, dec.Reason, dec.ReasonCode = "STEP_UP", layerQuarantine, reasonAgentHeld, rcAgentHeld
		}
		return dec
	}
	req.planned = step >= 0
	if plan != nil {
		req.hasPlan, req.planActions = true, plan.rec.actions()
	}
	dec := decideNow()
	if req.planned && dec.Verdict == "ALLOW" {
		// A step runs once: only the call that takes it is planned; a racing repeat gets the ordinary rules.
		if took, err := d.plans.store.claim(plan.id, step, plan.expires); err == nil && took {
			dec.Planned, dec.Planner = true, plan.rec.Planner
		} else {
			req.planned = false
			dec = decideNow()
		}
	} // a planned call that doesn't run (a hold, a block) keeps its verdict and leaves the step free, as in the SDK
	dec.PlanID, dec.PlanNote = req.PlanID, planNote
	if dec.Verdict == "STEP_UP" {
		dec.CallFp = callFP(req.Action, req.Args)
		if !req.dry { // its exact values, for the approver's page (held.go): kept here, never sent anywhere
			dec = stampDecision(dec)
			heldCalls.remember(dec, req.Args)
		}
		if d.allowances != nil && req.Identity == d.agent { // allowances are per agent; never borrowed
			h := hold{Action: req.Action, ReasonCode: dec.ReasonCode, DestFp: dec.ToFp, CallFp: dec.CallFp, Tainted: dec.Tainted,
				CallOnly: dec.CallOnly}
			switch {
			case req.noAllowance: // the guard is refusing the answer anyway: an approval must not be spent on it
			case req.dry:
				if d.allowances.Peek(h, time.Now()) != nil {
					dec.Verdict = "ALLOW" // would be covered; nothing is spent in a dry run
				}
			default:
				dec = applyAllowance(dec, d.allowances, h)
			}
		}
	}
	dec.PolicyVersion = policyVersion
	if d.policyOffline != nil {
		dec.PolicyOffline = d.policyOffline()
	}
	dec.Auth = authMethod
	dec.ClaimedIdentity = claimed
	dec.ID = newDecisionID(time.Now())
	dec.Ts = time.Now().UTC().Format(time.RFC3339)
	dec.Tenant = d.tenant
	if d.monitor != nil && d.monitor() && !enforcedInMonitor(dec.ReasonCode) {
		dec.Mode = "monitor" // recorded with its real verdict: the control plane counts it as a would-block
	}
	dec = req.annotate(dec)
	if !req.dry {
		audit(dec) // structured decision log (ship to WORM/telemetry sink)
	}
	if !req.dry {
		recordAuthorize(dec.Verdict, start)
	}
	return authorizeOutcome{dec: callerView(dec), status: 200}
}

// enforcedInMonitor: the codes monitor never loosens (docs/design/WORKSPACE-MODE.md): a SOC hold, and a
// cloud metadata or link-local destination, an attack control like the egress dial guard.
func enforcedInMonitor(code string) bool {
	return code == rcAgentHeld || code == rcCloudMetadataDeny
}

// callerView is what the agent acts on. In monitor a BLOCK or STEP_UP goes through: the caller gets ALLOW
// with the verdict it would have had, while the audited decision keeps the real one.
func callerView(dec Decision) Decision {
	if dec.Mode == "monitor" && dec.Verdict != "ALLOW" {
		dec.ObservedVerdict, dec.Verdict = dec.Verdict, "ALLOW"
	}
	return dec
}

// draining flips on SIGTERM: /readyz fails so the load balancer / kube-proxy stops routing new
// requests here while in-flight ones finish. /healthz (liveness) stays green so the pod isn't killed.
var draining atomic.Bool

// shutdownDelay is how long to keep serving after SIGTERM before closing listeners. Kubernetes
// removes the pod from Service endpoints asynchronously; without this, rollouts drop requests.
func shutdownDelay() time.Duration {
	if v, err := strconv.Atoi(os.Getenv("XTROM_SHUTDOWN_DELAY_MS")); err == nil && v >= 0 && v <= 60000 {
		return time.Duration(v) * time.Millisecond
	}
	if onLambda() {
		return 0 // no load balancer to converge, and SIGTERM leaves ~2s before SIGKILL
	}
	return 5 * time.Second
}

// shutdownBudgets returns how long to drain requests and to flush telemetry after the delay.
func shutdownBudgets() (drain, flush time.Duration) {
	if onLambda() {
		return 700 * time.Millisecond, time.Second
	}
	return 10 * time.Second, 8 * time.Second
}

func onLambda() bool { return os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != "" }

// healthcheck is the container probe for distroless images (no shell, no curl): `gateway -healthcheck`.
func healthcheck() int {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + getenv("PORT", "8080") + "/healthz")
	if err != nil {
		return 1
	}
	drainClose(resp)
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(healthcheck())
	}
	// Standalone (no control plane): the tools this deployment may call. Unset allows none, so a
	// gateway started without policy denies every tool call instead of guessing a broad default.
	caps := set(getenv("XTROM_CAPS", ""))
	allow := set(getenv("XTROM_ALLOW", ""))
	env := getenv("XTROM_ENV", "prod")
	tenant := getenv("XTROM_TENANT", "default")
	detector := getenv("XTROM_DETECTOR_URL", "") // advisory probabilistic scoring (optional)
	if detector != "" {
		log.Printf("detection service → %s (advisory risk)", detector)
	}

	// Optional rate limiter (per-identity + per-tenant). Defaults tuned
	// so a normal agent loop passes freely; a runaway or compromised agent
	// gets capped without silently succeeding. Set XTROM_RATE_LIMIT_DISABLED=1
	// to disable entirely (useful for parity fuzz + benchmark harnesses).
	var limiter *Limiter
	if getenv("XTROM_RATE_LIMIT_DISABLED", "") != "1" {
		perID := atoiOr(getenv("XTROM_RPS_PER_IDENTITY", "100"), 100)
		perTenant := atoiOr(getenv("XTROM_RPS_PER_TENANT", "1000"), 1000)
		limiter = NewLimiter(float64(perID), float64(perTenant))
		if limiter != nil {
			log.Printf("rate limit → identity=%d rps · tenant=%d rps", perID, perTenant)
		}
	} else {
		log.Printf("rate limit → DISABLED (XTROM_RATE_LIMIT_DISABLED=1)")
	}

	// Optional PolicyCache. When XTROM_CONTROL_PLANE_URL + XTROM_AGENT are
	// set, the gateway polls the control plane for the current policy revision on
	// XTROM_POLICY_TTL_SECONDS (default 30s) and stamps every Decision with the
	// version that produced it. If the cache goes stale past XTROM_POLICY_MAX_STALE
	// (default 5m) AND the control plane is unreachable, the gateway fails CLOSED
	// on every request until the next successful refresh. Without a control plane the gateway runs
	// standalone (local runs and tests) on XTROM_CAPS / XTROM_ALLOW and stamps PolicyVersion="".
	var policyKey policyVerifier // verifies policy bundles, allowances and the settings directive
	var pcache *PolicyCache
	var acache *AllowanceCache // scoped approvals (allowances.go); needs the enrollment token
	var agents *agentPolicies  // other authenticated agents' policy and approvals (agent_policies.go)
	var intelCache *IntelCache // destination intel enforced inline (intel.go)
	gwAgent := ""
	stopRefresh := make(chan struct{})
	defer close(stopRefresh)
	if cpURL := getenv("XTROM_CONTROL_PLANE_URL", ""); cpURL != "" {
		agent := getenv("XTROM_AGENT", "")
		if agent == "" {
			log.Fatalf("XTROM_CONTROL_PLANE_URL set but XTROM_AGENT is empty — refusing to start")
		}
		if getenv("XTROM_ENROLLMENT_TOKEN", "") == "" {
			log.Fatalf("XTROM_CONTROL_PLANE_URL set but XTROM_ENROLLMENT_TOKEN is empty — the gateway pulls its policy " +
				"and directive with its gateway enrollment token; refusing to start")
		}
		ttl := time.Duration(atoiOr(getenv("XTROM_POLICY_TTL_SECONDS", "30"), 30)) * time.Second
		maxStale := time.Duration(atoiOr(getenv("XTROM_POLICY_MAX_STALE_SECONDS", "300"), 300)) * time.Second
		auth := "Bearer " + getenv("XTROM_ENROLLMENT_TOKEN", "") // the gateway's own credential (design/GATEWAY-FLEET.md)
		verifier, verr := loadPolicyVerifier(getenv)
		if verr != nil {
			log.Fatalf("policy signature verifier: %v — refusing to start", verr)
		}
		policyKey = verifier
		if verifier == nil {
			if !unsignedPolicyAllowed(getenv) {
				log.Fatalf("no XTROM_POLICY_VERIFY_KEY — refusing to load unverifiable policy from the control plane " +
					"(set it to the key from GET {control_plane}/v1/signing-keys; XTROM_LOCAL_DEV=1 only for local runs)")
			}
			log.Printf("WARN XTROM_LOCAL_DEV=1: policy signatures NOT verified — never run this in production")
		} else {
			log.Printf("policy signatures → verified (%s); unsigned or invalid bundles are rejected", verifier.Alg())
		}
		var err error
		// The last verified bundle survives a restart during an outage (design/OUTAGE-RESILIENCE.md).
		pcache, err = NewPersistentPolicyCache(cpURL, tenant, agent, auth, ttl, maxStale, verifier,
			getenv("XTROM_POLICY_CACHE_FILE", ""))
		if err != nil {
			// Fail-closed at boot. A gateway with no policy is a firewall that
			// doesn't know what it's protecting; refusing to serve is safer than
			// serving with empty enforcement.
			log.Fatalf("policy_cache: initial fetch failed — refusing to start: %v", err)
		}
		pcache.StartBackgroundRefresh(stopRefresh)
		log.Printf("policy cache → %s tenant=%s agent=%s ttl=%s max_stale=%s",
			cpURL, tenant, agent, ttl, maxStale)
		gwAgent = agent
		if tok := getenv("XTROM_ENROLLMENT_TOKEN", ""); tok != "" {
			// Same verifier, TTL and staleness as the policy: an approval reaches enforcement within one
			// TTL (sooner on a retry), and a stale or unverifiable bundle means no allowances apply.
			acache = NewAllowanceCache(cpURL, tenant, agent, tok, ttl, maxStale, verifier)
			if err := acache.Refresh(); err != nil {
				log.Printf("allowances: initial fetch failed (holds stay holds until it succeeds): %v", err)
			}
			acache.StartBackgroundRefresh(stopRefresh)
			log.Printf("allowances → scoped approvals honoured for agent=%s", agent)
		}
		// Destination intel, enforced inline (design/INLINE-INTEL.md): the last verified bundle is kept on disk.
		ifile := getenv("XTROM_INTEL_CACHE_FILE", "")
		if f := getenv("XTROM_POLICY_CACHE_FILE", ""); ifile == "" && f != "" {
			ifile = filepath.Join(filepath.Dir(f), "intel.json")
		}
		intelCache = NewIntelCache(cpURL, tenant, getenv("XTROM_ENROLLMENT_TOKEN", ""), verifier, ifile)
		if err := intelCache.Refresh(); err != nil {
			log.Printf("intel: initial fetch failed (enforcing the kept bundle, if any): %v", err)
		}
		intelCache.StartBackgroundRefresh(stopRefresh)
		egressIntel.Store(intelCache) // the egress dial guard checks resolved addresses too
		// Agents signed in with a caller token or an identity provider are decided under their own policy.
		dir := getenv("XTROM_POLICY_CACHE_DIR", "")
		if f := getenv("XTROM_POLICY_CACHE_FILE", ""); dir == "" && f != "" {
			dir = filepath.Join(filepath.Dir(f), "agents")
		}
		if dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				log.Printf("agent policy cache dir %s unusable (agents' policies won't survive a restart): %v", dir, err)
				dir = ""
			}
		}
		agents = newAgentPolicies(cpURL, tenant, getenv("XTROM_ENROLLMENT_TOKEN", ""), ttl, maxStale, verifier, dir,
			atoiOr(getenv("XTROM_MAX_AGENTS", ""), defaultMaxAgentCache))
	}

	if pcache == nil {
		log.Printf("standalone (no XTROM_CONTROL_PLANE_URL): %d tool(s) allowed by XTROM_CAPS, every other call is denied", len(caps))
	}

	// Kill-switch cache. Same TTL knobs as the policy cache; polled
	// independently from GET /v1/settings. Only wired when the control plane
	// URL is present (i.e. same opt-in gate as pcache) — env-only deployments
	// have no back channel, and env is not a runtime-flippable switch.
	var scache *SettingsCache
	if cpURL := getenv("XTROM_CONTROL_PLANE_URL", ""); cpURL != "" {
		ttl := time.Duration(atoiOr(getenv("XTROM_SETTINGS_TTL_SECONDS", "30"), 30)) * time.Second
		maxStale := time.Duration(atoiOr(getenv("XTROM_SETTINGS_MAX_STALE_SECONDS", "300"), 300)) * time.Second
		auth := "Bearer " + getenv("XTROM_ENROLLMENT_TOKEN", "") // the gateway's own credential (design/GATEWAY-FLEET.md)
		var err error
		scache, err = NewSettingsCache(cpURL, tenant, auth, ttl, maxStale, policyKey)
		if err != nil {
			log.Fatalf("settings_cache: init failed: %v", err)
		}
		// Agent sign-in from the console survives a restart during an outage (design/IDP-AGENT-IDENTITY.md §4).
		if f := getenv("XTROM_DIRECTIVE_CACHE_FILE", ""); f != "" && policyKey != nil {
			scache.signinFile = f
			if !scache.signinSeen {
				if err := scache.loadSigninFile(); err == nil {
					log.Printf("WARN settings_cache: control plane unreachable at start; agent sign-in from the last verified directive")
				}
			}
		}
		scache.StartBackgroundRefresh(stopRefresh)
		log.Printf("settings cache → %s tenant=%s ttl=%s max_stale=%s",
			cpURL, tenant, ttl, maxStale)
	}
	effectiveMode := func() string {
		if scache != nil && (!scache.Enabled() || scache.Monitor()) { // kill switch, or the workspace mode
			return "monitor"
		}
		return "enforce"
	}
	forcedEgress := newForcedEgressPosture()
	forcedEgress.logIfDegraded(effectiveMode() == "enforce")

	// telemetry: always audit to stdout; also stream to the control plane if configured.
	sinks := []Sink{LogSink{}}
	if turl := getenv("XTROM_TELEMETRY_URL", ""); turl != "" {
		sinks = append(sinks, NewHTTPSink(turl))
		log.Printf("telemetry export → %s", turl)
	}
	// D3a — report decisions via the SAME cross-plane interface as the SDK: POST /v1/ingest with an
	// enrollment-token Bearer. Opt-in via XTROM_ENROLLMENT_TOKEN (+ XTROM_CONTROL_PLANE_URL, which the
	// data-plane module already sets for the policy/settings caches). The control plane resolves the
	// tenant from the token, so an in-VPC gateway reports exactly like an in-process SDK.
	var ingest *IngestSink
	if tok := getenv("XTROM_ENROLLMENT_TOKEN", ""); tok != "" {
		cp := getenv("XTROM_CONTROL_PLANE_URL", "")
		if cp != "" {
			// Durable spool (ingest_spool.go): undelivered decisions survive restarts and outages up to the cap.
			var sp *spool
			if dir := getenv("XTROM_INGEST_SPOOL_DIR", ""); dir != "" {
				maxMB := int64(atoiOr(getenv("XTROM_INGEST_SPOOL_MAX_MB", "1024"), 1024))
				var err error
				if sp, err = newSpool(dir, newStreamID(), maxMB<<20); err != nil {
					log.Printf("ingest spool %s unusable, holding undelivered decisions in memory only: %v", dir, err)
					sp = nil
				} else {
					log.Printf("ingest spool → %s (cap %d MB); stopped gateways' batches are adopted", dir, maxMB)
				}
			}
			ingest = newIngestSinkSpooled(cp, tok, 50, 2*time.Second, sp)
			sinks = append(sinks, ingest)
			log.Printf("decision ingest → %s/v1/ingest (enrollment-token auth)", cp)
		} else {
			log.Printf("XTROM_ENROLLMENT_TOKEN set but XTROM_CONTROL_PLANE_URL empty — ingest disabled")
		}
	}
	// WORM S3 sink. Opt-in via XTROM_AUDIT_S3_BUCKET. Every enforcement
	// decision lands as an Object-Locked JSON object under the tenant prefix,
	// matching the Python S3WormAuditSink key layout byte-for-byte. Zero-egress
	// safe: writes go to a bucket the customer already owns.
	if bucket := getenv("XTROM_AUDIT_S3_BUCKET", ""); bucket != "" {
		prefix := getenv("XTROM_AUDIT_S3_PREFIX", "worm")
		retain := atoiOr(getenv("XTROM_AUDIT_RETAIN_DAYS", "30"), 30)
		pv := atoiOr(getenv("XTROM_POLICY_VERSION", "1"), 1)
		if ss := NewS3Sink(context.Background(), bucket, prefix, retain, tenant, getenv("XTROM_ENV", ""), pv); ss != nil {
			// Async sink for long-running processes (ECS/Fargate). Lambda
			// keeps the sync path (goroutines freeze after handler return).
			if getenv("XTROM_S3_SINK_ASYNC", "") == "1" {
				buf := atoiOr(getenv("XTROM_S3_SINK_BUFFER", "1024"), 1024)
				ss.StartAsync(buf)
				log.Printf("audit WORM sink → s3://%s/%s retain=%dd (async buf=%d)", bucket, prefix, retain, buf)
			} else {
				log.Printf("audit WORM sink → s3://%s/%s retain=%dd", bucket, prefix, retain)
			}
			sinks = append(sinks, ss)
		}
	}
	// Frozen OTel v1 span emission. Opt-in via XTROM_OTEL_STDOUT=1 for the
	// dev exporter; production wires XTROM_OTEL_OTLP_ENDPOINT to route to the
	// deployment's collector. Both paths route through the same AuditSpan
	// wire shape (parity with xtrom-engine/xtrom/telemetry/) so the
	// SIEM/Grafana consumer sees byte-identical attributes regardless of
	// whether the decision came from the Python or Go enforcement point.
	if getenv("XTROM_OTEL_STDOUT", "") == "1" {
		agent := getenv("XTROM_AGENT", tenant)
		if os := NewOTelSink(&stdoutSpanExporter{}, tenant, agent, getenv("XTROM_ENV", "")); os != nil {
			sinks = append(sinks, os)
			log.Printf("otel span → stdout (name=%s)", spanName)
		}
	}
	// OTLP/HTTP JSON exporter. Ships the exact same AuditSpan
	// across the wire to a customer collector. Buffered + non-blocking
	// (invariant #1). UNSAFE on Lambda (goroutines freeze); customers
	// enable it on the Fargate task, not the Lambda.
	if endpoint := getenv("XTROM_OTEL_OTLP_ENDPOINT", ""); endpoint != "" {
		agent := getenv("XTROM_AGENT", tenant)
		headers := parseOTLPHeaders(getenv("XTROM_OTEL_OTLP_HEADERS", ""))
		buf := atoiOr(getenv("XTROM_OTEL_OTLP_BUFFER", "512"), 512)
		if exp := NewOTLPHTTPExporter(endpoint, headers, buf); exp != nil {
			if os := NewOTelSink(exp, tenant, agent, getenv("XTROM_ENV", "")); os != nil {
				sinks = append(sinks, os)
				log.Printf("otel span → otlp %s (buf=%d)", endpoint, buf)
			}
		}
	}
	sinks = append(sinks, heartbeat) // counts every audited decision for the liveness heartbeat
	telemetry = NewMultiSink(sinks...)

	mux := http.NewServeMux()
	// Session state shared across replicas (design/GATEWAY-FLEET.md §3). Required with more than one replica (the
	// ECS module and Helm chart enforce it); misconfigured → refuse to start rather than split sessions silently.
	var shared *sharedState
	if su := getenv("XTROM_SESSION_STORE_URL", ""); su != "" {
		c, err := newSharedCrypto(getenv("XTROM_SESSION_STORE_KEY", ""))
		if err != nil {
			log.Fatalf("session store: %v — refusing to start", err)
		}
		rs, err := newRedisStore(su, unsignedPolicyAllowed(getenv))
		if err != nil {
			log.Fatalf("session store: %v — refusing to start", err)
		}
		shared = newSharedState(rs, c)
		heldCalls.shared = shared // held-call values for the approver's page, encrypted like session state
		go shared.watch(stopRefresh)
		log.Printf("session state → shared store (healthy=%v); sessions fail closed while it is unreachable", shared.ready())
		// Rate limits become the fleet's; while the store is down each task enforces its share.
		limiter.withShared(shared, atoiOr(getenv("XTROM_REPLICAS", "1"), 1))
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, forcedEgress.health(effectiveMode() == "enforce"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if draining.Load() {
			writeJSON(w, 503, map[string]string{"status": "draining"})
			return
		}
		if !shared.ready() { // sessions can't be shared: let the load balancer send traffic elsewhere
			writeJSON(w, 503, map[string]string{"status": "session_store_unreachable"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ready"})
	})
	// Prometheus scrape target. No auth: standard practice for
	// in-cluster /metrics endpoints, and it exposes ZERO customer data — only
	// aggregate operational counters. It shares the gateway port, so scope it
	// with the chart's opt-in NetworkPolicy (networkPolicy.from) or a VPC SG.
	initMetrics()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		if forcedEgressVerified != nil {
			if forcedEgress.verified() {
				forcedEgressVerified.Set(1)
			} else {
				forcedEgressVerified.Set(0)
			}
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		metrics.Write(w)
	})
	// Posted by the egress conformance check (xtrom-gateway/scripts/verify_egress.py); needs the admin token, else 404.
	adminToken := getenv("XTROM_ADMIN_TOKEN", "")
	mux.HandleFunc("/v1/admin/forced-egress-attestation", func(w http.ResponseWriter, r *http.Request) {
		if len(adminToken) < minAdminTokenLen {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		adminOnly(adminToken, http.MethodPost, adminForcedEgressHandler(forcedEgress))(w, r)
	})
	// Inbound authentication (design/GATEWAY-INBOUND-AUTH.md): per-agent bearer tokens, hashes in a mounted
	// file. Asked for but unusable → refuse to start rather than serve unauthenticated.
	var inbound *inboundAuth
	// Agents may also sign in with the company's identity provider (design/IDP-AGENT-IDENTITY.md).
	idp, ierr := loadEnvIdP(getenv, stopRefresh)
	if ierr != nil {
		log.Printf("FATAL identity provider sign-in: %v — refusing to start without the authentication it was configured for", ierr)
		os.Exit(2)
	}
	// Managed: issuers, links and keys come from the console in the signed directive, not the environment.
	if getenv("XTROM_INBOUND_IDP", "") == "managed" {
		if idp != nil || scache == nil || policyKey == nil {
			log.Printf("FATAL XTROM_INBOUND_IDP=managed needs the control plane and XTROM_POLICY_VERIFY_KEY, " +
				"and can't be combined with XTROM_INBOUND_ISSUER")
			os.Exit(2)
		}
		idp = newIdPVerifier()
		scache.SetSigninHook(idp.replaceAll)
	}
	if path := getenv("XTROM_INBOUND_TOKENS_FILE", ""); path != "" {
		a, err := loadInboundAuth(path)
		if err != nil {
			log.Printf("FATAL %v — refusing to start without the inbound authentication it was configured for", err)
			os.Exit(2)
		}
		inbound = a
		log.Printf("inbound auth → /v1/authorize and /mcp require a per-agent token (%s)", path)
	} else if text := getenv("XTROM_INBOUND_TOKENS", ""); text != "" {
		a, err := loadInboundAuthInline(text)
		if err != nil {
			log.Printf("FATAL %v — refusing to start without the inbound authentication it was configured for", err)
			os.Exit(2)
		}
		inbound = a
		log.Printf("inbound auth → /v1/authorize and /mcp require a per-agent token (XTROM_INBOUND_TOKENS)")
	} else if idp != nil {
		inbound = &inboundAuth{}
	} else {
		// Secure by default: without per-agent tokens any workload that can reach the gateway can have its
		// decisions recorded as any agent. Running that way is an explicit choice, never a default.
		if !inboundOffAllowed(getenv) {
			log.Printf("FATAL no XTROM_INBOUND_TOKENS_FILE or XTROM_INBOUND_TOKENS — refusing to start without caller authentication " +
				"(set XTROM_INBOUND_AUTH=off to run without it, e.g. a single-tenant sidecar; see design/GATEWAY-INBOUND-AUTH.md)")
			os.Exit(2)
		}
		log.Printf("WARN inbound auth off (XTROM_INBOUND_AUTH=off): any workload that can reach this gateway can call " +
			"it as any agent; the console shows this gateway as unauthenticated")
	}
	inboundMode := "token"
	if inbound == nil {
		inboundMode = "off"
	} else if idp != nil {
		inbound.idp, inboundMode = idp, "idp"
		if pub := strings.TrimRight(getenv("XTROM_PUBLIC_URL", ""), "/"); pub != "" {
			inbound.resourceMetadata = pub + "/.well-known/oauth-protected-resource"
		}
		mux.HandleFunc("/.well-known/oauth-protected-resource", protectedResourceMetadata(idp))
		iss, aud := idp.issuerList()
		log.Printf("inbound auth → agents may sign in with %v (audience %s)", iss, aud)
	}
	// P?.? — The live /v1/authorize composition (rate-limit → kill-switch →
	// policy-cache-fail-closed → decide) is built here from the boot-time locals
	// and registered via newAuthorizeHandler. The handler itself is extracted and
	// cache-agnostic (see authzDeps) so the composition is integration-testable;
	// all pcache-specific plumbing (background-refresh kick) stays in this closure.
	d := authzDeps{
		tenant:   tenant,
		detector: detector,
		limiter:  limiter,
		caps:     caps,
		allow:    allow,
		env:      env,
	}
	// enforcementEnabled: nil → always enforce (fail-safe). Only wired when a
	// settings cache exists, matching the original `scache != nil && !scache.Enabled()`.
	if scache != nil {
		d.enforcementEnabled = scache.Enabled
		d.monitor = scache.Monitor
		d.held = scache.Held
	}
	// policyGet: nil → use the static boot-time caps/allow/env. When a policy
	// cache exists, this closure returns its bundle AND preserves the in-handler
	// best-effort background-refresh optimization (hot path never blocks). The
	// fail-closed-on-!ok branch stays IN the handler, using the returned version.
	if pcache != nil {
		d.policyGet = func() (caps, allow map[string]bool, env, version string, ok bool) {
			c, a, e, v, ok := pcache.GetBundle()
			if ok && !pcache.Fresh() {
				pcache.KickRefresh() // single-flight, spaced; the hot path never blocks
			}
			return c, a, e, v, ok
		}
		d.sensGet = pcache.Sensitivity
		d.tuneGet = pcache.Tuning
		d.policyOffline = func() bool {
			s, _ := pcache.PolicyState() // "expired" never decides: those calls fail closed
			return s == "offline"
		}
	}
	if pcache == nil {
		// Standalone (no control plane): what prompts may carry to the model, from the environment, as XTROM_CAPS sets
		// the capabilities. Ignored with a control plane, whose signed policy decides.
		if tun, err := standaloneDLPTuning(getenv); err != nil {
			log.Fatalf("%v — refusing to start", err)
		} else if tun != nil {
			d.tuneGet = func() tuning { return *tun }
		}
	}
	d.allowances, d.agent, d.agents, d.intel = acache, gwAgent, agents, intelCache
	// Plans (plans.go, docs/design/GATEWAY-PLANS.md): registered by a signed-in planner the agent's policy names,
	// kept with the session state (shared across replicas when the session store is configured).
	var pstore planStore = newMemPlans()
	if shared != nil {
		pstore = &sharedPlans{st: shared, tenant: tenant}
	}
	plans := &planRegistry{store: pstore, planners: func(agent string) ([]string, bool) {
		if agent == gwAgent && pcache != nil {
			return pcache.Planners()
		}
		if agents != nil && agent != gwAgent {
			if sc, ok := agents.scope(agent); ok && sc.plannersGet != nil {
				return sc.plannersGet()
			}
		}
		return nil, false // standalone or unknown agent: no signed policy names a planner
	}}
	plans.limiter = limiter
	d.plans = plans
	mux.Handle("/v1/plans", requireInbound(inbound, plans.handler(tenant)))
	mux.Handle("/v1/authorize", requireInbound(inbound, newAuthorizeHandler(d)))
	// An approver's view of a held call's exact values (held.go). Not behind agent sign-in: a link signed by the
	// control plane for one approver, one call and 15 minutes is the credential; without a policy key, no page.
	mux.Handle("/v1/held/", newHeldHandler(heldCalls, func() policyVerifier { return policyKey }, tenant))

	// wireMCP gives an MCP decision point the same live policy, kill switch, monitor mode, approvals and
	// tool-integrity reporting as /v1/authorize (the /mcp proxy and the AgentCore hook).
	wireMCP := func(px *MCPProxy) *MCPProxy {
		if shared != nil {
			px.shared = newSharedSessions(shared, tenant, px.allow)
			px.tools.firstSeen = firstSeenPins(shared, tenant, px.tools.server)
			px.conts = newContinuations(shared, tenant) // a retry may reach any replica
		}
		px.policyGet, px.policyOffline = d.policyGet, d.policyOffline // stale policy fails MCP calls closed too
		px.tuneGet, px.sensGet = d.tuneGet, d.sensGet                 // the policy's tuning reaches MCP and AgentCore calls too
		px.plans = plans
		px.caps = caps
		px.allowances, px.agent, px.agents, px.intel = acache, gwAgent, agents, intelCache
		px.detector = detector // advisory ML risk for MCP and AgentCore calls too (only ever raises it)
		if scache != nil {     // same kill-switch as /v1/authorize — break-glass must reach MCP agents too
			px.enforcementEnabled = scache.Enabled
			px.monitor = scache.Monitor
			px.held = scache.Held // and the same quarantines and SOC holds
		}
		if ingest != nil {
			px.tools.emit = ingest.EmitEvent
		}
		return px
	}
	// MCP proxy mode — transparent drop-in interception (zero agent code changes).
	var mcpProxy *MCPProxy
	if up := getenv("XTROM_MCP_UPSTREAM", ""); up != "" {
		// Upstream reachability preflight. If the agent host can reach the
		// MCP upstream directly (bypassing the gateway), then the whole enforcement
		// promise is theatrical — the agent could just skip us. We can't check the
		// agent's network from here, but we CAN log the intent loudly and refuse to
		// start if the operator explicitly asks us to be strict about it.
		// The signal a customer's SecOps looks for: this log line at boot.
		log.Printf("MCP-PREFLIGHT: upstream=%s — verify agent subnet CANNOT reach this host directly; "+
			"the gateway is only meaningful if it's the ONLY egress path to MCP", up)
		if getenv("XTROM_MCP_STRICT", "") == "1" {
			// Strict mode: probe the upstream ourselves. If it responds to a raw
			// probe from the gateway's own network, we log CRITICAL — this doesn't
			// prove the agent can reach it too, but it's the smoke test. A real
			// deployment behind a customer-VPC egress firewall would answer NO here.
			ok := mcpPreflightProbe(up, 500*time.Millisecond)
			if ok {
				log.Printf("CRITICAL MCP-PREFLIGHT: upstream %s is directly reachable from the gateway host — "+
					"a colocated agent may bypass enforcement. Refusing to start (XTROM_MCP_STRICT=1).", up)
				os.Exit(2)
			}
			log.Printf("MCP-PREFLIGHT-OK: upstream %s not directly reachable from gateway (strict mode)", up)
		}
		mcpProxy = wireMCP(NewMCPProxy(up, allow))
		mux.Handle("/mcp", requireInbound(inbound, mcpProxy))
		log.Printf("MCP proxy enabled → upstream %s (tool integrity: %s)", up, mcpProxy.tools.mode)
		if registerAdmin(mux, adminToken, mcpProxy.tools) {
			log.Printf("MCP tool review → GET /v1/admin/mcp-tools (admin token required)")
		} else if adminToken != "" {
			log.Printf("WARN XTROM_ADMIN_TOKEN shorter than %d chars — tool review endpoint disabled", minAdminTokenLen)
		}
	}
	// Amazon Bedrock AgentCore: the gateway's REQUEST and RESPONSE interceptors call this through a thin Lambda
	// (cmd/agentcore-hook; design/AGENTCORE-INTERCEPTOR.md). Same decisions, sessions and tool pins as /mcp.
	if getenv("XTROM_AGENTCORE_HOOK", "") == "1" {
		hookProxy := mcpProxy
		if hookProxy == nil {
			hookProxy = wireMCP(NewMCPProxy("", allow))
		}
		// Only the interceptor's own caller token may use the hook; required whenever callers authenticate.
		hookCaller := strings.TrimSpace(getenv("XTROM_AGENTCORE_HOOK_CALLER", ""))
		if inbound != nil && hookCaller == "" {
			log.Fatal("XTROM_AGENTCORE_HOOK=1 needs XTROM_AGENTCORE_HOOK_CALLER: the identity of the interceptor's caller token")
		}
		mux.Handle("/v1/hooks/agentcore", requireInbound(inbound, agentcoreHook(hookProxy, inbound, hookCaller)))
		log.Printf("AgentCore hook → POST /v1/hooks/agentcore (tool integrity: %s)", hookProxy.tools.mode)
	}
	// LLM gateways (guard.go, docs/design/LLM-GATEWAY-GUARD.md): LiteLLM's Generic Guardrail API posts each model
	// call here before and after the model; every tool call in the answer is decided as on /v1/authorize.
	if kinds := set(getenv("XTROM_LLM_GUARD", "")); len(kinds) > 0 {
		for k := range kinds {
			if k != guardViaLiteLLM && k != guardViaPortkey {
				log.Fatalf("XTROM_LLM_GUARD=%s: supported: litellm, portkey — refusing to start", logSafe(k))
			}
		}
		agents, err := parseGuardAgents(getenv("XTROM_LLM_GUARD_AGENTS", ""))
		if err != nil {
			log.Fatalf("%v — refusing to start", err)
		}
		// The LLM gateway reports which of its keys made a call, and that picks the agent's policy: only its own
		// caller token may post, so caller authentication is required (a local run may skip it).
		caller := strings.TrimSpace(getenv("XTROM_LLM_GUARD_CALLER", ""))
		if inbound == nil && getenv("XTROM_LOCAL_DEV", "") != "1" {
			log.Fatal("XTROM_LLM_GUARD needs caller authentication (XTROM_INBOUND_TOKENS or an identity provider) and " +
				"XTROM_LLM_GUARD_CALLER: anyone reaching the guard could otherwise pick any agent's policy — refusing to start")
		}
		if inbound != nil && caller == "" {
			log.Fatal("XTROM_LLM_GUARD needs XTROM_LLM_GUARD_CALLER: the identity of the LLM gateway's caller token — refusing to start")
		}
		guardProxy := mcpProxy
		if guardProxy == nil {
			guardProxy = wireMCP(NewMCPProxy("", allow))
		}
		g := &llmGuard{p: guardProxy, d: d, agents: agents, caller: caller, authOn: inbound != nil}
		if kinds[guardViaLiteLLM] {
			mux.Handle("/v1/guard/litellm/beta/litellm_basic_guardrail_api", requireInbound(inbound, liteLLMGuard(g)))
			log.Printf("LLM guard → LiteLLM: POST /v1/guard/litellm/beta/litellm_basic_guardrail_api (api_base …/v1/guard/litellm; mode pre_call and post_call)")
		}
		if kinds[guardViaPortkey] {
			mux.Handle("/v1/guard/portkey/", requireInbound(inbound, portkeyGuard(g)))
			log.Printf("LLM guard → Portkey: POST /v1/guard/portkey/<agent> (before and after hooks, deny: true, failOnError: true)")
		}
	}

	// Just-in-time AWS credentials (jit.go, design/JIT-BROKER.md): roles come only from the customer's own
	// configuration; an agent must sign in; every grant is reported to the ledger, and revocations come back.
	if raw := getenv("XTROM_JIT_ROLES", ""); raw != "" {
		roles, err := parseJITRoles(raw)
		if err != nil {
			log.Fatalf("%v — refusing to start", err)
		}
		if inbound == nil {
			log.Fatalf("XTROM_JIT_ROLES needs caller authentication: credentials are issued only to a signed-in agent — refusing to start")
		}
		if ingest == nil {
			log.Fatalf("XTROM_JIT_ROLES needs XTROM_CONTROL_PLANE_URL and XTROM_ENROLLMENT_TOKEN: every grant is reported and revocable — refusing to start")
		}
		awsCfg, err := config.LoadDefaultConfig(context.Background())
		if err != nil {
			log.Fatalf("jit: AWS configuration: %v — refusing to start", err)
		}
		var held func(string) string
		if scache != nil {
			held = scache.Held
		}
		broker := newJITBroker(roles, sts.NewFromConfig(awsCfg), iam.NewFromConfig(awsCfg), ingest.EmitEvent, held,
			getenv("XTROM_CONTROL_PLANE_URL", ""), getenv("XTROM_ENROLLMENT_TOKEN", ""))
		if shared != nil {
			broker.lock = sharedRoleLock(shared)
		}
		broker.start(stopRefresh)
		mux.Handle("/v1/credentials", requireInbound(inbound, broker.handler()))
		log.Printf("JIT credentials → POST /v1/credentials (%d agent(s) configured)", len(roles))
	}

	// Signals v2 — mediator heartbeat + durable MCP tool pins, on the same enrollment-token channel
	// as decision ingest. Without a heartbeat, "no blocks" and "enforcement is down" look identical.
	var dpLoop *dataPlaneLoop
	if ingest != nil {
		loop := &dataPlaneLoop{sink: ingest, cpURL: getenv("XTROM_CONTROL_PLANE_URL", ""),
			token: getenv("XTROM_ENROLLMENT_TOKEN", ""), every: heartbeatInterval(),
			instance: newInstanceID(), client: newCPClient(5 * time.Second), forced: forcedEgress,
			inboundAuth: inboundMode, heldView: heldViewURL(getenv("XTROM_PUBLIC_URL", ""), policyKey != nil)}
		dpLoop = loop
		loop.mode = effectiveMode
		if pcache != nil {
			loop.policyVer = func() string { _, v, _ := pcache.Get(); return v }
			loop.policyState = pcache.PolicyState
			loop.policyAgent = getenv("XTROM_AGENT", "")
		}
		if mcpProxy != nil {
			loop.tools = mcpProxy.tools
		}
		go loop.run()
		log.Printf("mediator heartbeat → every %s (instance %s)", loop.every, loop.instance)
	}

	// T2 — Transparent egress-proxy interceptor (deployment-agnostic MANDATORY baseline).
	// When XTROM_EGRESS_PROXY_LISTEN is set (e.g. ":8081"), start a forward proxy on that
	// address in its own goroutine, alongside the /v1/authorize server. An un-instrumented
	// agent sets HTTP(S)_PROXY to this address; every outbound call then physically transits
	// the proxy, which adjudicates it through decide() + a deny-by-default destination
	// allowlist and only forwards ALLOWed calls. Enforcement is MANDATORY for any agent whose
	// egress is network-forced through it. Unset → this whole block is skipped (no behavior
	// change for existing deployments).
	var esrv *http.Server
	if egressAddr := getenv("XTROM_EGRESS_PROXY_LISTEN", ""); egressAddr != "" {
		// Deny-by-default egress unless explicitly disabled. XTROM_EGRESS_ALLOWLIST_ONLY=0
		// opens egress to ANY host and relies on decide()'s secret/scope/risk rules alone —
		// that is NOT the mandatory baseline and should only be used knowingly.
		allowlistOnly := getenv("XTROM_EGRESS_ALLOWLIST_ONLY", "1") != "0"
		// The internal network and this host are refused at the socket (even for an allowlisted name that
		// resolves into it) unless the operator opens a range for agents that must reach internal services.
		if err := setEgressPrivateCIDRs(getenv("XTROM_EGRESS_PRIVATE_CIDRS", "")); err != nil {
			log.Fatalf("%v — refusing to start", err)
		}
		if len(egressPrivateOpen) > 0 {
			log.Printf("egress proxy → internal ranges opened: %v", egressPrivateOpen)
		}
		ep := NewEgressProxy(caps, allow, env, tenant, allowlistOnly)
		// Same live policy as /v1/authorize: a console change reaches the proxy within the cache
		// TTL, not at the next restart.
		ep.policyGet, ep.sensGet = d.policyGet, d.sensGet
		ep.monitor = d.monitor
		ep.agent, ep.intel = gwAgent, intelCache
		esrv = &http.Server{
			Addr:              egressAddr,
			Handler:           ep,
			ReadHeaderTimeout: readHeaderTimeout,
			IdleTimeout:       idleTimeout,
			MaxHeaderBytes:    maxHeaderBytes,
			// NOTE: no ReadTimeout/WriteTimeout here — a CONNECT tunnel and streamed
			// forwards are long-lived by design; the per-request body cap + the forward/dial
			// timeouts in NewEgressProxy are the DoS bounds instead.
		}
		// LOUD boot line: the force-through requirement is a DEPLOYMENT property, not a code
		// property. The proxy is the enforcement POINT; network segmentation is the FORCE.
		log.Printf("EGRESS-PROXY up on %s (allowlistOnly=%v, allowlist=%d) — MANDATORY only if the "+
			"agent's egress is NETWORK-FORCED through here: deny ALL direct egress (SG/NACL/egress-firewall/"+
			"netns) so this proxy is the ONLY route out. HTTPS is enforced at the destination-host level via "+
			"CONNECT; body/secret inspection on HTTPS requires TLS MITM (not enabled).", egressAddr, allowlistOnly, len(allow))
		go func() {
			if err := esrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Fatalf("egress proxy failed: %v", err)
			}
		}()
	}

	addr := ":" + getenv("PORT", "8080")
	log.Printf("xtrom-gateway up on %s (env=%s, caps=%d, allowlist=%d)", addr, env, len(caps), len(allow))
	// Slowloris + DoS hardening: never use http.ListenAndServe directly. A
	// bare server has NO timeouts — an attacker can hold connections open
	// forever, drip-feeding a byte per minute, and each one costs a goroutine.
	// Timeouts + header cap keep the data-plane responsive under attack.
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadTimeout:       readTimeout,
		ReadHeaderTimeout: readHeaderTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigc:
		// Order matters: stop taking traffic → let routing converge → finish in-flight requests →
		// deliver their decisions → only then say "stopped". Total stays under the default 30s
		// termination grace (k8s terminationGracePeriodSeconds / ECS stopTimeout).
		delay := shutdownDelay()
		log.Printf("received %s, draining (%s) then shutting down", sig, delay)
		draining.Store(true)
		time.Sleep(delay)
		drainFor, flushFor := shutdownBudgets()
		ctx, cancel := context.WithTimeout(context.Background(), drainFor)
		defer cancel()
		_ = srv.Shutdown(ctx)
		if esrv != nil {
			_ = esrv.Shutdown(ctx)
		}
		if dpLoop != nil {
			if !dpLoop.stopBeat("stopped", flushFor) {
				log.Printf("WARN shutdown: telemetry not fully delivered (counted as dropped)")
			}
		}
	case err := <-errc:
		log.Fatal(err)
	}
}

// scoreRisk asks the detection service to score the UNTRUSTED content in a request. It's ADVISORY:
// a short timeout and any error returns 0.0, so a slow/down detector never blocks or delays enforcement
// (the deterministic layers still decide). The returned score only ever RAISES fused risk, never lowers it.
var detectorClient = &http.Client{Timeout: 300 * time.Millisecond}

func scoreRisk(url string, r Req) float64 {
	return scoreArgs(url, r.Args)
}

// scoreArgs asks the detector about a call's UNTRUSTED argument text (the same for /v1/authorize, the MCP
// proxy and the AgentCore hook). Arguments are joined in name order, so the same call sends the same text
// (and hits the detector's content-hash cache). Nothing untrusted → no call, score 0.
func scoreArgs(url string, args map[string]Arg) float64 {
	if url == "" {
		return 0
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		if a := args[k]; a.Trust == "UNTRUSTED" && a.Value != "" {
			parts = append(parts, a.Value)
		}
	}
	if len(parts) == 0 {
		return 0 // nothing untrusted to score
	}
	body, _ := json.Marshal(map[string]string{"text": strings.Join(parts, " ")})
	req, err := http.NewRequest(http.MethodPost, url+"/score", bytes.NewReader(body))
	if err != nil {
		return 0
	}
	req.Header.Set("content-type", "application/json")
	// SigV4-sign when AWS creds exist (the detector's Function URL is IAM-auth in the data plane);
	// a no-op locally/compose. Advisory + fail-safe regardless.
	signDetectorRequest(req, body)
	resp, err := detectorClient.Do(req)
	if err != nil {
		return 0 // fail-safe: detection down → rely on deterministic enforcement
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0
	}
	var out struct {
		Score float64 `json:"score"`
	}
	// Advisory-response DoS defense: even if the detector container is
	// compromised or misconfigured, cap the body we read. 8 KiB is plenty
	// for {score,label,layer,explain,model_version}.
	if json.NewDecoder(io.LimitReader(resp.Body, maxDetectorBytes)).Decode(&out) != nil {
		return 0
	}
	return out.Score
}

// mcpPreflightProbe — best-effort probe of whether the configured MCP
// upstream is reachable from the gateway host. This does NOT prove the agent
// subnet can (that requires a customer-side network audit), but it's a smoke
// test: in a properly-segmented deployment, the gateway is the only hop with a
// route to the upstream — so reachability from a bastion / same subnet as the
// agent SHOULD be denied by a customer firewall. If the gateway host itself
// can't reach it, then a colocated agent almost certainly can't either.
// Any TCP-level success (even an HTTP error status) counts as reachable.
func mcpPreflightProbe(upstream string, timeout time.Duration) bool {
	client := &http.Client{Timeout: timeout}
	// A GET / that returns any HTTP response = the TCP path is open. Network
	// errors (unreachable / refused / timeout) = the path is closed.
	resp, err := client.Get(upstream)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// failClosed recovers any panic in the authorize path and returns an AUDITED BLOCK — a security
// gateway must never answer a crash with anything an agent could read as "proceed".
func failClosed(tenant string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// The request may not have been read when the panic hit, so the call is recorded as "unknown":
				// the control plane refuses a decision without an action or identity, and this block must reach it.
				dec := Decision{
					ID: newDecisionID(time.Now()),
					Ts: time.Now().UTC().Format(time.RFC3339), Tenant: tenant,
					Identity: "unknown", Action: "unknown",
					Verdict: "BLOCK", Layer: "L0:fail-closed", ReasonCode: rcFailClosed,
					Reason: fmt.Sprintf("gateway panic — failing closed: %v", rec),
				}
				audit(dec)
				log.Printf("PANIC recovered, failed closed: %v", rec)
				writeJSON(w, 200, dec) // 200 + BLOCK verdict = unambiguous deny
			}
		}()
		h(w, r)
	}
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// atoiOr parses an int with a fallback — used for env-based config knobs where
// a bad value should silently degrade to the safe default (loud panic on config
// typos is worse than a working default; ops will see the actual TTL in logs).
func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 {
		return n
	}
	return def
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("content-type", "application/json")
	// Defense-in-depth: prevent MIME sniffing + intermediate caches storing
	// audit-adjacent responses. Matches the Python services' response contract.
	w.Header().Set("x-content-type-options", "nosniff")
	w.Header().Set("cache-control", "no-store")
	// HSTS: pin every subsequent request from this client to HTTPS for a year.
	// includeSubDomains + preload are safe because api.<env>.xtrom.ai and every
	// subdomain we serve are HTTPS-only in every environment. This defends SDKs
	// against active downgrade attacks (e.g. hostile Wi-Fi rewriting the URL).
	w.Header().Set("strict-transport-security", "max-age=31536000; includeSubDomains; preload")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// readAuthorizeBody parses a POST /v1/authorize request body into req and returns
// true iff the caller should proceed. On failure it has already written a proper
// response (413 too-large, 400 malformed) and returned false.
//
// DoS defense: MaxBytesReader enforces the cap BEFORE the JSON decoder allocates.
// This is the last line of defense between the network and the enforcement
// engine's memory, so the cap is a compile-time-visible package var.
func readAuthorizeBody(w http.ResponseWriter, r *http.Request, req *Req) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(req); err != nil {
		if _, ok := err.(*http.MaxBytesError); ok {
			writeJSON(w, 413, map[string]string{"error": "request body too large"})
			return false
		}
		writeJSON(w, 400, map[string]string{"error": "invalid json"})
		return false
	}
	return true
}
