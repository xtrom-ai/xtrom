// Continuing a tool call the server asked to finish with input (MCP 2026-07-28 multi round-trip requests).
//
// A server that needs input mid-call (a form for the user, a completion from the client's model) answers tools/call
// with resultType "input_required", inputRequests and an opaque requestState. The client gathers the input and
// sends the same tools/call again, with a new JSON-RPC id, its inputResponses and the requestState echoed back.
//
// To the gateway the retry is a second call with the same arguments. Decided afresh it can be held although its first
// round was allowed: a single-use "this exact call" approval was spent on the first round, and the server's input
// request entered the session as untrusted text. So a round the gateway allowed and the server answered with
// input_required arms one continuation, bound to:
//   - the same session (agent and conversation), and the same call fingerprint (tool and exact arguments, keyed
//     HMAC: arguments that change are a different call);
//   - the requestState the server returned (its SHA-256), echoed back exactly; or, when the server returned none,
//     a retry that carries inputResponses;
//   - a short TTL, single use, and at most contMaxRounds rounds per call.
//
// A continuation only turns a hold (STEP_UP) into an allow. Blocks, the kill switch, quarantines, tool integrity and
// every hard rule still decide each round. With a shared store the continuation lives there, so the retry may reach
// any replica, and taking it is atomic across them; when the store is down the retry is decided afresh (held).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"sync"
	"time"
)

const (
	contTTL        = 10 * time.Minute
	contMaxRounds  = 8
	contMax        = 10000
	rcContinuation = "approval.continuation"
)

type contItem struct {
	At          time.Time `json:"at"`
	Round       int       `json:"round"` // rounds allowed so far for this call
	State       string    `json:"state"` // SHA-256 of the requestState the server returned ("" → none returned)
	AllowanceID string    `json:"allowance_id,omitempty"`
}

type continuations struct {
	mu     sync.Mutex
	items  map[string]contItem
	shared *sharedState
	tenant string
	now    func() time.Time
}

func newContinuations(st *sharedState, tenant string) *continuations {
	return &continuations{items: map[string]contItem{}, shared: st, tenant: tenant, now: time.Now}
}

func contKey(sess, fp string) string { return sess + "\x00" + fp }

func stateHash(s string) string {
	if s == "" {
		return ""
	}
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func (c *continuations) storeKey(k string) string {
	return c.shared.crypto.name("mcp-continuation", c.tenant+"\x00"+k)
}

// arm records that the round just allowed for (sess, fp) asked for input.
func (c *continuations) arm(sess, fp string, it contItem) {
	if c == nil || fp == "" || it.Round >= contMaxRounds {
		return
	}
	it.At = c.now()
	k := contKey(sess, fp)
	if c.shared != nil {
		if !c.shared.up() {
			return // no shared store: the retry is decided afresh, wherever it lands
		}
		b, _ := json.Marshal(it)
		key := c.storeKey(k)
		ctx, cancel := c.shared.ctx()
		c.shared.failed(c.shared.store.put(ctx, key, c.shared.crypto.seal(key, b), contTTL))
		cancel()
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) >= contMax {
		c.sweepLocked()
		if len(c.items) >= contMax {
			return // full of live continuations: decide the retry afresh rather than evict one
		}
	}
	c.items[k] = it
}

func (c *continuations) sweepLocked() {
	cut := c.now().Add(-contTTL)
	for k, it := range c.items {
		if it.At.Before(cut) {
			delete(c.items, k)
		}
	}
}

// take consumes the continuation for (sess, fp) if the retry proves it: the echoed requestState matches, or the
// server returned none and the retry carries inputResponses. A continuation that doesn't match is consumed anyway
// (one try per round).
func (c *continuations) take(sess, fp string, r retryProof) (contItem, bool) {
	if c == nil || fp == "" || !r.retry() {
		return contItem{}, false
	}
	k := contKey(sess, fp)
	var it contItem
	if c.shared != nil {
		if !c.shared.up() {
			return contItem{}, false
		}
		key := c.storeKey(k)
		ctx, cancel := c.shared.ctx()
		b, err := c.shared.store.take(ctx, key)
		cancel()
		if err != nil {
			c.shared.failed(err)
			return contItem{}, false
		}
		pb, err := c.shared.crypto.open(key, b)
		if b == nil || err != nil || json.Unmarshal(pb, &it) != nil {
			return contItem{}, false
		}
	} else {
		c.mu.Lock()
		var ok bool
		it, ok = c.items[k]
		delete(c.items, k)
		c.mu.Unlock()
		if !ok {
			return contItem{}, false
		}
	}
	if c.now().Sub(it.At) > contTTL {
		return contItem{}, false
	}
	if it.State != "" {
		return it, r.stateSet && stateHash(r.state) == it.State
	}
	return it, r.responses
}

// retryProof is what a tools/call carries that makes it the retry of a round that asked for input.
type retryProof struct {
	state     string
	stateSet  bool
	responses bool
}

func (r retryProof) retry() bool { return r.stateSet || r.responses }

func retryProofOf(params json.RawMessage) retryProof {
	var p struct {
		RequestState   *string         `json:"requestState"`
		InputResponses json.RawMessage `json:"inputResponses"`
	}
	_ = json.Unmarshal(params, &p)
	r := retryProof{responses: len(p.InputResponses) > 0 && string(p.InputResponses) != "null"}
	if p.RequestState != nil {
		r.state, r.stateSet = *p.RequestState, true
	}
	return r
}

// inputRequired reports whether an upstream answer asks for input, and the requestState it returned.
func inputRequired(resp upstreamResp) (bool, string) {
	asked, state := false, ""
	mapRPC(resp, func(msg []byte) ([]byte, bool) {
		var m struct {
			Result struct {
				ResultType   string `json:"resultType"`
				RequestState string `json:"requestState"`
			} `json:"result"`
		}
		if json.Unmarshal(msg, &m) == nil && m.Result.ResultType == "input_required" {
			asked, state = true, m.Result.RequestState
		}
		return msg, true
	})
	return asked, state
}

// continueHeld turns a held retry into an allow when it continues an allowed round (see the package comment).
func (c *continuations) continueHeld(dec Decision, sess, fp string, params json.RawMessage) Decision {
	if dec.Verdict != "STEP_UP" {
		return dec
	}
	it, ok := c.take(sess, fp, retryProofOf(params))
	if !ok {
		return dec
	}
	dec.Verdict, dec.Layer, dec.ReasonCode = "ALLOW", layerApproval, rcContinuation
	dec.Reason = "continues a call allowed " + strconv.Itoa(it.Round) +
		" round(s) ago: the tool server asked for input (MCP input_required)"
	dec.AllowanceID = it.AllowanceID
	dec.contRound = it.Round
	return dec
}
