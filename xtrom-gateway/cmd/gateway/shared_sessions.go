// Session taint shared across replicas as an append-only log.
//
// Every relayed tool result a session ingests becomes one log entry: what Tracker.recordFrom needs (the result's
// texts and origin) and the result's flags. Any task rebuilds the session's tracker by replaying the log into
// its local Tracker, so every task runs the same taint code on the same inputs and reaches the same verdicts.
// Before a decision a task asks for the log's length (one round trip) and replays only what it hasn't seen.
package main

import (
	"container/list"
	"encoding/json"
	"sync"
	"time"
)

const sharedLocalMax = 4096 // sessions whose rebuilt tracker a task keeps (a dropped one is rebuilt from the log)

// logEntry is one relayed result as the log keeps it.
type logEntry struct {
	Origin string   `json:"o,omitempty"`
	Texts  []string `json:"t,omitempty"`
	Flags  []string `json:"f,omitempty"`
	// Mark: a named event in the session, carrying no content (the LLM guard's "request half seen", guard.go).
	Mark string `json:"m,omitempty"`
	// Named: the texts were read from a source the user's request named; Request: the user's own words (the LLM
	// guard), so values taken from them have lineage "user".
	Named   bool   `json:"n,omitempty"`
	Request string `json:"r,omitempty"`
	// Local: a command that only did local work printed the texts (knownlocal.go), so they aren't outside content.
	Local bool `json:"l,omitempty"`
}

func (e logEntry) applyTo(tr *Tracker) {
	if e.Request != "" {
		tr.setRequest(e.Request)
	}
	for _, t := range e.Texts {
		tr.recordOutput(t, e.Origin, e.Named, e.Local)
	}
	if len(e.Flags) > 0 {
		tr.addResultFlags(e.Flags)
	}
	if e.Mark != "" {
		tr.mark(e.Mark)
	}
}

type sharedTracker struct {
	mu   sync.Mutex
	id   string
	tr   *Tracker
	seen int64 // log entries already replayed into tr
}

// sharedSessions is the MCP proxy's session taint when a store is configured.
type sharedSessions struct {
	st     *sharedState
	tenant string
	allow  map[string]bool

	mu    sync.Mutex
	ll    *list.List
	items map[string]*list.Element
}

func newSharedSessions(st *sharedState, tenant string, allow map[string]bool) *sharedSessions {
	return &sharedSessions{st: st, tenant: tenant, allow: allow, ll: list.New(), items: map[string]*list.Element{}}
}

func (s *sharedSessions) local(sess string) *sharedTracker {
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.items[sess]; ok {
		s.ll.MoveToFront(el)
		return el.Value.(*sharedTracker)
	}
	if s.ll.Len() >= sharedLocalMax {
		b := s.ll.Back()
		s.ll.Remove(b)
		delete(s.items, b.Value.(*sharedTracker).id)
	}
	st := &sharedTracker{id: sess, tr: &Tracker{allow: s.allow}}
	s.items[sess] = s.ll.PushFront(st)
	return st
}

func (s *sharedSessions) key(sess string) string {
	return s.st.crypto.name("taint-log", s.tenant+"\x00"+sess)
}

func (s *sharedSessions) lost() *Tracker { return &Tracker{allow: s.allow, lost: true} }

// replayLocked brings st up to date with the log (st.mu held). false: the log couldn't be read or opened.
func (s *sharedSessions) replayLocked(st *sharedTracker, key string) bool {
	ctx, cancel := s.st.ctx()
	defer cancel()
	entries, n, err := s.st.store.readLog(ctx, key, st.seen, sessionIdleTTL)
	if err != nil {
		s.st.failed(err)
		return false
	}
	if n < st.seen+int64(len(entries)) { // trimmed underneath us: never expected, so trust nothing
		return false
	}
	for _, raw := range entries {
		b, err := s.st.crypto.open(key, raw)
		var e logEntry
		if err != nil || json.Unmarshal(b, &e) != nil {
			return false // tampered or foreign: the session is lost, never read clean
		}
		e.applyTo(st.tr)
		st.seen++
	}
	return true
}

// tracker returns the session's tracker, current with every task's results. Lost (fail closed) when the
// store is unreachable, the log can't be opened, or the session went past the log's cap.
func (s *sharedSessions) tracker(sess string) *Tracker {
	if !s.st.up() {
		return s.lost()
	}
	st := s.local(sess)
	st.mu.Lock()
	defer st.mu.Unlock()
	key := s.key(sess)
	ctx, cancel := s.st.ctx()
	n, err := s.st.store.logLen(ctx, key, sessionIdleTTL)
	cancel()
	switch {
	case err != nil:
		s.st.failed(err)
		return s.lost()
	case n > sessionLogMaxLen:
		return s.lost()
	case n < st.seen: // the log expired (idle TTL) and a new one began: start over, as an idle session does
		st.tr, st.seen = &Tracker{allow: s.allow}, 0
	}
	if n > st.seen && !s.replayLocked(st, key) {
		return s.lost()
	}
	return st.tr
}

// record appends one relayed result to the session's log and to this task's tracker.
func (s *sharedSessions) record(sess string, e logEntry) {
	if len(e.Texts) == 0 && len(e.Flags) == 0 && e.Mark == "" {
		return
	}
	b, _ := json.Marshal(e)
	st := s.local(sess)
	st.mu.Lock()
	defer st.mu.Unlock()
	if !s.st.up() { // other tasks can't see it; this task keeps it (and its sessions read as lost meanwhile)
		e.applyTo(st.tr)
		return
	}
	key := s.key(sess)
	ctx, cancel := s.st.ctx()
	n, err := s.st.store.appendLog(ctx, key, s.st.crypto.seal(key, b), sessionIdleTTL)
	cancel()
	if err != nil {
		// Other tasks can't see this result: this task at least keeps it, and reports not ready.
		s.st.failed(err)
		e.applyTo(st.tr)
		return
	}
	if n == st.seen+1 { // ours is the next entry: apply it here, no read needed
		e.applyTo(st.tr)
		st.seen = n
		return
	}
	s.replayLocked(st, key) // others appended since we last read: replay them and ours, in log order
}

// firstSeenPins returns ToolIntegrity.firstSeen backed by the store. When the store can't answer, the tool is
// pinned to a value no definition hashes to, so it stays quarantined (fail closed) until the store is back or
// an operator approves it.
func firstSeenPins(st *sharedState, tenant, server string) func(name, hash string) string {
	return func(name, hash string) string {
		if !st.up() {
			return "unverifiable"
		}
		key := st.crypto.nameIn(tenant, "tool-pin", server+"\x00"+name)
		ctx, cancel := st.ctx()
		defer cancel()
		got, err := st.store.putIfAbsent(ctx, key, []byte(hash), 30*24*time.Hour)
		if err != nil {
			st.failed(err)
			return "unverifiable"
		}
		return string(got)
	}
}
