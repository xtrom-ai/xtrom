// Decision IDs and timestamps.
//
// The control plane stores a decision under (ts, id), turns a held one into an approval keyed by its id, and
// spends an allowance against it, so an id must be unique across restarts, replicas and gateways, not just
// within one process. A per-process counter ("dec_1", "dec_2", …) repeated after every restart and on every
// replica, and a path that forgot to set one was rejected at ingest.
//
// Every id is a UUIDv7 (RFC 9562) in hex: 48 bits of Unix milliseconds, then 74 random bits. Ids sort by
// time, and two gateways minting in the same millisecond collide with probability ~2^-74.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"time"
)

const decisionIDPrefix = "dec_"

// newDecisionID returns "dec_" + 32 lowercase hex characters (a UUIDv7 without dashes).
func newDecisionID(now time.Time) string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], uint64(now.UnixMilli())<<16)
	if _, err := rand.Read(b[6:]); err != nil {
		// crypto/rand does not fail on supported platforms; if it ever does, an id that might collide is
		// worse than none, so stop rather than mint one.
		panic("decision id: no randomness: " + err.Error())
	}
	b[6] = 0x70 | b[6]&0x0f // version 7
	b[8] = 0x80 | b[8]&0x3f // RFC 9562 variant
	return decisionIDPrefix + hex.EncodeToString(b[:])
}

// stampDecision gives d an id and a timestamp if it has none. Every path that records a decision passes
// through audit(), which calls this, so no decision reaches a sink without both.
func stampDecision(d Decision) Decision {
	now := time.Now()
	if d.ID == "" {
		d.ID = newDecisionID(now)
	}
	if d.Ts == "" {
		d.Ts = now.UTC().Format(time.RFC3339)
	}
	return d
}
