// Which conversation a tool call belongs to (design/MCP-STATELESS.md).
//
// The gateway keeps two things per conversation: the untrusted data it has seen (taint) and approvals scoped to
// "this agent session". The two fail in opposite directions:
//   - taint must never be split: two conversations merged into one only adds holds, but one conversation split in
//     two forgets what it read (fail open);
//   - a session approval must never be widened: merged conversations would let an approval given for one cover
//     the others.
//
// MCP 2026-07-28 removed Mcp-Session-Id, so a client on that revision names no conversation. Such a call joins its
// agent's keyless session (all its keyless calls share their taint: strict, never weaker) and carries no session
// tag, so no "session" approval can be minted for it or cover it: only "this exact call" or a standing approval.
// A conversation key, when one arrives, can only narrow the authenticated agent's own sessions.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// keylessConv is the conversation part of a session key when the caller named none.
const keylessConv = "default"

// conversationHeaders, most specific first: the MCP session (2025 revisions), AgentCore Runtime's session id, and a
// conversation key the agent's client passes explicitly.
var conversationHeaders = []string{"Mcp-Session-Id", "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id", "X-Xtrom-Session"}

// A key is visible ASCII (the MCP 2025 rule for session IDs: UUIDs, JWTs, base64), so it can't carry the separators
// session keys are built with; bounded, so it can't grow the store. Past keyMaxLen it is refused; past keyHashLen it
// is kept as its hash.
var sessionKeyRx = regexp.MustCompile(`^[\x21-\x7e]+$`)

const (
	keyMaxLen  = 1024
	keyHashLen = 128
)

// conversationKey returns the first well-formed conversation key among the headers, or keylessConv. A malformed
// value is ignored (the call joins the keyless session: its taint is kept, no session approval applies).
func conversationKey(header func(string) string) string {
	for _, h := range conversationHeaders {
		v := header(h)
		if v == "" || len(v) > keyMaxLen || !sessionKeyRx.MatchString(v) {
			continue
		}
		if len(v) > keyHashLen {
			sum := sha256.Sum256([]byte(v))
			return "h:" + hex.EncodeToString(sum[:])
		}
		return v
	}
	return keylessConv
}

// sessionKey scopes a conversation under the authenticated agent (design/IDP-AGENT-IDENTITY.md §5).
func sessionKey(agent, conv string) string {
	if agent == "" {
		return conv
	}
	return agent + mcpSessSep + conv
}

// keyless reports whether a session key names no conversation.
func keyless(sess string) bool {
	if _, conv, ok := strings.Cut(sess, mcpSessSep); ok {
		sess = conv
	}
	return sess == "" || sess == keylessConv
}
