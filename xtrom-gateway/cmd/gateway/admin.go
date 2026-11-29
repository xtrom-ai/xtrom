// Local operator review of MCP tool quarantines — GET /v1/admin/mcp-tools[?name=add].
//
// The control plane only ever receives hashes and closed-enum flags; tool definitions never leave
// the customer network. To approve a changed or flagged tool safely, an operator needs to SEE what
// changed — so the gateway that observed it serves the pinned vs. current definition and the exact
// flagged spans here (consumed by `xtrom mcp diff`). Disabled unless XTROM_ADMIN_TOKEN is set
// (≥ 24 chars); bearer-authenticated with a constant-time compare; responses are never cached.
package main

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const minAdminTokenLen = 24

// adminOnly serves next for one method and a bearer admin token (constant-time compare), never cached.
func adminOnly(token, method string, next http.HandlerFunc) http.HandlerFunc {
	want := []byte("Bearer " + token)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cache-control", "no-store")
		if r.Method != method {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("authorization")), want) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func adminToolsHandler(ti *ToolIntegrity) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if name != "" && !inventoryNameRx.MatchString(name) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid tool name"})
			return
		}
		tools := ti.Describe(name)
		if name != "" && len(tools) == 0 {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tool not observed by this gateway"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"server": ti.server, "mode": ti.mode, "tools": tools})
	}
}

func adminForcedEgressHandler(posture *forcedEgressPosture) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid attestation"})
			return
		}
		if err := posture.applyReport(body, "admin-post"); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid attestation"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"forced_egress": posture.status(false)})
	}
}

func adminApproveToolHandler(ti *ToolIntegrity) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Name string `json:"name"`
			Hash string `json:"hash"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&req); err != nil || !inventoryNameRx.MatchString(req.Name) || req.Hash == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid approval"})
			return
		}
		if !ti.ApproveLocal(req.Name, req.Hash) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tool/hash not observed by this gateway"})
			return
		}
		ti.ResendInventory() // the control plane records the local approval in the workspace audit trail
		writeJSON(w, http.StatusOK, map[string]any{"approved": true, "name": req.Name, "hash": req.Hash})
	}
}

// registerAdmin wires the MCP tool review endpoints when (and only when) a strong admin token is configured.
func registerAdmin(mux *http.ServeMux, token string, ti *ToolIntegrity) bool {
	if len(token) < minAdminTokenLen || ti == nil {
		return false
	}
	mux.HandleFunc("/v1/admin/mcp-tools", adminOnly(token, http.MethodGet, adminToolsHandler(ti)))
	mux.HandleFunc("/v1/admin/mcp-tools/approve", adminOnly(token, http.MethodPost, adminApproveToolHandler(ti)))
	return true
}
