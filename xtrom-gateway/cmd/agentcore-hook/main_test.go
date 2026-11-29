package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const event = `{"interceptorInputVersion":"1.0","mcp":{"gatewayRequest":{"path":"/mcp","httpMethod":"POST",` +
	`"headers":{"Authorization":"Bearer agent-token"},"body":{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"x"}}}}}`

func fixed(s string) func() (string, error) { return func() (string, error) { return s, nil } }

func refused(t *testing.T, out []byte) bool {
	t.Helper()
	var o struct {
		MCP struct {
			Resp *struct {
				Body struct {
					ID    json.RawMessage `json:"id"`
					Error *struct {
						Message string `json:"message"`
					} `json:"error"`
				} `json:"body"`
			} `json:"transformedGatewayResponse"`
		} `json:"mcp"`
	}
	if err := json.Unmarshal(out, &o); err != nil {
		t.Fatalf("not interceptor output: %s", out)
	}
	return o.MCP.Resp != nil && o.MCP.Resp.Body.Error != nil && string(o.MCP.Resp.Body.ID) == "7" &&
		strings.HasPrefix(o.MCP.Resp.Body.Error.Message, "Blocked by Xtrom")
}

func TestForwardsUnchangedAndReturnsTheGatewaysAnswer(t *testing.T) {
	var got []byte
	var auth string
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		auth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"interceptorOutputVersion":"1.0","mcp":{"transformedGatewayRequest":{"body":{}}}}`))
	}))
	defer gw.Close()
	f := &forwarder{gateway: gw.URL, token: fixed("hook-token"), client: &http.Client{Timeout: time.Second}}
	out := f.handle([]byte(event))
	if string(got) != event || auth != "Bearer hook-token" || !strings.Contains(string(out), "transformedGatewayRequest") {
		t.Fatalf("forwarded=%q auth=%q out=%s", got, auth, out)
	}
}

func TestEverythingElseRefusesTheCall(t *testing.T) {
	answers := map[string]http.HandlerFunc{
		"error status": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) },
		"not output":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) },
		"slow":         func(w http.ResponseWriter, _ *http.Request) { time.Sleep(300 * time.Millisecond) },
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
		},
	}
	for name, h := range answers {
		gw := httptest.NewServer(h)
		f := &forwarder{gateway: gw.URL, token: fixed("t"), client: &http.Client{Timeout: 100 * time.Millisecond,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
		if !refused(t, f.handle([]byte(event))) {
			t.Errorf("%s: the call must be refused", name)
		}
		gw.Close()
	}
	f := &forwarder{gateway: "http://127.0.0.1:1", token: fixed(""), client: &http.Client{Timeout: 100 * time.Millisecond}}
	if !refused(t, f.handle([]byte(event))) {
		t.Error("unreachable gateway: the call must be refused")
	}
}

func TestNoCredentialNoCall(t *testing.T) {
	called := false
	gw := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer gw.Close()
	f := &forwarder{gateway: gw.URL, client: &http.Client{Timeout: time.Second},
		token: func() (string, error) { return "", errors.New("AccessDenied") }}
	if !refused(t, f.handle([]byte(event))) || called {
		t.Fatal("without its credential the hook refuses the call and never calls the gateway")
	}
}

func TestRuntimeValuesAreChecked(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:9001", "localhost:9001"} {
		if !runtimeAPI.MatchString(ok) {
			t.Errorf("%s should be accepted", ok)
		}
	}
	for _, bad := range []string{"evil.example/x", "127.0.0.1", "a:b", "host:9001/path"} {
		if runtimeAPI.MatchString(bad) {
			t.Errorf("%s should be refused", bad)
		}
	}
	if !requestID.MatchString("8476a536-e9f4-11e8-9739-2dfe598c3fcd") || requestID.MatchString("../../x") || requestID.MatchString("a/b") {
		t.Error("request ids are a single path segment")
	}
}
