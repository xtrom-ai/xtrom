// agentcore-hook is the Lambda behind an Amazon Bedrock AgentCore Gateway's REQUEST and RESPONSE interceptors
// (design/AGENTCORE-INTERCEPTOR.md). It forwards each interceptor payload unchanged to the customer's Xtrom
// gateway (POST /v1/hooks/agentcore) and returns the gateway's answer. It decides nothing itself and keeps no
// state: one decision path, in the gateway.
//
// Fail closed: if the gateway can't be reached in time, answers with an error, or returns something that isn't
// interceptor output, the call is refused (REQUEST) or its result withheld (RESPONSE: a result that can't be
// recorded as untrusted must not reach the agent unrecorded). It never logs headers (they carry tokens).
//
// Runs on the provided.al2023 runtime (build: GOOS=linux GOARCH=arm64 go build -o bootstrap ./cmd/agentcore-hook)
// and speaks the Lambda Runtime API directly. Its gateway credential is read from Secrets Manager (never an
// environment variable, which anyone who can read the function's configuration sees); until it can be read,
// every call is refused.
//
//	XTROM_GATEWAY_URL        the gateway's base URL inside the VPC, e.g. https://xtrom-gw.internal.example:8080
//	XTROM_HOOK_TOKEN_SECRET  ARN of the secret holding this Lambda's caller token for the gateway
//	XTROM_HOOK_TIMEOUT_MS    per call, default 2000
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

const maxPayload = 6 << 20 // Lambda's synchronous payload limit

var (
	runtimeAPI = regexp.MustCompile(`^[A-Za-z0-9.-]+:[0-9]{1,5}$`)
	requestID  = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
)

type forwarder struct {
	gateway string
	token   func() (string, error)
	client  *http.Client
}

// secretToken reads the caller token once and keeps it; a failure is retried on the next call (never cached).
func secretToken(arn string) func() (string, error) {
	var mu sync.Mutex
	var tok string
	return func() (string, error) {
		mu.Lock()
		defer mu.Unlock()
		if tok != "" {
			return tok, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		cfg, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			return "", err
		}
		out, err := secretsmanager.NewFromConfig(cfg).GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: &arn})
		if err != nil {
			return "", err
		}
		if out.SecretString == nil || strings.TrimSpace(*out.SecretString) == "" {
			return "", fmt.Errorf("secret %s is empty", arn)
		}
		tok = strings.TrimSpace(*out.SecretString)
		return tok, nil
	}
}

// refusal is the interceptor output when Xtrom can't decide: the call never runs, or its result is withheld.
func refusal(event []byte, why string) []byte {
	var in struct {
		MCP struct {
			GatewayRequest struct {
				Body struct {
					ID json.RawMessage `json:"id"`
				} `json:"body"`
			} `json:"gatewayRequest"`
		} `json:"mcp"`
	}
	_ = json.Unmarshal(event, &in)
	id := in.MCP.GatewayRequest.Body.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	eb, _ := json.Marshal(map[string]any{"code": -32001, "message": "Blocked by Xtrom: " + why})
	rpc, _ := json.Marshal(map[string]json.RawMessage{"jsonrpc": json.RawMessage(`"2.0"`), "id": id, "error": eb})
	out, _ := json.Marshal(map[string]any{"interceptorOutputVersion": "1.0",
		"mcp": map[string]any{"transformedGatewayResponse": map[string]any{"statusCode": 200, "body": json.RawMessage(rpc)}}})
	return out
}

// handle forwards one interceptor event and returns the output AgentCore receives.
func (f *forwarder) handle(event []byte) []byte {
	req, err := http.NewRequest(http.MethodPost, f.gateway+"/v1/hooks/agentcore", bytes.NewReader(event))
	if err != nil {
		return refusal(event, "Xtrom hook misconfigured")
	}
	req.Header.Set("content-type", "application/json")
	tok, err := f.token()
	if err != nil {
		log.Printf("xtrom hook credential unavailable: %v", err)
		return refusal(event, "Xtrom hook credential unavailable, call refused")
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		log.Printf("xtrom gateway unreachable: %v", err)
		return refusal(event, "Xtrom unavailable, call refused")
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, maxPayload+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(out) > maxPayload {
		log.Printf("xtrom gateway answered %d", resp.StatusCode)
		return refusal(event, "Xtrom unavailable, call refused")
	}
	var check struct {
		Version string          `json:"interceptorOutputVersion"`
		MCP     json.RawMessage `json:"mcp"`
	}
	if json.Unmarshal(out, &check) != nil || check.Version != "1.0" || len(check.MCP) == 0 {
		return refusal(event, "unexpected answer from Xtrom, call refused")
	}
	return out
}

func main() {
	api := os.Getenv("AWS_LAMBDA_RUNTIME_API")
	gw := strings.TrimRight(os.Getenv("XTROM_GATEWAY_URL"), "/")
	if api == "" || !(strings.HasPrefix(gw, "https://") || strings.HasPrefix(gw, "http://")) {
		log.Fatal("needs AWS_LAMBDA_RUNTIME_API and XTROM_GATEWAY_URL")
	}
	timeout := 2000
	if n, err := strconv.Atoi(os.Getenv("XTROM_HOOK_TIMEOUT_MS")); err == nil && n > 0 {
		timeout = n
	}
	arn := strings.TrimSpace(os.Getenv("XTROM_HOOK_TOKEN_SECRET"))
	token := func() (string, error) { return "", nil } // a gateway without caller authentication
	if arn != "" {
		token = secretToken(arn)
	}
	f := &forwarder{gateway: gw, token: token, client: &http.Client{
		Timeout:       time.Duration(timeout) * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // the token goes nowhere else
	}}
	// The Lambda service sets AWS_LAMBDA_RUNTIME_API (a local host:port); nothing an agent sends reaches it.
	if !runtimeAPI.MatchString(api) {
		log.Fatal("AWS_LAMBDA_RUNTIME_API is not a host:port")
	}
	base := "http://" + api + "/2018-06-01/runtime/invocation/"
	runtime := &http.Client{} // the runtime API long-polls: no timeout
	for {
		next, err := runtime.Get(base + "next") // #nosec G704 -- the Lambda Runtime API, from the service's own env (validated above)
		if err != nil {
			log.Fatalf("runtime api: %v", err)
		}
		id := next.Header.Get("Lambda-Runtime-Aws-Request-Id")
		event, _ := io.ReadAll(io.LimitReader(next.Body, maxPayload))
		next.Body.Close()
		if !requestID.MatchString(id) { // the runtime's own header; checked so it can only be a path segment
			log.Fatalf("runtime api: invalid request id")
		}
		out := f.handle(event)
		resp, err := runtime.Post(fmt.Sprintf("%s%s/response", base, id), "application/json", bytes.NewReader(out)) // #nosec G704 -- same runtime API; id validated as a single path segment
		if err != nil {
			log.Fatalf("runtime api: %v", err)
		}
		resp.Body.Close()
	}
}
