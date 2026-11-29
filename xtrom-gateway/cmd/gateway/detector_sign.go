// SigV4 signing for the advisory detector call.
//
// The detection ML scorer lives in the data plane behind an IAM-authenticated Lambda Function URL
// (anonymous/public URLs are blocked by the account's Org guardrail, and IAM auth keeps the agent's
// prompt text reachable only by in-org principals). The gateway therefore SigV4-signs its POST to
// <detector>/score with its own execution-role credentials (service "lambda").
//
// Fail-safe + portable: when no AWS credentials/region are resolvable (local dev / docker-compose,
// where the detector is a plain HTTP server with no IAM), signing is skipped and the request is sent
// unsigned. Either way scoreRisk stays advisory — any downstream rejection just fails safe to 0.0.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
)

var (
	detSignOnce sync.Once
	detCfg      aws.Config
	detCfgOK    bool
	detSigner   *v4.Signer
)

func detSignInit() {
	detSignOnce.Do(func() {
		cfg, err := config.LoadDefaultConfig(context.Background())
		if err != nil {
			return // no AWS config (local/compose) → requests go unsigned
		}
		detCfg = cfg
		detSigner = v4.NewSigner()
		detCfgOK = true
	})
}

// signDetectorRequest SigV4-signs req in place (service "lambda") when AWS creds + region are
// available, so an AWS_IAM Function URL accepts it. Returns false (request left unsigned) when no
// creds/region resolve — the local/compose case. Never blocks: any error → unsigned, and the caller
// still fails safe to 0.0 if the endpoint then rejects it.
func signDetectorRequest(req *http.Request, body []byte) bool {
	detSignInit()
	if !detCfgOK || detCfg.Region == "" {
		return false
	}
	creds, err := detCfg.Credentials.Retrieve(req.Context())
	if err != nil {
		return false
	}
	sum := sha256.Sum256(body)
	if err := detSigner.SignHTTP(req.Context(), creds, req, hex.EncodeToString(sum[:]),
		"lambda", detCfg.Region, time.Now()); err != nil {
		return false
	}
	return true
}
