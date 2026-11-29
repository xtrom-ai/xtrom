# Cross-component contracts

Each file here is the **real output** of one component, captured by that component's own test, and checked by
the component that consumes it. A change on either side that breaks the other fails CI on both sides.

| File | Produced by | Checked by |
|---|---|---|
| `ingest/gateway.json` | `xtrom-gateway/cmd/gateway/contract_test.go`: `/v1/authorize`, MCP proxy, AgentCore hook, egress proxy, fail-closed recovery | the control plane's ingest contract tests |
| `ingest/sdk-python.json` | `xtrom-sdk-python/tests/test_contract_ingest.py` | same |
| `ingest/sdk-ts.json` | `xtrom-sdk-ts/test/contract.test.ts` | same |
| `ingest/browser.json` | the Xtrom browser extension's contract test | same |
| `pull/gateway.json` | the control plane's contract tests: the signed policy and directive a gateway pulls with its enrollment token | `xtrom-gateway/cmd/gateway/pull_contract_test.go` (parses and verifies them) |

The control plane must store every decision, keep its verdict and identity, turn every hold into an approval,
and treat a resend as a duplicate. The producers fail when their output stops matching the file (ids, times and
other per-run values aside).

Why: every component was once well tested alone while every MCP and AgentCore decision was refused at ingest. Changing a wire format on purpose: regenerate with
`XTROM_UPDATE_CONTRACTS=1` and the producer's test command, and commit the file with the change.
