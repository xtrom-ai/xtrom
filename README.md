# Xtrom

Deterministic runtime enforcement for AI agents: the engine, SDKs, coding-agent hook and gateway that decide every
tool call before it runs. Untrusted data can't steer a sensitive action, and secrets can't leave to a host you didn't
allow, however the request is worded. The same rules run in every runtime and are tested against shared vectors.

| Folder | What it is | Install |
|---|---|---|
| `xtrom-engine/` | Python reference engine (zero dependencies) | `pip install xtrom-engine` |
| `xtrom-engine-rs/` | Rust engine: the same rules, checked against the same golden vectors | build from source |
| `xtrom-sdk-python/` | Python SDK, framework adapters, the `xtrom` CLI for coding agents | `pip install xtrom-sdk` · `pipx install xtrom` |
| `xtrom-sdk-ts/` | TypeScript SDK and CLI (engine built in) | `npm install @xtrom-ai/sdk` · `npx -y @xtrom-ai/sdk install` |
| `xtrom-gateway/` | Go gateway for MCP and HTTP tools, egress proxy, Helm chart | `ghcr.io/xtrom-ai/xtrom-gateway` |
| `contracts/` | What each component sends to and reads from the Xtrom control plane | |

Protect the coding agents on your machine, no account needed:

```bash
npx -y @xtrom-ai/sdk install        # or: pipx install xtrom && xtrom install
```

Docs: https://xtrom.ai/install · Verifying releases: [`SUPPLY-CHAIN.md`](SUPPLY-CHAIN.md) · Security reports:
[`SECURITY.md`](SECURITY.md) · Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md)

Apache-2.0. The hosted control plane and console (https://xtrom.ai) are separate products.
