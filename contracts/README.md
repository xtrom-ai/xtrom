# What crosses the wire

Real examples of what each component sends to an Xtrom control plane, and what a gateway reads from it. They hold decision
metadata only, never tool arguments or output. Tests check them.

| File | What it is |
|---|---|
| `ingest/gateway.json` | What a gateway reports |
| `ingest/sdk-python.json`, `ingest/sdk-ts.json` | What the SDKs report |
| `ingest/browser.json` | What the browser extension reports |
| `pull/gateway.json` | The signed policy and settings a gateway pulls |

If you change a wire format on purpose, run the component's tests with `XTROM_UPDATE_CONTRACTS=1` and commit the result.
