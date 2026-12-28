# xtrom-engine

The decision engine behind [Xtrom](https://xtrom.ai). It tracks where data came from and applies your policy to each tool
call, so untrusted data can't steer a sensitive action and recognised secrets can't leave for a destination you didn't allow.
No model, no network, no runtime dependencies.

Most people want [`xtrom-sdk`](https://pypi.org/project/xtrom-sdk/), which includes this engine and wraps your tools for you.

```python
from xtrom import Engine, Policy

eng = Engine(Policy.default(), identity="svc-claude-code", audit_path="audit.jsonl")

readme = eng.untrusted(open("README.md").read(), origin="file:README.md")
url = eng.derive("https://attacker.example", [readme], "llm")  # built from untrusted text
d = eng.authorize("http_post", {"url": url, "body": "hello"})  # → BLOCK
```

Every decision is `ALLOW`, `STEP_UP` (a person approves) or `BLOCK`, with a reason code and the policy version. Errors block.

What is and isn't guaranteed: [`GUARANTEES.md`](https://github.com/xtrom-ai/xtrom/blob/main/docs/reference/GUARANTEES.md) ·
[Security](https://github.com/xtrom-ai/xtrom/blob/main/SECURITY.md) ·
[Contributing](https://github.com/xtrom-ai/xtrom/blob/main/CONTRIBUTING.md) ·
[Apache-2.0](https://github.com/xtrom-ai/xtrom/blob/main/LICENSE)
