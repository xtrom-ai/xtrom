"""Just-in-time AWS credentials from the Xtrom gateway (docs/design/JIT-BROKER.md in the Xtrom repo).

The agent asks its gateway for one of the roles its operator configured; the gateway checks it is a signed-in
agent allowed that role, assumes the role for this grant only, and returns short-lived credentials. Nothing is
stored here: call it when you need credentials, use them, let them expire (or Xtrom revokes them).

    from xtrom_sdk.credentials import credentials
    c = credentials("reader", ttl=900)                    # XTROM_GATEWAY_URL, XTROM_GATEWAY_TOKEN
    s3 = boto3.client("s3", aws_access_key_id=c["AccessKeyId"],
                      aws_secret_access_key=c["SecretAccessKey"], aws_session_token=c["SessionToken"])
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .reporter import require_secure_url, token_opener


class CredentialsError(Exception):
    """The gateway refused or couldn't issue credentials (the message says why; it never contains a secret)."""


def credentials(
    role: str, ttl: int | None = None, gateway_url: str | None = None, token: str | None = None, timeout: float = 10.0
) -> dict:
    """{AccessKeyId, SecretAccessKey, SessionToken, Expiration, grant} for `role`, issued to this agent."""
    url = require_secure_url((gateway_url or os.environ.get("XTROM_GATEWAY_URL", "")).rstrip("/")) + "/v1/credentials"
    tok = token or os.environ.get("XTROM_GATEWAY_TOKEN", "")
    if not tok:
        raise CredentialsError("no caller token: set XTROM_GATEWAY_TOKEN (credentials go only to a signed-in agent)")
    body = {"role": role, **({"ttl": int(ttl)} if ttl else {})}
    req = urllib.request.Request(  # noqa: S310 — scheme enforced by require_secure_url()
        url,
        data=json.dumps(body).encode(),
        method="POST",
        headers={"content-type": "application/json", "authorization": "Bearer " + tok},
    )
    try:
        # scheme enforced by require_secure_url()
        # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
        with token_opener.open(req, timeout=timeout) as r:
            out = json.loads(r.read(64 << 10).decode())
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read(4096).decode()).get("message") or e.reason
        except Exception:  # noqa: BLE001
            msg = e.reason
        raise CredentialsError(f"the gateway refused ({e.code}): {msg}") from None
    except (urllib.error.URLError, ValueError) as e:
        raise CredentialsError(f"the gateway could not be reached: {e}") from None
    c = dict(out.get("credentials") or {})
    if not c.get("AccessKeyId"):
        raise CredentialsError("the gateway returned no credentials")
    c["grant"] = out.get("grant")
    return c
