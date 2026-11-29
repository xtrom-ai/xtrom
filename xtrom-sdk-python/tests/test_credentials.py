"""Just-in-time credentials from the gateway (docs/design/JIT-BROKER.md)."""

import io
import json
import urllib.error

import pytest
from xtrom_sdk import credentials as C
from xtrom_sdk import reporter as R


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_credentials_come_from_the_gateway_with_the_agents_token(monkeypatch):
    seen = {}

    def fake_open(req, timeout=None):
        seen.update(url=req.full_url, auth=req.headers["Authorization"], body=json.loads(req.data))
        return _Resp(
            json.dumps(
                {
                    "grant": "grant_1",
                    "credentials": {
                        "AccessKeyId": "ASIA1",
                        "SecretAccessKey": "s",
                        "SessionToken": "t",
                        "Expiration": "2026-11-19T10:00:00Z",
                    },
                }
            ).encode()
        )

    monkeypatch.setattr(R.token_opener, "open", fake_open)
    c = C.credentials("reader", ttl=900, gateway_url="https://gw.internal", token="tok")
    assert c["AccessKeyId"] == "ASIA1" and c["grant"] == "grant_1"
    assert seen == {
        "url": "https://gw.internal/v1/credentials",
        "auth": "Bearer tok",
        "body": {"role": "reader", "ttl": 900},
    }


def test_refusals_say_why_and_plaintext_is_refused(monkeypatch):
    def refuse(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url,
            403,
            "Forbidden",
            {},
            io.BytesIO(json.dumps({"error": "jit.agent_held", "message": "the agent is quarantined"}).encode()),
        )

    monkeypatch.setattr(R.token_opener, "open", refuse)
    with pytest.raises(C.CredentialsError, match="quarantined"):
        C.credentials("reader", gateway_url="https://gw.internal", token="tok")
    with pytest.raises(ValueError):
        C.credentials("reader", gateway_url="http://gw.internal", token="tok")
    with pytest.raises(C.CredentialsError, match="caller token"):
        C.credentials("reader", gateway_url="https://gw.internal", token="")
