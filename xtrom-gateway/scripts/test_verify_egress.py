import importlib.util
import json
import pathlib
import urllib.error

SCRIPT = pathlib.Path(__file__).with_name("verify_egress.py")
spec = importlib.util.spec_from_file_location("verify_egress", SCRIPT)
verify_egress = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify_egress)


class Args:
    endpoint = ["blocked.test:443", "blocked-dns.test:53"]
    dns_server = "1.1.1.1:53"
    gateway = "http://gateway.local:8081"
    timeout = 0.01


def test_build_report_verified_when_direct_blocked_and_gateway_policy_denies(monkeypatch):
    monkeypatch.setattr(verify_egress, "direct_tcp", lambda endpoint, timeout: {"endpoint": endpoint, "blocked": True})
    monkeypatch.setattr(verify_egress, "direct_dns", lambda server, timeout: {"endpoint": server, "blocked": True})
    monkeypatch.setattr(
        verify_egress,
        "via_gateway",
        lambda endpoint, gateway, timeout: {
            "endpoint": endpoint,
            "ok": True,
            "result": "gateway_policy_denied",
            "status": 403,
        },
    )

    report = verify_egress.build_report(Args())

    assert report["forced_egress"] == "verified"
    assert report["verified"] is True
    assert all(item["blocked"] for item in report["direct"])


def test_build_report_unverified_when_any_direct_connects(monkeypatch):
    def direct(endpoint, timeout):
        return {"endpoint": endpoint, "blocked": endpoint != "blocked.test:443"}

    monkeypatch.setattr(verify_egress, "direct_tcp", direct)
    monkeypatch.setattr(verify_egress, "direct_dns", lambda server, timeout: {"endpoint": server, "blocked": True})
    monkeypatch.setattr(
        verify_egress, "via_gateway", lambda endpoint, gateway, timeout: {"endpoint": endpoint, "ok": True}
    )

    report = verify_egress.build_report(Args())

    assert report["forced_egress"] == "unverified"
    assert report["verified"] is False
    assert "direct egress paths succeeded" in report["reason"]


def test_post_report_uses_admin_endpoint_and_bearer(monkeypatch):
    seen = {}

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout):
        seen["url"] = req.full_url
        seen["auth"] = req.get_header("Authorization")
        seen["body"] = json.loads(req.data.decode())
        return Response()

    monkeypatch.setattr(verify_egress.urllib.request, "urlopen", fake_urlopen)

    result = verify_egress.post_report("http://gw", "secret-token", {"forced_egress": "verified"}, 1)

    assert result == {"ok": True, "status": 200}
    assert seen["url"] == "http://gw/v1/admin/forced-egress-attestation"
    assert seen["auth"] == "Bearer secret-token"
    assert seen["body"]["forced_egress"] == "verified"


def test_gateway_policy_denied_distinguished(monkeypatch):
    def fake_open(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 403, "denied", hdrs=None, fp=None)

    class Opener:
        open = staticmethod(fake_open)

    monkeypatch.setattr(verify_egress.urllib.request, "build_opener", lambda *args, **kwargs: Opener())

    result = verify_egress.via_gateway("example.com:443", "http://gw:8081", 1)

    assert result["ok"] is True
    assert result["result"] == "gateway_policy_denied"
    assert result["status"] == 403
