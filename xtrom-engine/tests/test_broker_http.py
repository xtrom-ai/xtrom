"""Broker HTTP-layer integration tests, driven by captured fixtures.

Runs behind a FixtureTransport so nothing goes over the wire — the point
is to prove the OIDC round-trip is correct against known-good vendor
responses, not to test the network stack.
"""

from __future__ import annotations

import json
import os
import pathlib
import unittest

HERE = pathlib.Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures" / "idp"

from xtrom.brokers import (  # noqa: E402
    Auth0Broker,
    BrokerConfig,
    EntraBroker,
    OktaBroker,
    PingBroker,
    resolve_backend,
)
from xtrom.brokers._http import (  # noqa: E402
    FixtureTransport,
    OidcClient,
    UrllibTransport,
    resolve_secret,
)
from xtrom.interfaces import IdPBrokerError  # noqa: E402


def _load(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def _okta_transport() -> FixtureTransport:
    return FixtureTransport(
        fixtures={
            "https://xtrom.okta.example/.well-known/openid-configuration": (200, _load("okta_discovery.json")),
            "https://xtrom.okta.example/oauth2/v1/token": (200, _load("okta_token.json")),
            "https://xtrom.okta.example/oauth2/v1/keys": (200, _load("okta_jwks.json")),
        }
    )


class TestSecretResolver(unittest.TestCase):
    def test_env_resolution(self):
        os.environ["XTROM_TEST_SECRET"] = "s3cr3t"
        self.assertEqual(resolve_secret("env:XTROM_TEST_SECRET"), "s3cr3t")

    def test_env_empty_rejected(self):
        os.environ.pop("XTROM_TEST_EMPTY", None)
        with self.assertRaises(IdPBrokerError):
            resolve_secret("env:XTROM_TEST_EMPTY")

    def test_kms_requires_resolver(self):
        with self.assertRaises(IdPBrokerError):
            resolve_secret("kms:arn:aws:kms:us-east-1:0:key/abc")

    def test_vault_with_resolver(self):
        got = resolve_secret("vault:/secret/xtrom", vault_resolver=lambda p: f"vault-val:{p}")
        self.assertEqual(got, "vault-val:/secret/xtrom")

    def test_unknown_scheme_rejected(self):
        with self.assertRaises(IdPBrokerError):
            resolve_secret("plain:oops")


class TestOidcClient(unittest.TestCase):
    def test_discovery_round_trip(self):
        cli = OidcClient(_okta_transport())
        doc = cli.discovery("https://xtrom.okta.example/.well-known/openid-configuration")
        self.assertEqual(doc["issuer"], "https://xtrom.okta.example")
        self.assertIn("token_endpoint", doc)

    def test_discovery_cached(self):
        transport = _okta_transport()
        cli = OidcClient(transport)
        for _ in range(3):
            cli.discovery("https://xtrom.okta.example/.well-known/openid-configuration")
        # only one call landed on the transport.
        self.assertEqual(sum(1 for _m, url, _b in transport.calls if url.endswith("openid-configuration")), 1)

    def test_discovery_bad_status(self):
        cli = OidcClient(
            FixtureTransport(
                fixtures={
                    "https://x.example/.well-known/openid-configuration": (500, b""),
                }
            )
        )
        with self.assertRaises(IdPBrokerError):
            cli.discovery("https://x.example/.well-known/openid-configuration")

    def test_discovery_missing_required_field(self):
        cli = OidcClient(
            FixtureTransport(
                fixtures={
                    "https://x.example/.well-known/openid-configuration": (
                        200,
                        json.dumps({"issuer": "https://x.example"}).encode(),
                    ),
                }
            )
        )
        with self.assertRaises(IdPBrokerError):
            cli.discovery("https://x.example/.well-known/openid-configuration")

    def test_jwks_round_trip(self):
        cli = OidcClient(_okta_transport())
        doc = cli.jwks("https://xtrom.okta.example/oauth2/v1/keys")
        self.assertEqual(doc["keys"][0]["kid"], "xtrom-okta-01")

    def test_client_credentials(self):
        cli = OidcClient(_okta_transport())
        doc = cli.client_credentials(
            "https://xtrom.okta.example/oauth2/v1/token",
            client_id="xtrom-client",
            client_secret="s3cr3t",
            scope="svc:read",
        )
        self.assertEqual(doc["token_type"], "Bearer")
        self.assertTrue(doc["access_token"].startswith("eyJ"))


class TestBrokerHttpMint(unittest.TestCase):
    """Real HTTP mint path (fixture-backed) for each of the 4 brokers."""

    def _mint_via(
        self,
        broker_cls,
        discovery_url,
        token_endpoint,
        disc_fixture,
        token_fixture,
        backend_name,
        jwks_uri=None,
        jwks_fixture=None,
        audience="",
    ):
        os.environ["XTROM_BROKER_SECRET"] = "s3cr3t"
        fixtures = {
            discovery_url: (200, _load(disc_fixture)),
            token_endpoint: (200, _load(token_fixture)),
        }
        if jwks_uri and jwks_fixture:
            fixtures[jwks_uri] = (200, _load(jwks_fixture))
        transport = FixtureTransport(fixtures=fixtures)
        cfg = BrokerConfig(
            discovery_url=discovery_url,
            client_id="xtrom-client",
            secret_ref="env:XTROM_BROKER_SECRET",
            max_ttl_s=3600,
            audience=audience,
        )
        broker = broker_cls(cfg, transport=transport)
        cred = broker.mint("demo:svc-x", "svc:read", 600)
        self.assertIn("access_token" if False else "eyJ", cred.token[:3])
        self.assertEqual(cred.metadata["backend"], backend_name)
        self.assertEqual(cred.metadata["identity"], "demo:svc-x")
        self.assertEqual(cred.metadata["token_type"], "Bearer")
        self.assertTrue(cred.metadata["fingerprint"].startswith("tok:"))
        # server_expires_in must be clamped to caller ttl (600).
        self.assertLessEqual(cred.metadata["server_expires_in"], 600)
        # transport actually called for discovery + token.
        methods = [m for m, _u, _b in transport.calls]
        self.assertIn("GET", methods)
        self.assertIn("POST", methods)

    def test_okta_http_mint(self):
        self._mint_via(
            OktaBroker,
            "https://xtrom.okta.example/.well-known/openid-configuration",
            "https://xtrom.okta.example/oauth2/v1/token",
            "okta_discovery.json",
            "okta_token.json",
            "okta",
        )

    def test_entra_http_mint(self):
        self._mint_via(
            EntraBroker,
            "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0/.well-known/openid-configuration",
            "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/oauth2/v2.0/token",
            "entra_discovery.json",
            "entra_token.json",
            "entra",
        )

    def test_ping_http_mint(self):
        self._mint_via(
            PingBroker,
            "https://auth.pingone.example/.well-known/openid-configuration",
            "https://auth.pingone.example/as/token.oauth2",
            "ping_discovery.json",
            "ping_token.json",
            "ping",
        )

    def test_auth0_http_mint(self):
        self._mint_via(
            Auth0Broker,
            "https://xtrom.auth0.example/.well-known/openid-configuration",
            "https://xtrom.auth0.example/oauth/token",
            "auth0_discovery.json",
            "auth0_token.json",
            "auth0",
            audience="https://api.xtrom.auth0.example",
        )

    def test_bad_token_status_is_broker_error(self):
        os.environ["XTROM_BROKER_SECRET"] = "s3cr3t"
        transport = FixtureTransport(
            fixtures={
                "https://xtrom.okta.example/.well-known/openid-configuration": (200, _load("okta_discovery.json")),
                "https://xtrom.okta.example/oauth2/v1/token": (401, b'{"error":"invalid_client"}'),
            }
        )
        cfg = BrokerConfig(
            discovery_url="https://xtrom.okta.example/.well-known/openid-configuration",
            client_id="xtrom-client",
            secret_ref="env:XTROM_BROKER_SECRET",
        )
        broker = OktaBroker(cfg, transport=transport)
        with self.assertRaises(IdPBrokerError):
            broker.mint("demo:svc-x", "svc:read", 600)

    def test_missing_secret_env_fails_before_http_post(self):
        os.environ.pop("XTROM_BROKER_MISSING", None)
        transport = FixtureTransport(
            fixtures={
                "https://xtrom.okta.example/.well-known/openid-configuration": (200, _load("okta_discovery.json")),
            }
        )
        cfg = BrokerConfig(
            discovery_url="https://xtrom.okta.example/.well-known/openid-configuration",
            client_id="xtrom-client",
            secret_ref="env:XTROM_BROKER_MISSING",
        )
        broker = OktaBroker(cfg, transport=transport)
        with self.assertRaises(IdPBrokerError):
            broker.mint("demo:svc-x", "svc:read", 600)
        # discovery landed, but token endpoint never called.
        posts = [m for m, _u, _b in transport.calls if m == "POST"]
        self.assertEqual(posts, [])

    def test_urllib_transport_refuses_http_scheme(self):
        with self.assertRaises(IdPBrokerError):
            UrllibTransport().fetch("http://insecure.example/discovery")

    def test_urllib_transport_redirect_handler_refuses_non_https(self):
        """Hardening — the default urllib redirect handler happily follows an
        https→http 302, which would let a malicious IdP downgrade to plaintext
        or SSRF into e.g. http://169.254.169.254/ (EC2 IMDS). Our custom handler
        must raise on any non-https redirect target."""
        import urllib.request as _urlreq

        from xtrom.brokers._http import _HTTPSOnlyRedirectHandler

        h = _HTTPSOnlyRedirectHandler()
        req = _urlreq.Request("https://idp.example/authorize")
        # http://... (plaintext downgrade)
        with self.assertRaises(IdPBrokerError):
            h.redirect_request(req, None, 302, "Found", {}, "http://evil.example/x")
        # http://169.254.169.254 (IMDS SSRF classic)
        with self.assertRaises(IdPBrokerError):
            h.redirect_request(
                req,
                None,
                302,
                "Found",
                {},
                "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            )
        # https://... still allowed (returns a Request, not None).
        out = h.redirect_request(req, None, 302, "Found", {}, "https://ok.example/x")
        self.assertIsNotNone(out)

    def test_urllib_transport_caps_body_size(self):
        """Hardening — _read_capped must refuse a body larger than the cap so a
        malicious upstream cannot OOM the transport by streaming forever."""
        import io

        from xtrom.brokers._http import _read_capped

        # Exactly at cap: allowed.
        self.assertEqual(_read_capped(io.BytesIO(b"x" * 10), 10), b"x" * 10)
        # Over cap: refused.
        with self.assertRaises(IdPBrokerError):
            _read_capped(io.BytesIO(b"x" * 11), 10)
        # Small body: passes straight through.
        self.assertEqual(_read_capped(io.BytesIO(b"hi"), 1024), b"hi")

    def test_resolve_backend_forwards_transport(self):
        os.environ["XTROM_BROKER_SECRET"] = "s3cr3t"
        transport = _okta_transport()
        cfg = BrokerConfig(
            discovery_url="https://xtrom.okta.example/.well-known/openid-configuration",
            client_id="xtrom-client",
            secret_ref="env:XTROM_BROKER_SECRET",
        )
        broker = resolve_backend("okta", cfg, transport=transport)
        cred = broker.mint("demo:svc-x", "svc:read", 600)
        self.assertEqual(cred.metadata["backend"], "okta")
