"""Unit tests for the four first-party IdP brokers.

Tests never touch the network: every broker is given a FixtureTransport serving an OIDC discovery
document and a token response. They exercise:
* the TTL clamp and expires_at derivation (caller ask, configured cap, provider-issued lifetime),
* input-validation errors (all backends),
* the ``resolve_backend`` factory,
* Auth0's required audience.

tests/test_broker_http.py replays the captured per-provider responses.
"""

from __future__ import annotations

import json
import os

from xtrom.brokers import (
    AVAILABLE_BACKENDS,
    Auth0Broker,
    BrokerConfig,
    EntraBroker,
    OktaBroker,
    PingBroker,
    _redacted,
    resolve_backend,
)
from xtrom.brokers._http import FixtureTransport
from xtrom.interfaces import IdPBrokerError, IssuedCredential

DISCOVERY = "https://demo.example/.well-known/openid-configuration"
TOKEN = "https://demo.example/oauth2/token"


def _cfg(**kw) -> BrokerConfig:
    return BrokerConfig(
        discovery_url=DISCOVERY, client_id="app-abc", secret_ref="env:BROKER_SECRET", max_ttl_s=3600, **kw
    )


def _idp(expires_in: int = 3600) -> FixtureTransport:
    os.environ["BROKER_SECRET"] = "s3cr3t"
    return FixtureTransport(
        fixtures={
            DISCOVERY: (200, json.dumps({"issuer": "https://demo.example", "token_endpoint": TOKEN}).encode()),
            TOKEN: (
                200,
                json.dumps({"access_token": "eyJ.demo.sig", "token_type": "Bearer", "expires_in": expires_in}).encode(),
            ),
        }
    )


def test_config_refuses_plaintext_discovery() -> None:
    try:
        BrokerConfig("http://insecure/", "id", "env:X")
    except IdPBrokerError:
        return
    raise AssertionError("plaintext discovery must be refused")


def test_config_refuses_bad_secret_ref() -> None:
    try:
        BrokerConfig("https://x/", "id", "PLAIN_SECRET")
    except IdPBrokerError:
        return
    raise AssertionError("plain secret_ref must be refused")


def test_all_backends_present_in_factory() -> None:
    for kind, cls in [
        ("okta", OktaBroker),
        ("entra", EntraBroker),
        ("ping", PingBroker),
        ("auth0", Auth0Broker),
    ]:
        b = resolve_backend(kind, _cfg(audience="https://api.demo.example"), transport=_idp())
        assert isinstance(b, cls), (kind, cls)
        assert b.name == kind


def test_factory_rejects_unknown_kind() -> None:
    try:
        resolve_backend("hydra", _cfg())
    except IdPBrokerError as ex:
        assert "unknown broker kind" in str(ex)
        return
    raise AssertionError("unknown kind must raise")


def test_auth0_requires_an_audience() -> None:
    """Auth0 issues a token only for a named API: a broker without one is refused, never guessed."""
    try:
        Auth0Broker(_cfg(), transport=_idp())
    except IdPBrokerError as ex:
        assert "audience" in str(ex)
    else:
        raise AssertionError("Auth0 without an audience must be refused")
    t = _idp()
    Auth0Broker(_cfg(audience="https://api.demo.example"), transport=t).mint("demo:svc-x", "read", 60)
    post = next(b for m, _u, b in t.calls if m == "POST")
    assert b"audience=https%3A%2F%2Fapi.demo.example" in post


def test_mint_enforces_identity_shape() -> None:
    b = OktaBroker(_cfg(), transport=_idp())
    try:
        b.mint("no-colon", "read", 60)
    except IdPBrokerError:
        return
    raise AssertionError("identity without tenant prefix must be refused")


def test_mint_clamps_ttl_and_sets_expires_at() -> None:
    fake_now = 1_700_000_000.0
    b = OktaBroker(_cfg(), clock=lambda: fake_now, transport=_idp())
    cred = b.mint("demo:svc-x", "read:reports", 999_999)  # way over 3600 cap
    assert isinstance(cred, IssuedCredential)
    assert cred.expires_at == fake_now + 3600.0
    assert cred.metadata["backend"] == "okta"
    assert cred.metadata["identity"] == "demo:svc-x"


def test_mint_honors_ttl_under_cap() -> None:
    fake_now = 1_700_000_000.0
    b = EntraBroker(_cfg(), clock=lambda: fake_now, transport=_idp())
    cred = b.mint("demo:svc-y", "https://vault.azure.net/.default", 900)
    assert cred.expires_at == fake_now + 900.0


def test_expiry_never_outlives_the_token_the_provider_issued() -> None:
    """A provider that issues a shorter-lived token than asked for sets the credential's expiry."""
    fake_now = 1_700_000_000.0
    b = PingBroker(_cfg(), clock=lambda: fake_now, transport=_idp(expires_in=300))
    cred = b.mint("demo:svc-z", "read", 900)
    assert cred.expires_at == fake_now + 300.0 and cred.metadata["server_expires_in"] == 300


def test_redact_never_leaks_token() -> None:
    r = _redacted("supersecret-xyz-shouldnt-appear")
    assert r.startswith("tok:")
    assert "supersecret" not in r


def test_revoke_default_is_idempotent_noop() -> None:
    fake_now = 1_700_000_000.0
    b = PingBroker(_cfg(), clock=lambda: fake_now, transport=_idp())
    cred = b.mint("demo:svc-z", "read", 60)
    b.revoke(cred)
    b.revoke(cred)  # second revoke must not raise


def test_all_first_party_backends_registered() -> None:
    assert set(AVAILABLE_BACKENDS.keys()) == {"okta", "entra", "ping", "auth0"}


def test_a_token_with_no_lifetime_is_refused() -> None:
    for bad in (0, -5, "soon"):
        try:
            OktaBroker(_cfg(), transport=_idp(expires_in=bad)).mint("demo:svc-x", "read", 900)  # type: ignore[arg-type]
            raise AssertionError(f"expires_in={bad!r} must be refused")
        except IdPBrokerError:
            pass


def test_each_agent_can_mint_through_its_own_app_registration() -> None:
    os.environ["AGENT_A_SECRET"] = "a-secret"
    t = _idp()
    b = EntraBroker(_cfg(agent_clients={"demo:svc-a": ("app-a", "env:AGENT_A_SECRET")}), transport=t)
    own = b.mint("demo:svc-a", "read", 900)
    assert own.metadata["client_id"] == "app-a" and own.metadata["attribution"] == "agent"
    assert b"client_id=app-a" in t.calls[-1][2] and b"a-secret" in t.calls[-1][2]
    shared = b.mint("demo:svc-b", "read", 900)
    assert shared.metadata["client_id"] == "app-abc" and shared.metadata["attribution"] == "shared"
    strict = EntraBroker(
        _cfg(agent_clients={"demo:svc-a": ("app-a", "env:AGENT_A_SECRET")}, require_agent_client=True), transport=_idp()
    )
    try:
        strict.mint("demo:svc-b", "read", 900)
        raise AssertionError("an agent without its own registration must be refused")
    except IdPBrokerError:
        pass
    for bad in ({"demo:svc-a": ("app-a", "plaintext")}, {"demo:svc-a": "app-a"}):
        try:
            _cfg(agent_clients=bad)
            raise AssertionError(f"{bad} must be refused")
        except IdPBrokerError:
            pass
