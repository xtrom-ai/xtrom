"""
Minimal OIDC HTTP layer for the four IdP brokers.

Design goals:

* **No third-party dependencies.** Uses ``urllib`` from stdlib, so the
  data-plane wheel stays free of network libraries the customer would
  have to audit.
* **Transport-swappable.** A :class:`Transport` protocol lets the four
  brokers accept a captured-fixture transport in tests without any HTTP
  going over the wire — that's how ``test_broker_http.py`` runs in CI
  behind zero-egress.
* **Secret indirection is enforced end-to-end.** Only ``env:``,
  ``kms:``, and ``vault:`` refs are accepted. Plaintext secrets in a
  policy bundle would fail :class:`BrokerConfig.__post_init__` upstream.
* **Deterministic.** No random jitter, no wall-clock leakage into the
  returned metadata beyond the caller-provided TTL. All caches keyed on
  the config discovery URL.

The OIDC surface implemented is deliberately narrow: discovery →
client-credentials token → optional JWKS fetch. Refresh, PKCE, and
device-flow are *out of scope* for a broker meant to mint short-lived
tokens for machine identities.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from xtrom.interfaces import IdPBrokerError


class Transport(Protocol):
    """Minimal HTTP transport. Return ``(status, body_bytes)``."""

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout_s: float = 5.0,
    ) -> tuple[int, bytes]:  # pragma: no cover - protocol
        ...


class _HTTPSOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses cross-scheme redirects to non-https URLs.

    urllib's default HTTPRedirectHandler happily follows an https→http 302, which
    would let a malicious IdP downgrade to plaintext or SSRF a discovery flow into
    e.g. ``http://169.254.169.254/`` (EC2 IMDS). This subclass makes the transport's
    "https-only" invariant hold across the *whole* redirect chain, not just the
    first hop."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        if not newurl.lower().startswith("https://"):
            raise IdPBrokerError(f"transport refuses redirect to non-https URL (HTTP {code})")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


# 1 MiB is well over the size of any real OIDC discovery doc / JWKS / token
# response, and small enough to make a hostile upstream unable to OOM the
# transport by streaming forever. Overridable via env for ops tuning.
_MAX_TRANSPORT_BYTES = int(os.environ.get("XTROM_TRANSPORT_MAX_BYTES", str(1 << 20)))


def _read_capped(resp, cap: int) -> bytes:
    """Read at most ``cap`` bytes from a response, refuse anything longer.

    We read one extra byte and check length so we can distinguish "exactly at cap"
    (allowed) from "over cap" (refused) without allocating the whole hostile body."""
    data = resp.read(cap + 1)
    if len(data) > cap:
        raise IdPBrokerError(f"transport response exceeds {cap} byte cap")
    return data


class UrllibTransport:
    """Stdlib-backed transport.

    Refuses non-https:// URLs. Never follows redirects to non-https URLs.
    Caps every response body at :data:`_MAX_TRANSPORT_BYTES` (default 1 MiB,
    override via ``XTROM_TRANSPORT_MAX_BYTES``).
    """

    def __init__(self, max_bytes: int | None = None) -> None:
        self._max_bytes = int(max_bytes) if max_bytes is not None else _MAX_TRANSPORT_BYTES
        # A per-instance opener with our https-only redirect handler. Using an
        # opener (instead of the module-global) means the transport is
        # thread-safe and doesn't mutate global urllib state.
        self._opener = urllib.request.build_opener(_HTTPSOnlyRedirectHandler())

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout_s: float = 5.0,
    ) -> tuple[int, bytes]:
        if not url.startswith("https://"):
            raise IdPBrokerError("http transport refuses non-https:// URL")
        req = urllib.request.Request(url, method=method, data=body)  # noqa: S310
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with self._opener.open(req, timeout=timeout_s) as resp:  # noqa: S310
                return int(resp.status), _read_capped(resp, self._max_bytes)
        except urllib.error.HTTPError as ex:
            # Even the error body could be attacker-controlled and unbounded.
            try:
                body_bytes = _read_capped(ex, self._max_bytes)
            except IdPBrokerError:
                body_bytes = b""
            return int(ex.code), body_bytes
        except urllib.error.URLError as ex:
            raise IdPBrokerError(f"transport error: {ex.reason}") from ex


@dataclass
class FixtureTransport:
    """Test transport that serves captured fixtures keyed by URL.

    ``fixtures`` maps a URL to ``(status, body_bytes)`` or to a callable
    that receives the request and returns the same tuple (for POST
    bodies that need inspection).
    """

    fixtures: dict[str, Any]
    calls: list[tuple[str, str, bytes | None]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.calls is None:
            self.calls = []

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout_s: float = 5.0,
    ) -> tuple[int, bytes]:
        self.calls.append((method, url, body))
        entry = self.fixtures.get(url)
        if entry is None:
            raise IdPBrokerError(f"fixture missing for {method} {url}")
        if callable(entry):
            return entry(method, headers or {}, body)
        return entry


SecretResolver = Callable[[str], str]


def resolve_secret(
    secret_ref: str, *, kms_resolver: SecretResolver | None = None, vault_resolver: SecretResolver | None = None
) -> str:
    """Resolve ``env:NAME`` / ``kms:arn`` / ``vault:path`` to a plaintext value.

    ``env:`` reads ``os.environ`` and refuses empty values.
    ``kms:`` and ``vault:`` require an injected resolver — no default,
    because a data-plane wheel should not have opinions about which
    KMS/Vault client the customer runs.
    """
    scheme, _, rest = secret_ref.partition(":")
    if not rest:
        raise IdPBrokerError(f"malformed secret_ref: {secret_ref!r}")
    if scheme == "env":
        val = os.environ.get(rest, "")
        if not val:
            raise IdPBrokerError(f"secret_ref env:{rest} is unset or empty")
        return val
    if scheme == "kms":
        if kms_resolver is None:
            raise IdPBrokerError("kms: secret_ref used but no kms_resolver configured")
        return kms_resolver(rest)
    if scheme == "vault":
        if vault_resolver is None:
            raise IdPBrokerError("vault: secret_ref used but no vault_resolver configured")
        return vault_resolver(rest)
    raise IdPBrokerError(f"unknown secret_ref scheme: {scheme!r}")


class OidcClient:
    """OIDC discovery + client-credentials token exchange.

    Caches the discovery document and JWKS per-URL for the lifetime of
    the client. No wall-clock-based TTL — tokens themselves carry
    expiry via caller-provided TTL clamped in the broker.
    """

    def __init__(self, transport: Transport) -> None:
        self._transport = transport
        self._discovery_cache: dict[str, dict[str, Any]] = {}
        self._jwks_cache: dict[str, dict[str, Any]] = {}

    def discovery(self, url: str) -> dict[str, Any]:
        if url in self._discovery_cache:
            return self._discovery_cache[url]
        status, body = self._transport.fetch(url)
        if status != 200:
            raise IdPBrokerError(f"discovery {url} returned HTTP {status}")
        try:
            doc = json.loads(body.decode())
        except (UnicodeDecodeError, json.JSONDecodeError) as ex:
            raise IdPBrokerError(f"discovery {url} not JSON: {type(ex).__name__}") from ex
        for required in ("issuer", "token_endpoint"):
            if required not in doc:
                raise IdPBrokerError(f"discovery {url} missing {required!r}")
        self._discovery_cache[url] = doc
        return doc

    def jwks(self, jwks_uri: str) -> dict[str, Any]:
        if jwks_uri in self._jwks_cache:
            return self._jwks_cache[jwks_uri]
        status, body = self._transport.fetch(jwks_uri)
        if status != 200:
            raise IdPBrokerError(f"jwks {jwks_uri} returned HTTP {status}")
        doc = json.loads(body.decode())
        if "keys" not in doc or not isinstance(doc["keys"], list):
            raise IdPBrokerError(f"jwks {jwks_uri} malformed")
        self._jwks_cache[jwks_uri] = doc
        return doc

    def client_credentials(
        self,
        token_endpoint: str,
        *,
        client_id: str,
        client_secret: str,
        scope: str,
        audience: str | None = None,
    ) -> dict[str, Any]:
        form = {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
        }
        if audience:
            form["audience"] = audience
        body = urllib.parse.urlencode(form).encode()
        status, resp = self._transport.fetch(
            token_endpoint,
            method="POST",
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
        if status != 200:
            raise IdPBrokerError(f"token endpoint returned HTTP {status}")
        doc = json.loads(resp.decode())
        for required in ("access_token", "token_type"):
            if required not in doc:
                raise IdPBrokerError(f"token response missing {required!r}")
        return doc


__all__ = [
    "FixtureTransport",
    "OidcClient",
    "Transport",
    "UrllibTransport",
    "resolve_secret",
]
