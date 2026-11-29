"""
First-party IdPBroker implementations: Okta, Entra ID, Ping and Auth0.

Each conforms to :class:`xtrom.interfaces.IdPBroker` and mints a short-lived machine credential with the
OAuth2 client-credentials grant:

    - :class:`OktaBroker`   — Okta Universal Directory
    - :class:`EntraBroker`  — Microsoft Entra ID (Azure AD) app registrations
    - :class:`PingBroker`   — Ping Identity (PingFederate / PingOne)
    - :class:`Auth0Broker`  — Auth0 (requires ``BrokerConfig.audience``, the customer's API identifier)

All four:

* Take a ``discovery_url`` (OIDC discovery document) and use the ``issuer`` and ``token_endpoint`` from
  it — no hard-coded region strings.
* Refuse to run without an explicit ``client_id`` + secret indirection (env var name, KMS key, or Vault
  path). No default credentials.
* Call the identity provider over :class:`~xtrom.brokers._http.UrllibTransport` (https only, capped
  responses, no redirect off https). Tests pass a :class:`~xtrom.brokers._http.FixtureTransport` serving
  captured responses (``tests/fixtures/idp``). There is no offline mode: a broker either gets a token
  from the provider or raises :class:`IdPBrokerError`.
* Return an :class:`IssuedCredential` whose ``expires_at`` is never later than the caller asked for, the
  configured cap allows, or the provider issued (invariant #1).
* Redact ``token`` from logs (see :func:`_redacted`).
* Mint through the agent's own app registration when ``BrokerConfig.agent_clients`` has one, so the
  provider's sign-in logs and conditional access see the agent (``require_agent_client`` refuses agents
  without one); otherwise through the shared client, and say so (``metadata["attribution"]``).
* Refuse a token the provider issued with no lifetime: an agent never receives an expired credential.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from xtrom.brokers._http import OidcClient, Transport, UrllibTransport, resolve_secret
from xtrom.interfaces import IdPBroker, IdPBrokerError, IssuedCredential


def _redacted(token: str) -> str:
    """Return a 6-hex fingerprint of the token — safe to log."""
    return "tok:" + hashlib.sha256(token.encode()).hexdigest()[:6]


@dataclass(frozen=True)
class BrokerConfig:
    discovery_url: str
    client_id: str
    secret_ref: str
    max_ttl_s: int = 3600
    #: The API the token is for, sent as ``audience`` on the token request. Auth0 requires it.
    audience: str = ""
    #: Per-agent app registrations, ``{identity: (client_id, secret_ref)}``. The provider then issues each agent
    #: its own token, so its sign-in logs and conditional-access rules see the agent, not one shared app.
    agent_clients: dict = field(default_factory=dict)
    #: Refuse an identity that has no registration of its own instead of minting with the shared client.
    require_agent_client: bool = False

    def __post_init__(self) -> None:
        if not self.discovery_url.startswith(("https://",)):
            raise IdPBrokerError("discovery_url must be https:// — plaintext refused")
        if ":" not in self.secret_ref:
            raise IdPBrokerError(
                "secret_ref must be an indirection like env:NAME / kms:arn / vault:path"
            )
        if self.max_ttl_s <= 0 or self.max_ttl_s > 43200:
            raise IdPBrokerError("max_ttl_s must be in (0, 43200]")
        for ident, reg in self.agent_clients.items():
            if not (isinstance(reg, tuple) and len(reg) == 2 and all(isinstance(x, str) and x for x in reg)):
                raise IdPBrokerError(f"agent_clients[{ident!r}] must be (client_id, secret_ref)")
            if ":" not in reg[1]:
                raise IdPBrokerError(f"agent_clients[{ident!r}]: secret_ref must be an indirection like env:NAME")
        if self.require_agent_client and not self.agent_clients:
            raise IdPBrokerError("require_agent_client needs agent_clients")


class _OidcBroker(IdPBroker):
    #: Whether the provider refuses a client-credentials request without ``audience``.
    requires_audience: bool = False

    def __init__(
        self,
        config: BrokerConfig,
        *,
        clock: Any = time.time,
        transport: Transport | None = None,
        kms_resolver: Any = None,
        vault_resolver: Any = None,
    ) -> None:
        if self.requires_audience and not config.audience:
            raise IdPBrokerError(f"{self.name}: BrokerConfig.audience is required (the API identifier)")
        self._config = config
        self._clock = clock
        self._oidc = OidcClient(transport if transport is not None else UrllibTransport())
        self._kms_resolver = kms_resolver
        self._vault_resolver = vault_resolver

    def mint(self, identity: str, scope: str, ttl: int) -> IssuedCredential:
        if not identity or ":" not in identity:
            raise IdPBrokerError("identity must be tenant-scoped, e.g. 'demo:svc-x'")
        if not scope:
            raise IdPBrokerError("scope must be non-empty")
        if ttl <= 0:
            raise IdPBrokerError("ttl must be > 0")
        effective_ttl = min(int(ttl), int(self._config.max_ttl_s))
        try:
            token, lifetime, meta = self._mint_via_oidc(identity, scope, effective_ttl)
        except IdPBrokerError:
            raise
        except Exception as ex:  # noqa: BLE001
            raise IdPBrokerError(f"{self.name}: mint failed: {type(ex).__name__}") from ex
        expires_at = float(self._clock()) + float(lifetime)
        return IssuedCredential(token=token, expires_at=expires_at, metadata=meta)

    def _client_for(self, identity: str) -> tuple[str, str, str]:
        """(client_id, secret_ref, attribution): the agent's own registration when it has one."""
        reg = self._config.agent_clients.get(identity)
        if reg:
            return reg[0], reg[1], "agent"
        if self._config.require_agent_client:
            raise IdPBrokerError(f"{self.name}: no app registration for {identity} (require_agent_client)")
        return self._config.client_id, self._config.secret_ref, "shared"

    def _mint_via_oidc(self, identity: str, scope: str, ttl: int) -> tuple[str, int, dict[str, Any]]:
        client_id, secret_ref, attribution = self._client_for(identity)
        disc = self._oidc.discovery(self._config.discovery_url)
        secret = resolve_secret(
            secret_ref,
            kms_resolver=self._kms_resolver,
            vault_resolver=self._vault_resolver,
        )
        token_doc = self._oidc.client_credentials(
            disc["token_endpoint"],
            client_id=client_id,
            client_secret=secret,
            scope=scope,
            audience=self._config.audience or None,
        )
        # The credential lives as long as the shorter of what was asked for and what the provider issued.
        try:
            server_ttl = int(token_doc.get("expires_in", ttl))
        except (TypeError, ValueError):
            raise IdPBrokerError(f"{self.name}: provider returned an unreadable expires_in") from None
        lifetime = min(server_ttl, ttl)
        if lifetime <= 0:
            # Never hand an agent a credential that is already expired (or never expires by our clock).
            raise IdPBrokerError(f"{self.name}: provider issued a token with no lifetime (expires_in={server_ttl})")
        meta = {
            "backend": self.name,
            "client_id": client_id,
            # agent: the provider issued this agent its own token; shared: one app for every agent, so the
            # provider's own logs can't tell agents apart (only Xtrom's audit can)
            "attribution": attribution,
            "identity": identity,
            "issuer": disc.get("issuer", ""),
            "token_type": token_doc.get("token_type", "Bearer"),
            "server_expires_in": lifetime,
            "fingerprint": _redacted(token_doc["access_token"]),
        }
        return token_doc["access_token"], lifetime, meta

    def revoke(self, credential: IssuedCredential) -> None:
        """Client-credentials access tokens are not revoked at the provider; they expire within their
        (short) lifetime. Subclasses with a revocation endpoint override ``_revoke_impl``."""
        try:
            self._revoke_impl(credential)
        except IdPBrokerError:
            raise
        except Exception as ex:  # noqa: BLE001
            raise IdPBrokerError(f"{self.name}: revoke failed: {type(ex).__name__}") from ex

    def _revoke_impl(self, credential: IssuedCredential) -> None:
        return None


class OktaBroker(_OidcBroker):
    """Okta OAuth2 client-credentials broker."""
    name = "okta"


class EntraBroker(_OidcBroker):
    """Microsoft Entra ID (Azure AD) app-registration broker."""
    name = "entra"


class PingBroker(_OidcBroker):
    """Ping Identity (PingFederate / PingOne) broker."""
    name = "ping"


class Auth0Broker(_OidcBroker):
    """Auth0 client-credentials broker. Auth0 issues a token only for a named API (``audience``)."""
    name = "auth0"
    requires_audience = True


AVAILABLE_BACKENDS: dict[str, type[_OidcBroker]] = {
    "okta": OktaBroker,
    "entra": EntraBroker,
    "ping": PingBroker,
    "auth0": Auth0Broker,
}


def resolve_backend(kind: str, config: BrokerConfig, **kw: Any) -> IdPBroker:
    cls = AVAILABLE_BACKENDS.get(kind)
    if cls is None:
        known = ", ".join(sorted(AVAILABLE_BACKENDS.keys()))
        raise IdPBrokerError(f"unknown broker kind '{kind}' (known: {known})")
    return cls(config, **kw)


__all__ = [
    "Auth0Broker", "AVAILABLE_BACKENDS", "BrokerConfig", "EntraBroker",
    "OktaBroker", "PingBroker", "resolve_backend", "_redacted",
]
