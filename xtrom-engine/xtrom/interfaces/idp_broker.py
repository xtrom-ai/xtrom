"""
IdPBroker — the pluggable JIT (just-in-time) identity broker contract.

Every credential Xtrom hands to an agent is minted through an implementation
of this interface. The four first-party backends (AWS STS, GCP Workload
Identity, Azure Managed Identity, HashiCorp Vault) all conform. Third parties
may plug in their own; the control plane discovers backends via
``resolve_backend(kind)``.

Product invariants surfaced here:

- **Zero standing secrets.** Every issued credential MUST have a TTL. A
  broker that returns a non-expiring credential is by definition broken.
- **Scoped, not universal.** ``scope`` MUST be honored — the returned
  credential MUST NOT grant more than ``scope`` describes. A broker that
  hands out a credential wider than requested is a Sev-1.
- **Revoke-or-short-lived.** Either ``revoke()`` actually revokes (Vault,
  IAM session policy), OR the TTL is short enough that expiry is the
  revocation (STS, GCP WI, Azure MI). No "revoked but usable" states.

The reference production implementations live in ``xtrom_jit.broker`` and
are re-exported via ``xtrom_jit.resolve_backend``. New backends should
subclass this ABC and register with ``AVAILABLE_BACKENDS`` in that module.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


class IdPBrokerError(Exception):
    """Raised when a broker cannot honor a mint/revoke request.

    Callers MUST treat this as fail-closed: if the broker fails, no credential
    is issued and the request that needed one is denied. Silently substituting
    a stub/mock credential would violate invariant #1 (determinism) and
    invariant #3 (replayability).
    """


@dataclass(frozen=True)
class IssuedCredential:
    """The successful result of :meth:`IdPBroker.mint`.

    Attributes:
        token: Opaque credential material. The broker MUST NOT log this in
            plaintext; callers MUST redact it in any external log path (see
            product invariant on PII/secret redaction in SECURITY.md).
        expires_at: Absolute UNIX epoch seconds. Consumers MUST reject the
            token if ``now >= expires_at`` — no grace, no skew tolerance
            beyond the tenant-configured clock-skew allowance.
        metadata: Backend-specific opaque bag (e.g. AWS ARN, GCP SA email,
            Vault lease id). Used for revocation and audit correlation.
    """

    token: str
    expires_at: float
    metadata: dict[str, Any]


class IdPBroker(ABC):
    """Stable interface for JIT credential brokers.

    Implementations MUST be safe to call from multiple threads. Implementations
    MUST NOT read wall-clock time in a way that affects the returned token —
    the token is deterministic in ``(identity, scope, ttl, backend_state)`` up
    to the backend's own nonce. ``expires_at`` is the only time-varying field.

    Concrete implementations live in ``xtrom_jit.broker`` (production) and
    ``xtrom_jit.broker.MockBackend`` (tests). See ``resolve_backend()`` for
    the config-driven factory.
    """

    #: Human-readable backend name (e.g. ``"aws-sts"``, ``"vault"``). Used
    #: by ``resolve_backend()`` and appears in decision traces / audit logs.
    name: str

    @abstractmethod
    def mint(self, identity: str, scope: str, ttl: int) -> IssuedCredential:
        """Mint a short-lived, scoped credential.

        Args:
            identity: The agent identity requesting the credential. This is
                the *tenant-scoped* identity, e.g. ``"demo:svc-payments"``.
            scope: A backend-neutral scope descriptor. For AWS this maps to
                an IAM session policy; for Vault to a role; for GCP WI to a
                service-account impersonation target.
            ttl: Requested lifetime in seconds. The broker MAY reduce this
                (e.g. AWS caps at 3600s for chained assume-role) but MUST NOT
                extend it. A broker that returns ``expires_at > now + ttl``
                is broken.

        Returns:
            :class:`IssuedCredential` — the token, its expiry, and
            backend-specific metadata for revocation.

        Raises:
            IdPBrokerError: On any failure. Callers fail-closed.
        """

    @abstractmethod
    def revoke(self, credential: IssuedCredential) -> None:
        """Revoke a previously-issued credential.

        For backends that support live revocation (Vault, IAM session policy
        with session-condition), this MUST actually invalidate the token.
        For backends that don't (STS, GCP WI, Azure MI), this MAY be a no-op
        as long as the TTL is short enough for expiry to serve as revocation.

        Idempotent: revoking an already-revoked or already-expired credential
        MUST NOT raise.

        Raises:
            IdPBrokerError: Only on a true failure (network error to Vault
            revocation endpoint, etc.). Callers should retry with backoff
            and eventually alert.
        """
