"""The signed enforcement directive, as an SDK checks it (control plane: app/directive.py; the gateway does the
same in settings_cache.go).

The ingest response carries `directive`: {payload (base64), kid, alg, sig}, ES256 over the canonical JSON of
{schema, tenant, enforcement_enabled, enforcement_kill_expires_at, workspace_mode, signed_at}. With
XTROM_POLICY_VERIFY_KEY (the PEM from GET /v1/signing-keys) and XTROM_TENANT set, the SDK takes the workspace
mode ONLY from a directive that verifies, is for this tenant, and is no older than the last one accepted.
Anything else means enforce: a response edited in transit can't switch an agent to monitor. Without the key
the mode is taken from the response over TLS, as before.

ES256 needs the optional `cryptography` package (`pip install xtrom-sdk[update]`). With a key configured and
the package missing, nothing verifies, so monitor is never honoured (fail safe).
"""

from __future__ import annotations

import base64
import json
import os
import threading

SCHEMA = "xtrom.directive/1"


class DirectiveVerifier:
    def __init__(self, public_key_pem: str, tenant: str, kid: str = "") -> None:
        self._pem, self._tenant, self._kid = public_key_pem, tenant, kid
        self._min_signed_at = 0
        self._lock = threading.Lock()

    def verify(self, envelope) -> dict | None:
        """The verified payload, or None. Never raises, never parses unauthenticated bytes."""
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.serialization import load_pem_public_key
        except Exception:  # noqa: BLE001 — the optional extra is absent: nothing verifies
            return None
        try:
            if not isinstance(envelope, dict) or envelope.get("alg") != "ES256":
                return None
            if self._kid and envelope.get("kid") != self._kid:
                return None
            payload = base64.b64decode(envelope["payload"], validate=True)
            sig = base64.b64decode(envelope["sig"], validate=True)
            key = load_pem_public_key(self._pem.encode())
            if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
                return None  # ES256 only: any other pinned key type is refused, never tried
            try:
                key.verify(sig, payload, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                return None
            d = json.loads(payload.decode("utf-8"))
            if not isinstance(d, dict) or d.get("schema") != SCHEMA or d.get("tenant") != self._tenant:
                return None
            signed_at = d.get("signed_at")
            if not isinstance(signed_at, int):
                return None
            with self._lock:
                if signed_at < self._min_signed_at:
                    return None  # older than the one in force: a replay
                self._min_signed_at = signed_at
            return d
        except Exception:  # noqa: BLE001 — malformed → not verified
            return None


_cached: tuple[tuple[str, str, str], DirectiveVerifier] | None = None


def from_env() -> DirectiveVerifier | None:
    """The process's verifier from XTROM_POLICY_VERIFY_KEY (a PEM, or a path to one), XTROM_TENANT and the
    optional XTROM_POLICY_VERIFY_KID, or None when no key is set. A key without a tenant can't bind the
    directive to this workspace, so it verifies nothing (monitor is never honoured)."""
    global _cached
    raw = os.environ.get("XTROM_POLICY_VERIFY_KEY", "").strip()
    if not raw:
        return None
    if not raw.startswith("-----BEGIN"):
        try:
            with open(raw, encoding="utf-8") as f:
                raw = f.read()
        except OSError:
            raw = ""
    key = (raw, os.environ.get("XTROM_TENANT", "").strip(), os.environ.get("XTROM_POLICY_VERIFY_KID", "").strip())
    if _cached is None or _cached[0] != key:
        _cached = (key, DirectiveVerifier(key[0], key[1] or "\0no-tenant", key[2]))
    return _cached[1]
