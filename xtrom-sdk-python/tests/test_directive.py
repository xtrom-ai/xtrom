"""With XTROM_POLICY_VERIFY_KEY and XTROM_TENANT, an SDK takes monitor only from the signed directive on the
ingest response (xtrom_sdk/directive.py): unsigned, tampered, other-tenant or older directives mean enforce."""

import base64
import json

import pytest

ec = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ec")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from xtrom_sdk import directive  # noqa: E402
from xtrom_sdk.workspace import parse  # noqa: E402

MONITOR = {"mode": "monitor", "expires_at": "2030-01-01T00:00:00Z"}


def _key():
    k = ec.generate_private_key(ec.SECP256R1())
    pem = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return k, pem.decode()


def _env(k, tenant="demo", signed_at=100, wm=MONITOR, schema=directive.SCHEMA):
    body = json.dumps(
        {
            "schema": schema,
            "tenant": tenant,
            "enforcement_enabled": True,
            "enforcement_kill_expires_at": None,
            "workspace_mode": wm,
            "signed_at": signed_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    sig = k.sign(body, ec.ECDSA(hashes.SHA256()))
    return {
        "payload": base64.b64encode(body).decode(),
        "kid": "k1",
        "alg": "ES256",
        "sig": base64.b64encode(sig).decode(),
    }


def test_monitor_is_taken_only_from_a_valid_signed_directive():
    k, pem = _key()
    v = directive.DirectiveVerifier(pem, "demo")
    enforce = {"mode": "enforce", "expires_at": None}
    # An accepted answer says who is held (design/CONTAINMENT-ENFORCEMENT.md); an unverifiable one doesn't.
    assert parse({"workspace_mode": MONITOR, "directive": _env(k)}, v) == {**MONITOR, "held": {}}
    assert parse({"workspace_mode": MONITOR}, v) == enforce  # unsigned
    other, _ = _key()
    assert parse({"workspace_mode": MONITOR, "directive": _env(other, signed_at=200)}, v) == enforce  # wrong key
    assert parse({"directive": _env(k, tenant="other-tenant", signed_at=200)}, v) == enforce  # other tenant
    assert parse({"directive": _env(k, schema="xtrom.bundle/2", signed_at=200)}, v) == enforce  # not a directive
    tampered = _env(k, signed_at=300)
    body = json.loads(base64.b64decode(tampered["payload"]))
    body["workspace_mode"]["expires_at"] = "2099-01-01T00:00:00Z"
    tampered["payload"] = base64.b64encode(json.dumps(body).encode()).decode()
    assert parse({"directive": tampered}, v) == enforce
    assert parse({"directive": _env(k, signed_at=400, wm={"mode": "enforce", "expires_at": None})}, v) == {
        **enforce,
        "held": {},
    }
    assert parse({"directive": _env(k, signed_at=150)}, v) == enforce  # older than the one in force
    assert parse({"workspace_mode": MONITOR}, None) == {**MONITOR, "held": {}}  # no key: TLS only, as before


def test_the_verifier_comes_from_the_environment(monkeypatch, tmp_path):
    k, pem = _key()
    monkeypatch.delenv("XTROM_POLICY_VERIFY_KEY", raising=False)
    assert directive.from_env() is None
    f = tmp_path / "key.pem"
    f.write_text(pem)
    monkeypatch.setenv("XTROM_POLICY_VERIFY_KEY", str(f))
    monkeypatch.setenv("XTROM_TENANT", "demo")
    assert parse({"directive": _env(k)}, directive.from_env()) == {**MONITOR, "held": {}}
    monkeypatch.delenv("XTROM_TENANT")  # a key with no tenant binds nothing: never monitor
    assert parse({"directive": _env(k, signed_at=500)}, directive.from_env())["mode"] == "enforce"


def test_only_a_p256_key_verifies():
    # ES256 is P-256 with SHA-256. A pinned key on another curve could verify an ECDSA-SHA256 signature made with
    # it, so the verifier refuses any key that isn't P-256 before trying.
    k = ec.generate_private_key(ec.SECP384R1())
    pem = k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    v = directive.DirectiveVerifier(pem.decode(), "demo")
    assert parse({"workspace_mode": MONITOR, "directive": _env(k)}, v) == {"mode": "enforce", "expires_at": None}
