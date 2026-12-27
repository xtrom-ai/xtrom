"""Signed self-update — security core.

The pure decision/gate tests run anywhere; the ES256 verify test self-skips if the optional
`cryptography` extra isn't installed (the SDK core stays urllib-only)."""

import base64
import json
import os
import time

from xtrom_sdk.local.updater import (  # noqa: E402
    apply_update,
    in_rollout_cohort,
    maybe_update,
    plan_update,
    run_update_check,
    secure_url,
    sha256_hex,
    verify_manifest,
    version_behind,
)


def test_in_rollout_cohort_is_stable_bounded_and_canaries():
    assert in_rollout_cohort("host-a", 100) is True
    assert in_rollout_cohort("host-a", 0) is False
    assert in_rollout_cohort("host-a", 50) == in_rollout_cohort("host-a", 50)  # stable per id
    assert in_rollout_cohort("host-a", "bad") is True  # bad percent → 100 (fail open to current)
    ins = sum(in_rollout_cohort(f"h{i}", 10) for i in range(1000))  # ~10% of 1000
    assert 50 < ins < 170, ins


def test_run_update_check_respects_canary_cohort():
    def deps():
        return dict(
            fetch_directive=lambda: {
                "policy": "auto",
                "targets": {"sdk-py": "0.4.0"},
                "approved": {},
                "manifest_url": "https://x/m.json",
                "rollout_percent": 0,
            },
            fetch_text=lambda u: "{}",
            fetch_artifact=lambda u: b"x",
            applier=lambda p, b: True,
        )

    # rollout_percent 0 → not in cohort → no-op even with a key + newer target (never fetches the manifest)
    fetched = []
    d = deps()
    d["fetch_text"] = lambda u: fetched.append(1) or "{}"
    assert run_update_check("sdk-py", "0.3.1", keys={"rel-1": "k"}, stable_id="h1", **d) is None
    assert fetched == []


SHA_A = "a" * 64


def _manifest(mediator="sdk-py", version="0.4.0", sha=SHA_A):
    return {
        "schema": 1,
        "artifacts": {
            mediator: {
                "version": version,
                "url": f"https://console.xtrom.ai/pkgs/py/x-{version}.whl",
                "sha256": sha,
            }
        },
    }


def test_plan_update_is_forward_only_and_policy_gated():
    m = _manifest()
    assert plan_update(m, "sdk-py", "0.3.1", "auto")["version"] == "0.4.0"
    assert plan_update(m, "sdk-py", "0.4.0", "auto") is None  # already current
    assert plan_update(m, "sdk-py", "0.5.0", "auto") is None  # never downgrade
    assert plan_update(m, "sdk-py", "0.3.1", "off") is None  # policy off
    assert plan_update(m, "sdk-py", "0.3.1", "approve") is None  # approve needs a matching approval
    assert plan_update(m, "sdk-py", "0.3.1", "approve", "0.3.9") is None  # wrong target approved
    assert plan_update(m, "sdk-py", "0.3.1", "approve", "0.4.0")["version"] == "0.4.0"
    assert plan_update(m, "sdk-ts", "0.1.0", "auto") is None  # no artifact for this mediator
    assert plan_update(None, "sdk-py", "0.1.0", "auto") is None
    assert (
        plan_update({"artifacts": {"sdk-py": {"version": "9", "url": "u", "sha256": "nothex"}}}, "sdk-py", "1", "auto")
        is None
    )  # malformed sha256 refused
    assert version_behind("0.2.1", "0.3.0") and not version_behind("0.3.0", "0.3.0")


def test_apply_update_enforces_signed_hash_and_fails_closed():
    artifact = b"fake-wheel-bytes"
    plan = {"mediator": "sdk-py", "version": "0.4.0", "url": "u", "sha256": sha256_hex(artifact)}
    applied = []
    assert apply_update(plan, lambda u: artifact, lambda p, b: applied.append(b) or True) == "0.4.0"
    assert applied == [artifact]
    # bytes don't match the signed hash → refuse, keep old (applier never called)
    called = []
    assert apply_update(plan, lambda u: b"evil", lambda p, b: called.append(1) or True) is None
    assert called == []
    # applier (atomic swap / self-test) fails → old runtime kept
    assert apply_update(plan, lambda u: artifact, lambda p, b: False) is None
    # a throwing fetch never breaks the agent
    assert apply_update(plan, lambda u: (_ for _ in ()).throw(OSError("net")), lambda p, b: True) is None


def test_run_update_check_is_inert_without_key_and_respects_directive():
    def deps(policy="auto", target="0.4.0", manifest_url="https://x/m.json"):
        return dict(
            fetch_directive=lambda: {
                "policy": policy,
                "targets": {"sdk-py": target},
                "approved": {},
                "manifest_url": manifest_url,
            },
            fetch_text=lambda u: "{}",
            fetch_artifact=lambda u: b"x",
            applier=lambda p, b: True,
        )

    # No pinned key → disabled, and NO network (the directive fetch must not even be called).
    touched = []
    d = deps()
    d["fetch_directive"] = lambda: touched.append(1) or {}
    assert run_update_check("sdk-py", "0.3.1", keys={}, **d) is None
    assert touched == []
    # policy off → no-op even with a key
    assert run_update_check("sdk-py", "0.3.1", keys={"rel-1": "k"}, **deps(policy="off")) is None
    # target not newer → short-circuits BEFORE fetching the manifest (forward-only)
    fetched = []
    d2 = deps(target="0.4.0")
    d2["fetch_text"] = lambda u: fetched.append(1) or "{}"
    assert run_update_check("sdk-py", "0.4.0", keys={"rel-1": "k"}, **d2) is None
    assert fetched == []


def test_verify_manifest_fails_closed_without_key_or_crypto():
    # No pinned key → verify nothing regardless of crypto availability.
    assert verify_manifest(json.dumps({"payload": "e30=", "sig": "AA=="}), keys={}) is None
    try:
        import cryptography  # noqa: F401
    except Exception:
        # Zero-dep install: a present key still can't verify → auto-update disabled (fail-closed).
        ring = {"k1": "-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----"}
        assert verify_manifest(json.dumps({"payload": "e30=", "sig": "AA==", "kid": "k1"}), keys=ring) is None
        print("  (cryptography absent — verify path self-skipped, fail-closed asserted)")
        return
    _run_crypto_verify_test()


def _run_crypto_verify_test():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    priv = ec.generate_private_key(ec.SECP256R1())
    keys = {"rel-1": priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()}

    def signed(manifest, signer=priv):
        payload = json.dumps(manifest).encode()
        sig = signer.sign(payload, ec.ECDSA(hashes.SHA256()))
        return json.dumps(
            {
                "payload": base64.b64encode(payload).decode(),
                "sig": base64.b64encode(sig).decode(),
                "alg": "ES256",
                "kid": "rel-1",
            }
        )

    artifact = b"fake-wheel-bytes"
    m = _manifest(sha=sha256_hex(artifact))
    assert verify_manifest(signed(m), keys=keys)["artifacts"]["sdk-py"]["version"] == "0.4.0"
    # wrong key
    assert verify_manifest(signed(m, ec.generate_private_key(ec.SECP256R1())), keys=keys) is None
    # a pinned release key on another curve is refused, even with a signature it made
    p384 = ec.generate_private_key(ec.SECP384R1())
    keys384 = {"rel-1": p384.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()}
    assert verify_manifest(signed(m, p384), keys=keys384) is None
    # tampered payload with the original signature
    w = json.loads(signed(m))
    p = bytearray(base64.b64decode(w["payload"]))
    p[10] ^= 0xFF
    w["payload"] = base64.b64encode(bytes(p)).decode()
    assert verify_manifest(json.dumps(w), keys=keys) is None
    # end-to-end: a manifest signed with the WRONG key is refused even under policy auto
    assert (
        maybe_update(
            signed(m, ec.generate_private_key(ec.SECP256R1())),
            "sdk-py",
            "0.3.1",
            "auto",
            None,
            lambda u: artifact,
            lambda pl, b: True,
            keys=keys,
        )
        is None
    )
    # the correctly-signed one applies
    assert (
        maybe_update(signed(m), "sdk-py", "0.3.1", "auto", None, lambda u: artifact, lambda pl, b: True, keys=keys)
        == "0.4.0"
    )

    # ADVERSARIAL — stale-manifest REPLAY: a VALIDLY-SIGNED manifest for a version we're already at (or
    # past) is refused by forward-only. A recorded old manifest can't be replayed to "downgrade".
    assert (
        maybe_update(signed(m), "sdk-py", "0.4.0", "auto", None, lambda u: artifact, lambda pl, b: True, keys=keys)
        is None
    )  # already at 0.4.0
    assert (
        maybe_update(signed(m), "sdk-py", "0.5.0", "auto", None, lambda u: artifact, lambda pl, b: True, keys=keys)
        is None
    )  # never downgrade

    # ADVERSARIAL — KEY ROTATION: a manifest signed by a DIFFERENT (rotated) key is refused against the
    # pinned key; fail-closed, never auto-trusted. Rotating the signing key REQUIRES baking the new
    # public key into the SDK — the client never accepts a new key from the wire.
    rotated = ec.generate_private_key(ec.SECP256R1())
    assert verify_manifest(signed(m, rotated), keys=keys) is None
    print("  (cryptography present — full ES256 verify path + adversarial replay/key-rotation exercised)")


def _keypair():
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    priv = ec.generate_private_key(ec.SECP256R1())
    return priv, priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def _signed(manifest, priv, kid=None):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    payload = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    w = {
        "payload": base64.b64encode(payload).decode(),
        "sig": base64.b64encode(priv.sign(payload, ec.ECDSA(hashes.SHA256()))).decode(),
    }
    if kid is not None:
        w["kid"] = kid
    return json.dumps(w)


def test_key_rotation_revocation_and_replay_protection(tmp_path=None):
    """A keyring with rotation; revocation is monotonic and can't be self-issued; old manifests are refused."""
    try:
        import cryptography  # noqa: F401
    except Exception:
        return
    import tempfile

    from xtrom_sdk.local.updater import load_trust, next_trust

    old_priv, old_pem = _keypair()
    new_priv, new_pem = _keypair()
    keys = {"rel-1": old_pem, "rel-2": new_pem}
    trust_path = os.path.join(tempfile.mkdtemp(), "update-trust.json")
    applied = []
    apply = lambda plan, data: applied.append(plan["version"]) or True  # noqa: E731
    fetch = lambda url: b"artifact"  # noqa: E731

    def art(v):
        return {
            "schema": 1,
            "issued_at": int(v.replace(".", "")),
            "artifacts": {
                "sdk-py": {  # noqa: E731
                    "version": v,
                    "url": f"https://pkgs.example/x-{v}.whl",
                    "sha256": sha256_hex(b"artifact"),
                }
            },
        }

    # signed by the current key → accepted; an unknown kid or a wrong key for the kid → refused
    assert verify_manifest(_signed(art("0.4.0"), old_priv, "rel-1"), keys=keys)["_kid"] == "rel-1"
    assert verify_manifest(_signed(art("0.4.0"), old_priv, "rel-9"), keys=keys) is None
    assert verify_manifest(_signed(art("0.4.0"), old_priv, "rel-2"), keys=keys) is None
    assert verify_manifest(_signed(art("0.4.0"), old_priv), keys=keys) is None  # a wrapper must name its key

    # rotation: the new key signs a manifest that revokes the old one (and tries to revoke itself)
    m = {**art("0.5.0"), "revoked_kids": ["rel-1", "rel-2"]}
    assert (
        maybe_update(
            _signed(m, new_priv, "rel-2"),
            "sdk-py",
            "0.4.0",
            "auto",
            None,
            fetch,
            apply,
            keys=keys,
            trust_path=trust_path,
        )
        == "0.5.0"
    )
    assert load_trust(trust_path) == {"revoked": ["rel-1"], "last_issued_at": 50}
    # the revoked key's signature is now refused even though it verifies
    assert (
        maybe_update(
            _signed(art("0.6.0"), old_priv, "rel-1"),
            "sdk-py",
            "0.5.0",
            "auto",
            None,
            fetch,
            apply,
            keys=keys,
            trust_path=trust_path,
        )
        is None
    )
    # a replayed OLDER manifest, validly signed by the live key, is refused
    assert verify_manifest(_signed(art("0.4.0"), new_priv, "rel-2"), keys=keys, trust=load_trust(trust_path)) is None
    assert applied == ["0.5.0"]
    # revocation is monotonic: a later manifest without the list never un-revokes
    assert next_trust(load_trust(trust_path), {"_kid": "rel-2", "issued_at": 60})["revoked"] == ["rel-1"]


def test_only_the_operators_target_is_installed():
    m = _manifest(version="0.5.0")
    # auto: a newer manifest version than the target is NOT installed (pinning a known-good version holds)
    assert plan_update(m, "sdk-py", "0.3.1", "auto", target="0.4.0") is None
    assert plan_update(m, "sdk-py", "0.3.1", "auto", target="0.5.0")["version"] == "0.5.0"
    # approve: approval and target must both name the artifact's version
    assert plan_update(m, "sdk-py", "0.3.1", "approve", approved_target="0.5.0", target="0.4.0") is None
    assert plan_update(m, "sdk-py", "0.3.1", "approve", approved_target="0.5.0", target="0.5.0")["version"] == "0.5.0"


def test_update_urls_must_be_https_on_the_client():
    for ok in ("https://console.xtrom.ai/pkgs/update-manifest.json", "https://pkgs.example.com:8443/m.json"):
        assert secure_url(ok), ok
    for bad in (
        "http://console.xtrom.ai/m.json",
        "file:///etc/passwd",
        "ftp://x/m",
        "data:,{}",
        "https://user:pw@x/m",
        "https:///nohost",
        "",
        None,
        42,
        "https://x/" + "a" * 3000,
    ):
        assert not secure_url(bad), bad
    # an artifact URL that isn't https is never planned, even inside a validly signed manifest
    m = _manifest(version="0.4.0")
    m["artifacts"]["sdk-py"]["url"] = "http://console.xtrom.ai/pkgs/x.whl"
    assert plan_update(m, "sdk-py", "0.3.1", "auto", target="0.4.0") is None


def test_a_non_https_manifest_url_from_the_directive_is_never_fetched():
    fetched = []
    for url in ("http://internal.example/m.json", "file:///etc/passwd", "https://user:pw@x/m.json"):
        assert (
            run_update_check(
                "sdk-py",
                "0.3.1",
                keys={"rel-1": "k"},
                fetch_directive=lambda url=url: {"policy": "auto", "targets": {"sdk-py": "0.4.0"}, "manifest_url": url},
                fetch_text=lambda u: fetched.append(u) or "{}",
                fetch_artifact=lambda u: b"",
                applier=lambda p, b: True,
            )
            is None
        )
    assert fetched == []


def test_signed_end_to_end_installs_exactly_the_target(tmp_path=None):
    try:
        priv, pem = _keypair()
    except ImportError:
        return  # crypto extra absent: the verify path is covered by the fail-closed test
    import tempfile

    art = b"wheel-0.4.0"
    m = _manifest(version="0.4.0", sha=sha256_hex(art))
    m["issued_at"] = 10
    signed = _signed(m, priv, kid="rel-1")
    installed = []
    with tempfile.TemporaryDirectory() as d:
        common = dict(
            keys={"rel-1": pem},
            trust_path=os.path.join(d, "t.json"),
            fetch_text=lambda u: signed,
            fetch_artifact=lambda u: art,
            applier=lambda p, b: installed.append(p["version"]) or True,
        )

        def directive(target):
            return lambda: {"policy": "auto", "targets": {"sdk-py": target}, "manifest_url": "https://x/m.json"}

        assert run_update_check("sdk-py", "0.3.1", fetch_directive=directive("0.3.5"), **common) is None
        assert run_update_check("sdk-py", "0.3.1", fetch_directive=directive("0.4.0"), **common) == "0.4.0"
    assert installed == ["0.4.0"]


def test_update_downloads_refuse_redirects_off_https_and_have_no_file_handler():
    import urllib.error
    import urllib.request

    from xtrom_sdk.local import shipper

    prev = os.environ.get("HTTPS_PROXY")
    os.environ["HTTPS_PROXY"] = "http://proxy.example.test:3128"  # ProxyHandler registers only with a proxy set
    try:
        opener = shipper._public_opener()
    finally:
        if prev is None:
            os.environ.pop("HTTPS_PROXY", None)
        else:
            os.environ["HTTPS_PROXY"] = prev
    kinds = {type(h).__name__ for h in opener.handlers}
    assert "FileHandler" not in kinds and "FTPHandler" not in kinds and "DataHandler" not in kinds
    assert "HTTPHandler" not in kinds, "plain http is not even attempted"
    assert "ProxyHandler" in kinds, "HTTPS_PROXY is honoured, as by the default opener"
    redirect = next(h for h in opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler))
    req = urllib.request.Request("https://console.xtrom.ai/pkgs/update-manifest.json")
    for target in ("http://console.xtrom.ai/m.json", "file:///etc/passwd"):
        try:
            redirect.redirect_request(req, None, 302, "Found", {}, target)
            raise AssertionError("redirect off https must be refused: " + target)
        except urllib.error.HTTPError:
            pass
    assert redirect.redirect_request(req, None, 302, "Found", {}, "https://cdn.example.com/m.json") is not None
    assert shipper._MAX_MANIFEST <= 256 * 1024 and shipper._MAX_ARTIFACT <= 64 * 1024 * 1024


def test_readiness_says_whether_this_install_can_update_itself():
    from xtrom_sdk.local.updater import readiness

    assert readiness(keys={}) == "no_key"
    try:
        import cryptography  # noqa: F401

        assert readiness(keys={"rel-1": "pem"}) == "ready"
    except ImportError:
        assert readiness(keys={"rel-1": "pem"}) == "no_crypto"


def test_a_refused_release_is_not_retried_for_a_day_but_a_network_error_is():
    try:
        priv, pem = _keypair()
    except ImportError:
        return
    import tempfile

    from xtrom_sdk.local import updater

    art = b"wheel-0.4.0"
    m = _manifest(version="0.4.0", sha=sha256_hex(art))
    m["issued_at"] = 10
    signed = _signed(m, priv, kid="rel-1")
    with tempfile.TemporaryDirectory() as d:
        failed = os.path.join(d, "update-failed.json")
        fetched, applied, net = [], [], {"down": True}

        def fetch_artifact(u):
            fetched.append(u)
            if net["down"]:
                raise OSError("offline")
            return art

        def check():
            return run_update_check(
                "sdk-py",
                "0.3.1",
                keys={"rel-1": pem},
                trust_path=os.path.join(d, "t.json"),
                failed_path=failed,
                clock=time.time,
                fetch_directive=lambda: {
                    "policy": "auto",
                    "targets": {"sdk-py": "0.4.0"},
                    "manifest_url": "https://x/m",
                },
                fetch_text=lambda u: signed,
                fetch_artifact=fetch_artifact,
                applier=lambda p, b: applied.append(p["version"]) and False,  # the self-test fails
            )

        assert check() is None and not os.path.exists(failed), "a download error isn't a refusal"
        net["down"] = False
        assert check() is None and len(applied) == 1, "tried again, downloaded, refused"
        assert updater.readiness(keys={"rel-1": pem}, failed_path=failed, current="0.3.1") == "failed"
        assert updater.readiness(keys={"rel-1": pem}, failed_path=failed, current="0.4.0") == "ready"
        assert check() is None and len(applied) == 1 and len(fetched) == 2, "not downloaded again within the day"
        assert not updater.recently_failed(failed, "0.4.1", time.time()), "a new target is tried at once"
        assert not updater.recently_failed(failed, "0.4.0", now=time.time() + updater.RETRY_FAILED_AFTER + 1)
