"""Console-driven, SIGNED self-update of the local hook. Security-critical: this is the one
place the client fetches + executes new code, so the enforcement tool must not become the hijack
vector. Byte-for-byte the same trust model as updater.ts:

  1. DIRECTIVE ≠ ARTIFACT — the control plane only ever says a *target version* + policy + (approve
     mode) an approval. The client fetches the artifact from the trusted distribution and verifies it
     LOCALLY against a public key PINNED IN THIS BUILD — never a key or bytes from the control plane.
     A compromised control plane / stolen token can at worst pin you to a validly-signed, published
     release, never arbitrary code.
  2. VERIFY-THEN-PARSE — the manifest is signed as RAW BYTES (ES256/DER); we verify the signature over
     the exact received bytes BEFORE parsing. No cross-language JSON canonicalization; hostile JSON
     never reaches a parser until authenticated.
  3. HASH PINNING — the signed manifest pins each artifact's SHA-256; downloaded bytes are checked
     before anything is applied.
  4. FORWARD-ONLY — never "update" to a version <= the current one (anti-rollback).
  5. FAIL-CLOSED — any verify/hash/apply failure keeps the OLD working runtime; an update can never
     disable enforcement. The applier does an atomic swap + self-test + rollback.
  6. KEY ROTATION + REVOCATION — the build pins a KEYRING ({kid: PEM}); the wrapper names the `kid` that
     signed it. A manifest signed by a trusted key may list `revoked_kids`; the client records them in
     its local trust file and refuses those keys from then on (never un-revoked, and a manifest can't
     revoke the key that signed it). Rotation = ship a build pinning old + new, then sign with the new.
  7. FREEZE / ROLLBACK — the manifest carries `issued_at`; the client refuses a manifest older than the
     newest it has accepted, so a replayed old (validly signed) manifest can't pin it to a stale release.

Zero-dependency note: the Python SDK ships urllib-only. Python's stdlib has NO asymmetric verify, so
ES256 verification needs `cryptography` as an OPTIONAL extra. It is imported LAZILY: if absent,
verify_manifest returns None (auto-apply disabled, fail-closed) and the console still surfaces
"update available" — the zero-dep core keeps working. (Node verifies ES256 with its stdlib, no extra.)

Kept out of the determinism scan like reporter/spool/shipper: post-decision delivery machinery, never
the enforcement verdict.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from collections.abc import Callable
from pathlib import Path


# The pinned release KEYRING {kid: PEM} (update_keys.py, written by scripts/bake_update_key.py). The private
# halves live in the control-plane KMS. Empty verifies nothing, so auto-update is inert until a key is baked
# in (fail-closed). XTROM_UPDATE_KEYS_JSON replaces it for tests and staging only.
def _build_keyring() -> dict[str, str]:
    from .update_keys import RELEASE_KEYS

    try:
        override = json.loads(os.environ.get("XTROM_UPDATE_KEYS_JSON") or "null")
    except ValueError:
        override = None
    ring = override if isinstance(override, dict) else RELEASE_KEYS
    return {str(k): str(v) for k, v in ring.items() if k and isinstance(v, str) and v}


PINNED_UPDATE_KEYS: dict[str, str] = _build_keyring()


def pinned_keys(keys: dict | None = None) -> dict[str, str]:
    """The keyring to verify with: an explicit `keys`, else the build's."""
    return dict(PINNED_UPDATE_KEYS if keys is None else keys)


def readiness(keys: dict | None = None, failed_path: str | None = None, current: str = "") -> str:
    """Whether this install can update itself, for the heartbeat (the console shows who needs a manual
    upgrade): "ready", "no_key" (a build with no release key pinned), "no_crypto" (the `update` extra,
    which brings `cryptography`, isn't installed, so a signature can't be checked) or "failed" (a newer
    release was downloaded here and refused: bad hash, or it failed to install or to pass its self-test)."""
    if not pinned_keys(keys):
        return "no_key"
    try:
        from cryptography.hazmat.primitives.asymmetric import ec  # noqa: F401
    except Exception:
        return "no_crypto"
    failed = _read_failure(failed_path)
    if failed and version_behind(current, failed[0]):
        return "failed"
    return "ready"


# A release that was downloaded and refused here is not tried again for a day: each attempt costs a download
# and, for Python, briefly replaces the live install. A new target is tried at once; a network error is retried
# on the next run.
RETRY_FAILED_AFTER = 24 * 3600


def _read_failure(path: str | None) -> tuple[str, float] | None:
    if not path:
        return None
    try:
        d = json.loads(Path(path).read_text())
        v, at = d.get("version"), d.get("at")
        if isinstance(v, str) and v and isinstance(at, (int, float)):
            return v, float(at)
    except Exception:  # noqa: S110 — missing or corrupt: no failure on record
        pass
    return None


def recently_failed(path: str | None, version: str, now: float) -> bool:
    """`now` comes from the caller (the shipper): this module stays clock-free, as the decision core."""
    f = _read_failure(path)
    if not f or f[0] != version:
        return False
    return 0 <= now - f[1] < RETRY_FAILED_AFTER


def record_failure(path: str | None, version: str, now: float) -> None:
    if not path:
        return
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps({"version": version, "at": now}))
    except Exception:  # noqa: S110 — best effort: without the record the release is simply tried again
        pass


def load_trust(path: str | None) -> dict:
    """The client's update-trust state: {revoked: [kid…], last_issued_at: int}. Missing/corrupt → empty."""
    try:
        if not path:
            raise FileNotFoundError("no trust file")  # → the empty state below
        with open(path, encoding="utf-8") as f:
            t = json.load(f)
        return {
            "revoked": sorted({str(k) for k in t.get("revoked") or []}),
            "last_issued_at": int(t.get("last_issued_at") or 0),
        }
    except Exception:
        return {"revoked": [], "last_issued_at": 0}


def save_trust(path: str | None, trust: dict) -> None:
    if not path:
        return
    try:
        tmp = path + ".new"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(trust, f, sort_keys=True)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:  # noqa: S110 — a cache write failure only means the next check refetches
        pass


_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def version_tuple(v: str) -> tuple:
    out = []
    for part in str(v or "").split("."):
        digits = ""
        for ch in part:
            if ch.isdigit():
                digits += ch
            else:
                break
        out.append(int(digits) if digits else 0)
    return tuple(out)


def version_behind(reported: str, target: str) -> bool:
    """True iff `reported` is strictly older than `target` (matches mediators.version_behind)."""
    if not reported or not target:
        return False
    return version_tuple(reported) < version_tuple(target)


def verify_manifest(signed_json: str, *, keys: dict | None = None, trust: dict | None = None) -> dict | None:
    """Verify the signed wrapper against the pinned keyring, THEN parse. Returns the manifest dict or
    None (never raises, never parses unauthenticated bytes). No pinned key, a revoked or unknown kid, an
    older issued_at than `trust` has accepted, or `cryptography` unavailable → None (fail-closed).
    On success the returned manifest carries `_kid` (the key that signed it) for next_trust()."""
    try:
        ring = pinned_keys(keys)
        if not ring:
            return None
        try:
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives.serialization import load_pem_public_key
        except Exception:
            return None  # optional extra absent → verify nothing, apply nothing
        wrapper = json.loads(signed_json)
        if not isinstance(wrapper, dict):
            return None
        payload_b64, sig_b64 = wrapper.get("payload"), wrapper.get("sig")
        if not isinstance(payload_b64, str) or not isinstance(sig_b64, str):
            return None
        kid = wrapper.get("kid")
        if not isinstance(kid, str) or not kid or kid not in ring:
            return None  # unknown key → refuse
        trust = trust or {"revoked": [], "last_issued_at": 0}
        if kid in set(trust.get("revoked") or []):
            return None  # a revoked key never signs again
        payload = base64.b64decode(payload_b64)
        sig = base64.b64decode(sig_b64)
        pub = load_pem_public_key(ring[kid].encode())
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
            return None  # ES256 only: a release key of any other type is refused, never tried
        try:
            pub.verify(sig, payload, ec.ECDSA(hashes.SHA256()))  # ES256 over the RAW bytes (DER sig)
        except InvalidSignature:
            return None
        manifest = json.loads(payload.decode("utf-8"))  # verify-then-parse
        if not isinstance(manifest, dict) or not isinstance(manifest.get("artifacts"), dict):
            return None
        issued = manifest.get("issued_at", 0)
        if type(issued) is not int or issued < int(trust.get("last_issued_at") or 0):
            return None  # older than one already accepted → replay
        return {**manifest, "_kid": kid}
    except Exception:
        return None  # any crypto/parse error → fail closed


def next_trust(trust: dict | None, manifest: dict) -> dict:
    """Trust state after accepting `manifest`: its revocations added (never its own signing kid) and
    the newest issued_at remembered. Monotonic — nothing is ever un-revoked."""
    t = trust or {"revoked": [], "last_issued_at": 0}
    signer = manifest.get("_kid", "")
    new = {str(k) for k in manifest.get("revoked_kids") or [] if isinstance(k, str) and k != signer}
    return {
        "revoked": sorted(set(t.get("revoked") or []) | new),
        "last_issued_at": max(int(t.get("last_issued_at") or 0), int(manifest.get("issued_at") or 0)),
    }


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def secure_url(url) -> bool:
    """Only https, with a host and no credentials in it. Applied on the CLIENT to every update URL, the
    unsigned manifest URL from the directive included: the threat model assumes a compromised control
    plane, so a server-side check alone can't stop it pointing agents at file:// or http://. It doesn't
    judge the host: an https URL on an internal host is fetched without credentials, and what comes back
    is used only if it carries a valid signature."""
    if not isinstance(url, str) or len(url) > 2048:
        return False
    try:
        from urllib.parse import urlsplit

        u = urlsplit(url)
    except ValueError:
        return False
    return u.scheme == "https" and bool(u.hostname) and u.username is None and u.password is None


def plan_update(
    manifest: dict | None,
    mediator: str,
    current_version: str,
    policy: str,
    approved_target: str | None = None,
    target: str | None = None,
) -> dict | None:
    """Decide whether to update THIS mediator. Pure + dependency-free (the gate, independent of crypto).
    Returns {mediator, version, url, sha256} or None (do nothing).
    Installs EXACTLY the operator's target: a manifest naming any other version (newer included) is
    ignored, so pinning a known-good version holds under "auto" too, and under "approve" the approval
    must match both the target and the artifact."""
    if not manifest or policy == "off":
        return None
    art = (manifest.get("artifacts") or {}).get(mediator)
    if not isinstance(art, dict):
        return None
    version, url, sha = art.get("version"), art.get("url"), art.get("sha256")
    if not version or not secure_url(url) or not isinstance(sha, str) or not _SHA256_HEX.match(sha):
        return None
    if not version_behind(current_version, version):  # forward-only (never downgrade/equal)
        return None
    if target is not None and version != target:  # only the version the operator chose
        return None
    if policy == "approve" and approved_target != version:  # operator must approve THIS target
        return None
    return {"mediator": mediator, "version": version, "url": url, "sha256": sha}


def apply_update(
    plan: dict,
    fetch_artifact: Callable[[str], bytes],
    applier: Callable[[dict, bytes], bool],
    on_refused: Callable[[str], None] | None = None,
) -> str | None:
    """Download → hash-pin → apply. Returns the new version on success, else None (old runtime kept).
    `fetch_artifact`/`applier` are injected so the network + OS swap stay out of this verified core.
    `on_refused` hears a release that was downloaded and refused (bad hash, or the applier said no), not a
    failed download, which is simply tried again."""
    try:
        data = fetch_artifact(plan["url"])
    except Exception:
        return None  # network: try again next run
    try:
        ok = sha256_hex(data) == plan["sha256"] and bool(applier(plan, data))  # bytes must match the signed hash
    except Exception:
        ok = False  # an update failure never breaks the agent
    if ok:
        return plan["version"]
    if on_refused is not None:
        try:
            on_refused(plan["version"])
        except Exception:  # noqa: S110 — recording a refusal must never break the update check
            pass
    return None


def maybe_update(
    signed_manifest_json: str,
    mediator: str,
    current_version: str,
    policy: str,
    approved_target: str | None,
    fetch_artifact: Callable[[str], bytes],
    applier: Callable[[dict, bytes], bool],
    *,
    keys: dict | None = None,
    trust_path: str | None = None,
    target: str | None = None,
    on_refused: Callable[[str], None] | None = None,
) -> str | None:
    """End-to-end gate used by the shipper: verify the signed manifest, plan under the directive, apply.
    A verified manifest updates the local trust file (revocations, newest issued_at) even when there
    is nothing to install, so a revocation takes effect at the first check that sees it."""
    trust = load_trust(trust_path)
    manifest = verify_manifest(signed_manifest_json, keys=keys, trust=trust)
    if manifest is not None:
        save_trust(trust_path, next_trust(trust, manifest))
    plan = plan_update(manifest, mediator, current_version, policy, approved_target, target)
    if not plan:
        return None
    return apply_update(plan, fetch_artifact, applier, on_refused)


def in_rollout_cohort(stable_id: str, percent) -> bool:
    """Stable canary membership: an agent is in the cohort iff a stable hash of its id falls under the
    rollout percent. Deterministic per id, so an agent never flips in/out of the canary between runs."""
    try:
        p = int(percent)
    except Exception:
        p = 100
    if p >= 100:
        return True
    if p <= 0:
        return False
    h = int(hashlib.sha256(str(stable_id or "").encode()).hexdigest()[:8], 16)
    return (h % 100) < p


def run_update_check(
    mediator: str,
    current_version: str,
    *,
    fetch_directive: Callable[[], dict],
    fetch_text: Callable[[str], str],
    fetch_artifact: Callable[[str], bytes],
    applier: Callable[[dict, bytes], bool],
    stable_id: str = "",
    keys: dict | None = None,
    trust_path: str | None = None,
    failed_path: str | None = None,
    clock: Callable[[], float] | None = None,
) -> str | None:
    """Orchestration the shipper calls on an interval. INERT by default: an empty pinned key (no release
    key baked in) short-circuits BEFORE any network, so a build with no key makes zero update traffic.
    Order is deliberate — cheap/local gates first, signed-artifact fetch last:
      pinned-key? → directive (policy≠off, target newer than current?, manifest_url set?) → signed
      manifest → verify+apply. Everything is injected so it is fully testable offline. The manifest URL
      comes FROM the directive (operator/platform-set) — the client never guesses a distribution URL."""
    try:
        if not pinned_keys(keys):
            return None  # no release key → auto-update disabled, no traffic
        directive = fetch_directive() or {}
        policy = directive.get("policy") or "approve"
        if policy == "off":
            return None
        target = (directive.get("targets") or {}).get(mediator)
        if not target or not version_behind(current_version, target):
            return None  # nothing newer to move to (forward-only)
        if not in_rollout_cohort(stable_id, directive.get("rollout_percent", 100)):
            return None  # not in this canary cohort yet — wait for the ramp
        if clock is not None and recently_failed(failed_path, target, clock()):
            return None  # refused here within the day: don't download and try it again on every run
        manifest_url = directive.get("manifest_url")
        if not manifest_url or not secure_url(manifest_url):
            return None  # no distribution configured, or not https → nothing to fetch
        approved = (directive.get("approved") or {}).get(mediator)
        signed = fetch_text(manifest_url)
        return maybe_update(
            signed,
            mediator,
            current_version,
            policy,
            approved,
            fetch_artifact,
            applier,
            keys=keys,
            trust_path=trust_path,
            target=target,
            on_refused=(lambda v: record_failure(failed_path, v, clock())) if clock is not None else None,
        )
    except Exception:
        return None  # an update check must never break the shipper
