#!/usr/bin/env python3
"""The ML detector image the Helm chart pins (xtrom-gateway/deploy/detector.json); used by release.yml.

  python3 scripts/detector_pin.py latest            "<version> <digest>" of the newest released detector on GHCR
  python3 scripts/detector_pin.py current           "<version> <digest>" pinned now
  python3 scripts/detector_pin.py set <ver> <dig>   pin that release

The detector is built and signed in Xtrom's private repository. release.yml verifies the signature of the digest
this script reports (cosign, the xtrom-platform publish.yml identity for that version's tag) before it pins it, and
publish.yml verifies it again before stamping it into the chart.
"""

from __future__ import annotations

import http.client
import json
import re
import ssl
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN = ROOT / "xtrom-gateway" / "deploy" / "detector.json"
REPO = "xtrom-ai/xtrom-detection"
_SEMVER = re.compile(r"^\d+\.\d+\.\d+$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_ACCEPT = ", ".join(
    (
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    )
)


def _get(path: str, token: str | None = None, method: str = "GET") -> tuple[bytes, dict[str, str]]:
    """One HTTPS request to ghcr.io: the host and scheme are fixed, only the path varies."""
    headers = {"Accept": _ACCEPT}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    tls = ssl.create_default_context()  # certificate and hostname verified
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    # The audit rule is about Pythons that skipped certificate checks; this context verifies (TLS 1.2+).
    conn = http.client.HTTPSConnection("ghcr.io", timeout=30, context=tls)  # nosemgrep: httpsconnection-detected
    try:
        conn.request(method, path, headers=headers)
        r = conn.getresponse()
        body = r.read()
        if r.status != 200:
            raise SystemExit(f"ghcr.io {method} {path.split('?')[0]}: HTTP {r.status}")
        return body, {k.lower(): v for k, v in r.getheaders()}
    finally:
        conn.close()


def newest(tags: list[str]) -> str | None:
    released = [t for t in tags if _SEMVER.match(t)]
    return max(released, key=lambda v: tuple(int(x) for x in v.split(".")), default=None)


def latest() -> tuple[str, str]:
    token = json.loads(_get(f"/token?scope=repository:{REPO}:pull")[0])["token"]
    tags = json.loads(_get(f"/v2/{REPO}/tags/list?n=10000", token)[0]).get("tags") or []
    version = newest(tags)
    if version is None:
        raise SystemExit(f"no released X.Y.Z tag on ghcr.io/{REPO}")
    digest = _get(f"/v2/{REPO}/manifests/{version}", token, "HEAD")[1].get("docker-content-digest", "")
    if not _DIGEST.match(digest):
        raise SystemExit(f"ghcr.io/{REPO}:{version} returned no digest")
    return version, digest


def current() -> tuple[str, str]:
    d = json.loads(PIN.read_text())
    return d["version"], d["digest"]


def set_pin(version: str, digest: str) -> None:
    if not _SEMVER.match(version) or not _DIGEST.match(digest):
        raise SystemExit("usage: detector_pin.py set <X.Y.Z> <sha256:...>")
    d = json.loads(PIN.read_text())
    d["version"], d["digest"] = version, digest
    PIN.write_text(json.dumps(d, indent=2) + "\n")


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd in ("latest", "current"):
        print(*(latest() if cmd == "latest" else current()))
        return 0
    if cmd == "set" and len(argv) == 4:
        set_pin(argv[2], argv[3])
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
