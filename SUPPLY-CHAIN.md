# Supply-chain security: how to verify what you run

Everything Xtrom publishes from this repository can be verified **without trusting us**:

- The gateway image and the Helm chart are keyless-signed with Sigstore: a Fulcio certificate plus a public
  Rekor transparency-log entry.
- Images carry a CycloneDX SBOM attestation, and **SLSA build-level-3 provenance** produced by the isolated
  `slsa-github-generator` builder, which this repository cannot forge.
- The PyPI and npm packages are uploaded by trusted publishing, with PyPI attestations and npm provenance.

There is no long-lived signing key and no registry token. Every signature is bound to the GitHub Actions run
that produced it: issuer `https://token.actions.githubusercontent.com`, and an exact workflow identity in
`xtrom-ai/xtrom`.

## What we sign

| Artifact | Where | Signed by (certificate identity) | Evidence |
|---|---|---|---|
| Gateway image | `ghcr.io/xtrom-ai/xtrom-gateway` | `xtrom-ai/xtrom` `publish.yml@refs/tags/v<ver>` | cosign signature, CycloneDX SBOM attestation, SLSA-3 provenance |
| Helm chart (image digests stamped in) | `oci://ghcr.io/xtrom-ai/charts/xtrom-gateway` | `xtrom-ai/xtrom` `publish.yml@refs/tags/v<ver>` | cosign signature |

Tags and chart versions ending in `-rc` are release candidates, published for Xtrom's QA before a release is
approved. Install the release version: its image tag points at the same signed digest the candidate had.
| ML detector sidecar (opt-in) | `ghcr.io/xtrom-ai/xtrom-detection` | `xtrom-ai/xtrom-platform` `publish.yml@refs/tags/v<detector ver>` (built from Xtrom's private repository, at its own release tag) | cosign signature, CycloneDX SBOM attestation, SLSA-3 provenance |
| Python packages | PyPI `xtrom`, `xtrom-engine`, `xtrom-sdk` | `xtrom-ai/xtrom` `publish.yml`, environment `registries` | PyPI attestations (PEP 740) |
| TypeScript SDK | npm `@xtrom-ai/sdk` | `xtrom-ai/xtrom` `publish.yml`, environment `registries` | npm provenance, registry signatures |
| Release source tarball | GitHub release assets | `slsa3.yml` (SLSA generator) | SLSA-3 provenance (`*.intoto.jsonl`) |

Every third-party GitHub Action in our workflows is pinned to a full commit SHA. The only exception is the SLSA
generator, which must be referenced by its release tag because it verifies its own ref. CI fails the build if
either rule is broken, or if a workflow uses a loose signing-identity pattern.

## Who can publish

Publishing runs only from `.github/workflows/publish.yml` on a `v*` tag, in the `registries` environment. That
environment admits only `v*` tags and needs a maintainer's approval, and tags are protected by a ruleset. PyPI and
npm accept uploads only from that workflow and environment (trusted publishing: no registry token exists). Tags are
created by `.github/workflows/release.yml`, using a deploy key that only the `release` environment holds and only
`main` can use; it may commit nothing but the changelog and the detector pin.

What's inside the packages: only what runs (Python source, the built JavaScript and its TypeScript source,
README, licence). Nothing is minified or obfuscated, on purpose: the SDK runs inside your agents, so you can read
and audit exactly what it does. Tests and test data are not published; the release fails if a package would
include them.

## Verify a release

Tools: [cosign ≥ 3.0](https://github.com/sigstore/cosign),
[slsa-verifier ≥ 2.5](https://github.com/slsa-framework/slsa-verifier), `helm ≥ 3.8`, `yq`, `jq`.

```bash
VER=1.2.3
ID='^https://github\.com/xtrom-ai/xtrom/\.github/workflows/publish\.yml@refs/tags/v'"$VER"'$'
ISS=https://token.actions.githubusercontent.com
```

Always use the **exact** identity above. A loose pattern (for example, one that only contains the product name)
would accept a certificate minted by any look-alike repository.

### 1. The chart, and the digests it pins

```bash
cosign verify "ghcr.io/xtrom-ai/charts/xtrom-gateway:$VER" \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS"

helm show values oci://ghcr.io/xtrom-ai/charts/xtrom-gateway --version "$VER" \
  | yq '.image.digest, .detector.image.digest'
```

### 2. Each image: signature, SBOM, and build provenance

```bash
IMG=ghcr.io/xtrom-ai/xtrom-gateway@sha256:<digest-from-step-1>

cosign verify "$IMG" --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS"

cosign verify-attestation "$IMG" --type cyclonedx \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS" \
  | jq -r '.payload' | base64 -d | jq '.predicate' > sbom.json

slsa-verifier verify-image "$IMG" --source-uri github.com/xtrom-ai/xtrom --source-tag "v$VER"
```

`slsa-verifier` proves the image was built from tag `v<ver>` of this repository on a GitHub-hosted runner, not
on a laptop or by a modified workflow.

The detector sidecar is built from Xtrom's private repository. The chart pins the digest committed in
`xtrom-gateway/deploy/detector.json`, and the release stamps it only after its signature verifies against that
repository's publish workflow. Verify it with that identity:

```bash
# the detector has its own release tag (xtrom-gateway/deploy/detector.json records which one this chart pins)
DET_ID='^https://github\.com/xtrom-ai/xtrom-platform/\.github/workflows/publish\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
cosign verify ghcr.io/xtrom-ai/xtrom-detection@sha256:<digest-from-step-1> \
  --certificate-identity-regexp "$DET_ID" --certificate-oidc-issuer "$ISS"
```

### 3. The packages

```bash
# PyPI: the attestation names this repository and publish.yml
pip download xtrom-sdk==<ver> --no-deps -d x && \
  pypi-attestations verify pypi --repository https://github.com/xtrom-ai/xtrom x/*.whl
# npm: provenance and registry signatures of every installed package
npm install @xtrom-ai/sdk@<ver> && npm audit signatures
```

### 4. The source release (optional)

```bash
slsa-verifier verify-artifact xtrom-src.tar.gz --provenance-path <the .intoto.jsonl asset on the release> \
  --source-uri github.com/xtrom-ai/xtrom --source-tag "v$VER"
```

### 5. Rekor

```bash
rekor-cli search --sha <sha256-digest>
```

## Install by digest, and enforce it

```bash
helm install xtrom oci://ghcr.io/xtrom-ai/charts/xtrom-gateway --version "$VER" \
  -n xtrom --create-namespace -f my-values.yaml --set requireImageDigest=true
```

- The published chart already pins both images by digest. If you mirror the images, keep the digest and change
  only `image.repository` / `detector.image.repository`.
- `requireImageDigest=true` makes rendering fail if any image is tag-only. A malformed digest always fails.
- To enforce this at admission as well, add a Sigstore policy-controller `ClusterImagePolicy` or a Kyverno
  `verifyImages` rule for `ghcr.io/xtrom-ai/*`, using the identities and issuer above (and, optionally, the SLSA
  provenance attestation).

## Packages from your Xtrom console (`/pkgs/`)

For air-gapped and enterprise installs, each Xtrom console also serves the Python wheels and the npm tarball.
Each wheel link on `/pkgs/index.html` carries a PEP 503 `#sha256=` fragment, so pip checks the hash against the
downloaded bytes automatically. For a hard fail on anything unpinned, install from the published sums:

```bash
B=https://<your-console>/pkgs
# one pinned line per wheel (name==version --hash=sha256:…) from the published sums, then install only those bytes
curl -fsS $B/SHA256SUMS | awk '/\.whl$/{split($2,p,"-"); gsub("_","-",p[1]); printf "%s==%s --hash=sha256:%s\n", p[1], p[2], $1}' > xtrom-requirements.txt
pip install --no-index --find-links $B/index.html --require-hashes -r xtrom-requirements.txt
```

`npx` can't verify a tarball URL, so check it before first use:

```bash
curl -fsSO $B/npm/xtrom-sdk-<ver>.tgz
curl -fsS  $B/npm/SHA256SUMS | sha256sum -c --ignore-missing -
```

## What "runs in your VPC" means for supply chain

The data plane is **deterministic and zero-egress** ([`docs/reference/PRODUCT.md`](docs/reference/PRODUCT.md)):

1. Pull the chart and images by digest from GHCR, or from your own mirror.
2. Verify the signatures, SBOMs and SLSA provenance in CI (above), and at admission.
3. Run with a NetworkPolicy (`networkPolicy.enabled`) or security group that allows egress only to the
   control-plane URL and your declared allowlist.

The running container has no path to us other than the documented control-plane API (`contracts/`). If you find
one, report it as described in [`SECURITY.md`](SECURITY.md).

## Revoking trust in a build

Fulcio certificates live about 10 minutes and are bound to a single workflow run. If a specific run is ever
suspected to be compromised, reject signatures whose Rekor entries fall in that window. This is enforced on the
consumer side, and we will publish the affected digests in the release's security advisory.
