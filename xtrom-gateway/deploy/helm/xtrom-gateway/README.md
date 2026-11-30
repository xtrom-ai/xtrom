# Xtrom gateway — Helm chart (any cloud, any Kubernetes)

One chart, one image → the data plane runs the **same** on EKS, AKS, GKE, or any Kubernetes. The engine
and decision logic are identical everywhere; only the **JIT credential backend** and the **cloud identity
binding** change via values. Agent data + audit never leave the cluster.

```bash
helm install xtrom ./xtrom-gateway -n xtrom --create-namespace -f my-values.yaml
```

## Just-in-time credentials (AWS)
The gateway issues short-lived AWS credentials to signed-in agents (`POST /v1/credentials`) for the roles you
configure here, one STS session per grant, revocable one session at a time (docs/design/JIT-BROKER.md). The pod's
identity comes from IRSA; it may assume exactly the configured roles and edit exactly their revoke policy.

```yaml
serviceAccount:
  annotations:
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/xtrom-gateway
jit:
  roles:
    - { agent: payments-agent, name: reader, role_arn: arn:aws:iam::123456789012:role/xtrom-jit-reader, max_ttl: 900 }
```

Workload identity on GKE and AKS works for the pod itself (annotations above), but the gateway brokers AWS STS
credentials only; GCP, Azure and Vault backends are not shipped.

## Non-negotiables (defaults)
- **Fail-closed** (`enforcement.failClosed: true`) — any engine error → BLOCK, never allow.
- **Distroless, nonroot, read-only rootfs**, all caps dropped.
- **≥2 replicas** + optional HPA, a PodDisruptionBudget, a surge-only rolling update
  (`maxUnavailable: 0`) and a soft spread across nodes — a node drain or a deploy never drops enforcement.
- **Graceful drain**: on SIGTERM `/readyz` fails first (liveness stays on `/healthz`), in-flight requests
  finish, then queued evidence and a final `stopped` heartbeat are flushed — so a rolling deploy never
  trips the token's instance cap and no decision is lost. Each pod reports its pod name as its instance id.
- **No Kubernetes API token** mounted (`serviceAccount.automountToken: false`); cloud workload identity
  still works. Set it `true` only for a sidecar that needs the token (e.g. Vault Kubernetes auth).
- **Opt-in NetworkPolicy** (`networkPolicy.enabled`): only the gateway port is reachable (the detector
  stays pod-local); list your agents' and Prometheus' namespaces in `networkPolicy.from`, since
  `/metrics` is served on the gateway port.
- **Inbound authentication** (`inboundAuth.existingSecret`, required): the chart refuses to render
  without it, unless `inboundAuth.allowUnauthenticated=true` runs the gateway without caller
  authentication on purpose. With it, every call to `/v1/authorize` and `/mcp` carries a per-agent token, and each decision is recorded as that token's agent; a call naming another
  agent is refused. The Secret holds only hashes:

  ```bash
  TOKEN=$(openssl rand -hex 32)                      # give this to the agent (Authorization: Bearer …)
  echo "payments-agent $(printf %s "$TOKEN" | sha256sum | cut -d' ' -f1)" > tokens
  kubectl create secret generic gw-tokens --from-file=tokens
  helm upgrade xtrom … --set inboundAuth.existingSecret=gw-tokens
  ```

  Add a line per agent; to rotate, add the new hash, move the agent over, then remove the old line (the
  gateway re-reads the file within seconds, and a malformed file keeps the last good one).
- **Shared session state** (`sessionStore.existingSecret`, required with more than one replica): the replicas
  share each session's taint, AgentCore calls awaiting their result, replay answers, rate limits and first-seen
  tool pins through a Redis 7-compatible store (TLS), so content read through one pod can't be sent through
  another (docs/design/GATEWAY-FLEET.md). The gateway encrypts every value (AES-256-GCM) and names keys by
  HMAC; the store holds ciphertext only. While the store is unreachable, sessions fail closed and `/readyz`
  reports not ready.

  ```bash
  kubectl create secret generic gw-sessions --from-literal=url="rediss://<host>:6379" \
    --from-literal=key="$(openssl rand -base64 32)"
  helm upgrade xtrom … --set sessionStore.existingSecret=gw-sessions
  ```

## Verify and pin what you run
Each release publishes the chart as a **signed OCI artifact** with the release's image **digests already
stamped in** — so you deploy exactly the bytes we built, signed and attested, never whatever a tag points at later.

Needs cosign 3 or later for releases after v0.1.0 (Sigstore bundle format, stored as an OCI 1.1 referring
artifact); v0.1.0 and earlier verify with cosign 2 or 3.

```bash
VER=1.2.3   # the release you are installing
ID='^https://github\.com/xtrom-ai/xtrom/\.github/workflows/publish\.yml@refs/tags/v'"$VER"'$'
ISS=https://token.actions.githubusercontent.com

# 1. The chart was produced by our release workflow for this tag
cosign verify "ghcr.io/xtrom-ai/charts/xtrom-gateway:$VER" --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS"

# 2. The gateway image it pins: signed by the same workflow, with SLSA-3 build provenance from this repository
GW=$(helm show values oci://ghcr.io/xtrom-ai/charts/xtrom-gateway --version "$VER" | yq '.image.digest')
cosign verify "ghcr.io/xtrom-ai/xtrom-gateway@$GW" --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISS"
slsa-verifier verify-image "ghcr.io/xtrom-ai/xtrom-gateway@$GW" --source-uri github.com/xtrom-ai/xtrom --source-tag "v$VER"

# 3. The detector image it pins (opt-in sidecar): built in Xtrom's private repository at its own release tag
DET=$(helm show values oci://ghcr.io/xtrom-ai/charts/xtrom-gateway --version "$VER" | yq '.detector.image.digest')
DET_ID='^https://github\.com/xtrom-ai/xtrom-platform/\.github/workflows/publish\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
cosign verify "ghcr.io/xtrom-ai/xtrom-detection@$DET" --certificate-identity-regexp "$DET_ID" --certificate-oidc-issuer "$ISS"

# 4. Install, refusing to render any image that is not digest-pinned
helm install xtrom oci://ghcr.io/xtrom-ai/charts/xtrom-gateway --version "$VER" \
  -n xtrom --create-namespace -f my-values.yaml --set requireImageDigest=true
```

- `image.digest` / `detector.image.digest` (`sha256:<64 hex>`) take precedence over the tag; a malformed
  digest fails rendering. If you mirror images, keep the digest and change only `repository`.
- `requireImageDigest: true` makes `helm template`/`install` fail if any image is tag-only — set it in production.
- To enforce this at admission as well, apply a Sigstore policy-controller `ClusterImagePolicy` or a Kyverno
  `verifyImages` rule with the same identity and issuer. See [SUPPLY-CHAIN.md](https://github.com/xtrom-ai/xtrom/blob/main/SUPPLY-CHAIN.md).

## Lint and render locally
```bash
helm lint ./xtrom-gateway
helm template xtrom ./xtrom-gateway -f my-values.yaml   # render + inspect before apply
```

> The control plane is the Xtrom SaaS (set `controlPlane.endpoint`) or your own in-account endpoint for
> air-gapped/regulated deployments. Only privacy-scrubbed metadata leaves the cluster.
