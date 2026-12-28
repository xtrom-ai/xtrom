# Multi-stage → tiny distroless, non-root, arm64 (Graviton) static binary.
# Runs in two modes: (1) standalone HTTP server on :8080 (ECS/Fargate/kube), and
# (2) AWS Lambda container image — the aws-lambda-web-adapter extension proxies
# Lambda invocation events to the same :8080 with zero code changes.
# Build-stage pins to $BUILDPLATFORM so the Go toolchain runs natively on the
# runner and cross-compiles to $TARGETARCH — no QEMU required in CI.
# Digest-pinned (manifest-list). Refresh: docker buildx imagetools inspect <ref> --format '{{.Manifest.Digest}}'
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# /out/state: where the last verified signed policy is kept (XTROM_POLICY_CACHE_FILE; docs/design/OUTAGE-RESILIENCE.md),
# owned by the runtime user so a volume mounted here (ECS, Kubernetes) starts writable on a read-only root fs.
# The release version, reported in every heartbeat (publish.yml passes the tag's; a local build says 0.0.0-dev).
ARG VERSION=0.0.0-dev
RUN case "$VERSION" in *[!0-9A-Za-z.+-]*|"") echo "VERSION must be a version, got '$VERSION'" >&2; exit 1;; esac \
    && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -ldflags="-s -w -X main.gatewayVersion=${VERSION}" -o /out/gateway ./cmd/gateway \
    && mkdir -p /out/state

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=ghcr.io/xtrom-ai/mirror/aws-lambda-adapter:1.1.0@sha256:17cfd08eff1dfea3f6a9a1e9c65fdac80aa4919b6085e746615530f43f57d2f1 --chmod=0755 /lambda-adapter /opt/extensions/lambda-adapter
COPY --from=build --chmod=0755 /out/gateway /gateway
COPY --from=build --chown=65532:65532 --chmod=0700 /out/state /var/lib/xtrom
ENV PORT=8080 AWS_LWA_PORT=8080 AWS_LWA_READINESS_CHECK_PATH=/healthz
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/gateway"]
