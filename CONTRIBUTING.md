# Contributing

Thanks for helping. Issues and pull requests are welcome.

## Sign off your commits (DCO)

Every commit must carry a `Signed-off-by:` line, certifying the [Developer Certificate of Origin](https://developercertificate.org/):
you wrote the change or have the right to submit it under this project's licence (Apache-2.0).

```bash
git commit -s -m "Explain what changes and why"
```

## What a change needs

- **Same rules everywhere.** The engine's decisions are implemented in Python, TypeScript, Rust and Go and checked
  against shared golden vectors. A rule change updates every runtime and the vectors in the same pull request.
- **Tests.** Each folder has its own (`pytest`, `node --test`, `go test`, `cargo test`); CI runs all of them.
- **No secrets, no customer data** in code, tests or fixtures. Test secrets are obviously fake (`AKIAIOSFODNN7EXAMPLE`).
- **Contracts.** If you change what a component sends or reads, regenerate its file in `contracts/` and say why.

Security problems go to [`SECURITY.md`](SECURITY.md), not a public issue.

## Build and test

The same commands CI runs (`.github/workflows/ci.yml`). Python 3.12, Node 24, Go (version in `xtrom-gateway/go.mod`),
stable Rust.

```bash
# Python: engine, SDK, egress check (tool versions are locked in .github/requirements)
pip install --require-hashes -r .github/requirements/test.txt
(cd xtrom-engine && python -m pytest -q)
(cd xtrom-sdk-python && python -m pytest -q)
pip install --require-hashes -r .github/requirements/lint.txt && ruff check . && ruff format --check .
pip install --require-hashes -r .github/requirements/typecheck.txt
(cd xtrom-engine && mypy --config-file ../mypy.ini xtrom)

# TypeScript
(cd xtrom-sdk-ts && npm ci && npm run typecheck && node --test test/*.test.ts)

# Go gateway, and its parity with the Python engine
(cd xtrom-gateway && gofmt -l cmd && go vet ./... && go test -race ./...)
(cd xtrom-gateway && go build -o cmd/fuzz-adapter/fuzz-adapter ./cmd/fuzz-adapter/)
PYTHONPATH=xtrom-engine python3 xtrom-engine/xtrom/cli_fuzz_cross.py --runs 10000

# Rust engine, and its parity with the Python engine
(cd xtrom-engine-rs && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace)
(cd xtrom-engine-rs && PYTHONPATH=../xtrom-engine cargo run -p engine-fuzz --release -- --runs 10000)

# Packages: build them and prove they protect a clean machine, offline
pip install --require-hashes -r .github/requirements/build.txt && python3 scripts/check_packages.py --out pkg-out

# Product rules: invariants, a version bump for changed packages, a changelog line for user-visible changes
python3 scripts/check_invariants.py && python3 scripts/check_versions.py origin/main && python3 scripts/check_changelog.py origin/main
```

Fuzz a gateway parser further: `(cd xtrom-gateway && go test ./cmd/gateway -run '^$' -fuzz FuzzParseJWKS -fuzztime 60s)`.

## Releasing (maintainers)

1. Bump the package versions that changed (a version already on PyPI or npm can't be published again) (`xtrom-engine`, `xtrom-sdk-python` and `xtrom-alias/pypi` together,
   `xtrom-sdk-ts`), and, when Xtrom has released a new detector, its pin in `xtrom-gateway/deploy/detector.json`.
2. Tag the release commit on `main`: `git tag -s vX.Y.Z && git push origin vX.Y.Z` (tags are protected; only
   maintainers can create `v*`).
3. `publish.yml` runs on the tag. Approve the `registries` deployment to upload to PyPI and npm, then approve the
   staged npm version on npmjs.com. The gateway image and chart are signed and published in the same run.
4. Move `CHANGELOG.md`'s [Unreleased] entries under the new version, then `gh release create vX.Y.Z` with those notes.

