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

Package versions are bumped in the pull requests that change them (CI checks it), and every user-visible change has
its line under `CHANGELOG.md` [Unreleased]. Releasing is then one click and one approval:

1. **Actions → Release → Run workflow** on `main` (`gh workflow run release.yml`). It checks that `main`'s CI is
   green, takes the next version from [Unreleased] (`scripts/release.py`), pins the newest signed ML detector for the
   chart (`scripts/detector_pin.py`), stamps the changelog, commits and tags `vX.Y.Z`, and creates the GitHub release.
2. The tag starts `publish.yml`, which builds every artifact once as a **candidate**: the wheels and npm tarball
   (run artifacts), the signed gateway image (`X.Y.Z-rc`) and chart (`X.Y.Z-rc`); `candidates.json` lists them.
   Xtrom's QA tests exactly those.
3. **Approve the `registries` deployment once QA has passed.** That one approval uploads the same files to PyPI and
   npm (attestations, provenance), adds the release tags to the tested image digest, and republishes the tested
   chart as `X.Y.Z` (only its version line changes). It is the only manual step.

`main` and `v*` tags are protected; the one credential allowed past them is the `release` environment's deploy key,
usable only from `main`, and the Release workflow refuses to push a commit that changes anything but `CHANGELOG.md`
and `xtrom-gateway/deploy/detector.json`.

