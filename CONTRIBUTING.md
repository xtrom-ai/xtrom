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
