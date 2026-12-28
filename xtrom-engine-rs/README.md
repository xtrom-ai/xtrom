# xtrom-engine-rs

The Xtrom engine's core rules as a Rust library, tested against the Python engine. It isn't published as a crate: build it
from source. Most people want an SDK or the gateway instead.

```bash
cd xtrom-engine-rs
cargo build --workspace --release
cargo test --workspace
```

Its scope compared with the SDKs and gateway: [`GUARANTEES.md`](../docs/reference/GUARANTEES.md).
