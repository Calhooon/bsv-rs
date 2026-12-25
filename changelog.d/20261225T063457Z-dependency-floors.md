### Dependencies: the minimum `ecdsa` is 0.17.1 and the minimum `serde_json` is 1.0.157

- **What changed.** `Cargo.toml` asks `ecdsa` 0.17.1 or later and `serde_json` 1.0.157 or later. `ecdsa` 0.17.0 is yanked on the registry. These are the versions this crate's own release runs already build and test with. A dependent's next `cargo update -p bsv-rs` moves its lock to both.

Migration: none.
