# Features

The crate's features in full. The [README](../README.md) gives them as a table;
[Cargo.toml](../Cargo.toml) defines them.

Defaults enable `primitives` and `script`. [Cargo.toml](../Cargo.toml) lists the
module features (`block`, `transaction`, `wallet`, `messages`, `compat`,
`totp`, `auth`, `overlay`, `storage`, `registry`, `kvstore`, `identity`,
`socketio`), `full` (all of those), the native transports `http` and
`websocket` (neither in `full`), `wasm`, `tracing` (not in `full`: one `warn`
event at the wallet wire processor carrying a wallet's error words that the
frame replaces with `Wallet operation failed`, and one naming a wallet refusal's class (#137)), and `dhat-profiling` for the
heap profiling tests. The interpreter reads a
script given as bytes in place through its cursor in every build, and runs a
script built from chunks as its chunk list, bit for bit the same verdict, error
and work (#601). The interpreter's script numbers and `BigNumber` run on the crate's own
integer in every build (#514): a number of up to 16 bytes held inline, a longer
one on the crate's own engine, every verdict, error, byte and answer the same
as `num-bigint`'s, which the tests keep as their oracle (a decline under a caller's
`memory_limit` apart: the step's charge moved, the changelog's entry). The two flags
the engine and the in-place read were built behind are removed at 0.10
(`docs/MIGRATION-0.10.md`, rows 1 and 4). `transaction` enables
`block`. A Worker should select the
features it needs and enable `wasm`; native HTTP transports are separate:
`http` is native-only, and a wasm32 build with it stops at `build.rs` with one
message (#152). `WalletClient` and its `WalletInterface` implementation need
only `wallet`: `WalletClient::with_substrate` wraps an in-process wallet,
including another client. The named HTTP substrates and automatic discovery
require `http`. The declared minimum Rust is `Cargo.toml`'s `rust-version`.
Before each release and weekly, `msrv.yml` checks on that compiler a new
edition 2021 crate that depends on this one, from a fresh lock with no resolver
setting: the default features and `full,http,websocket` natively, the combined
Worker slice and `full,wasm` on wasm32. A pull request checks the library alone,
on dependency versions that compiler meets.
