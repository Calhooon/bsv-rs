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
heap profiling tests. `a8-read-in-place` (not in `full`) is UNSTABLE and off by
default, with no semver guarantee: with it on, the interpreter reads a
source-bytes script in place through its cursor instead of a parsed chunk list,
bit-for-bit the same verdict, error and work as with it off; with it off the
interpreter runs the parsed chunk list and the verify path is unchanged. It is built one step at a
time and may change or be removed until the interpreter's default changes
(#601). The interpreter's script numbers and `BigNumber` run on the crate's own
integer in every build (#514): a number of up to 16 bytes held inline, a longer
one on the crate's own engine, every verdict, error, byte and answer the same
as `num-bigint`'s, which the tests keep as their oracle (a decline under a caller's
`memory_limit` apart: the step's charge moved, the changelog's entry). `a8-numbers`, the flag
that turned the engine on before, does nothing since #1520: it turns on `script`
as it did, no `cfg` reads it, and 0.10 removes the name. `transaction` enables
`block`. A Worker should select the
features it needs and enable `wasm`; native HTTP transports are separate:
`http` is native-only, and a wasm32 build with it stops at `build.rs` with one
message (#152). `WalletClient` and its `WalletInterface` implementation need
only `wallet`: `WalletClient::with_substrate` wraps an in-process wallet,
including another client. The named HTTP substrates and automatic discovery
require `http`. The declared minimum Rust is `Cargo.toml`'s `rust-version`.
