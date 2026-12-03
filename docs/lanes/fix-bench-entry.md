# The quiet local host's baseline entry recorded again

Base: `origin/beta` at `a814cb7f4b10032cb19bd4721fa8366aabf399ed`. On `beta` alone: the stable line takes emergency fixes only.

## The measurement

- Tree: `v0.9.0-beta.13` (`d3aec0f0`), `rustc 1.100.1`, `--features wallet`, a lockfile resolved once by `cargo generate-lockfile` for that tree, the seed corpus at the commit `bench.yml` pins (sha256 `bc0651d0...54b0`); host an Apple M1, 8 cores (`macos-aarch64 / Apple M1 / 8 cores`).
- Repeats: three full runs one after another on 2026-12-03, one-minute load 1.92, 1.65 and 1.98 before each, the third `--record`.
- Spread over 212 rows (p50, greatest over least of the three runs): median 0.29%, 90th percentile 2.11%, 15 rows over 5% (mostly the Shamir recovery rows; `recover_private_key (2 of 3)` 20.4%).
- Why again: the entry of 2026-11-30 (`1cff1a8a`) carried a lockfile `beta.13`'s graph no longer takes (`http-body-util` added, the features of `serde`, `url` and the dev-dependency `tokio` changed; `cargo metadata --locked` exits 101), so no later commit could be compared with it on that host.
- What enters: the entry's own lines alone, spliced into the file; the Linux and M1 Max entries are byte for byte as on the base (the tool's own rewrite of the file prints every other entry again, reorders the keys and moves the last digit of some floats, so it is not used).

## Checks of the entry

- Its `source_commit` is `d3aec0f0fbb38d6e56d51453aef24835d555f548`, the commit `v0.9.0-beta.13` names; `rustc 1.100.1 (20ddd0171 2026-11-25)`; `recorded_unix_seconds` 1796275981, 2026-12-03 05:33:01 UTC.
- Its 212 benchmark rows and four memory rows are the same keys as the replaced entry's and as each of the other two entries'; no bench suite and no source file of the tool changed between `d3aec0f0` and `beta`'s tip (one test of the tool was added there, the fourth of `tests/from_run.rs`), so the rows of the suites on `beta` are the entry's rows.
- `cargo test --locked --manifest-path tools/bench-compare/Cargo.toml`: 29 passed. On a scratch copy of the tool and the new file with the row `Encoding/from_base58 (1KB)` deleted from the new entry, `every_committed_baseline_entry_is_a_run_the_tool_passes_against_the_file_911` fails and the other three tests of `tests/from_run.rs` pass. No pin moves: the test's list of keys and its row set are unchanged.

## OPEN: what the same run found against `v0.9.0-beta.12`

Three rows read between 3% and 5% slower on the quiet host at `beta.13` (three runs a side, every run of one tree beyond every run of the other; under the 5% threshold):

1. `Script Parsing/Script::from_asm (P2PKH)` +4.4% (431.7 to 450.8 ns) and `beef_stream/structure/10000000` +3.3% (13.45 to 13.90 ms), both at one commit, `60d87b1f` (#1166): the op-name tables (`src/script/op.rs`) and the stream's txid-keyed sets moved to `SeededHashMap`/`SeededHashSet`, whose hasher (`src/primitives/hash_state.rs`, `impl Hasher for SeededHasher`) overrides `write` alone, so the integer writes (`write_u8` for a `str` key's terminator, `write_usize` for a length prefix) take the general byte path. Remedy named, not built and not measured: override `write_u8`, `write_u32`, `write_u64` and `write_usize` with a short-write path, as the standard library's SipHash-1-3 does.
2. `wire_codec/relinquishOutput/request_decode` +4.5% (129.3 to 135.1 ns), +4.8% at `712d6179` (#843's W1): the wallet wire reverses the 32 bytes of a txid at one codec pair (`src/wallet/wire/txid_codec.rs`). A chosen cost: a typed wire-order `Txid` on every wallet type, so an outpoint cannot name another transaction.

## Not open

`Template Lock/PushDrop::lock (3 fields)` read 228.4 ns on `beta` (`76b4b321`) against 266.6 ns at `v0.8.17` (-14.3%).
