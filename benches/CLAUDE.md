# Benchmarks
> Performance measurement suite for BSV SDK cryptographic and script operations

## Overview

This module contains Criterion-based benchmarks for measuring the performance of cryptographic primitives and script operations in the BSV SDK. The benchmarks cover hash functions, key operations, signing/verification, encryption, encoding, BSV-specific protocols (Schnorr proofs, Shamir secret sharing, sighash computation), script parsing/serialization, template construction/signing, and script type detection.

## Files

| File | Purpose |
|------|---------|
| `hash_bench.rs` | Standalone hash function benchmarks |
| `primitives_bench.rs` | Comprehensive benchmarks for all primitives (11 groups) |
| `script_bench.rs` | Script parsing, templates, signing, and serialization benchmarks (5 groups) |
| `memory_bench.rs` | Performance benchmarks with RSS memory tracking (4 groups) |
| `beef_stream.rs` | 1 MB and 10 MB file-backed streams, script/structure timing and fresh-process RSS; `BSV_BEEF_REVERSED=1` adds `beef_stream_reversed`, the same chains written newest first (#240), outside CI's inventory (`tools/bench-compare` and `baseline.json` do not carry it) |
| `beef_stream_memory.rs` | The streaming reader's memory line (#91): dhat's peak for three families of BEEF (`count`, `bytes`, `outputs`) at 1, 10 and 100 MB in two modes each, printed as `BSV_BENCH_MEMORY` rows; times nothing; `tools/bench-compare` judges the rows (`README.md`, "The memory line"); `BSV_BEEF_PLANT=hold` plants a source that holds every byte, which the tool refuses |
| `support/beef_fixture.rs` | The BEEF fixtures' writer the two benches above share: three families, exactly the bytes asked; a module, not a bench |
| `beef_payment.rs` | Two payment shapes read through the streaming reader as a payment check reads them (#1183): a payment-sized Atomic BEEF (`common`) and a large payment held under a 600 KiB bound (`large`), its sizes the ones `tests/bench_payment_fixtures.rs` holds, every unproven input's script run in the default mode under a per-input work limit of 1,000,000 and a stack memory budget of 1,000,000 bytes per stack (both, and the reading itself, defined once in `support/payment_fixture.rs`), the roots answered by a tracker of the bench's own; outside CI's inventory (`tools/bench-compare` and `baseline.json` do not carry it), counted by `speed-stage1.yml`; claims no speed |
| `support/payment_fixture.rs` | The two payment shapes and the one reading both the bench and the test use (`check`, `WORK_LIMIT`, `MEMORY_LIMIT`), the shapes built at set-up by this crate's writers from fixed keys and a fixed seed; their bytes and counts held by `tests/bench_payment_fixtures.rs`; a module, not a bench |
| `merkle_path.rs` | 10,000 depth-20 proofs into one synthetic block |
| `transaction_sign_verify.rs` | Sign and verify a transaction with 100 P2PKH inputs |
| `wire_codec.rs` | Four field codec operations for each of the 28 wallet calls, on #76's recorded frames (`tests/fixtures/wire/`); the layouts in `wire_codec/support.rs`, pinned by `tests/wire_codec_bench_bytes.rs` (#138) |
| `script_spend.rs` | External seed corpus through Spend under the block word |
| `numbers.rs` | The script numbers' arithmetic at small and medium sizes (#514): one operation from bytes to bytes, a loop of 1,000 opcodes through `Spend`, and multiplication, the square, division and remainder at 1 KiB to 256 KiB through `num-bigint` (`oracle`) and `BigNumber` (`engine`) side by side, the product, the square and the quotient at 4 KiB and 64 KiB being, with `numbers_mib.rs`'s, the rows the hosted counts read a number engine on; claims no speed (`README.md`, "The number rows") |
| `numbers_mib.rs` | The product, the square and the quotient at 1 MiB, the six rows `numbers/{mul,sqr,divrem}/{oracle,engine}/1048576` under the names they had in `numbers.rs`, ten samples a row set in the bench; a target of its own for what its counts cost: the timing tool runs it with `numbers`, the hosted counts on a whole run and on a change to `BigNumber`'s files alone (`README.md`, "Which benches reach which modules") |
| `numbers_large.rs` | The same operations at 1 to 16 MiB and #378's 16 MiB `OP_MUL` through `Spend`, ten samples a row set in the bench; not measured on a hosted runner (`--skip numbers_large` in `bench.yml`) |
| `support/number_operands.rs` | The three number benches' operands: fixed seeds, xorshift, a positive number of exactly its length |
| `wallet_http.rs` | 1,000 `getHeight` calls through `HttpWalletJson` against a local stub that counts its connections (#94, `tests/support/wallet_stub_94.rs`): one substrate, a substrate built by `new` for each call (each call takes its runtime's pooled client), and a stub that closes after every answer (a connection a call); needs `wallet` and `http`, so it is outside CI's inventory (`tools/bench-compare` and `baseline.json` do not carry it); claims no speed |

All eleven timed benches of the inventory, `numbers_mib`, `wallet_http` and `beef_payment` beside them and `beef_stream_memory` are declared as `[[bench]]` in `Cargo.toml` with `harness = false` (Criterion provides its own main; the memory bench has a plain `main`).

## Benchmark Groups

### hash_bench.rs

Focused benchmarks for core hash functions on a 36-byte payload:

| Benchmark | Function |
|-----------|----------|
| `sha256` | `hash::sha256()` |
| `sha512` | `hash::sha512()` |
| `sha256d` | `hash::sha256d()` (double SHA256) |
| `hash160` | `hash::hash160()` (SHA256 + RIPEMD160) |
| `sha256_hmac` | `hash::sha256_hmac()` |

### primitives_bench.rs

Comprehensive benchmarks organized into 11 groups:

#### Key Generation
- `PrivateKey::random` - secp256k1 key generation
- `P256PrivateKey::random` - P-256/secp256r1 key generation
- `SymmetricKey::random` - AES key generation
- `PrivateKey::public_key` - secp256k1 public key derivation
- `P256PrivateKey::public_key` - P-256 public key derivation

#### Signing
- `PrivateKey::sign (secp256k1)` - ECDSA signing on secp256k1
- `P256PrivateKey::sign` - ECDSA signing on P-256
- `P256PrivateKey::sign_hash` - P-256 signing with pre-hashed message

#### Verification
- `PublicKey::verify (secp256k1)` - ECDSA verification on secp256k1
- `P256PublicKey::verify` - ECDSA verification on P-256

#### Key Derivation
- `PrivateKey::derive_child` - BRC-42 private key derivation
- `PublicKey::derive_child` - BRC-42 public key derivation
- `PrivateKey::derive_shared_secret` - ECDH shared secret computation
- `PublicKey::mul_scalar` - Scalar multiplication on public key

#### Symmetric Encryption
Throughput benchmarks at multiple payload sizes (64B, 256B, 1KB, 4KB, 16KB):
- `encrypt` - AES-GCM encryption
- `decrypt` - AES-GCM decryption

#### Hashing
Throughput benchmarks on 1KB payloads:
- `sha256`, `sha512`, `sha256d`, `hash160`, `ripemd160`, `sha1`
- `sha256_hmac`, `sha512_hmac`

#### Encoding
Throughput benchmarks on 1KB payloads:
- `to_hex`, `from_hex` - Hexadecimal encoding/decoding
- `to_base58`, `from_base58` - Base58 encoding/decoding

#### Schnorr Proofs
- `Schnorr::generate_proof` - Generate Schnorr zero-knowledge proof
- `Schnorr::verify_proof` - Verify Schnorr proof

#### Shamir Secret Sharing
- `split_private_key (3 of 5)` - Split key into 5 shares, 3 required
- `split_private_key (5 of 10)` - Split key into 10 shares, 5 required
- `recover_private_key (3 of 5)` - Recover key from 3 shares
- `recover_private_key (2 of 3)`, `(10 of 20)`, `(255 of 255)` - Recover from exactly the threshold's shares of a larger set (#880: one modular inverse for the set)
- `recover_private_key_from_legacy_backup (3 of 5)`, `(255 of 255)` - The legacy reader on a backup in the form bsv-rs 0.8.5 wrote (x = 1..n, built by the bench's `legacy_backup`), read and recovered (#880)
- `to_backup_format` - Serialize shares to backup format
- `from_backup_format` - Deserialize shares from backup
- Every row reads a fixed key, and every recovery row reads shares split from it with fixed draws (the bench's `fixed_shares`; the legacy rows a backup of fixed coefficients, the bench's `legacy_backup`), so every run measures the same input (#1347)

#### Sighash
- `compute_sighash (5 inputs, 5 outputs)` - BSV transaction sighash computation

#### WIF and Address
- `PrivateKey::to_wif` - Encode private key to WIF format
- `PrivateKey::from_wif` - Decode WIF to private key
- `PublicKey::to_address` - Generate Bitcoin address from public key
- `PublicKey::hash160` - Compute hash160 of public key

### script_bench.rs

Benchmarks for script parsing, template construction, signing, and serialization, organized into 5 groups:

#### Script Parsing
- `Script::from_hex (P2PKH)` - Parse P2PKH script from hex string
- `Script::from_binary (P2PKH)` - Parse P2PKH script from binary
- `Script::from_asm (P2PKH)` - Parse P2PKH script from ASM string
- `Script::chunks (10,000 one-byte opcodes)` - The chunk parse of a script never parsed, 10,000 `OP_NOP` (the parse alone on the clock: the script is built in the setup and dropped after the timing; #601 step 6)
- `Script::chunks (1,000 pushes of 32 bytes)` - The same parse over 1,000 direct pushes
- `Script::truncated_push (1,000 pushes of 32 bytes)` - The truncated-push walk over those pushes, no chunk built
- `Script::chunks (1,000 OP_PUSHDATA1 pushes of 100 bytes)`, and the same for `OP_PUSHDATA2` and `OP_PUSHDATA4` - The chunk parse over 1,000 length-prefixed pushes of each form (the cursor's `OP_PUSHDATA1/2/4` arm)
- `Script::truncated_push (1,000 OP_PUSHDATA1 pushes of 100 bytes)`, and the same for `OP_PUSHDATA2` and `OP_PUSHDATA4` - The truncated-push walk over those pushes, no chunk built

#### Script Type Detection
- `is_p2pkh` - Detect P2PKH script type
- `is_p2pk` - Detect P2PK script type
- `is_multisig (2-of-3)` - Detect multisig script type

#### Template Lock
- `P2PKH::lock` - Construct P2PKH locking script from pubkey hash
- `P2PK::lock` - Construct P2PK locking script from compressed pubkey
- `Multisig::lock_from_keys (2-of-3)` - Construct 2-of-3 multisig locking script
- `PushDrop::lock (3 fields)` - Construct PushDrop script with 3 data fields

#### Template Sign
- `P2PKH::sign_with_sighash` - Sign P2PKH unlocking script
- `P2PK::sign_with_sighash` - Sign P2PK unlocking script
- `Multisig::sign_with_sighash (2 sigs)` - Sign multisig with 2 keys

#### Script Serialization
- `to_hex (P2PKH)` - Serialize P2PKH script to hex
- `to_binary (P2PKH)` - Serialize P2PKH script to binary
- `to_asm (P2PKH)` - Serialize P2PKH script to ASM
- `to_hex (PushDrop 10 fields)` - Serialize large PushDrop script to hex
- `to_binary (PushDrop 10 fields)` - Serialize large PushDrop script to binary

### memory_bench.rs

Performance benchmarks with RSS (Resident Set Size) memory tracking, organized into 4 groups:

| Benchmark Group | Operations |
|-----------------|------------|
| Memory/Encryption | AES-GCM encrypt/decrypt at 64B, 1KB, 16KB (with throughput) |
| Memory/KeyDerivation | BRC-42 derive_child (with counter-based unique invoice IDs), ECDH shared secret |
| Memory/Shamir | split 3-of-5, split 5-of-10, recover 3-of-5; a fixed key, and the recovery's shares split from it with fixed draws, so every run measures the same input (#1347) |
| Memory/Signing | ECDSA sign, ECDSA verify |

These benchmarks provide:
- Standard Criterion timing measurements for performance regression detection
- RSS memory delta tracking printed after each benchmark group via `memory_stats::memory_stats()`
- Cross-platform support (Linux, macOS, Windows)
- Throughput measurements for encryption operations

## Running Benchmarks

```bash
# Run all benchmarks
cargo bench

# Run specific benchmark file
cargo bench --bench primitives_bench
cargo bench --bench hash_bench
cargo bench --bench memory_bench
cargo bench --bench script_bench

# Run specific benchmark group
cargo bench -- "Key Generation"
cargo bench -- "Hashing"
cargo bench -- "Template Lock"

# Run with detailed output
cargo bench -- --verbose

# Save baseline for comparison
cargo bench -- --save-baseline main

# Compare against baseline
cargo bench -- --baseline main
```

## CI Benchmark Regression Detection

`tools/bench-compare` runs all eleven benches, and `numbers_mib` with `numbers`,
with `--locked --features wallet`
and reads Criterion samples; with `beef_stream` it runs `beef_stream_memory`
and judges the rows it prints (#91): a `bytes` row that is not flat, or an
entry's cost in the `count` family over its pin, fails the run (exit 1) in
every mode that compares, and a known row is printed `KNOWN NOT FLAT`, never
passed in silence. The gate (#1107) is an A/B on one runner: the
base's tree (`--measure --repo`) and the head's (`--measure`), both worktrees
built by one recipe in CI (#1346), each measured in three link layouts by
`tools/layouts/measure.py` and a row read at the least of its three
(`--layouts 3`), the job's summary saying by a
`builds:` line whether the two built the same bench code in each layout,
measured back to back and their medians compared (`--ab`); a median increase greater than 5%
in attempt 1 exits 4, the job measures again, the head before the base, and a row
fails only when its median is over +5% and over 50 ns in both attempts. A row
over +5% in both and not over 50 ns in both is `UNRESOLVED` (exit 5, never a
pass): on the check's run 46375297132 two builds of one source moved
a 550 ns row by +29.2 then +35.4 ns while each build repeated itself to 1%, and
counted as independent the rows expect 0.69 such false reds a run at +5% alone,
0 at the floor (the largest unchanged change under a microsecond was 42.3 ns in
one attempt, 29.2 ns in both). A row of that class under 1000 ns on both sides of both attempts that the counts hold is `READ BY ITS COUNTS`, named with its figures, counted in the verdict's line and no part of the verdict (#1346: a shared runner does not resolve a row that short, and `speed-stage1.yml`'s counts judge it; a row over both bars in both attempts stays a regression whatever its counts). An unresolved row is printed with its two
changes in percent and nanoseconds, the job warns with the count and lists the
rows in the run's summary, and the `A/B every row resolved` job is skipped,
never green (it runs only where the gate succeeded), and the comparison's dispatcher
(`nightly.yml`'s bench leg; `weekly.yml` dispatches the build alone, `-f bench_build_only=true`, no benchmark measured and no speed compared, #1247) warns on such a run (a pass that set rows apart announced as rows not comparable with the count read from the gate's log, never as rows unresolved, #1247); measure that row's two commits on the quiet host to read it. Without `--ab` the tool compares
a run's p99 with `benches/baseline.json` on matching hardware, the record the
scoreboard reads (the workflow's `baseline` job, informational). The A/B judges
the rows both runs measured on the same input (#1247): a `script_spend` row
whose two runs report other script corpora is `NOT COMPARABLE (the input
differs)`, named after the verdict and counted in its line, never judged; the
other rows are judged, an A/B with no row left to compare is exit 2, and a
pass that set rows apart leaves `A/B every row resolved` skipped. The
workflow's default base is the last published release among the head's
ancestors, a tag on the head excepted: the newest `v*` tag by version of the
head's kind (a stable head's a stable tag) whose version crates.io serves
unyanked, named by `.github/scripts/published_base.py`
(#1348), so a tag never published is no base. The record comparison refuses
missing samples, missing corpus input, changed workload inventory and
different hardware.
`--record` is an explicit baseline update for a run that requests it (a dispatch of `bench.yml` with `bench_baseline_record`; the job runs on no pull request and no push, only on a dispatch and before every tag, 2026-10-27).
`--measure --only <id>` (repeatable, #1183) measures the named rows alone by one anchored Criterion filter, refuses an id no bench of the tree lists, writes no `baseline.json`, and `--ab` judges such a run only against runs narrowed to the same ids; `--from-run` and `--record` refuse it (`benches/README.md`).
`--skip <bench>` leaves one of the seven added benches unmeasured and reports
it as skipped, never as a pass or a regression; the job uses it for
`script_spend`, with a warning, when `BSV_SCRIPT_CORPUS_TOKEN` is absent, and
always for `numbers_large`, whose operands run to 16 MiB;
`--record` takes that one skip and no other. `--measure --extra-features <f>`
builds the benches with one more feature and records it, so `--ab` can judge
a feature off against on in one tree; such a run enters no record (#514).
A runner whose platform/CPU/cores key has no baseline entry exits 3 against
the record: nothing was compared, so the `baseline` job is skipped, its name
carrying the key, never green (#1107); the A/B gate does not depend on it.

A change made for speed is entered in `docs/SPEED-LOOP.md` (#1183): the rows it claims, A against B by the counts of `speed-stage1.yml` on hosted runners (instructions and heap; #1348), and its verdict; the same counts judge a function cut on a measured path and a release before its tag (`RELEASING.md` step 4), and `README.md`, "Which benches reach which modules", names the targets that can reach a change. A timing on the quiet host is a confirmation, never a gate. When one is taken, each side is measured there in three link layouts, a row read at the least of its three (#1346): on the quiet host `python3 -B tools/layouts/measure.py --layouts 3 --output <dir>/<side><attempt>` (with `--repo <A worktree>` for A, `--only <id>` as for any run) for each of the four sides in the interleaved order, then `bench-compare --layouts 3` with the six `--ab` pairs, pair k holding layout k of A and of B (README.md, "Layouts", gives the commands and the recipe of a layout; macOS with ld64's order file, x86_64 Linux with lld's). Recording a machine's entry of `baseline.json` again is not such a change and claims no speed.

See [README.md](README.md) for the percentile definition, fixture scope,
external output paths, corpus access, the recording procedure (an entry is
recorded whole, in one run, by the captain) and what the tests hold of the
entries (each entry read as a saved run, no number of any), and the three
entries: CI's two Linux ones, one for each hosted CPU model a dispatch of
`bench.yml` has been recorded on, are the record such a dispatch compares
with, the Apple M1 one is the quiet local measure (the M1 Max reference was
removed by the number benches' inventory change, as its row said it would be;
the AMD EPYC entry holds no number row until it is recorded again; the Intel
Xeon entry, recorded on 2026-12-07, holds every row but `numbers_large`,
the one skip a hosted record takes; the Apple M1 entry, recorded again on
2026-12-06, holds every row it was recorded with; neither holds the rows
`numbers` gained at 4 KiB, 64 KiB and 1 MiB until it is recorded again).
The `benchmarks` CI job replaces the old `critcmp` comparison.

## Output

Criterion writes its reports under `CRITERION_HOME`, or `$CARGO_TARGET_DIR/criterion/`. Set the target directory outside the checkout. The comparison tool uses a fresh external directory per run. Each benchmark group has its own report showing:
- Execution time statistics (mean, median, std dev)
- Throughput (for sized operations)
- Historical comparison graphs
- Outlier detection

## Adding New Benchmarks

1. Add benchmark function following the existing pattern:
```rust
fn bench_new_feature(c: &mut Criterion) {
    let mut group = c.benchmark_group("New Feature");

    group.bench_function("operation_name", |b| {
        b.iter(|| black_box(operation_to_benchmark()))
    });

    group.finish();
}
```

2. Add the function to the `criterion_group!` macro at the end of the file.

3. For throughput benchmarks, set `group.throughput(Throughput::Bytes(size))`.

## Memory Profiling (Development)

For detailed heap allocation analysis, use the dhat profiler tests in `tests/memory_profiling.rs`:

```bash
# Run dhat profiling tests (requires dhat-profiling feature)
cargo test --features dhat-profiling memory_profiling -- --nocapture --test-threads=1
```

These tests provide:
- Total allocations per operation
- Peak heap usage
- Bytes allocated per iteration
- Allocation hotspot identification

Covered operations:
- `test_encryption_allocations` - AES-GCM at 5 payload sizes
- `test_key_derivation_allocations` - BRC-42 and ECDH
- `test_shamir_allocations` - Secret sharing splits and recovery
- `test_signing_allocations` - ECDSA sign/verify cycles
- `test_hashing_allocations` - SHA-256 and Hash160

## Dependencies

The benchmarks use:
- `criterion` - Benchmarking framework (with `harness = false`)
- `memory-stats` - Cross-platform RSS memory tracking (memory_bench only)
- `bsv_rs::primitives` - All cryptographic primitives being measured
- `bsv_rs::script` - Script parsing, templates (P2PKH, P2PK, Multisig, PushDrop), and serialization

Optional:
- `dhat` - Detailed heap allocation profiling (via `dhat-profiling` feature)

## Related Documentation

- `../CLAUDE.md` - Root SDK documentation
- `../src/primitives/CLAUDE.md` - Primitives module documentation
- `../src/primitives/ec/CLAUDE.md` - Elliptic curve module documentation
- `../src/script/CLAUDE.md` - Script module documentation
- `../src/script/templates/CLAUDE.md` - Script templates documentation
