# bsv-rs

[![CI](https://github.com/Calhooon/bsv-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Calhooon/bsv-rs/actions/workflows/ci.yml?query=branch%3Amain)
[![docs.rs](https://docs.rs/bsv-rs/badge.svg)](https://docs.rs/bsv-rs)
[![MSRV](https://img.shields.io/crates/msrv/bsv-rs.svg)](Cargo.toml)

A zero-`unsafe` Rust SDK for BSV whose Script interpreter is checked against a Lean specification of the node before every release: keys and cryptography, Script, transactions, streaming BEEF and SPV, BRC-100 wallets, BRC-103 authentication and overlay clients, on native targets and `wasm32`. <!-- F1 -->

## Why bsv-rs

- **Script verdicts checked against the node's specification.** Before every tag, CI compares the verdicts under the node's words, `ScriptFlags::block` and `ScriptFlags::standard`, with bsv-script-lean, a Lean specification of bitcoin-sv's interpreter: they agree on 13,692 of 13,765 entries; the other 73, a coin or a spend from before Genesis, that comparison leaves out ([tests/sibling](tests/sibling/CLAUDE.md)). <!-- F2 -->
- **No `unsafe`, three panic lints denied, readers fuzzed.** The crate forbids `unsafe` code and sets the Clippy lints `unwrap_used`, `expect_used` and `panic` to deny; readers bound each allocation by the bytes remaining, answer `Err` on malformed input, and 54 fuzz targets run them ([fuzz](fuzz/Cargo.toml)). <!-- F3 -->
- **Values that stay consistent.** `Transaction` and `Beef` keep their fields private and repair what is derived at each edit, so an id is the hash of the current fields; a `Txid` is 32 bytes, and a whole-buffer reader refuses a trailing byte ([invariants](docs/ARCHITECTURE.md#3-the-invariants)). <!-- F4 -->
- **Streaming and one-input verification under budgets.** `StreamVerifier` verifies a BEEF element by element and `verify_input` judges one input from bytes, under a caller's memory and work budgets, a decline apart from an invalid verdict; CI builds `auth`, `wallet`, `transaction`, `overlay` and `socketio` for `wasm32`. <!-- F5 -->
- **The whole stack, on the same wire.** Past the default `primitives` and `script`, each module is an opt-in feature on the TypeScript and Go SDKs' wire; all 5,122 reference script vectors are run or counted under a named reason, and each difference is stated ([interoperability](#interoperability)). <!-- F6 -->
- **Releases you can verify.** A tag publishes through crates.io trusted publishing with no stored token; the package is built twice and compared, its provenance and SBOM attested for `gh attestation verify`, and the public API is judged by `cargo-semver-checks` ([SECURITY.md](SECURITY.md#verifying-a-release)). <!-- F7 -->

## Quick start

```sh
cargo add bsv-rs --features transaction,wallet
```

```rust
// examples/quickstart.rs
use bsv_rs::primitives::{sha256, PrivateKey};
use bsv_rs::script::templates::P2PKH;

fn main() {
    let key = PrivateKey::random();
    let address = key.public_key().to_address();
    let lock = P2PKH::lock_from_address(&address).unwrap();
    let digest = sha256(b"Hello, BSV!");
    let signature = key.sign(&digest).unwrap();
    assert!(key.public_key().verify(&digest, &signature));
    println!("{address} is locked by {}", lock.to_asm());
}
```

`cargo run --example quickstart` runs it. More: [the examples](#examples), [the limits](#limits), [the API on docs.rs](https://docs.rs/bsv-rs).

## Interoperability

The crate reads and writes the bytes the TypeScript and Go SDKs read and write: transactions, BEEF, merkle paths, BRC-42 keys, the BRC-100 wallet wire and its HTTP JSON, BRC-103 messages. CI runs the TypeScript reference's script corpus at a pinned commit, replays the recorded wire fixtures ([docs/FIXTURES.md](docs/FIXTURES.md)) and checks the Go SDK's wallet wire vectors; where this crate answers otherwise, a row of [the list of differences](docs/DIVERGENCES.md) states the difference and the source it was read against. <!-- F8 -->

## Features

`default` turns on `primitives` and `script`; each other module is a feature of its own:

| Feature | What it adds |
|---|---|
| `primitives` | hashes, keys, signatures, encodings, the symmetric cipher |
| `script` | scripts, the interpreter and the templates |
| `block` | block headers, proof of work, merkle roots; with `transaction`, the checks of a block by itself and in its context, and of its coinbase's value |
| `transaction` | transactions, BEEF, merkle paths, fees, broadcasters, chain trackers (enables `block`) |
| `wallet` | key derivation, the wallet interface, its wire and its substrates |
| `messages` | signed and encrypted messages |
| `compat` | BIP-32, BIP-39 and the older message and encryption forms |
| `totp` | one-time passwords |
| `auth` | the authenticated peer, certificates and transports |
| `overlay` | lookup, topic broadcast and host reputation |
| `storage`, `registry`, `kvstore`, `identity` | UHRP storage, the definition registry, the key-value stores, identity and contacts |
| `socketio` | the Socket.IO transport for `auth` |
| `full` | every module above |
| `http` | the native HTTP transports (refused on `wasm32` by `build.rs`) |
| `websocket` | the WebSocket transport for `auth` (not in `full`) |
| `wasm` | the JavaScript host's random source and timers, for `wasm32` |
| `tracing` | warn events at the wallet wire processor (not in `full`) |
| `dhat-profiling` | heap profiling for tests |

The crate starts no async runtime. [docs/FEATURES.md](docs/FEATURES.md) says each feature in full; the minimum Rust is `Cargo.toml`'s `rust-version`: before each release and weekly, CI checks that a new crate depending on this one builds on it from a fresh lock with no resolver setting.

## Limits

- `cargo add` takes the latest stable release; a next minor, while one is in development, is published as prereleases (`-beta.N`) before its stable release. <!-- F9 -->
- The interpreter implements the post-Genesis rules, adding the node's pay-to-script-hash step for a coin locked by exactly `a9 14 <20 bytes> 87`. A door that proves a coin's height (the whole-transaction verifier, the streaming reader) also judges a coin proven below the chain's Genesis height by the rules of a coin created before Genesis; the one-input door and `Spend`, given no height, judge every coin by the post-Genesis rules. Under the node's words such a coin has a word of its own, which `ChainParams::word_for_input` gives and the chain-parameter verifier uses; a spend in a block from before Genesis is not judged. <!-- F10 -->
- Streaming is not constant memory: the reader holds an ancestry index and the outputs still to be spent. The one-input door is the node's script check, not its transaction check ([docs/CONTRACTS.md](docs/CONTRACTS.md)).
- Advisories, each naming the versions it affects (published prereleases included), are on the [Security tab](https://github.com/Calhooon/bsv-rs/security/advisories); those published so far were found by the project's own reads, and the crate has had no third-party audit ([SECURITY.md](SECURITY.md)). <!-- F11 -->
- No performance claim is made: the benchmarks in `benches/` compare one commit of this crate with another, and nothing else. <!-- F12 -->

## Examples

Each file under [examples](./examples) is compiled by CI's Clippy step; the two shown here are those files byte for byte. Network examples need a host's own configuration.

| Example | What it shows | Features |
|---|---|---|
| [quickstart](examples/quickstart.rs) | a key, its address and locking script, a signature (above) | default |
| [keys](examples/keys.rs) | keys, hashes, signatures, WIF | default |
| [script](examples/script.rs) | scripts and the interpreter | default |
| [transaction](examples/transaction.rs) | a transaction built, signed and verified | `transaction` |
| [verify_input](examples/verify_input.rs) | one input of a transaction held as bytes (below) | `transaction` |
| [brc42](examples/brc42.rs) | BRC-42 keys and the `ProtoWallet` | `wallet` |
| [beef_spv](examples/beef_spv.rs) | BEEF written, read, validated and verified | `transaction` |
| [overlay](examples/overlay.rs) | a lookup and a topic broadcast (reaches the network) | `overlay`, `http` |

### One input of a transaction held as bytes

```rust
// examples/verify_input.rs
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{ProtocolEra, ScriptFlags, SignOutputs, UnlockingScript};
use bsv_rs::transaction::{
    verify_input, InputRefusal, InputRules, SpendingTransaction, Transaction, TransactionInput,
    TransactionOutput, Txid,
};

fn main() {
    // A coin paying a P2PKH address, and a transaction spending it twice
    // over (two outputs of the coin), signed by the template.
    let key = PrivateKey::random();
    let lock = P2PKH::lock_from_address(&key.public_key().to_address()).unwrap();
    let mut coin = Transaction::new();
    let earlier = Txid::from_hex(&"11".repeat(32)).expect("64 hex digits");
    let mut mined = TransactionInput::new(earlier, 0);
    mined.unlocking_script = Some(UnlockingScript::new());
    coin.add_input(mined).unwrap();
    for _ in 0..2 {
        coin.add_output(TransactionOutput::new(5_000, lock.clone()))
            .unwrap();
    }
    let mut spend = Transaction::new();
    for vout in 0..2 {
        let mut input = TransactionInput::with_source_transaction(coin.clone(), vout);
        input.set_unlocking_script_template(P2PKH::unlock(&key, SignOutputs::All, false));
        spend.add_input(input).unwrap();
    }
    spend
        .add_output(TransactionOutput::new(9_900, lock.clone()))
        .unwrap();
    futures::executor::block_on(spend.sign()).unwrap();

    // What a judge holds: the spending transaction's bytes and, for each
    // input, the locking script and amount of the output it spends.
    let bytes = spend.to_binary();
    let lock = lock.to_binary();

    // One input: the node's argument order. The rules are the reference
    // SDK's default mode, as `Transaction::verify` runs it; the work spent
    // is counted whatever the rules bound.
    let rules = InputRules::reference_default();
    let one = verify_input(&lock, 5_000, &bytes, 0, &rules).unwrap();
    println!("input 0 valid, {} units of work", one.work_spent);

    // Every input: read the bytes once, then judge each input under the
    // node's block word (checked when the rules are built) with a memory
    // budget, as a Worker passes one.
    let prepared = SpendingTransaction::from_bytes(&bytes).unwrap();
    let word = InputRules::under(ScriptFlags::block(ProtocolEra::PostChronicle))
        .unwrap()
        .with_memory_limit(1 << 20);
    for index in 0..prepared.input_count() {
        prepared.verify_input(index, &lock, 5_000, &word).unwrap();
    }
    println!(
        "{} inputs valid under the block word",
        prepared.input_count()
    );

    // A verdict and a decline are different arms: the wrong amount is a
    // verdict on the signature, a work budget of 10 units a decline.
    match prepared.verify_input(0, &lock, 4_999, &rules) {
        Err(InputRefusal::Invalid(error)) => println!("wrong amount: {}", error.message),
        other => panic!("expected a verdict, got {other:?}"),
    }
    match prepared.verify_input(0, &lock, 5_000, &rules.with_work_limit(10)) {
        Err(InputRefusal::Declined(error)) => println!("declined: {}", error.message),
        other => panic!("expected a decline, got {other:?}"),
    }

    // Refused before evaluation: an index past the inputs, a byte after
    // the transaction.
    let past = prepared.verify_input(2, &lock, 5_000, &rules).unwrap_err();
    println!("{past}");
    let mut trailing = bytes;
    trailing.push(0);
    let refused = verify_input(&lock, 5_000, &trailing, 0, &rules).unwrap_err();
    println!("{refused}");
}
```

The modules for BRC-103 over HTTP or Socket.IO, the wallet wire, UHRP storage, the registry, the key-value stores and identity carry worked examples in their docs on [docs.rs](https://docs.rs/bsv-rs).

## Read more

- [Releases](https://github.com/Calhooon/bsv-rs/releases) and [CHANGELOG.md](CHANGELOG.md): what each release changed, with a **Migration** paragraph where a caller must edit code. <!-- F13 -->
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the module map and the test behind each invariant. <!-- F14 -->
- [docs/CONTRACTS.md](docs/CONTRACTS.md): authenticated HTTP, the signing digest, the proof and evaluator contracts and the node's mining checks, in detail.
- [docs/BUILDING.md](docs/BUILDING.md): how the crate is built and checked, and what each workflow runs.
- [SECURITY.md](SECURITY.md): how to report a vulnerability, how to hear of an advisory and how to verify a release.

## Moving to a new minor

[docs/MIGRATION-0.9.md](docs/MIGRATION-0.9.md) takes a caller from the newest 0.8 release to 0.9.0: every break with the compiler's code and its one-line fix, ordered by how many listed dependents meet it, then the answers that change without a compile error.

[docs/MIGRATION-0.10.md](docs/MIGRATION-0.10.md) does the same from 0.9 to 0.10, [docs/MIGRATION-0.11.md](docs/MIGRATION-0.11.md) from 0.10 to 0.11, and [docs/MIGRATION-0.12.md](docs/MIGRATION-0.12.md) from 0.11 to 0.12.

## License

Licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE).
