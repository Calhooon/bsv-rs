# bsv-rs

[![CI](https://github.com/Calhooon/bsv-rs/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Calhooon/bsv-rs/actions/workflows/ci.yml?query=branch%3Amain)
[![docs.rs](https://docs.rs/bsv-rs/badge.svg)](https://docs.rs/bsv-rs)
[![MSRV](https://img.shields.io/crates/msrv/bsv-rs.svg)](Cargo.toml)

A Rust SDK for BSV: keys and cryptography, Script and its interpreter, transactions, BEEF and SPV, BRC-100 wallets, BRC-103 authentication and overlay clients, on native targets and `wasm32`. <!-- F1 -->

## Why choose it

- **Ported from the TypeScript SDK, its corpus counted.** Every one of the 5,122 vectors of the `ts-stack` script evaluation corpus, at a pinned commit, is run or counted under a named reason, and CI fails when the total or a reason's count moves ([tests/conformance_scripts.rs](tests/conformance_scripts.rs)). <!-- F2 -->
- **Differences are stated.** Where this crate differs from the TypeScript or Go SDK, a row of [the divergence list](CLAUDE.md#known-cross-sdk-divergences-keep-this-list-honest) says so and cites the source it was read against; where the other SDK's behaviour is a defect a peer's input can reach, its maintainers hear of it privately before a new row names it. <!-- F3 -->
- **Script verdicts checked against a specification.** Before every tag is published, CI compares the interpreter's verdicts on the 13,765 script entries of 9 corpora, less the pre-Genesis ones it has no word for, with bsv-script-lean, a Lean specification of bitcoin-sv's script interpreter, and a divergence fails the release ([tests/sibling](tests/sibling/CLAUDE.md)). <!-- F4 -->
- **Malformed input is refused with an `Err`, and the readers are fuzzed.** Parsers bound each allocation by the bytes remaining and return `Err`; 45 fuzz targets run the readers they name ([fuzz/Cargo.toml](fuzz/Cargo.toml)). <!-- F5 -->
- **One crate for the server and the Worker.** Every pull request that changes code builds the `auth`, `wallet`, `transaction`, `overlay` and `socketio` features for `wasm32-unknown-unknown` ([ci.yml](.github/workflows/ci.yml)). <!-- F6 -->
- **Breaking changes checked on both lines, no stored token.** On a pull request that changes code, `cargo-semver-checks` compares the public API by the pull request's base, one rule for each kind of base: onto a stable base with the newest stable tag behind it, and a removal the version does not allow fails; into `beta`, or onto a base whose version is a prerelease, with the commit the pull request builds on, and a removal fails unless the pull request carries the `api-break` label, which excuses a break only while the base's version is a prerelease of the one breaking line the workflow names; the comparison runs for the host target and for wasm32, and a retyped parameter, field or return, which the tool has no lint for, moves a line of [docs/public-surface.txt](docs/public-surface.txt), held to the sources on every pull request. [release.yml](.github/workflows/release.yml) publishes through crates.io trusted publishing, and no workflow reads a stored registry token. <!-- F7 -->

## Limits

- `cargo add` takes the latest stable release; a next minor, while one is in development, is published as prereleases (`-beta.N`) before its stable release. <!-- F8 -->
- The interpreter implements the post-Genesis rules: the default mode judges every spend by them, adding the node's pay-to-script-hash step for a coin locked by exactly `a9 14 <20 bytes> 87`; a door that proves a coin's height (the whole-transaction verifier, the streaming reader) judges a coin proven below the chain's Genesis height (its tip's, mainnet's without one) by the rules of a coin created before Genesis as well; the one-input door and `Spend`, given no height, judge every coin by the post-Genesis rules; and the chain-parameter verifier refuses a pre-Genesis input. <!-- F9 -->
- Advisories, each naming the versions it affects (published prereleases included), are on the [Security tab](https://github.com/Calhooon/bsv-rs/security/advisories); those published so far were found by the project's own reads, and the crate has had no third-party audit ([SECURITY.md](SECURITY.md)). <!-- F10 -->
- No performance claim is made yet: the timings in `benches/baseline.json` gate regressions on the machines that recorded them and are compared with nothing else. <!-- F11 -->

## Where to read more

- [Releases](https://github.com/Calhooon/bsv-rs/releases) and [CHANGELOG.md](CHANGELOG.md): what each release changed, with a **Migration** paragraph where a caller must edit code. <!-- F12 -->
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the module map and the test behind each invariant. <!-- F13 -->

## Install

```sh
cargo add bsv-rs --features transaction,wallet
```

Defaults enable `primitives` and `script`. [Cargo.toml](Cargo.toml) lists the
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
(#601). `a8-numbers` (not in `full`) is UNSTABLE and off by default, with no
semver guarantee: with it on, the interpreter holds a script number of up to 16
bytes inline and `BigNumber` holds its value on the same type, every verdict,
error, byte and answer the same as with it off; with it off nothing it adds is
compiled, and `BigNumber` reaches `num-bigint` through one seam that holds the
code it ran before (#514). `transaction` enables `block`. A Worker should select the
features it needs and enable `wasm`; native HTTP transports are separate:
`http` is native-only, and a wasm32 build with it stops at `build.rs` with one
message (#152). `WalletClient` and its `WalletInterface` implementation need
only `wallet`: `WalletClient::with_substrate` wraps an in-process wallet,
including another client. The named HTTP substrates and automatic discovery
require `http`. The declared minimum Rust is `Cargo.toml`'s `rust-version`.

## Authenticated HTTP

With `auth` and native `http`, `auth::AuthFetch` wraps a `Peer` and the BRC-104
transport, correlates responses, exchanges certificates, and handles bounded
BRC-105 payments using the supplied wallet. `AuthFetchOptions` carries method,
headers, body bytes, retry limits, payment labels and an opt-in ceiling on the
wait a signed 503 may name; a paid request that gives up answers
`Error::PaymentUnresolved`, whose record hands back the payment's id and header;
the returned `Response` owns its status, headers and body. The wallet's
`create_action` policy authorizes payments. Wasm embedders use `auth` with
their own transport factory and `wasm`.
The [#423 entry in the changelog](CHANGELOG.md) records the exact reference
behavior, including the certificate-request intake limitation.

## The signing digest

`SigningContext::compute_sighash`, the digest every template's `unlock` and
`Transaction::sign` sign, computes through
`compute_sighash_dispatched_for_signing`: the BIP143 digest for a hash type
that carries `SIGHASH_FORKID` and not `SIGHASH_CHRONICLE`, the original digest
for every other type, and under the original digest the constant `one` for
`SIGHASH_SINGLE` with the input index at or beyond the outputs. The scriptCode
is the locking script unless `SigningContext::with_script_code` names another;
`script::chronicle_unlocking_script_code` forms the one a CHECKSIG in a
post-Chronicle unlocking script signs. An input index the transaction does not
have is an `Err`. `SigningContext` gained the public field `script_code`, so a
struct literal of it adds `script_code: None` (or uses `SigningContext::new`).
The templates sign FORKID types without CHRONICLE, so their signatures are
unchanged from the releases before the dispatch. The identity paths
`IdentityClient::revoke_certificate_revelation` and the contact update and
removal of `ContactsManager` now sign the same dispatched digest.
[tests/sighash_tests.rs](tests/sighash_tests.rs) and
[tests/identity_spend_witness.rs](tests/identity_spend_witness.rs) pin these;
the CHANGELOG's entry for the dispatch names each test.

## Proof and evaluator contracts

A one-level merkle path with one hashed leaf is accepted only at offset 0,
representing a one-transaction block. A nonzero lone-leaf offset is refused
with `MissingSibling`, both when parsing and computing the root. Obtain a
valid proof; do not rewrite an offset on trust.
[tests/merkle_path_lone_leaf.rs](tests/merkle_path_lone_leaf.rs) pins this rule.

`SpendParams` and `TxSpendParams` accept `work_limit: Option<u64>`.
`Transaction::verify_with_work_budget` adds the same per-input bound beside the
memory budget; live doors use `verify_with_chain_params_and_work_budget`.
The default `None` leaves work accounting off, matching the reference's
`verify`, which has no work bound. With a bound, reached opcodes and bytes fed
to hashes are charged before that work. The interpreter reports
`ScriptResource::Work`; transaction and stream verifiers carry
`NotJudgedCause::WorkBudgetExceeded { input, budget, work_done }` on their
`NotJudged` class. A spend inside the budget retains its verdict. Each door
names its policy value in its brief beside its memory budget. This is not a
wall-clock or total computation bound.
[tests/script_work_budget.rs](tests/script_work_budget.rs) pins the accounting;
[tests/transaction_work_budget_378.rs](tests/transaction_work_budget_378.rs)
pins the verification paths.

For a transaction-wide work bound, `transaction::WorkBudget` carries
readable `per_input` and `per_transaction` fields, both optional. It is
`#[non_exhaustive]`: start with `WorkBudget::new()` (both bounds `None`) and use
`with_per_input` and `with_per_transaction` to configure the policy passed to
`Transaction::verify_with_work_budgets` or the chain-parameter counterpart.
Stream verifiers add `with_transaction_work_budget` beside `with_work_budget`.
Inputs are charged in verification order; a total above the bound returns
`NotJudgedCause::TransactionWorkBudgetExceeded { input, limit, total }`.
The crossing input runs under its per-input bound alone: the work done is at
most the limit plus one input's charge, so a door passes both bounds.
`work_spent()` on either stream verifier reports the running transaction total;
on a transaction-budget refusal verdict it returns `Some(total)`.
The toolbox can delete its input-work sum and pass that limit directly.

The streaming BEEF reader verifies element by element, checks proof roots
through supplied headers and executes unproven inputs. A transaction of the
64-byte length whose txid collides with a merkle inner node (CVE-2017-12842) is
never taken as proven by its path: a claimed proof that does not carry the txid
at its lowest level is refused whatever the length, and a carrying 64-byte
proof is set aside — the transaction is judged as unproven. Ask
`BeefTx::proof_vouches` (not the raw proof words) to decide "proven": for a
set-aside entry `has_proof`, `bump_index`, `Beef::find_bump`,
`Beef::find_bump_index`, the decoder element all answer as for an entry
with no proof, while
`bump_index_as_written` keeps the index the writers write. The link door —
`Transaction::from_beef`, `from_atomic_beef` and their siblings — reads the same
rule: it attaches no path to a 64-byte entry and links its inputs as an unproven
entry's, so a linked transaction's `merkle_path` is set only where the proof
vouches. It holds an ancestry
index and needed outputs, so streaming does not mean constant memory.
`StreamVerifier::set_work_limit` / `with_work_budget` and their async equivalents
apply the local work bound per input. Reapply it after resuming a cursor.
Pausing is between elements or inputs; a work decline cannot resume within a
script. The implementation is [src/transaction/beef_stream.rs](src/transaction/beef_stream.rs).

Script defaults follow SDK evaluation mode; callers modelling node validation
select explicit `ScriptFlags` and interpret resource limits separately from
validity. `Transaction::verify` keeps the two apart: an invalid script is
`TransactionError`, an input whose evaluation stopped at a memory budget is
`Error::ScriptEvaluationDeclined`. Work exhaustion through a budgeted verifier
is `Error::TransactionNotJudged`. Its third parameter is that budget, the
reference's `memoryLimit`: `None` runs uncapped, as the reference does, and
`Some(n)` is `n` bytes per stack, the figure a door judging untrusted
transactions passes. `SpendParams::memory_limit: None` is uncapped in the
default mode too (the reference's `Spend`); a memory budget bounds memory,
including the chunk headers both scripts materialise at `Spend` construction
(one `ScriptChunk` per opcode): with `Some(n)` they are charged together against
the larger of `n` and 32,000,000 bytes and refused before the allocation with a
`ScriptResource` decline; `None` leaves that materialisation uncapped, so a
caller that sets nothing reads what the reference's `Spend` reads. The `Script`
accessors and mutating doors take no ceiling and read the whole script. The template and token decoders (`PushDrop::decode`
and the overlay, kvstore, registry and storage answer-token doors) carry a 32 MB
default chunk ceiling, removable per call (`PushDrop::decode_within`,
`Script::chunks_bounded`), and decline past it with an
`Error::ScriptResourceLimit`. The budgeted transaction methods, `SpendParams::work_limit` and the
stream's `set_work_limit` share one counter for charged work. Neither can interrupt an arithmetic opcode or bound its elapsed time. On the block path
`Spend::set_stack_memory_consensus` is a node's
`-maxstackmemoryusageconsensus`, a verdict; `memory_limit` only declines. The flag and resource witnesses live in [tests](./tests).

`SpendingTransaction::from_bytes` reads a spending transaction once (exactly
one transaction, as the node's deserializer reads it: `Transaction::from_binary`'s
reader, an output amount any 64-bit value, #874) and `verify_input`
judges one of its inputs against the locking script and amount of the output
it spends, the node's consensus-library shape
(`bitcoinconsensus_verify_script_with_amount`); the one-shot
`transaction::verify_input(locking_script, amount, spending_tx, index, &rules)`
takes the node's argument order. `InputRules` is the reference SDK's default
mode (`reference_default()`, with `DefaultMode`'s overrides) or a node's word
(`InputRules::under(ScriptFlags)`, checked when the rules are built, an unknown
bit refused by `ScriptFlags::from_bits` first; `InputRules::under_with` with a
node operator's own `NodeFigures`); a word takes no override.
Bytes that are not one transaction, an index past the inputs and an
unhonorable word are refused before evaluation, and in the default mode a
transaction holding an amount of 2^53 or more, before the index, in
`from_binary`'s words. The door is the node's script check and never its
transaction check: a caller accepting a transaction on its answer still
applies the node's transaction rules (`CheckRegularTransaction`). The answer is
`InputVerified { work_spent }` (the work spent, always counted),
`InputRefusal::Invalid` (a verdict, in the
interpreter's words) or `InputRefusal::Declined` (a local memory or work
budget, never a verdict). `Transaction::verify` and the streaming reader judge
every input through the same core (#855;
[tests/verify_input_door.rs](tests/verify_input_door.rs),
[tests/arch_one_input_core.rs](tests/arch_one_input_core.rs)).

## The node's mining checks

The streaming reader refuses an unproven transaction that
bitcoin-sv refuses when mining it: an unproven coinbase, a null outpoint, a
repeated input, an output value or running total outside the money range, an
input total outside it, a P2SH-shaped output after Genesis, an immature
coinbase spend, and a time-locked transaction that is not final for the next
block. Each byte refusal names its offset and kind. A finality verdict needs a
tip: `Headers::mining_tip` and the async `ChainTracker::mining_tip` supply a
`ChainTip`, and without one the reader declines the transaction as
unverifiable instead of guessing. The new kinds and refusals extend public
exhaustive enums; [CHANGELOG.md](CHANGELOG.md) carries the migration
notes and cites the node's rules through the pins of a separate repository,
bsv-script-lean (`~/bsv/bsv-script-lean`), which measures this crate against
its specification of the node; the CI job that runs it is the one the
first screen names.

## Build, gate and records

```sh
cargo build --examples --all-features
cargo test --test readme_examples --test merkle_path_lone_leaf --test script_work_budget --all-features
cargo fmt --all -- --check
```

`tools/gates/run` runs on a contributor's machine the gates of `ci.yml`'s
`test`, `lint`, `checks` and `semver` jobs, each by its step's own command
(`--fast` for the gates that need no cargo; `CLAUDE.md`, "Checking a
change"); the required checks it cannot run, `dependents` and
`sibling-judge`, it names with `--list`.

[.github/workflows/ci.yml](.github/workflows/ci.yml) is the required set and
the only workflow a push or a pull request starts: the tests, `lint`
(formatting, clippy, deny, the ratchet and the Python scripts' ruff and
mypy as steps), `checks` (vectors, the
fixtures, the front page, the Release page script's tests, the secrets scan, Documentation and the combined wasm32 slice as
steps) and the line checks, exactly the contexts the line's protection
requires; each gate step prints its own `PASS` or `FAIL` line and the job's
last step names every gate that failed. The checks that judge something other than the commit
run on dispatch and before every tag, each in its own workflow: [bench.yml](.github/workflows/bench.yml) (the benchmark
build and the scoreboard on tags; regression comparisons on branch dispatches),
[msrv.yml](.github/workflows/msrv.yml),
[features.yml](.github/workflows/features.yml) (each feature alone, the
other wasm32 slices, the tests on a 32-bit target and the tests with each of the
unstable `a8-read-in-place` and `a8-numbers` on), [machete.yml](.github/workflows/machete.yml) (unused
dependencies) and [docs.yml](.github/workflows/docs.yml) (workflow lint).
The `checks` job's Documentation step runs `cargo doc --no-deps --all-features`
with warnings denied (#515), then every item, private ones too, under
rustdoc's own lint group (#1337).
The CI badge reads `ci.yml` on `main`; a run cancelled because
a newer push superseded it is never a red.
`ci.yml` checks out the pinned external conformance corpus for the `checks` job's vectors step;
a local run without that corpus can skip those tests and is not conformance
evidence.
[RELEASING.md](RELEASING.md) defines the machine gate and trusted publication
from tags. [CHANGELOG.md](CHANGELOG.md) holds release and API migration notes.

## Examples

The blocks below are the files in [examples](./examples), checked byte for byte
by [tests/readme_examples.rs](tests/readme_examples.rs). Building them does not
run their network or signing operations. Network examples require a host's
own configuration and authorization.

### Keys, hashes, signatures


```rust
// examples/keys.rs
use bsv_rs::primitives::{sha256, to_hex, PrivateKey};

fn main() {
    // A fresh secp256k1 key pair. `PrivateKey::random()` draws from the platform
    // RNG (`getrandom`; on wasm32, the JS host's `crypto.getRandomValues`).
    let private_key = PrivateKey::random();
    let public_key = private_key.public_key();

    // The P2PKH address and the WIF export round-trip.
    let address = public_key.to_address();
    let wif = private_key.to_wif();
    assert_eq!(PrivateKey::from_wif(&wif).unwrap().to_wif(), wif);

    // ECDSA over a SHA-256 digest: RFC 6979 deterministic nonces, so the same
    // key and digest always give the same DER bytes.
    let digest = sha256(b"Hello, BSV!");
    let signature = private_key.sign(&digest).unwrap();
    assert!(public_key.verify(&digest, &signature));
    assert_eq!(
        private_key.sign(&digest).unwrap().to_der(),
        signature.to_der()
    );

    println!("address   {address}");
    println!("pubkey    {}", to_hex(&public_key.to_compressed()));
    println!("signature {}", to_hex(&signature.to_der()));
}
```

### Scripts, and the interpreter


```rust
// examples/script.rs
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{
    LockingScript, ProtocolEra, Script, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

fn main() {
    // A P2PKH locking script from an address, and the same script parsed
    // back from hex and from ASM.
    let locking = P2PKH::lock_from_address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2").unwrap();
    let from_hex = Script::from_hex(&locking.to_hex()).unwrap();
    assert_eq!(from_hex.to_asm(), locking.to_asm());
    assert!(from_hex.is_p2pkh());
    println!("p2pkh  {}", locking.to_asm());

    // The interpreter is `Spend`: it executes an unlocking script against a
    // locking script inside its transaction context, exactly as the TypeScript
    // SDK's default evaluation mode does. Here the context is synthetic: one
    // input, no outputs, transaction version 1 (the strict mode: minimal
    // pushes, low-S, a clean stack).
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_asm("OP_1 OP_EQUAL").unwrap(),
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_asm("OP_1").unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    assert!(spend.validate().unwrap());

    // A refusal is an error that names the failing step; a script that only
    // exhausts the interpreter's memory budget is a DIFFERENT class
    // (`is_resource_limit()`), so a caller judging on the network's behalf can
    // tell "invalid" from "too big for this evaluator".
    let mut refused = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_asm("OP_1 OP_EQUAL").unwrap(),
        transaction_version: 1,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_asm("OP_2").unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    let err = refused.validate().unwrap_err();
    assert!(!err.is_resource_limit());
    println!("refused {}", err.message);

    // A node validates under a FLAG WORD and derives two of them: the block
    // word (what a mining node applies when it connects a block) and the
    // standard word (the block word plus the relay-only restrictions of its
    // mempool policy). Without a word `Spend` is the TypeScript SDK's default
    // mode, which is neither; a consensus oracle selects the block word. Here
    // a version-1 spend leaves two elements on the stack: refused by the
    // default mode and by the standard word (CLEANSTACK, a relay rule), valid
    // under the block word, exactly as it is in a block.
    let untidy = || {
        Spend::new(SpendParams {
            source_txid: [0u8; 32],
            source_output_index: 0,
            source_satoshis: 1,
            locking_script: LockingScript::from_asm("OP_1 OP_1").unwrap(),
            transaction_version: 1,
            other_inputs: vec![],
            outputs: vec![],
            input_index: 0,
            unlocking_script: UnlockingScript::new(),
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: None,
            work_limit: None,
        })
    };
    assert!(untidy().validate().is_err());
    let mut consensus = untidy();
    consensus.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
    assert!(consensus.validate().unwrap());
    let mut relay = untidy();
    relay.set_flags(ScriptFlags::standard(ProtocolEra::PostChronicle));
    println!("relay   {}", relay.validate().unwrap_err().message);
}
```

### A transaction: build, sign, verify


```rust
// examples/transaction.rs
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{SignOutputs, UnlockingScript};
use bsv_rs::transaction::{
    MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput, Txid,
};

fn main() {
    let key = PrivateKey::random();
    let address = key.public_key().to_address();

    // A funding transaction that pays our address. It spends a coin this
    // program does not carry, which its merkle path vouches for (here it is
    // the one transaction of its block, so the block's root is its txid). A
    // transaction with no input, or with no output, is no transaction, and
    // `verify` refuses one.
    let mut funding = Transaction::new();
    let coin = Txid::from_hex(&"11".repeat(32)).expect("64 hex digits");
    let mut mined = TransactionInput::new(coin, 0);
    mined.unlocking_script = Some(UnlockingScript::new());
    funding.add_input(mined).unwrap();
    funding
        .add_output(TransactionOutput::new(
            10_000,
            P2PKH::lock_from_address(&address).unwrap(),
        ))
        .unwrap();
    let funding_txid = funding.id();
    funding.merkle_path = Some(MerklePath::from_coinbase_txid(funding.txid(), 800_000));

    // The spend: one input sourcing the funding output (the whole source
    // transaction rides along, which is what SPV-style verification needs),
    // one P2PKH output, and the unlocking script produced by the P2PKH
    // template's signer at `sign()` time.
    let mut spend = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(funding, 0);
    input.set_unlocking_script_template(P2PKH::unlock(&key, SignOutputs::All, false));
    spend.add_input(input).unwrap();
    spend.add_p2pkh_output(&address, Some(9_900)).unwrap();
    futures::executor::block_on(spend.sign()).unwrap();

    println!("txid {}", spend.id());
    println!("size {} bytes", spend.to_binary().len());

    // `verify` walks the ancestry by txid: a proven transaction is checked
    // against the chain tracker; an unproven one has every input's script
    // EXECUTED against its source output, and its outputs weighed against its
    // inputs. The spend is unproven, so the interpreter judges it; the
    // funding transaction is proven, so the tracker is asked for its root
    // and its own ancestry is not needed. Its proof sits at offset 0 (the
    // one transaction of its block, a coinbase's place), so the tracker's
    // tip must be 100 blocks past it, as the reference reads it.
    let mut tracker = MockChainTracker::new(800_100);
    tracker.add_root(800_000, funding_txid);
    let ok = futures::executor::block_on(spend.verify(&tracker, None, None)).unwrap();
    assert!(ok);
    println!("verified {ok}");
}
```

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

### BRC-42 keys and the ProtoWallet


```rust
// examples/brc42.rs
use bsv_rs::primitives::PrivateKey;
use bsv_rs::wallet::{
    Counterparty, CreateSignatureArgs, KeyDeriver, ProtoWallet, Protocol, SecurityLevel,
    VerifySignatureArgs,
};

fn main() {
    let alice = KeyDeriver::new(Some(PrivateKey::random()));
    let bob = KeyDeriver::new(Some(PrivateKey::random()));
    let protocol = Protocol::new(SecurityLevel::App, "payment system");
    let key_id = "invoice-12345";

    // Bob derives a private key for talking to Alice; Alice derives the
    // matching public key for Bob. BRC-42 makes the two agree without either
    // party sharing anything but its identity key.
    let bob_private = bob
        .derive_private_key(
            &protocol,
            key_id,
            &Counterparty::Other(alice.identity_key()),
        )
        .unwrap();
    let bob_public = alice
        .derive_public_key(
            &protocol,
            key_id,
            &Counterparty::Other(bob.identity_key()),
            false,
        )
        .unwrap();
    assert_eq!(
        bob_private.public_key().to_compressed(),
        bob_public.to_compressed()
    );

    // The ProtoWallet is the same derivation behind a wallet-shaped API: sign
    // as Alice for Bob, verify as Bob against Alice.
    let alice_wallet = ProtoWallet::new(Some(PrivateKey::random()));
    let bob_wallet = ProtoWallet::new(Some(PrivateKey::random()));
    let protocol = Protocol::new(SecurityLevel::App, "secure messaging");
    let signed = alice_wallet
        .create_signature(CreateSignatureArgs {
            data: Some(b"Hello, Bob".to_vec()),
            hash_to_directly_sign: None,
            protocol_id: protocol.clone(),
            key_id: "msg-1".to_string(),
            counterparty: Some(Counterparty::Other(bob_wallet.identity_key())),
            ..Default::default()
        })
        .unwrap();
    let verified = bob_wallet
        .verify_signature(VerifySignatureArgs {
            data: Some(b"Hello, Bob".to_vec()),
            hash_to_directly_verify: None,
            signature: signed.signature,
            protocol_id: protocol,
            key_id: "msg-1".to_string(),
            counterparty: Some(Counterparty::Other(alice_wallet.identity_key())),
            for_self: None,
            ..Default::default()
        })
        .unwrap();
    assert!(verified.valid);
    println!("alice → bob signature verified: {}", verified.valid);
}
```

### BEEF: write, read, validate, verify


```rust
// examples/beef_spv.rs
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{SignOutputs, UnlockingScript};
use bsv_rs::transaction::{
    Beef, MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput, Txid,
};

fn main() {
    let key = PrivateKey::random();
    let address = key.public_key().to_address();

    // funding -> spend: a mined transaction and a fresh one spending it, the
    // shape of a payment. The funding transaction spends a coin this BEEF
    // does not carry, which its merkle path vouches for (here it is the one
    // transaction of its block, so the block's root is its txid). Every
    // transaction has an input: a raw transaction with none is no
    // transaction, and a BEEF carrying one is not valid.
    let mut funding = Transaction::new();
    let coin = Txid::from_hex(&"11".repeat(32)).expect("64 hex digits");
    let mut mined = TransactionInput::new(coin, 0);
    mined.unlocking_script = Some(UnlockingScript::new());
    funding.add_input(mined).unwrap();
    funding
        .add_output(TransactionOutput::new(
            10_000,
            P2PKH::lock_from_address(&address).unwrap(),
        ))
        .unwrap();
    let funding_txid = funding.id();
    let proof = MerklePath::from_coinbase_txid(funding.txid(), 800_000);
    funding.merkle_path = Some(proof.clone());
    let mut spend = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(funding.clone(), 0);
    input.set_unlocking_script_template(P2PKH::unlock(&key, SignOutputs::All, false));
    spend.add_input(input).unwrap();
    spend.add_p2pkh_output(&address, Some(9_900)).unwrap();
    futures::executor::block_on(spend.sign()).unwrap();
    let subject = spend.txid();

    // The BEEF carries every transaction once, however many inputs source it;
    // `to_binary_atomic` prefixes the subject's txid (BRC-95) so a reader
    // knows which transaction the container is ABOUT.
    let mut beef = Beef::new();
    let bump = beef.merge_bump(proof);
    beef.merge_raw_tx(funding.to_binary(), Some(bump))
        .expect("the bytes are one transaction");
    beef.merge_transaction(spend);
    let bytes = beef.to_binary_atomic(subject).unwrap();
    println!("beef {} bytes, subject {subject}", bytes.len());

    // Reading it back: the container is validated (structure, then the
    // merkle roots it claims, one here, for a header service to confirm) and
    // the subject comes out with its input sources LINKED, each distinct
    // parent linked once (linear in the BEEF, never exponential on a diamond
    // chain).
    let mut parsed = Beef::from_binary(&bytes).unwrap();
    let validation = parsed.verify_valid(false);
    assert!(validation.valid);
    assert_eq!(validation.roots.get(&800_000), Some(&funding_txid));
    let tx = Transaction::from_beef(&bytes, None).unwrap();
    assert_eq!(tx.txid(), subject);
    assert!(tx.inputs()[0].source_transaction.is_some());

    // And the verdict: the spend's script executed against the linked
    // source; the proven ancestor checked against the tracker and not
    // descended. The proof sits at offset 0, a coinbase's place, so the
    // tracker's tip must be 100 blocks past it, as the reference reads it.
    let mut tracker = MockChainTracker::new(800_100);
    tracker.add_root(800_000, funding_txid);
    let ok = futures::executor::block_on(tx.verify(&tracker, None, None)).unwrap();
    assert!(ok);
    println!("verified {ok}");
}
```

### The overlay network

The overlay example reaches network services when executed.

```rust
// examples/overlay.rs
use bsv_rs::overlay::{
    LookupAnswer, LookupQuestion, LookupResolver, LookupResolverConfig, TopicBroadcaster,
    TopicBroadcasterConfig,
};
use bsv_rs::transaction::Transaction;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    // Lookup: the resolver discovers competent hosts for the service through
    // the SLAP trackers (cached, coalesced across concurrent askers, backed
    // off per host by its reputation) and fans the question out.
    let resolver =
        LookupResolver::new(LookupResolverConfig::default()).expect("the default trackers");
    let question = LookupQuestion::new("ls_kvstore", serde_json::json!({ "key": "hello" }));
    match resolver.query(&question, Some(5_000)).await {
        Ok(LookupAnswer::OutputList { outputs }) => {
            println!("lookup answered {} output(s)", outputs.len())
        }
        Ok(other) => println!("lookup answered a {:?} shape", other.answer_type()),
        Err(e) => println!("lookup failed: {e}"),
    }

    // Broadcast: the transaction rides SHIP to every host advertising the
    // topic, as a BEEF; the answer is a STEAK per topic naming what each host
    // admitted.
    let broadcaster = TopicBroadcaster::new(
        vec!["tm_kvstore".to_string()],
        TopicBroadcasterConfig::default(),
    )
    .unwrap();
    let tx = Transaction::new();
    match broadcaster.broadcast_tx(&tx).await {
        Ok(steak) => println!("broadcast acknowledged: {steak:?}"),
        Err(e) => println!("broadcast refused: {e:?}"),
    }
}
```

More: BRC-103 over HTTP or Socket.IO (`auth`, `socketio`), the wallet wire protocol (`wallet::wire`), UHRP storage, the registry, the KV stores and identity all carry worked examples in their module docs on [docs.rs](https://docs.rs/bsv-rs).

## Moving to a new minor

[docs/MIGRATION-0.9.md](docs/MIGRATION-0.9.md) takes a caller from the newest 0.8 release to 0.9.0: every break with the compiler's code and its one-line fix, ordered by how many listed dependents meet it, then the answers that change without a compile error.

## License

Licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE).
