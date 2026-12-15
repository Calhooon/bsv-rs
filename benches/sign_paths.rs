//! The signing paths of #92 that `transaction_sign_verify` does not reach: a
//! transaction signed and verified with a distinct key for each input, the
//! public key of a key just read, the cached key deriver's hit and a new key
//! ID for a counterparty it has met, the wallet's signing with a new key ID,
//! and 100 key IDs derived for one counterparty.
//!
//! Every key is read from fixed bytes at set-up, so each row's input is the
//! same in every run. A row timed through `iter_batched` or
//! `iter_batched_ref` builds its input in the set-up closure, which the counts
//! of `speed-stage1.yml` read with the routine (`docs/SPEED-LOOP.md`), so that
//! closure builds only what the routine consumes (a transaction to sign, a key
//! not asked before, a new key ID): every key, public key and protocol a row
//! reads is made once, outside the measured closure. The
//! rows carry no speed claim: they are the rows the later entries of #92
//! claim (`docs/SPEED-LOOP.md`, the entry of #92's opening step), and they
//! stand outside `tools/bench-compare`'s inventory.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup
#![allow(missing_docs)] // #135: Criterion entry point

use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, ScriptTemplate, SignOutputs, UnlockingScript};
use bsv_rs::transaction::{
    MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::wallet::{
    CachedKeyDeriver, Counterparty, CreateSignatureArgs, KeyDeriver, KeyDeriverApi, ProtoWallet,
    Protocol, SecurityLevel,
};
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use std::cell::Cell;

/// The number of inputs, and of distinct keys, of the signed transaction.
const INPUTS: u8 = 100;

/// The key read from fixed bytes whose last byte is `tag`; every such key
/// is below the curve's order.
fn key(tag: u8) -> PrivateKey {
    let mut bytes = [0x11; 32];
    bytes[31] = tag;
    PrivateKey::from_bytes(&bytes).unwrap()
}

/// The transaction of `INPUTS` inputs with every template installed, input
/// `i` unlocked by `keys[i]`. `Transaction`'s clone drops the templates, so
/// they are installed again for every signing. `unsigned` holds each spent
/// output on its input, so the clone copies 100 outputs, not 100 linked
/// sources of 100 outputs each.
fn prepare_to_sign(unsigned: &Transaction, keys: &[PrivateKey]) -> Transaction {
    let mut tx = unsigned.clone();
    for (input, key) in tx.inputs_mut().iter_mut().zip(keys) {
        input.unlocking_script_template =
            Some(Box::new(P2PKH::unlock(key, SignOutputs::All, false)));
    }
    tx
}

/// Sign and verify a transaction whose 100 inputs each spend an output locked
/// to a key of its own.
fn distinct_keys(c: &mut Criterion) {
    let keys: Vec<PrivateKey> = (1..=INPUTS).map(key).collect();
    let mut source = Transaction::new();
    let mut input = TransactionInput::new("bb".repeat(32).parse().unwrap(), 0);
    input.unlocking_script = Some(UnlockingScript::new());
    source.inputs_mut().push(input);
    *source.outputs_mut() = keys
        .iter()
        .map(|key| {
            let lock = P2PKH::new()
                .lock(&key.public_key().hash160())
                .expect("P2PKH");
            TransactionOutput::new(1_000, lock)
        })
        .collect();
    let txid = source.id();
    source.merkle_path = Some(MerklePath::from_coinbase_txid(
        txid.parse().unwrap(),
        800_000,
    ));
    // 100 blocks past the lone-leaf proof (offset 0, #734).
    let mut tracker = MockChainTracker::new(800_100);
    tracker.add_root(800_000, txid);
    let spend = TransactionOutput::new(
        99_000,
        LockingScript::from_binary(&[0x51]).expect("OP_TRUE"),
    );
    // The transaction the signing row signs: each input names its source by
    // txid and holds the output it spends, which is all `sign` reads.
    let mut unsigned = Transaction::new();
    for (index, output) in (0..).zip(source.outputs()) {
        let mut input = TransactionInput::new(source.txid(), index);
        input.set_source_output(output.clone());
        unsigned.inputs_mut().push(input);
    }
    unsigned.outputs_mut().push(spend.clone());
    // The transaction the verifying row verifies: the same bytes, each input
    // linked to its source, as `verify` asks.
    let mut linked = Transaction::new();
    for index in 0..u32::from(INPUTS) {
        linked
            .inputs_mut()
            .push(TransactionInput::with_source_transaction(
                source.clone(),
                index,
            ));
    }
    linked.outputs_mut().push(spend);
    let mut signed = prepare_to_sign(&linked, &keys);
    futures::executor::block_on(signed.sign()).expect("sign fixture");
    let mut held = prepare_to_sign(&unsigned, &keys);
    futures::executor::block_on(held.sign()).expect("sign the held-output form");
    assert_eq!(
        held.to_binary(),
        signed.to_binary(),
        "both forms sign to the same bytes"
    );
    assert!(
        futures::executor::block_on(signed.verify(&tracker, None, None)).expect("verify fixture"),
        "the signed fixture verifies"
    );
    println!(
        "BSV_BENCH_FIXTURE sign_paths/distinct_keys inputs={} keys={}",
        signed.inputs().len(),
        keys.len()
    );
    let mut group = c.benchmark_group("sign_paths");
    group.throughput(Throughput::Elements(u64::from(INPUTS)));
    group.bench_function("sign_100_p2pkh_distinct_keys", |b| {
        b.iter_batched_ref(
            || prepare_to_sign(&unsigned, &keys),
            |tx| black_box(futures::executor::block_on(tx.sign())),
            BatchSize::PerIteration,
        );
    });
    group.bench_function("verify_100_p2pkh_distinct_keys", |b| {
        b.iter(|| {
            black_box(futures::executor::block_on(
                black_box(&signed).verify(&tracker, None, None),
            ))
        });
    });
    group.finish();
}

/// The public key of a key read from bytes in the set-up, once: a key that
/// has never answered `public_key()` before (`Key Generation/PrivateKey::public_key`
/// of `primitives_bench` asks one key again and again).
fn fresh_public_key(c: &mut Criterion) {
    let mut bytes = [0x22; 32];
    bytes[31] = 0x01;
    let mut group = c.benchmark_group("sign_paths");
    group.bench_function("public_key_of_a_fresh_key", |b| {
        b.iter_batched(
            || PrivateKey::from_bytes(black_box(&bytes)).unwrap(),
            |key| black_box(key.public_key()),
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

/// The protocol every deriver row derives under.
fn protocol() -> Protocol {
    Protocol::new(SecurityLevel::App, "sign paths bench")
}

/// The counterparty every deriver row derives for.
fn counterparty() -> Counterparty {
    Counterparty::Other(key(0xc0).public_key())
}

/// A key ID no earlier iteration of the process asked: the count of the
/// calls so far.
fn next_key_id(counter: &Cell<u64>) -> String {
    let id = counter.get();
    counter.set(id + 1);
    format!("new {id}")
}

/// The cached deriver, one long-lived value under the default cache of 1,000
/// entries a cache: the same derivation asked again (a hit), and a key ID not
/// asked before for a counterparty the deriver has derived for (a miss whose
/// counterparty is known). The miss's row asks a new key ID each iteration, so
/// once a timing has run 1,000 iterations every insertion evicts by the
/// cache's full scan, as a long-lived wallet's would; one routine, as the
/// counts run it, meets a cache of one entry.
fn cached_deriver(c: &mut Criterion) {
    let protocol = protocol();
    let counterparty = counterparty();
    let hit = CachedKeyDeriver::new(Some(key(0xa0)), None);
    hit.derive_private_key(&protocol, "known", &counterparty)
        .unwrap();
    let miss = CachedKeyDeriver::new(Some(key(0xa0)), None);
    miss.derive_private_key(&protocol, "known", &counterparty)
        .unwrap();
    let counter = Cell::new(0);
    let mut group = c.benchmark_group("sign_paths");
    group.bench_function("cached_deriver_hit", |b| {
        b.iter(|| {
            black_box(
                hit.derive_private_key(&protocol, black_box("known"), &counterparty)
                    .unwrap(),
            )
        });
    });
    group.bench_function("cached_deriver_new_key_id_known_counterparty", |b| {
        b.iter_batched(
            || next_key_id(&counter),
            |key_id| {
                black_box(
                    miss.derive_private_key(&protocol, &key_id, &counterparty)
                        .unwrap(),
                )
            },
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

/// `ProtoWallet::create_signature` of a given digest, one counterparty the
/// wallet has signed for, a key ID not asked before each iteration: the
/// wallet's validation, its deriver's miss and the signature. The protocol
/// and the counterparty's public key are made once; each iteration's
/// arguments copy them beside the new key ID. The wallet's deriver holds the
/// default cache, so a timing past 1,000 iterations times its eviction too.
fn wallet_signature(c: &mut Criterion) {
    let wallet = ProtoWallet::new(Some(key(0xa1)));
    let protocol = protocol();
    let counterparty = counterparty();
    let args = |key_id: String| CreateSignatureArgs {
        hash_to_directly_sign: Some([0x5a; 32]),
        protocol_id: protocol.clone(),
        key_id,
        counterparty: Some(counterparty.clone()),
        ..Default::default()
    };
    wallet.create_signature(args("known".to_owned())).unwrap();
    let counter = Cell::new(0);
    let mut group = c.benchmark_group("sign_paths");
    group.bench_function("wallet_create_signature_new_key_id", |b| {
        b.iter_batched(
            || args(next_key_id(&counter)),
            |args| black_box(wallet.create_signature(args).unwrap()),
            BatchSize::SmallInput,
        );
    });
    group.finish();
}

/// 100 key IDs derived for one counterparty by the uncached deriver, one call
/// each: the work a batch of derivations for one counterparty does today.
fn derive_100_key_ids(c: &mut Criterion) {
    let deriver = KeyDeriver::new(Some(key(0xa2)));
    let protocol = protocol();
    let counterparty = counterparty();
    let key_ids: Vec<String> = (0..100).map(|i| format!("batch {i}")).collect();
    let first = deriver
        .derive_private_key(&protocol, &key_ids[0], &counterparty)
        .unwrap();
    let again = deriver
        .derive_private_key(&protocol, &key_ids[0], &counterparty)
        .unwrap();
    assert_eq!(first.to_hex(), again.to_hex(), "the deriver is a function");
    let mut group = c.benchmark_group("sign_paths");
    group.throughput(Throughput::Elements(100));
    group.bench_function("derive_private_key_100_key_ids_one_counterparty", |b| {
        b.iter(|| {
            for key_id in &key_ids {
                black_box(
                    deriver
                        .derive_private_key(&protocol, key_id, &counterparty)
                        .unwrap(),
                );
            }
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    distinct_keys,
    fresh_public_key,
    cached_deriver,
    wallet_signature,
    derive_100_key_ids
);
criterion_main!(benches);
