//! `Transaction::verify` of one transaction spending outputs of many proven
//! parents of one block (#93): the measure of a verification that hashes a
//! block's shared nodes once and asks its tracker once per root.
//!
//! The block is synthetic, depth 20, `1 << 20` leaves. Parent `i` is a
//! transaction of one input and one output of 1,000 satoshis locked by `OP_1`
//! (`51`); its id is the leaf at offset `i * 97`, the offsets of
//! `merkle_path.rs`, every other leaf the double SHA-256 of its offset. The
//! subject spends output 0 of each parent with an empty unlocking script, so
//! no signature is on the clock, and pays one output locked by `OP_1`. The
//! tracker holds the block's root at height 800,000 with its tip 1,000 blocks
//! above, so the proof at offset 0 is deep enough to stand.
//!
//! Two rows, the same subject's verification over two forms of its proofs:
//!
//! - `own_paths_10000`: 10,000 parents, each holding its own depth-20 path to
//!   the root, as a caller that holds one proof a transaction gives them.
//! - `one_bump_256`: 256 parents read through `Transaction::from_beef` of a
//!   BEEF holding them under one compound BUMP, so each parent carries its own
//!   copy of that BUMP, as the link gives it. A BEEF of K parents of one block
//!   holds K copies of a BUMP of O(K) leaves, so the link's default heap
//!   bound (`BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES`) admits 280 parents
//!   at these offsets and refuses 300; 256 is admitted, and the fixture
//!   asserts so.
//!
//! The fixtures are built at set-up by this crate's own writers, outside the
//! timed routine, and verified once and asserted valid before they are timed.
//! The rows carry no speed claim: they are counted, instructions and heap, by
//! `speed-stage1.yml`, outside `tools/bench-compare`'s inventory.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: benchmark setup
#![allow(missing_docs)] // #135: Criterion entry point

use bsv_rs::primitives::sha256d;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, MerkleHash, MerklePath, MerklePathLeaf, MockChainTracker, Transaction, TransactionInput,
    TransactionOutput, Txid,
};
use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

/// The block's depth: `1 << DEPTH` leaves.
const DEPTH: usize = 20;
/// The parents of the row with a path each.
const OWN_PATHS: usize = 10_000;
/// The parents of the row read from one BEEF under one compound BUMP.
const ONE_BUMP: usize = 256;
/// The leaves between two parents' offsets.
const SPACING: usize = 97;
/// The block's height; the tracker's tip stands 1,000 blocks above it.
const HEIGHT: u32 = 800_000;
/// Each parent's one output.
const SATOSHIS: u64 = 1_000;

/// Parent `i`: one input spending `11..11:i`, one output of `SATOSHIS`
/// locked by `OP_1`.
fn parent(i: usize) -> Transaction {
    let source: Txid = "11".repeat(32).parse().unwrap();
    let mut input = TransactionInput::new(source, u32::try_from(i).unwrap());
    input.unlocking_script = Some(UnlockingScript::new());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        SATOSHIS,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

/// The block's levels, leaves first, with parent `i`'s id at offset
/// `i * SPACING` and every other leaf the double SHA-256 of its offset.
fn levels(parents: &[Transaction]) -> Vec<Vec<[u8; 32]>> {
    let mut leaves: Vec<[u8; 32]> = (0..1_u32 << DEPTH)
        .map(|i| sha256d(&i.to_le_bytes()))
        .collect();
    for (i, tx) in parents.iter().enumerate() {
        leaves[i * SPACING] = *tx.txid().as_wire_bytes();
    }
    let mut levels = vec![leaves];
    for depth in 0..DEPTH {
        let parents = levels[depth]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let mut data = [0; 64];
                data[..32].copy_from_slice(&pair[0]);
                data[32..].copy_from_slice(&pair[1]);
                sha256d(&data)
            })
            .collect();
        levels.push(parents);
    }
    levels
}

/// The path from the leaf at `offset` to the root: the leaf and its sibling,
/// then one sibling a level.
fn path(levels: &[Vec<[u8; 32]>], offset: usize) -> MerklePath {
    let txid = Txid::from_wire_bytes(levels[0][offset]);
    let mut path = vec![vec![
        MerklePathLeaf::new_txid(offset as u64, txid),
        MerklePathLeaf::new(
            (offset ^ 1) as u64,
            MerkleHash::from_wire_bytes(levels[0][offset ^ 1]),
        ),
    ]];
    for (depth, level) in levels.iter().enumerate().take(DEPTH).skip(1) {
        let sibling = (offset >> depth) ^ 1;
        path.push(vec![MerklePathLeaf::new(
            sibling as u64,
            MerkleHash::from_wire_bytes(level[sibling]),
        )]);
    }
    MerklePath::new(HEIGHT, path).unwrap()
}

/// The subject: output 0 of each of `parents` spent with an empty unlocking
/// script, one output locked by `OP_1` paying their sum.
fn subject(parents: Vec<Transaction>) -> Transaction {
    let total = SATOSHIS * parents.len() as u64;
    let mut tx = Transaction::new();
    for parent in parents {
        let mut input = TransactionInput::with_source_transaction(parent, 0);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    tx.add_output(TransactionOutput::new(
        total,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

/// The block's root as a tracker is asked it: its display hex.
fn display(mut hash: [u8; 32]) -> String {
    hash.reverse();
    hex::encode(hash)
}

/// `subject`'s verdict under `tracker`, as the routine asks it.
fn verify(subject: &Transaction, tracker: &MockChainTracker) -> bool {
    futures::executor::block_on(subject.verify(tracker, None, None)).expect("a verdict")
}

fn bench(c: &mut Criterion) {
    let mut parents: Vec<Transaction> = (0..OWN_PATHS).map(parent).collect();
    let levels = levels(&parents);
    let mut tracker = MockChainTracker::new(HEIGHT + 1_000);
    tracker.add_root(HEIGHT, display(levels[DEPTH][0]));
    for (i, tx) in parents.iter_mut().enumerate() {
        tx.merkle_path = Some(path(&levels, i * SPACING));
    }
    drop(levels);

    let mut beef = Beef::new();
    beef.merge_transaction(subject(parents[..ONE_BUMP].to_vec()));
    assert_eq!(beef.bumps().len(), 1, "one compound BUMP for one block");
    let bytes = beef.to_binary().unwrap();
    let one_bump = Transaction::from_beef(&bytes, None).expect("the default link admits it");
    assert_eq!(one_bump.inputs().len(), ONE_BUMP);
    let own_paths = subject(parents);

    assert!(verify(&own_paths, &tracker), "own_paths_10000 verifies");
    assert!(verify(&one_bump, &tracker), "one_bump_256 verifies");
    let leaves = |tx: &Transaction| -> usize {
        tx.inputs()
            .iter()
            .filter_map(|input| input.source_transaction.as_ref()?.merkle_path.as_ref())
            .map(|path| path.path.iter().map(Vec::len).sum::<usize>())
            .sum()
    };
    // This observation is not a conformance assertion or part of the timing.
    println!(
        "BSV_BENCH_FIXTURE merkle_verify_block own_paths={OWN_PATHS} leaves={} one_bump={ONE_BUMP} leaves={} beef_bytes={} depth={DEPTH}",
        leaves(&own_paths),
        leaves(&one_bump),
        bytes.len()
    );

    let mut group = c.benchmark_group("merkle_verify_block");
    group.sample_size(10);
    group.throughput(Throughput::Elements(OWN_PATHS as u64));
    group.bench_function("own_paths_10000", |b| {
        b.iter(|| black_box(verify(black_box(&own_paths), &tracker)));
    });
    group.throughput(Throughput::Elements(ONE_BUMP as u64));
    group.bench_function("one_bump_256", |b| {
        b.iter(|| black_box(verify(black_box(&one_bump), &tracker)));
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
