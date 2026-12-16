//! #93: one `Transaction::verify` over many proofs of one block asks its
//! tracker once per `(height, root)` and keeps nothing past the verification.
//!
//! Every proof still computes its own root from its own nodes: a proof whose
//! upper siblings are forged asks the root it computes alone and is refused,
//! beside a proof of the same height already answered valid; two blocks at one
//! height are each asked. The reference asks at each proven transaction
//! (`ts-stack@57c5f130` `Transaction.ts:1311`); go-sdk@2ca481c asks once per
//! `(root, height)` in one verification (`spv/memo_tracker.go:10-51`).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use async_trait::async_trait;
use bsv_rs::block::merkle_parent;
use bsv_rs::primitives::sha256d;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, ChainTracker, ChainTrackerError, MerkleHash, MerklePath, MerklePathLeaf, Transaction,
    TransactionInput, TransactionOutput, Txid,
};

/// The block height every proof here names; the tip stands far above it.
const HEIGHT: u32 = 800_000;
/// The leaves of each block: depth 4.
const LEAVES: usize = 16;

/// A transaction of one input spending `seed`x32:`vout` with an empty
/// unlocking script and one output of 1 satoshi locked by `OP_1`.
fn parent(seed: &str, vout: u32) -> Transaction {
    let mut input = TransactionInput::new(seed.repeat(32).parse().unwrap(), vout);
    input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

/// An unproven transaction spending output 0 of each of `sources`.
fn spending(sources: Vec<Transaction>) -> Transaction {
    let mut tx = Transaction::new();
    for source in sources {
        let mut input = TransactionInput::with_source_transaction(source, 0);
        input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
        tx.add_input(input).unwrap();
    }
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

/// A block's levels, leaves first: `parents`' ids at the odd offsets
/// 1, 3, 5, .., every other leaf the double SHA-256 of `salt` and its offset.
fn block(parents: &[Transaction], salt: u8) -> Vec<Vec<[u8; 32]>> {
    let mut leaves: Vec<[u8; 32]> = (0..LEAVES)
        .map(|i| sha256d(&[salt, u8::try_from(i).unwrap()]))
        .collect();
    for (i, tx) in parents.iter().enumerate() {
        leaves[2 * i + 1] = *tx.txid().as_wire_bytes();
    }
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let above = levels
            .last()
            .unwrap()
            .chunks(2)
            .map(|pair| merkle_parent(&pair[0], &pair[1]))
            .collect();
        levels.push(above);
    }
    levels
}

/// The path proving the leaf at `offset`: the leaf and its sibling, then one
/// sibling a level.
fn path(levels: &[Vec<[u8; 32]>], offset: usize) -> MerklePath {
    let mut path = vec![vec![
        MerklePathLeaf::new_txid(offset as u64, Txid::from_wire_bytes(levels[0][offset])),
        MerklePathLeaf::new(
            (offset ^ 1) as u64,
            MerkleHash::from_wire_bytes(levels[0][offset ^ 1]),
        ),
    ]];
    for (depth, level) in levels.iter().enumerate().take(levels.len() - 1).skip(1) {
        let sibling = (offset >> depth) ^ 1;
        path.push(vec![MerklePathLeaf::new(
            sibling as u64,
            MerkleHash::from_wire_bytes(level[sibling]),
        )]);
    }
    MerklePath::new(HEIGHT, path).unwrap()
}

/// `count` parents seeded by `salt`, each proven by its own path in one
/// block, and that block's root as a tracker is asked it.
fn proven(count: usize, salt: u8) -> (Vec<Transaction>, String) {
    let mut parents: Vec<Transaction> = (0..count)
        .map(|i| parent(&format!("{salt:02x}"), u32::try_from(i).unwrap()))
        .collect();
    let levels = block(&parents, salt);
    for (i, tx) in parents.iter_mut().enumerate() {
        tx.merkle_path = Some(path(&levels, 2 * i + 1));
    }
    let root = parents[0]
        .merkle_path
        .as_ref()
        .unwrap()
        .compute_root(None)
        .unwrap()
        .to_string();
    (parents, root)
}

/// A tracker that answers valid the `(root, height)` pairs it holds, records
/// every root it is asked in order, and counts the tip questions.
struct Recording {
    valid: Vec<(String, u32)>,
    asked: Mutex<Vec<String>>,
    heights: AtomicUsize,
}

impl Recording {
    fn holding(valid: &[&str]) -> Self {
        Self {
            valid: valid
                .iter()
                .map(|root| (root.to_string(), HEIGHT))
                .collect(),
            asked: Mutex::new(Vec::new()),
            heights: AtomicUsize::new(0),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl ChainTracker for Recording {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        self.asked.lock().unwrap().push(root.to_string());
        Ok(self.valid.iter().any(|(r, h)| r == root && *h == height))
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        self.heights.fetch_add(1, Ordering::SeqCst);
        Ok(HEIGHT + 1_000)
    }
}

#[tokio::test]
async fn one_verification_asks_a_root_once_93() {
    let (parents, root) = proven(8, 0xa1);
    let subject = spending(parents);
    let tracker = Recording::holding(&[&root]);
    assert_eq!(subject.verify(&tracker, None, None).await, Ok(true));
    assert_eq!(tracker.asked(), vec![root.clone()], "one question a root");
    // Nothing is kept past one verification: the next asks again.
    assert_eq!(subject.verify(&tracker, None, None).await, Ok(true));
    assert_eq!(tracker.asked(), vec![root.clone(), root]);
    assert_eq!(tracker.heights.load(Ordering::SeqCst), 0, "no offset 0");
}

/// The parents read from one BEEF each carry their own copy of its one
/// compound BUMP: one question for all of them.
#[tokio::test]
async fn the_parents_of_one_bump_ask_their_root_once_93() {
    let (parents, root) = proven(8, 0xa2);
    let mut beef = Beef::new();
    beef.merge_transaction(spending(parents));
    assert_eq!(beef.bumps().len(), 1, "one compound BUMP for one block");
    let subject = Transaction::from_beef(&beef.to_binary().unwrap(), None).unwrap();
    let tracker = Recording::holding(&[&root]);
    assert_eq!(subject.verify(&tracker, None, None).await, Ok(true));
    assert_eq!(tracker.asked(), vec![root]);
}

/// The second parent's path keeps its genuine leaf and lower sibling but
/// carries forged siblings above: it computes a root of its own, asks that
/// root, and is refused, though a proof of the same height and the same lower
/// nodes was answered valid just before it.
#[tokio::test]
async fn a_path_with_a_forged_upper_half_keeps_its_own_root_93() {
    let (mut parents, root) = proven(2, 0xa3);
    let forged_txid = parents[1].txid();
    let forged = parents[1].merkle_path.as_mut().unwrap();
    for (depth, level) in forged.path.iter_mut().enumerate().skip(2) {
        let offset = level[0].offset;
        level[0] = MerklePathLeaf::new(
            offset,
            MerkleHash::from_wire_bytes(sha256d(&[0xf0, u8::try_from(depth).unwrap()])),
        );
    }
    let forged_root = forged.compute_root(Some(forged_txid)).unwrap().to_string();
    assert_ne!(forged_root, root, "the forged half moves the root");
    let forged_id = parents[1].id();
    let subject = spending(parents);
    let tracker = Recording::holding(&[&root]);
    let words = subject
        .verify(&tracker, None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        words.contains(&format!("Invalid merkle path for transaction {forged_id}")),
        "{words}"
    );
    assert_eq!(tracker.asked(), vec![root, forged_root]);
}

/// Two blocks named at one height: each root is asked, and a tracker that
/// holds one of them refuses the other's proof.
#[tokio::test]
async fn two_blocks_at_one_height_are_each_asked_93() {
    let (first, first_root) = proven(3, 0xb1);
    let (second, second_root) = proven(3, 0xb2);
    assert_ne!(first_root, second_root);
    let second_id = second[0].id();
    let (first_a, first_b, second_a) = (first[0].clone(), first[1].clone(), second[0].clone());
    let subject = spending(first.into_iter().chain(second).collect());

    let both = Recording::holding(&[&first_root, &second_root]);
    assert_eq!(subject.verify(&both, None, None).await, Ok(true));
    assert_eq!(both.asked(), vec![first_root.clone(), second_root.clone()]);

    // A root answered valid is held past a second one: two roots, one question
    // each, though the first block's proofs stand on both sides of the second.
    let interleaved = spending(vec![first_a, second_a, first_b]);
    let again = Recording::holding(&[&first_root, &second_root]);
    assert_eq!(interleaved.verify(&again, None, None).await, Ok(true));
    assert_eq!(
        again.asked(),
        vec![first_root.clone(), second_root.clone()],
        "a root held past another"
    );

    let one = Recording::holding(&[&first_root]);
    let words = subject
        .verify(&one, None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        words.contains(&format!("Invalid merkle path for transaction {second_id}")),
        "{words}"
    );
    assert_eq!(one.asked(), vec![first_root, second_root]);
}

/// A tracker's error ends the verification and is kept by nothing: the next
/// verification asks again.
#[tokio::test]
async fn a_tracker_error_is_never_kept_93() {
    struct Failing(AtomicUsize);
    #[async_trait]
    impl ChainTracker for Failing {
        async fn is_valid_root_for_height(
            &self,
            _root: &str,
            _height: u32,
        ) -> Result<bool, ChainTrackerError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(ChainTrackerError::NetworkError("down".into()))
        }

        async fn current_height(&self) -> Result<u32, ChainTrackerError> {
            Ok(HEIGHT + 1_000)
        }
    }
    let (parents, _) = proven(4, 0xc1);
    let subject = spending(parents);
    let tracker = Failing(AtomicUsize::new(0));
    assert!(subject.verify(&tracker, None, None).await.is_err());
    assert!(subject.verify(&tracker, None, None).await.is_err());
    assert_eq!(
        tracker.0.load(Ordering::SeqCst),
        2,
        "asked once a verification"
    );
}

/// One block's proofs named at two heights: the root answered valid at one
/// height is asked again at the other, and refused where the tracker holds
/// it at the first alone.
#[tokio::test]
async fn one_root_at_two_heights_is_asked_at_each_93() {
    let (mut parents, root) = proven(2, 0xd1);
    let moved = parents[1].merkle_path.as_mut().unwrap();
    moved.block_height = HEIGHT + 1;
    let moved_id = parents[1].id();
    let tracker = Recording::holding(&[&root]);
    let words = spending(parents)
        .verify(&tracker, None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        words.contains(&format!("Invalid merkle path for transaction {moved_id}")),
        "{words}"
    );
    assert_eq!(tracker.asked(), vec![root.clone(), root]);
}

/// Seventeen blocks at one height, one more than a verification keeps: after
/// each block's first proof, the second block's second proof is not asked (its
/// root is held among the last sixteen), and the first block's second proof
/// asks again (its root, the oldest, was let go).
#[tokio::test]
async fn the_last_sixteen_roots_are_held_and_the_oldest_let_go_93() {
    let blocks: Vec<(Vec<Transaction>, String)> = (0..17u8).map(|k| proven(2, 0x20 + k)).collect();
    let roots: Vec<&str> = blocks.iter().map(|(_, root)| root.as_str()).collect();
    let mut sources: Vec<Transaction> = blocks.iter().map(|(txs, _)| txs[0].clone()).collect();
    sources.push(blocks[1].0[1].clone());
    sources.push(blocks[0].0[1].clone());
    let tracker = Recording::holding(&roots);
    assert_eq!(
        spending(sources).verify(&tracker, None, None).await,
        Ok(true)
    );
    let mut expected: Vec<String> = roots.iter().map(ToString::to_string).collect();
    expected.push(roots[0].to_string());
    assert_eq!(
        tracker.asked(),
        expected,
        "seventeen roots, then the oldest again"
    );
}

/// A proof at offset 0 of a block whose root an earlier proof of the
/// verification had answered valid is still judged by its depth first: under
/// 100 blocks deep it is refused, and its root is not asked again.
#[tokio::test]
async fn an_offset_0_proof_is_judged_by_its_depth_before_a_held_root_93() {
    struct Shallow(Recording);
    #[async_trait]
    impl ChainTracker for Shallow {
        async fn is_valid_root_for_height(
            &self,
            root: &str,
            height: u32,
        ) -> Result<bool, ChainTrackerError> {
            self.0.is_valid_root_for_height(root, height).await
        }

        async fn current_height(&self) -> Result<u32, ChainTrackerError> {
            self.0.heights.fetch_add(1, Ordering::SeqCst);
            Ok(HEIGHT + 50)
        }
    }
    let mut parents = vec![parent("e1", 0), parent("e1", 1)];
    let mut levels = block(&parents[..1], 0xe1);
    levels[0][0] = *parents[1].txid().as_wire_bytes();
    for h in 1..levels.len() {
        let below = levels[h - 1].clone();
        levels[h] = below
            .chunks(2)
            .map(|pair| merkle_parent(&pair[0], &pair[1]))
            .collect();
    }
    parents[0].merkle_path = Some(path(&levels, 1));
    parents[1].merkle_path = Some(path(&levels, 0));
    let root = parents[0]
        .merkle_path
        .as_ref()
        .unwrap()
        .compute_root(None)
        .unwrap()
        .to_string();
    let shallow_id = parents[1].id();
    let tracker = Shallow(Recording::holding(&[&root]));
    let words = spending(parents)
        .verify(&tracker, None, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        words.contains(&format!("Invalid merkle path for transaction {shallow_id}")),
        "{words}"
    );
    assert_eq!(tracker.0.asked(), vec![root], "the offset-1 proof asked it");
    assert_eq!(tracker.0.heights.load(Ordering::SeqCst), 1);
}
