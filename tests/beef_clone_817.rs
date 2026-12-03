//! #817, stated: a clone of a `Beef` holds its own entries and BUMPs
//! (`impl Clone for Beef`, `src/transaction/beef/rows.rs`: every row
//! copied), where the reference's `clone()` is a shallow copy, two arrays
//! of the same `BeefTx` and `MerklePath` objects (`Beef.ts:1602-1621` at
//! `ts-stack@edf6e03`, "a shallow copy of this beef"). So an edit of an
//! entry or of a BUMP made through one is not seen through the other
//! here; in the reference an edit made in place on a shared object is
//! seen through both, and one that replaces the array slot
//! (`makeTxidOnly`, `:545-561`) through one alone. `clone_shallow` is
//! `clone` under the reference's word. A pin of what a caller relies on,
//! green before #817: the row is the statement.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used)]

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};

fn held() -> (Beef, Transaction) {
    let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    let mut beef = Beef::new();
    beef.merge_bump(
        MerklePath::new(
            100,
            vec![vec![
                MerklePathLeaf::new_txid(0, "33".repeat(32).parse().unwrap()),
                MerklePathLeaf::new(1, "22".repeat(32).parse().unwrap()),
            ]],
        )
        .unwrap(),
    );
    beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    (beef, tx)
}

#[test]
fn an_entry_edited_through_a_clone_is_unchanged_in_its_original_stated_817() {
    let (mut original, tx) = held();
    let before = original.clone().to_binary().unwrap();
    for mut copy in [original.clone(), original.clone_shallow()] {
        copy.edit_tx(tx.txid(), |held| held.set_lock_time(7))
            .unwrap();
        assert!(copy.find_txid(tx.txid()).is_none(), "the copy's is renamed");
        assert_ne!(copy.to_binary().unwrap(), before);
        assert_eq!(
            original
                .find_txid(tx.txid())
                .and_then(|e| e.tx())
                .map(Transaction::lock_time),
            Some(0),
            "the original's entry as it was"
        );
    }
    assert_eq!(original.to_binary().unwrap(), before);
}

#[test]
fn a_bump_edited_through_a_clone_is_unchanged_in_its_original_stated_817() {
    let (mut original, _) = held();
    let before = original.clone().to_binary().unwrap();
    let mut copy = original.clone();
    copy.edit_bump(0, |bump| bump.block_height = 101).unwrap();
    assert_eq!(copy.bumps()[0].block_height, 101);
    assert_eq!(original.bumps()[0].block_height, 100);
    assert_eq!(original.to_binary().unwrap(), before);
}
