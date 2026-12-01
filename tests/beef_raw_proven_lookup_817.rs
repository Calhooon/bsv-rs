//! #817: the lookups that hand a transaction back read an entry held as
//! raw bytes parsed for the call, as the reference's `tx` getter answers a
//! raw entry, parsing it at its first read and keeping the parse
//! (`BeefTx.ts:118-126`, `Beef.ts:615-645`, `:670-679` at
//! `ts-stack@edf6e03`); here the lookups take `&self` and the entry keeps
//! nothing, so each call parses again (stated). Until #817 `find_atomic_transaction` and
//! `find_transaction_for_signing` answered `None` for a proven entry held
//! raw (`merge_raw_tx` with a BUMP index stores no parse) until
//! `trim_known_proven` had parsed it, and left an input spending such an
//! entry unlinked. An under-answer: never a wrong transaction.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used)]

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, BeefLinkBudget, BeefLinkLimits, MerklePath, MerklePathLeaf, Transaction,
    TransactionInput, TransactionOutput,
};

fn tx_spending(txid: &str, outputs: usize) -> Transaction {
    let mut input = TransactionInput::new(txid.parse().unwrap(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    for _ in 0..outputs {
        tx.add_output(TransactionOutput::new(
            1,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    }
    tx
}

/// A BEEF holding `proven` raw under a BUMP of its own, and `child`, which
/// spends it, raw with no index.
fn held_raw() -> (Beef, Transaction, Transaction, usize) {
    let proven = tx_spending(&"11".repeat(32), 2);
    let child = tx_spending(&proven.id(), 1);
    let mut beef = Beef::new();
    let bump = beef.merge_bump(
        MerklePath::new(
            100,
            vec![vec![
                MerklePathLeaf::new_txid(0, proven.txid()),
                MerklePathLeaf::new(1, "22".repeat(32).parse().unwrap()),
            ]],
        )
        .unwrap(),
    );
    beef.merge_raw_tx(proven.to_binary(), Some(bump)).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    assert!(
        beef.find_txid(proven.txid()).unwrap().tx().is_none(),
        "the state: the proven entry holds its bytes and no parse"
    );
    (beef, proven, child, bump)
}

#[test]
fn a_proven_entry_held_raw_is_answered_by_the_atomic_lookup_before_any_trim_817() {
    let (mut beef, proven, _, bump) = held_raw();
    let written = beef.clone().to_binary().unwrap();
    let found = beef
        .find_atomic_transaction(proven.txid())
        .unwrap()
        .unwrap();
    assert_eq!(found.txid(), proven.txid());
    assert_eq!(found.to_binary(), proven.to_binary());
    assert_eq!(
        found.merkle_path.as_ref().map(|p| p.block_height),
        Some(100),
        "with the BEEF's BUMP"
    );
    let limited = beef
        .find_atomic_transaction_limited(proven.txid(), &BeefLinkLimits::default())
        .unwrap()
        .unwrap();
    assert_eq!(limited.txid(), proven.txid());
    let budgeted = beef
        .find_atomic_transaction_with_budget(proven.txid(), &BeefLinkBudget::unbounded())
        .unwrap()
        .unwrap();
    assert_eq!(budgeted.txid(), proven.txid());
    // The entry is left as held: no parse kept, its index and bytes as they
    // were, and no written byte moves.
    let entry = beef.find_txid(proven.txid()).unwrap();
    assert!(entry.tx().is_none());
    assert_eq!(entry.bump_index(), Some(bump));
    assert_eq!(entry.raw_tx(), Some(&proven.to_binary()[..]));
    assert_eq!(beef.to_binary().unwrap(), written);
}

#[test]
fn a_proven_entry_held_raw_is_answered_by_the_signing_lookup_before_any_trim_817() {
    let (beef, proven, _, _) = held_raw();
    let found = beef
        .find_transaction_for_signing(proven.txid())
        .unwrap()
        .unwrap();
    assert_eq!(found.to_binary(), proven.to_binary());
    assert!(beef.find_txid(proven.txid()).unwrap().tx().is_none());
}

#[test]
fn an_input_spending_a_proven_entry_held_raw_is_linked_by_the_atomic_lookup_817() {
    let (beef, proven, child, _) = held_raw();
    let found = beef.find_atomic_transaction(child.txid()).unwrap().unwrap();
    let source = found.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("the input is linked to the entry held raw");
    assert_eq!(source.txid(), proven.txid());
    assert_eq!(
        source.merkle_path.as_ref().map(|p| p.block_height),
        Some(100),
        "the source carries the BEEF's BUMP"
    );
}

#[test]
fn an_input_spending_a_proven_entry_held_raw_is_linked_by_the_signing_lookup_817() {
    let (beef, proven, child, _) = held_raw();
    let found = beef
        .find_transaction_for_signing(child.txid())
        .unwrap()
        .unwrap();
    let source = found.inputs()[0].source_transaction.as_ref().unwrap();
    assert_eq!(source.to_binary(), proven.to_binary());
    assert_eq!(found.inputs()[0].source_satoshis(), Some(1));
}

#[test]
fn a_txid_only_entry_is_still_answered_by_neither_lookup_817() {
    let (mut beef, proven, child, _) = held_raw();
    assert!(beef.make_txid_only(proven.txid()).is_some());
    assert!(beef
        .find_atomic_transaction(proven.txid())
        .unwrap()
        .is_none());
    assert!(beef
        .find_transaction_for_signing(proven.txid())
        .unwrap()
        .is_none());
    let found = beef
        .find_transaction_for_signing(child.txid())
        .unwrap()
        .unwrap();
    assert!(
        found.inputs()[0].source_transaction.is_none(),
        "a txid alone links nothing"
    );
}

/// A transaction of the length that collides with a merkle inner node
/// (CVE-2017-12842), merged raw under a BUMP holding its txid, over a parent
/// held raw unproven: its proof does not vouch, so the entry tracks its
/// inputs from a parse it holds (a raw entry of that length with no parse is
/// no state a door builds), and the lookup answers it as an unproven entry,
/// no path attached and its input linked to the parent. A pin, green on the
/// base too.
#[test]
fn an_ambiguous_length_entry_merged_raw_is_answered_with_no_proof_and_its_input_linked_817() {
    let parent = tx_spending(&"33".repeat(32), 1);
    // One input with an empty unlocking script, one output of four script
    // bytes: 4 + 1 + 41 + 1 + 13 + 4 = 64 bytes.
    let mut input = TransactionInput::new(parent.txid(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex("").unwrap());
    let mut ambiguous = Transaction::new();
    ambiguous.add_input(input).unwrap();
    ambiguous
        .add_output(TransactionOutput::new(
            1,
            LockingScript::from_hex("51515151").unwrap(),
        ))
        .unwrap();
    assert_eq!(ambiguous.to_binary().len(), 64, "the colliding length");
    let mut beef = Beef::new();
    let bump = beef.merge_bump(
        MerklePath::new(
            100,
            vec![vec![
                MerklePathLeaf::new_txid(0, ambiguous.txid()),
                MerklePathLeaf::new(1, "44".repeat(32).parse().unwrap()),
            ]],
        )
        .unwrap(),
    );
    beef.merge_raw_tx(parent.to_binary(), None).unwrap();
    beef.merge_raw_tx(ambiguous.to_binary(), Some(bump))
        .unwrap();
    let entry = beef.find_txid(ambiguous.txid()).unwrap();
    assert!(
        entry.tx().is_some() && entry.input_txids() == [parent.txid()],
        "the state: a parse held, the input tracked"
    );
    let found = beef
        .find_atomic_transaction(ambiguous.txid())
        .unwrap()
        .expect("the entry held raw is answered");
    assert_eq!(found.to_binary(), ambiguous.to_binary());
    assert!(
        found.merkle_path.is_none(),
        "its claimed proof is set aside"
    );
    let source = found.inputs()[0]
        .source_transaction
        .as_ref()
        .expect("its input is linked, as an unproven entry's");
    assert_eq!(source.txid(), parent.txid());
}
