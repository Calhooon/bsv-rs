//! #101: which BUMP proves a held transaction, and the doors that attach it,
//! so a caller does not read `bumps()` to find an index and hand it to
//! `set_bump_index`.
//!
//! `Beef::find_bump_index` is the position of the BUMP `find_bump` answers
//! (the LAST BUMP holding the txid at level 0, the reference's `findBump`,
//! `Beef.ts:570-586` at `ts-stack@57c5f130`); `Beef::link_proof` and
//! `Beef::link_proofs` attach it to one entry or to every entry by the rule
//! the merge doors apply to an entry they store (the reference's
//! `#tryToValidateBumpIndex`, `:1329-1340`: an entry with no index takes that
//! BUMP and its leaf is flagged as a txid; an entry naming an index keeps
//! it). The reference has neither door in public; this crate's merge doors
//! already apply the rule, so these pins hold the public doors to it.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, MerkleHash, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
    Txid,
};

/// A transaction spending `11..11`:`vout` to one output of `script`.
fn spending(vout: u32, script: &[u8]) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), vout);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
    tx.inputs_mut().push(input);
    tx.outputs_mut().push(TransactionOutput::new(
        1_000,
        LockingScript::from_binary(script).unwrap(),
    ));
    tx
}

fn tx(vout: u32) -> Transaction {
    spending(vout, &[0x51])
}

/// A path at `height` holding `txid` at level 0 as a hash leaf (not flagged),
/// beside a sibling hash.
fn unflagged(txid: Txid, height: u32) -> MerklePath {
    MerklePath::new(
        height,
        vec![vec![
            hash_leaf(0, txid),
            MerklePathLeaf::new(1, MerkleHash::from_wire_bytes([0xab; 32])),
        ]],
    )
    .unwrap()
}

/// A hash leaf carrying `txid`'s bytes, not flagged as a txid.
fn hash_leaf(offset: u64, txid: Txid) -> MerklePathLeaf {
    MerklePathLeaf::new(offset, MerkleHash::from_wire_bytes(*txid.as_wire_bytes()))
}

/// The rule the issue's two call sites wrote by hand: the last BUMP holding
/// the txid.
fn by_hand(beef: &Beef, txid: Txid) -> Option<usize> {
    beef.bumps().iter().rposition(|b| b.contains(txid))
}

#[test]
fn find_bump_index_is_the_last_bump_holding_the_txid_101() {
    let a = tx(0);
    let b = tx(1);
    let mut beef = Beef::new();
    beef.merge_raw_tx(a.to_binary(), None).unwrap();
    assert_eq!(beef.find_bump_index(a.txid()), None, "no BUMP");
    beef.merge_bump(MerklePath::from_coinbase_txid(a.txid(), 700_000));
    beef.merge_bump(unflagged(b.txid(), 750_000));
    beef.merge_bump(unflagged(a.txid(), 800_000));
    assert_eq!(beef.bumps().len(), 3);
    // The later of the two BUMPs holding `a`, flagged or not; `b`'s alone,
    // held as an entry or not.
    assert_eq!(beef.find_bump_index(a.txid()), Some(2));
    assert_eq!(beef.find_bump_index(b.txid()), Some(1));
    assert_eq!(
        beef.find_bump_index(tx(9).txid()),
        None,
        "a txid no BUMP holds"
    );
    for txid in [a.txid(), b.txid(), tx(9).txid()] {
        assert_eq!(beef.find_bump_index(txid), by_hand(&beef, txid));
        assert_eq!(
            beef.find_bump(txid).map(|p| p.to_binary().unwrap()),
            beef.find_bump_index(txid)
                .map(|i| beef.bumps()[i].to_binary().unwrap()),
            "find_bump is the BUMP at find_bump_index"
        );
    }
}

#[test]
fn a_sixty_four_byte_entry_answers_no_index_as_find_bump_answers_no_bump_101() {
    let f = spending(0, &[0x51, 0x52, 0x53, 0x54]);
    assert_eq!(
        f.to_binary().len(),
        64,
        "the length the readers set aside (the BEEF contract of docs/CONTRACTS.md)"
    );
    let mut beef = Beef::new();
    beef.merge_raw_tx(f.to_binary(), None).unwrap();
    beef.merge_bump(MerklePath::from_coinbase_txid(f.txid(), 800_000));
    assert!(beef.bumps()[0].contains(f.txid()));
    assert_eq!(beef.find_bump_index(f.txid()), None);
    assert!(beef.find_bump(f.txid()).is_none());
    // Linked as a merge links it, and answering as unproven.
    beef.set_bump_index(f.txid(), None).unwrap();
    assert_eq!(beef.link_proof(f.txid()).unwrap(), None);
    assert_eq!(beef.find_txid(f.txid()).unwrap().bump_index(), None);
    assert!(!beef.find_txid(f.txid()).unwrap().has_proof());
}

#[test]
fn link_proof_attaches_the_bump_that_proves_an_entry_and_flags_its_leaf_101() {
    let a = tx(0);
    let mut beef = Beef::new();
    beef.merge_bump(unflagged(tx(5).txid(), 700_000));
    beef.merge_bump(unflagged(a.txid(), 800_000));
    beef.merge_raw_tx(a.to_binary(), None).unwrap();
    // An entry left with no index while a BUMP holds its txid unflagged: the
    // state the issue's call sites repaired by hand.
    beef.set_bump_index(a.txid(), None).unwrap();
    beef.edit_bump(1, |bump| *bump = unflagged(a.txid(), 800_000))
        .unwrap();
    assert!(beef.bumps()[1].txids().is_empty(), "the leaf unflagged");
    assert_eq!(by_hand(&beef, a.txid()), Some(1));

    assert_eq!(beef.link_proof(a.txid()).unwrap(), Some(1));
    assert_eq!(beef.find_txid(a.txid()).unwrap().bump_index(), Some(1));
    assert_eq!(beef.bumps()[1].txids(), vec![a.txid()], "the leaf flagged");
    // Written and read back, the entry names its BUMP and is proven.
    let read = Beef::from_binary(&beef.to_binary().unwrap()).unwrap();
    assert_eq!(read.find_txid(a.txid()).unwrap().bump_index(), Some(1));
    assert!(read.find_txid(a.txid()).unwrap().has_proof());
    // A second call answers the index held and moves nothing.
    let bytes = beef.to_binary().unwrap();
    assert_eq!(beef.link_proof(a.txid()).unwrap(), Some(1));
    assert_eq!(beef.to_binary().unwrap(), bytes);
}

#[test]
fn link_proof_answers_none_where_no_bump_holds_the_txid_101() {
    let a = tx(0);
    let mut beef = Beef::new();
    beef.merge_bump(unflagged(tx(5).txid(), 700_000));
    beef.merge_raw_tx(a.to_binary(), None).unwrap();
    let bytes = beef.to_binary().unwrap();
    assert_eq!(beef.link_proof(a.txid()).unwrap(), None);
    assert_eq!(beef.find_txid(a.txid()).unwrap().bump_index(), None);
    assert_eq!(beef.to_binary().unwrap(), bytes, "nothing moved");
}

#[test]
fn link_proof_keeps_an_index_an_entry_names_as_the_reference_keeps_it_101() {
    let a = tx(0);
    let mut beef = Beef::new();
    beef.merge_bump(unflagged(tx(5).txid(), 700_000));
    beef.merge_bump(unflagged(a.txid(), 800_000));
    beef.merge_raw_tx(a.to_binary(), None).unwrap();
    // An index naming another BUMP, then one naming none: each kept
    // (`if (newTx.bumpIndex !== undefined) return true`, `Beef.ts:1330-1332`).
    for held in [0, 9] {
        beef.set_bump_index(a.txid(), Some(held)).unwrap();
        assert_eq!(beef.link_proof(a.txid()).unwrap(), Some(held));
        assert_eq!(beef.find_txid(a.txid()).unwrap().bump_index(), Some(held));
    }
    // The index find_bump_index names is still the BUMP that proves it.
    assert_eq!(beef.find_bump_index(a.txid()), Some(1));
}

#[test]
fn link_proof_refuses_a_txid_no_entry_holds_and_leaves_the_beef_101() {
    let mut beef = Beef::new();
    beef.merge_raw_tx(tx(0).to_binary(), None).unwrap();
    let absent = tx(9).txid();
    beef.merge_bump(unflagged(absent, 800_000));
    let bytes = beef.to_binary().unwrap();
    assert_eq!(
        beef.link_proof(absent),
        Err(bsv_rs::Error::BeefError(format!(
            "{absent} does not exist in this Beef"
        )))
    );
    assert_eq!(beef.to_binary().unwrap(), bytes);
}

#[test]
fn link_proofs_attaches_every_entry_a_bump_proves_and_counts_them_101() {
    let (a, b, c, d) = (tx(0), tx(1), tx(2), tx(3));
    let mut beef = Beef::new();
    beef.merge_bump(unflagged(a.txid(), 700_000));
    beef.merge_bump(unflagged(b.txid(), 710_000));
    beef.merge_bump(unflagged(a.txid(), 720_000));
    for t in [&a, &b, &c, &d] {
        beef.merge_raw_tx(t.to_binary(), None).unwrap();
    }
    beef.merge_txid_only(tx(4).txid());
    // Every entry unlinked, but `d`, which names an index of its own.
    for t in [&a, &b, &c] {
        beef.set_bump_index(t.txid(), None).unwrap();
    }
    beef.set_bump_index(d.txid(), Some(0)).unwrap();

    assert_eq!(
        beef.link_proofs(),
        2,
        "a and b; c and the txid-only entry no BUMP holds"
    );
    assert_eq!(beef.find_txid(a.txid()).unwrap().bump_index(), Some(2));
    assert_eq!(beef.find_txid(b.txid()).unwrap().bump_index(), Some(1));
    assert_eq!(beef.find_txid(c.txid()).unwrap().bump_index(), None);
    assert_eq!(
        beef.find_txid(d.txid()).unwrap().bump_index(),
        Some(0),
        "kept"
    );
    assert_eq!(beef.link_proofs(), 0, "nothing left to link");
    // Each linked entry names the index find_bump_index and the hand rule name.
    for t in [&a, &b] {
        assert_eq!(
            beef.find_txid(t.txid()).unwrap().bump_index(),
            beef.find_bump_index(t.txid())
        );
        assert_eq!(beef.find_bump_index(t.txid()), by_hand(&beef, t.txid()));
    }
}

#[test]
fn link_proofs_links_a_txid_only_entry_a_bump_proves_101() {
    let t = tx(4).txid();
    let mut beef = Beef::new();
    beef.merge_txid_only(t);
    beef.set_bump_index(t, None).unwrap();
    beef.merge_bump(unflagged(tx(5).txid(), 700_000));
    beef.edit_bump(0, |bump| *bump = unflagged(t, 700_000))
        .unwrap();
    assert_eq!(beef.find_txid(t).unwrap().bump_index(), None);
    assert_eq!(beef.link_proofs(), 1);
    assert_eq!(beef.find_txid(t).unwrap().bump_index(), Some(0));
    assert!(
        beef.verify_valid(false).valid,
        "the txid-only entry is proven"
    );
}

/// `link_proofs` counts an entry the readers set aside (the BEEF contract
/// of `docs/CONTRACTS.md`): it is given the index as a merge gives it one, and its public
/// proof words stay those of an entry with no proof.
#[test]
fn link_proofs_counts_an_entry_set_aside_though_its_word_stays_none_101() {
    let f = spending(0, &[0x51, 0x52, 0x53, 0x54]);
    let mut beef = Beef::new();
    beef.merge_raw_tx(f.to_binary(), None).unwrap();
    beef.merge_bump(MerklePath::from_coinbase_txid(f.txid(), 800_000));
    beef.set_bump_index(f.txid(), None).unwrap();
    assert_eq!(beef.link_proofs(), 1);
    let entry = beef.find_txid(f.txid()).unwrap();
    assert_eq!(entry.bump_index(), None);
    assert_eq!(entry.bump_index_as_written(), Some(0));
    assert!(!entry.has_proof());
}

/// A link that attaches nothing leaves a BEEF read from bytes as read:
/// `merge_beef` of it still walks its entries in their read order.
#[test]
fn a_link_that_attaches_nothing_leaves_a_beef_read_from_bytes_as_read_101() {
    let parent = tx(2);
    let mut child = Transaction::new();
    let mut input = TransactionInput::new(parent.txid(), 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
    child.inputs_mut().push(input);
    child.outputs_mut().push(TransactionOutput::new(
        900,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ));
    let bump = MerklePath::new(
        100,
        vec![vec![
            MerklePathLeaf::new_txid(0, parent.txid()),
            MerklePathLeaf::new(1, MerkleHash::from_wire_bytes([0x22; 32])),
        ]],
    )
    .unwrap();
    // The unproven child written ahead of its proven parent (BEEF V2).
    let mut bytes = vec![0x02, 0x00, 0xbe, 0xef, 0x01];
    bytes.extend(bump.to_binary().unwrap());
    bytes.extend([0x02, 0x00]);
    bytes.extend(child.to_binary());
    bytes.extend([0x01, 0x00]);
    bytes.extend(parent.to_binary());
    let merged = |source: &Beef| -> Vec<Txid> {
        let mut target = Beef::new();
        target.merge_beef(source).unwrap();
        target
            .txs()
            .iter()
            .map(bsv_rs::transaction::BeefTx::txid)
            .collect()
    };
    let as_read = [child.txid(), parent.txid()];
    assert_eq!(merged(&Beef::from_binary(&bytes).unwrap()), as_read);
    let mut one = Beef::from_binary(&bytes).unwrap();
    assert_eq!(one.link_proof(child.txid()).unwrap(), None);
    assert_eq!(merged(&one), as_read, "link_proof attached nothing");
    let mut every = Beef::from_binary(&bytes).unwrap();
    assert_eq!(every.link_proofs(), 0);
    assert_eq!(merged(&every), as_read, "link_proofs attached nothing");
}
