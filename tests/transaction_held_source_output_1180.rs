//! The held spent output (#1180): an input holds its ONE spent output aside
//! (`TransactionInput::source_output`), as the Go SDK keeps the spent output on
//! the input (`transaction/txinput.go:81-122`, `transaction/input.go:231-233`,
//! `SetSourceTxOutput`). The three doors that take a spent output's number,
//! amount and script -- `add_input_from`, `add_inputs_from_utxos` and the
//! Extended Format reader -- set the held output; the accessors, `to_ef`, `fee`
//! and signing read it when an input links no source transaction, and the
//! linked source's output at the index when it links one (the source wins).
//!
//! An input that holds its output aside answers the served readers (the
//! accessors, `to_ef`, `fee`, signing) byte for byte, digest for digest and fee
//! for fee as one that links a source transaction carrying the same output at
//! the index (`with_linked_source` here). Two answers differ (the verdict does
//! not): `verify`'s refusal words for an input that links no source (both
//! refuse; the words are the reference's own for an input that links no
//! source), and a BEEF written from such a transaction (no stand-in parent).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, ScriptTemplateUnlock, SignOutputs, UnlockingScript};
use bsv_rs::transaction::{
    AlwaysValidChainTracker, Beef, ChangeDistribution, Transaction, TransactionInput,
    TransactionOutput, Txid, Utxo,
};
use bsv_rs::Error;

/// The answer of a BEEF lookup door, `Option` or `Result<Option>` (the doors
/// read here answer either, so this file reads both forms alike).
trait Found<T> {
    fn found(self) -> T;
}

impl<T> Found<T> for Option<T> {
    fn found(self) -> T {
        self.unwrap()
    }
}

impl<T> Found<T> for Result<Option<T>, Error> {
    fn found(self) -> T {
        self.unwrap().unwrap()
    }
}

const TXID: &str = "a477af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58458";
const MISSING_WORDS: &str = "missing an associated source transaction";

fn txid() -> Txid {
    TXID.parse().unwrap()
}

fn p2pkh() -> LockingScript {
    LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap()
}

fn unlock() -> UnlockingScript {
    UnlockingScript::from_hex("00").unwrap()
}

/// An input that links a source transaction carrying the one spent output at
/// `source_output_index` (the output a source wins over a held one). The served
/// readers must answer the same as an input holding that output aside.
fn with_linked_source(vout: u32, script: &LockingScript, satoshis: u64) -> TransactionInput {
    let mut outputs = vec![TransactionOutput::new(0, LockingScript::new()); vout as usize];
    outputs.push(TransactionOutput::new(satoshis, script.clone()));
    let source = Transaction::with_params(1, Vec::new(), outputs, 0);
    let mut input = TransactionInput::new(txid(), vout);
    input.source_transaction = Some(Box::new(source));
    input.set_unlocking_script(unlock());
    input
}

/// An input holding its one spent output aside, linking no source transaction.
fn held(vout: u32, script: &LockingScript, satoshis: u64) -> TransactionInput {
    let mut input = TransactionInput::new(txid(), vout);
    input.set_source_output(TransactionOutput::new(satoshis, script.clone()));
    input.set_unlocking_script(unlock());
    input
}

fn tx_with(input: TransactionInput) -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(900, p2pkh())).unwrap();
    tx
}

/// `add_input_from` sets the held output and links no source transaction.
#[test]
fn a_builder_input_holds_its_spent_output_aside_and_builds_no_source_1180() {
    let template = ScriptTemplateUnlock::new(|_| UnlockingScript::from_binary(&[]), || 0);
    let mut tx = Transaction::new();
    tx.add_input_from(txid(), 3, &p2pkh(), 75_000, template)
        .unwrap();
    let input = &tx.inputs()[0];
    assert!(
        input.source_transaction.is_none(),
        "no source transaction is linked"
    );
    assert!(
        input.source_output.is_some(),
        "the spent output is held aside"
    );
    assert_eq!(input.source_output_index, 3);
    assert_eq!(input.source_satoshis(), Some(75_000));
    assert_eq!(
        input.source_locking_script().unwrap().to_hex(),
        p2pkh().to_hex()
    );
}

/// `add_inputs_from_utxos` sets each spent output aside and links no source.
#[test]
fn utxo_inputs_hold_each_spent_output_aside_1180() {
    let mut tx = Transaction::new();
    tx.add_inputs_from_utxos(&[Utxo {
        txid: txid(),
        vout: 7,
        satoshis: 42,
        locking_script: p2pkh(),
    }])
    .unwrap();
    let input = &tx.inputs()[0];
    assert!(input.source_transaction.is_none());
    assert!(input.source_output.is_some());
    assert_eq!(input.source_satoshis(), Some(42));
}

/// The held representation does not grow with the output index: a builder input
/// at the maximum output index holds its one output aside and links no source
/// transaction (a structural witness that the read does not follow the index).
#[test]
fn a_high_output_index_input_holds_its_one_output_aside_1180() {
    let template = ScriptTemplateUnlock::new(|_| UnlockingScript::from_binary(&[]), || 0);
    let mut tx = Transaction::new();
    tx.add_input_from(txid(), u32::MAX, &p2pkh(), 1, template)
        .unwrap();
    let input = &tx.inputs()[0];
    assert_eq!(input.source_output_index, u32::MAX);
    assert!(input.source_transaction.is_none());
    assert!(input.source_output.is_some());
}

/// The served readers answer byte for byte, digest for digest and fee for fee
/// whether the spent output is held aside or carried by a linked source
/// transaction at the same index (the source wins; both read the one output).
#[test]
fn the_served_readers_answer_the_same_held_aside_or_linked_1180() {
    for &(vout, sats) in &[(0u32, 1_000u64), (3, 75_000), (9, 21_000_000)] {
        let linked = tx_with(with_linked_source(vout, &p2pkh(), sats));
        let aside = tx_with(held(vout, &p2pkh(), sats));

        // The wire bytes and the txid.
        assert_eq!(
            linked.to_binary(),
            aside.to_binary(),
            "to_binary vout={vout}"
        );
        assert_eq!(linked.id(), aside.id(), "id vout={vout}");
        // The Extended Format bytes (the EF writer is a served reader).
        assert_eq!(
            linked.to_ef().unwrap(),
            aside.to_ef().unwrap(),
            "to_ef vout={vout}"
        );
        // The accessors.
        assert_eq!(
            linked.inputs()[0].source_satoshis(),
            aside.inputs()[0].source_satoshis(),
            "source_satoshis vout={vout}"
        );
        assert_eq!(
            linked.inputs()[0]
                .source_locking_script()
                .map(LockingScript::to_hex),
            aside.inputs()[0]
                .source_locking_script()
                .map(LockingScript::to_hex),
            "source_locking_script vout={vout}"
        );
        // The fee (a served reader through `source_total`).
        let fee = |mut tx: Transaction| -> u64 {
            futures::executor::block_on(tx.fee(Some(1), ChangeDistribution::Equal)).unwrap();
            tx.get_fee().unwrap()
        };
        assert_eq!(fee(linked.clone()), fee(aside.clone()), "fee vout={vout}");
        // Signing: a deterministic P2PKH signature over each.
        assert_eq!(signed(linked), signed(aside), "sign vout={vout}");
    }
}

/// The unlocking script a deterministic P2PKH template writes for input 0.
fn signed(mut tx: Transaction) -> String {
    let key = PrivateKey::from_hex(&"11".repeat(32)).unwrap();
    tx.inputs_mut()[0].set_unlocking_script_template(P2PKH::unlock(&key, SignOutputs::All, false));
    futures::executor::block_on(tx.sign()).unwrap();
    tx.inputs()[0].unlocking_script.as_ref().unwrap().to_hex()
}

/// An EF round-trip holds the spent output aside and answers the accessors; the
/// bytes it writes back are the bytes it read.
#[test]
fn an_ef_round_trip_holds_the_spent_output_aside_1180() {
    let built = tx_with(held(5, &p2pkh(), 123_456));
    let ef = built.to_ef().unwrap();
    let read = Transaction::from_ef(&ef).unwrap();
    assert_eq!(read.id(), built.id());
    let input = &read.inputs()[0];
    assert!(
        input.source_transaction.is_none(),
        "no source transaction is linked"
    );
    assert!(input.source_output.is_some());
    assert_eq!(input.source_satoshis(), Some(123_456));
    assert_eq!(
        read.to_ef().unwrap(),
        ef,
        "the EF written back is the EF read"
    );
}

/// `verify` refuses an input that holds its spent output aside and links no
/// source at its first check (`missing an associated source transaction`),
/// where an input that links a source whose id is not the named txid is refused
/// at the last (`does not reference ...`). Both refuse; the words differ.
#[test]
fn verify_refuses_a_held_output_input_for_a_missing_source_1180() {
    let tracker = AlwaysValidChainTracker::new(1_000);
    let aside = tx_with(held(0, &p2pkh(), 1_000));
    let err = futures::executor::block_on(aside.verify(&tracker, None, None)).unwrap_err();
    match err {
        Error::TransactionError(words) => {
            assert!(words.contains(MISSING_WORDS), "held: {words}");
        }
        other => panic!("a TransactionError, got {other:?}"),
    }
    // An input linking a source whose id is not the named txid is refused at
    // the mismatch.
    let linked = tx_with(with_linked_source(0, &p2pkh(), 1_000));
    let err = futures::executor::block_on(linked.verify(&tracker, None, None)).unwrap_err();
    match err {
        Error::TransactionError(words) => {
            assert!(
                words.contains("does not reference its supplied source transaction"),
                "linked: {words}"
            );
        }
        other => panic!("a TransactionError, got {other:?}"),
    }
}

/// A BEEF written from a transaction whose input holds its spent output aside
/// carries no stand-in parent: `to_beef(true)` holds the subject alone, and
/// `to_beef(false)` refuses for the missing source. An input that links a
/// source carries that source as a parent.
#[test]
fn a_beef_of_a_held_output_input_carries_no_stand_in_parent_1180() {
    let aside = tx_with(held(0, &p2pkh(), 1_000));
    let beef = Beef::from_binary(&aside.to_beef(true).unwrap()).unwrap();
    assert_eq!(beef.txs().len(), 1, "the subject alone, no stand-in parent");
    assert!(
        aside.to_beef(false).is_err(),
        "no partial: the missing source is refused"
    );

    // An input linking a source carries that source as a parent.
    let linked = tx_with(with_linked_source(0, &p2pkh(), 1_000));
    let beef = Beef::from_binary(&linked.to_beef(true).unwrap()).unwrap();
    assert_eq!(beef.txs().len(), 2, "the subject and its linked source");
}

/// The linked source wins over a held output: an input whose linked source has
/// no output at `source_output_index` answers `None`, never falling through to
/// a held `source_output`; an in-range index reads the linked source's output.
#[test]
fn spent_output_lets_the_linked_source_win_over_a_held_output_1180() {
    let mut one_output = Transaction::new();
    one_output
        .add_output(TransactionOutput::new(1_000, p2pkh()))
        .unwrap();

    // Out-of-range index: the source wins, so `spent_output` is `None`.
    let mut oob = TransactionInput::with_source_transaction(one_output.clone(), 5);
    oob.set_source_output(TransactionOutput::new(42, p2pkh()));
    assert!(
        oob.spent_output().is_none(),
        "the linked source wins; no fall-through to the held output"
    );
    assert_eq!(oob.source_satoshis(), None);

    // In-range index: the linked source's output is read, not the held one.
    let mut in_range = TransactionInput::with_source_transaction(one_output, 0);
    in_range.set_source_output(TransactionOutput::new(42, p2pkh()));
    assert_eq!(
        in_range.source_satoshis(),
        Some(1_000),
        "the linked source's output wins over the held one"
    );
}

/// `to_ef` refuses an input whose linked source has no output at
/// `source_output_index` for the index (`Source output index out of bounds`),
/// distinct from an input that links no source at all.
#[test]
fn to_ef_keeps_the_out_of_bounds_message_for_a_linked_source_1180() {
    let mut one_output = Transaction::new();
    one_output
        .add_output(TransactionOutput::new(1_000, p2pkh()))
        .unwrap();
    let mut input = TransactionInput::with_source_transaction(one_output, 5);
    input.set_unlocking_script(unlock());
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(900, p2pkh())).unwrap();
    match tx.to_ef().unwrap_err() {
        Error::TransactionError(words) => {
            assert!(
                words.contains("Source output index out of bounds"),
                "{words}"
            );
        }
        other => panic!("a TransactionError, got {other:?}"),
    }
}

/// The break and its migration: an exhaustive literal of the input now carries
/// `source_output`, and `..Default::default()` fills it. Both compile.
#[test]
fn both_migration_forms_compile_1180() {
    let exhaustive = TransactionInput {
        source_transaction: None,
        source_txid: Some(txid()),
        source_output_index: 0,
        source_output: None,
        unlocking_script: None,
        unlocking_script_template: None,
        sequence: 0xFFFF_FFFF,
    };
    let defaulted = TransactionInput {
        source_txid: Some(txid()),
        source_output_index: 0,
        ..Default::default()
    };
    assert_eq!(
        exhaustive.source_output_index,
        defaulted.source_output_index
    );
    assert!(exhaustive.source_output.is_none());
    assert!(defaulted.source_output.is_none());
}

/// A clone of a transaction read from Extended Format keeps each input's held
/// spent output, so the clone writes back the bytes read.
#[test]
fn a_clone_keeps_the_held_spent_output_1180() {
    let ef = tx_with(held(5, &p2pkh(), 123_456)).to_ef().unwrap();
    let read = Transaction::from_ef(&ef).unwrap();
    let copy = read.clone();
    assert_eq!(copy.inputs()[0].source_satoshis(), Some(123_456));
    assert_eq!(copy.to_ef().unwrap(), ef);
    assert_eq!(read.to_ef().unwrap(), ef, "the original is untouched");
}

/// `Debug` of an input prints its held spent output.
#[test]
fn debug_prints_the_held_spent_output_1180() {
    let text = format!("{:?}", held(0, &p2pkh(), 7));
    assert!(
        text.contains("source_output: Some(TransactionOutput { satoshis: Some(7)"),
        "{text}"
    );
}

/// The copy a BEEF re-materializes for a repeat input holds what the bytes
/// carry: a parent read from Extended Format (its input holding its spent
/// output aside) merged into a BEEF and spent by two inputs of a child links
/// the second input to a copy with no held spent output on any of its inputs,
/// as the same BEEF read back from its bytes links both.
#[test]
fn a_linked_copy_of_a_beef_entry_holds_no_held_spent_output_1180() {
    let parent = Transaction::from_ef(&tx_with(held(0, &p2pkh(), 1_000)).to_ef().unwrap()).unwrap();
    let mut parent_two = parent;
    parent_two
        .outputs_mut()
        .push(TransactionOutput::new(50, p2pkh()));
    let mut child = Transaction::new();
    for vout in 0..2 {
        let mut input = TransactionInput::new(parent_two.txid(), vout);
        input.set_unlocking_script(unlock());
        child.add_input(input).unwrap();
    }
    child
        .add_output(TransactionOutput::new(10, p2pkh()))
        .unwrap();
    let mut beef = Beef::new();
    beef.merge_transaction(parent_two.clone());
    beef.merge_transaction(child.clone());
    let read = Beef::from_binary(&beef.to_binary().unwrap()).unwrap();
    for (label, beef) in [("held", &beef), ("read back", &read)] {
        let linked = beef.find_atomic_transaction(child.txid()).found();
        // Input 0's full link clones the entry `merge_transaction` stored as
        // given, its held spent output kept; the repeat input's copy drops it.
        let first = if label == "held" { 1 } else { 0 };
        if label == "held" {
            let full = linked.inputs()[0].source_transaction.as_deref().unwrap();
            assert!(
                full.inputs().iter().all(|s| s.source_output.is_some()),
                "held: input 0's full link keeps its held output"
            );
        }
        for (i, input) in linked.inputs().iter().enumerate().skip(first) {
            let source = input.source_transaction.as_deref().unwrap();
            assert!(
                source.inputs().iter().all(|s| s.source_output.is_none()),
                "{label}: input {i}'s linked copy holds a spent output aside"
            );
        }
    }
}

/// An input that links a source and also holds a different output aside reads
/// the linked source at every served reader (`to_ef`, the fee, the input
/// total, signing), the same as the linked-only input and not the held one.
#[test]
fn an_input_holding_both_reads_the_linked_source_at_every_reader_1180() {
    let linked = tx_with(with_linked_source(3, &p2pkh(), 75_000));
    let mut both_input = with_linked_source(3, &p2pkh(), 75_000);
    both_input.set_source_output(TransactionOutput::new(
        42,
        LockingScript::from_hex("51").unwrap(),
    ));
    let both = tx_with(both_input);
    let aside = tx_with(held(3, &LockingScript::from_hex("51").unwrap(), 42));

    assert_eq!(both.to_ef().unwrap(), linked.to_ef().unwrap(), "to_ef");
    assert_eq!(
        both.total_input_satoshis().unwrap(),
        linked.total_input_satoshis().unwrap(),
        "total_input_satoshis"
    );
    assert_eq!(
        both.get_fee().unwrap(),
        linked.get_fee().unwrap(),
        "get_fee"
    );
    let fee = |mut tx: Transaction| -> Vec<u8> {
        futures::executor::block_on(tx.fee(Some(1), ChangeDistribution::Equal)).unwrap();
        tx.to_binary()
    };
    assert_eq!(fee(both.clone()), fee(linked.clone()), "fee");
    let signed_both = signed(both);
    assert_eq!(signed_both, signed(linked), "sign");
    assert_ne!(
        signed_both,
        signed(aside),
        "not the held output's signature"
    );
}

/// The transaction `merge_transaction` is given is stored as given, its input's
/// held spent output kept; the BEEF's bytes carry none, so the BEEF read back
/// holds none, and neither does `to_beef`'s subject read back.
#[test]
fn the_transaction_merge_transaction_is_given_keeps_its_held_output_and_bytes_drop_it_1180() {
    let parent = Transaction::from_ef(&tx_with(held(0, &p2pkh(), 1_000)).to_ef().unwrap()).unwrap();
    let mut beef = Beef::new();
    beef.merge_transaction(parent.clone());
    let stored = beef.find_txid(parent.txid()).unwrap().tx().unwrap();
    assert!(
        stored.inputs()[0].source_output.is_some(),
        "stored as given"
    );
    let entry = bsv_rs::transaction::BeefTx::from_tx(parent.clone(), None);
    assert!(
        entry.tx().unwrap().inputs()[0].source_output.is_some(),
        "from_tx"
    );
    beef.edit_tx(parent.txid(), |_| ()).unwrap();
    let edited = beef.find_txid(parent.txid()).unwrap().tx().unwrap();
    assert!(edited.inputs()[0].source_output.is_some(), "edit_tx");
    let read = Beef::from_binary(&beef.to_binary().unwrap()).unwrap();
    let read_entry = read.find_txid(parent.txid()).unwrap().tx().unwrap();
    assert!(
        read_entry.inputs()[0].source_output.is_none(),
        "the bytes carry none"
    );
    let written = Transaction::from_beef(&parent.to_beef(true).unwrap(), None).unwrap();
    assert!(
        written.inputs()[0].source_output.is_none(),
        "to_beef's subject"
    );
}

/// The BEEF writers and the two BEEF doors over an input built by
/// `add_input_from`: no stand-in parent is written, merged or linked. With
/// `allow_partial` true each writer holds the subject alone; with it false each
/// refuses for the missing source; `merge_transaction` holds one entry; and
/// `find_transaction_for_signing` links the input to the BEEF's transaction of
/// the named txid.
#[test]
fn the_beef_writers_and_doors_carry_no_stand_in_parent_1180() {
    let key = PrivateKey::from_hex(&"11".repeat(32)).unwrap();
    let lock = p2pkh();
    let mut parent = Transaction::new();
    parent
        .add_output(TransactionOutput::new(1_000, lock.clone()))
        .unwrap();
    parent
        .add_output(TransactionOutput::new(2_000, lock.clone()))
        .unwrap();
    let mut tx = Transaction::new();
    tx.add_input_from(
        parent.txid(),
        1,
        &lock,
        2_000,
        P2PKH::unlock(&key, SignOutputs::All, false),
    )
    .unwrap();
    tx.add_output(TransactionOutput::new(1_500, lock.clone()))
        .unwrap();

    let entries = |bytes: &[u8]| Beef::from_binary(bytes).unwrap().txs().len();
    assert_eq!(entries(&tx.to_beef(true).unwrap()), 1, "to_beef");
    assert_eq!(entries(&tx.to_beef_v1(true).unwrap()), 1, "to_beef_v1");
    assert_eq!(
        entries(&tx.to_atomic_beef(true).unwrap()[36..]),
        1,
        "to_atomic_beef"
    );
    for (name, refused) in [
        ("to_beef", tx.to_beef(false)),
        ("to_beef_v1", tx.to_beef_v1(false)),
        ("to_atomic_beef", tx.to_atomic_beef(false)),
    ] {
        let text = refused.unwrap_err().to_string();
        assert!(
            text.contains("Missing source transaction for input 0"),
            "{name}: {text}"
        );
    }

    let mut beef = Beef::new();
    beef.merge_transaction(tx.clone());
    assert_eq!(beef.txs().len(), 1, "merge_transaction: no stand-in entry");
    beef.merge_transaction(parent.clone());
    let signing = beef.find_transaction_for_signing(tx.txid()).found();
    let input = &signing.inputs()[0];
    let source = input.source_transaction.as_deref().unwrap();
    assert_eq!(source.txid(), parent.txid(), "linked to the named txid");
    assert!(
        input.source_output.is_some(),
        "the entry's held output kept beside the linked source"
    );
    assert_eq!(input.source_satoshis(), Some(2_000));
}
