//! #101 (two of its asks: the door's `Result`, and the linking doors' rustdoc
//! opening with the budget): `Beef::find_atomic_transaction` answers a
//! `Result`. A refusal by the default link bound is
//! `Err(Error::BeefResourceLimit(_))`, a transaction the BEEF holds no parse
//! of is `Ok(None)` (absent, or held as a txid alone; an entry held as raw
//! bytes under a BUMP index that vouches for it is parsed for the call since
//! #817, `Ok(None)` until then), and a held transaction is `Ok(Some(_))`
//! linked. Until #101 the door answered `Option` and read the
//! refusal as `None`, the answer it gave for absence, so a caller could not
//! tell "absent" from "refused by a limit". The two migration forms the
//! changelog names (`?` and `.ok().flatten()`) are compiled here, for
//! `find_transaction_for_signing` too.
//!
//! The reference's `findAtomicTransaction` answers `Transaction | undefined`
//! (`ts-stack@4d0ea63c8` `packages/sdk/src/transaction/Beef.ts:639-646`) and
//! has no link bound, so it has no refusal to tell apart; go-sdk's
//! `FindAtomicTransaction` answers `nil` for absence (`go-sdk@2ca481c`
//! `transaction/beef.go:739-745`).
//! Every fixture is built by this crate's own writer; nothing leaves the
//! process.
#![cfg(feature = "transaction")]

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, BeefLinkLimits, MerklePath, Transaction, TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::{Error, Result};

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).expect("OP_TRUE")
}

/// A transaction spending each `(txid, vout)` with an empty unlock and paying
/// `outputs` outputs of 1,000 satoshis each locked by `script`.
fn spend(spends: &[(Txid, u32)], outputs: usize, script: &LockingScript) -> Transaction {
    let mut tx = Transaction::new();
    for (txid, vout) in spends {
        let mut input = TransactionInput::new(*txid, *vout);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.inputs_mut().push(input);
    }
    for _ in 0..outputs {
        tx.outputs_mut()
            .push(TransactionOutput::new(1_000, script.clone()));
    }
    tx
}

/// One proven parent of `outputs` outputs of `script_bytes` filler bytes each,
/// every output spent by a separate input of one unproven child: the
/// shared-parent shape the link bound guards (#749). Returns the BEEF, the
/// child's txid and the parent's.
fn shared_parent(outputs: usize, script_bytes: usize) -> (Beef, Txid, Txid) {
    let filler = LockingScript::from_binary(&vec![0u8; script_bytes]).expect("filler");
    let parent = spend(
        &[(Txid::from_hex(&"aa".repeat(32)).unwrap(), 0)],
        outputs,
        &filler,
    );
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
    beef.merge_raw_tx(parent.to_binary(), Some(bump))
        .expect("the parent is one transaction");
    let outpoints: Vec<(Txid, u32)> = (0..outputs).map(|i| (parent.txid(), i as u32)).collect();
    let child = spend(&outpoints, 1, &op_true());
    beef.merge_raw_tx(child.to_binary(), None)
        .expect("the child is one transaction");
    // Read back from its bytes, as a stranger's answer reaches the door.
    let read = Beef::from_binary(&beef.to_binary().expect("writable")).expect("readable");
    (read, child.txid(), parent.txid())
}

#[test]
fn a_refusal_by_the_default_link_bound_is_an_error_not_absence_101() {
    // 160 outputs of 2 KiB, each spent once: past the default 16 MiB bound
    // (`tests/beef_link_bound.rs` pins the figure at `from_beef`).
    let (mut beef, child, _) = shared_parent(160, 2 * 1024);
    let answer = beef.find_atomic_transaction(child);
    assert!(
        matches!(answer, Err(Error::BeefResourceLimit(_))),
        "a refusal by the link bound is BeefResourceLimit, not {:?}",
        answer
            .as_ref()
            .map(|found| found.as_ref().map(Transaction::id))
    );
    // The same refusal as the limited door under the default limits, and as
    // `from_beef` of the same bytes.
    assert_eq!(
        beef.find_atomic_transaction_limited(child, &BeefLinkLimits::default())
            .map(|found| found.map(|tx| tx.id())),
        answer.map(|found| found.map(|tx| tx.id()))
    );
    let bytes = beef.to_binary().unwrap();
    assert!(matches!(
        Transaction::from_beef(&bytes, Some(child)),
        Err(Error::BeefResourceLimit(_))
    ));
    // The refusal is the bound's alone: the same BEEF links under a larger budget.
    let linked = beef
        .find_atomic_transaction_limited(child, &BeefLinkLimits::unbounded())
        .expect("no bound to pass")
        .expect("held");
    assert_eq!(linked.txid(), child);
    assert_eq!(linked.inputs().len(), 160);
}

#[test]
fn a_transaction_the_beef_does_not_hold_is_ok_none_101() {
    let (beef, _, _) = shared_parent(2, 1);
    let absent = Txid::from_hex(&"bb".repeat(32)).unwrap();
    assert!(beef.find_atomic_transaction(absent).unwrap().is_none());

    // A txid held alone (no transaction to link) is absence too.
    let mut stubbed = Beef::new();
    stubbed.merge_txid_only(absent);
    assert!(stubbed.find_atomic_transaction(absent).unwrap().is_none());

    // An entry held as raw bytes under a BUMP index that vouches for it is
    // held unparsed
    // (`BeefTx::tx` answers `None`); since #817 the door parses its bytes for
    // the call and answers it (`Ok(None)` until then), the entry keeping no
    // parse.
    let held = spend(&[(absent, 0)], 1, &op_true());
    let mut raw = Beef::new();
    let bump = raw.merge_bump(MerklePath::from_coinbase_txid(held.txid(), 800_000));
    raw.merge_raw_tx(held.to_binary(), Some(bump))
        .expect("one transaction");
    assert!(raw.find_txid(held.txid()).expect("held").tx().is_none());
    assert!(raw.find_atomic_transaction(held.txid()).unwrap().is_some());
    assert!(raw.find_txid(held.txid()).expect("held").tx().is_none());
}

#[test]
fn a_held_transaction_under_the_bound_is_ok_some_and_linked_101() {
    let (beef, child, parent) = shared_parent(2, 1);
    let linked = beef
        .find_atomic_transaction(child)
        .expect("under the default bound")
        .expect("held");
    assert_eq!(linked.txid(), child);
    for input in linked.inputs() {
        let source = input.source_transaction.as_ref().expect("linked");
        assert_eq!(source.txid(), parent);
    }
    let proven = beef
        .find_atomic_transaction(parent)
        .unwrap()
        .expect("the parent is held");
    assert!(proven.merkle_path.is_some(), "the BEEF's BUMP attached");
}

#[test]
fn the_migration_forms_compile_and_answer_as_written_101() {
    fn propagated(beef: &Beef, txid: Txid) -> Result<Option<String>> {
        Ok(beef.find_atomic_transaction(txid)?.map(|tx| tx.id()))
    }
    let (small, child, _) = shared_parent(2, 1);
    assert_eq!(propagated(&small, child).unwrap(), Some(child.to_string()));

    let (large, refused, _) = shared_parent(160, 2 * 1024);
    // `?` carries the refusal to the caller.
    assert!(matches!(
        propagated(&large, refused),
        Err(Error::BeefResourceLimit(_))
    ));
    // `.ok().flatten()` is the 0.8 answer: it reads the refusal as absence,
    // which is what it loses.
    assert!(large
        .find_atomic_transaction(refused)
        .ok()
        .flatten()
        .is_none());
    assert_eq!(
        small
            .find_atomic_transaction(child)
            .ok()
            .flatten()
            .map(|tx| tx.txid()),
        Some(child)
    );

    // The signing door takes the same two forms: 160 clones of a parent of
    // about 330 KB pass its 16 MiB wire bound.
    fn signing(beef: &Beef, txid: Txid) -> Result<Option<String>> {
        Ok(beef.find_transaction_for_signing(txid)?.map(|tx| tx.id()))
    }
    assert_eq!(signing(&small, child).unwrap(), Some(child.to_string()));
    assert!(matches!(
        signing(&large, refused),
        Err(Error::BeefResourceLimit(_))
    ));
    assert!(large
        .find_transaction_for_signing(refused)
        .ok()
        .flatten()
        .is_none());
    assert_eq!(
        small
            .find_transaction_for_signing(child)
            .ok()
            .flatten()
            .map(|tx| tx.txid()),
        Some(child)
    );
}

/// The opening paragraph of the rustdoc above `declaration` in
/// `src/transaction/transaction/beef_doors.rs`: the `///` lines from the block's start
/// to its earliest empty one.
fn opening_doc_paragraph(source: &str, declaration: &str) -> String {
    let at = source
        .find(declaration)
        .unwrap_or_else(|| panic!("{declaration} is declared"));
    let mut block: Vec<&str> = source[..at]
        .lines()
        .rev()
        .map(str::trim_start)
        .skip_while(|line| line.is_empty() || line.starts_with("#["))
        .take_while(|line| line.starts_with("///"))
        .collect();
    block.reverse();
    block
        .into_iter()
        .map(|line| line.trim_start_matches("///").trim())
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn the_linking_doors_open_with_the_budget_and_name_the_subject_door_101() {
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/transaction/transaction/beef_doors.rs"
    ))
    .expect("the source is read");
    for declaration in ["pub fn from_beef(", "pub fn from_atomic_beef("] {
        let opening = opening_doc_paragraph(&source, declaration);
        for words in [
            "under a budget",
            "BeefLinkLimits::default",
            "from_beef_subject",
        ] {
            assert!(
                opening.contains(words),
                "the doc above `{declaration}` opens with `{words}`, not: {opening}"
            );
        }
    }
}
