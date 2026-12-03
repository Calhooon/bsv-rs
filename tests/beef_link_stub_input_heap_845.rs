//! #845, the default link heap bound and the input's struct.
//!
//! `TransactionInput::source_txid` is an `Option<Txid>` since #845 (an
//! `Option<String>` until then), so `size_of::<TransactionInput>()` grew, and
//! the default heap bound (`BeefLinkLimits::max_link_heap_bytes`) charges each
//! repeat stub that size once for every input the stub holds
//! (`stub_struct_heap`, `src/transaction/beef/link_weight.rs`). This file pins
//! that charge exactly: a repeat stub of a parent with many inputs is admitted
//! at the figure the struct sizes give and refused one byte below it, so a
//! change to the input's size, or to how the meter counts a stub's inputs, is
//! seen here and not only through the onsets of `tests/beef_link_bound.rs`.
//! Every BEEF is built by this crate's own writer.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed expect is the test failing

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, BeefLinkLimits, Transaction, TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::Error;
use core::mem::size_of;

/// A transaction spending each `(txid, vout)` with an empty unlock and paying
/// `outputs` outputs of 1,000 satoshis locked by `OP_TRUE`.
fn spend(spends: &[(Txid, u32)], outputs: usize) -> Transaction {
    let mut tx = Transaction::new();
    for (txid, vout) in spends {
        let mut input = TransactionInput::new(*txid, *vout);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.inputs_mut().push(input);
    }
    for _ in 0..outputs {
        tx.outputs_mut().push(TransactionOutput::new(
            1_000,
            LockingScript::from_binary(&[0x51]).expect("OP_TRUE"),
        ));
    }
    tx
}

/// A BEEF of an unproven parent of `inputs` inputs (each naming a txid the
/// BEEF does not hold) and two outputs, and an unproven child spending both
/// outputs: the child's second input is the one repeat, handed a stub of the
/// parent. Answers the bytes, the child's txid and the heap the default meter
/// charges that one stub: its wire bytes and its struct backings, the
/// transaction's own struct, one input struct per input and one output struct
/// per output (no proof: the parent is unproven).
fn one_repeat_beef(inputs: usize) -> (Vec<u8>, Txid, u64) {
    let absent: Vec<(Txid, u32)> = (0..inputs)
        .map(|i| {
            let mut bytes = [0x5a_u8; 32];
            bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
            (Txid::from_wire_bytes(bytes), 0)
        })
        .collect();
    let parent = spend(&absent, 2);
    let child = spend(&[(parent.txid(), 0), (parent.txid(), 1)], 1);
    let mut beef = Beef::new();
    beef.merge_raw_tx(parent.to_binary(), None)
        .expect("the parent is one transaction");
    beef.merge_raw_tx(child.to_binary(), None)
        .expect("the child is one transaction");
    let heap = parent.to_binary().len() as u64
        + size_of::<Transaction>() as u64
        + inputs as u64 * input_charge()
        + 2 * size_of::<TransactionOutput>() as u64;
    (
        beef.to_binary().expect("the BEEF is writable"),
        child.txid(),
        heap,
    )
}

/// The meter's charge for one input struct of a re-materialized stub: the
/// input's size less its held `source_output`, which a stub never carries
/// (#1180; `stub_struct_heap`).
fn input_charge() -> u64 {
    (size_of::<TransactionInput>() - size_of::<Option<TransactionOutput>>()) as u64
}

fn link_under_heap(bytes: &[u8], child: Txid, heap: u64) -> Result<Transaction, Error> {
    let limits = BeefLinkLimits::default().with_max_link_heap_bytes(Some(heap));
    Transaction::from_beef_with_limits(bytes, Some(child), &limits)
}

#[test]
fn the_heap_charge_of_a_repeat_stub_counts_each_of_its_inputs_by_the_struct_845() {
    for inputs in [1, 50, 51] {
        let (bytes, child, heap) = one_repeat_beef(inputs);
        let tx = link_under_heap(&bytes, child, heap).unwrap_or_else(|e| {
            panic!("{inputs} inputs: the stub's own charge, {heap} bytes, is admitted: {e:?}")
        });
        assert_eq!(tx.txid(), child);
        assert!(
            tx.inputs().iter().all(|i| i.source_transaction.is_some()),
            "{inputs} inputs: both of the child's inputs linked"
        );
        let err = link_under_heap(&bytes, child, heap - 1)
            .expect_err("one byte below the stub's charge is refused");
        assert!(
            matches!(err, Error::BeefResourceLimit(_)),
            "{inputs} inputs: a resource limit, not {err:?}"
        );
    }
}

#[test]
fn one_more_input_on_the_parent_moves_the_charge_by_its_struct_and_its_wire_845() {
    // The parent's 51st input adds its 41 wire bytes (a 32-byte txid, an
    // index, an empty script's one-byte length and a sequence) and one input
    // struct, which holds the txid inline since #845 (charged less its held
    // `source_output`, #1180).
    let (_, _, heap50) = one_repeat_beef(50);
    let (_, _, heap51) = one_repeat_beef(51);
    assert_eq!(heap51 - heap50, 41 + input_charge());
    // The struct holds the 32 txid bytes inline, where a `String` held a
    // pointer, a length and a capacity and its 64 digits on the heap.
    assert!(size_of::<TransactionInput>() >= size_of::<Option<Txid>>());
    assert_eq!(size_of::<Option<Txid>>(), 33);
}
