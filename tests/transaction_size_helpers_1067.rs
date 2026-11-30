//! The public transaction-size helpers (#1067): `transaction_size`,
//! `transaction_input_size`, `transaction_output_size` and `var_uint_size`,
//! the reference's `transactionSize`, `transactionInputSize`,
//! `transactionOutputSize` and `varUintSize` (`ts-stack@57c5f130`
//! `packages/sdk/src/transaction/transactionSize.ts:8,23,32,58`, exported
//! from its root), computed from script lengths so a fee can be estimated
//! before a transaction is built.
//!
//! The cells are the reference's own test's
//! (`packages/sdk/src/transaction/__tests/transactionSize.test.ts` at the same
//! commit): a one-input, two-output P2PKH transaction of 226 bytes, the empty
//! transaction of 10, five shapes held to the serialized length of a
//! transaction this crate builds with those script lengths, the fee
//! `SatoshisPerKilobyte` charges at 1000 sat/kB, an input with no script
//! sized at 0 bytes where the fee model refuses it, and the varint bounds.

#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    transaction_input_size, transaction_output_size, transaction_size, var_uint_size, FeeModel,
    SatoshisPerKilobyte, Transaction, TransactionInput, TransactionOutput,
};

/// A transaction whose inputs carry unlocking scripts of `inputs` bytes and
/// whose outputs carry locking scripts of `outputs` bytes, every byte `OP_1`.
fn built(inputs: &[usize], outputs: &[usize]) -> Transaction {
    let mut tx = Transaction::new();
    for &len in inputs {
        let mut input = TransactionInput::new("00".repeat(32).parse().unwrap(), 0);
        input.set_unlocking_script(UnlockingScript::from_binary(&vec![0x51; len]).unwrap());
        tx.inputs_mut().push(input);
    }
    for &len in outputs {
        tx.outputs_mut().push(TransactionOutput::new(
            1,
            LockingScript::from_binary(&vec![0x51; len]).unwrap(),
        ));
    }
    tx
}

#[test]
fn the_helpers_are_exported_from_the_crate_root_1067() {
    assert_eq!(bsv_rs::transaction_size(&[107], &[25, 25]), 226);
    assert_eq!(bsv_rs::transaction_input_size(107), 148);
    assert_eq!(bsv_rs::transaction_output_size(25), 34);
    assert_eq!(bsv_rs::var_uint_size(0xfd), 3);
}

#[test]
fn a_one_input_two_output_p2pkh_transaction_is_226_bytes_1067() {
    assert_eq!(transaction_size(&[107], &[25, 25]), 226);
    assert_eq!(transaction_input_size(107), 148);
    assert_eq!(transaction_output_size(25), 34);
}

#[test]
fn an_empty_transaction_is_10_bytes_1067() {
    assert_eq!(transaction_size(&[], &[]), 10);
    assert_eq!(built(&[], &[]).to_binary().len(), 10);
}

#[test]
fn the_size_is_the_serialized_length_of_a_built_transaction_1067() {
    let shapes: Vec<(Vec<usize>, Vec<usize>)> = vec![
        (vec![107], vec![25]),
        (vec![0, 72, 252], vec![0, 25]),
        (vec![253, 254], vec![65535]),
        (vec![65536], vec![1]),
        (vec![], vec![25; 253]),
        (vec![0; 253], vec![25]),
    ];
    for (inputs, outputs) in shapes {
        assert_eq!(
            transaction_size(&inputs, &outputs),
            built(&inputs, &outputs).to_binary().len(),
            "inputs {:?}, {} outputs",
            inputs,
            outputs.len()
        );
        let tx = built(&inputs, &outputs);
        assert_eq!(
            tx.estimate_size(),
            tx.to_binary().len(),
            "estimate_size, inputs {:?}",
            inputs
        );
        for (o, &len) in tx.outputs().iter().zip(outputs.iter()) {
            assert_eq!(o.serialized_size(), transaction_output_size(len));
        }
    }
}

#[test]
fn an_input_with_no_script_or_template_is_sized_at_0_bytes_1067() {
    let mut tx = Transaction::new();
    tx.inputs_mut()
        .push(TransactionInput::new("00".repeat(32).parse().unwrap(), 0));
    assert_eq!(tx.estimate_size(), transaction_size(&[0], &[]));
    assert_eq!(tx.estimate_size(), 51);
    assert!(matches!(
        SatoshisPerKilobyte::new(1000).compute_fee(&tx),
        Err(bsv_rs::Error::FeeModelError(_))
    ));
}

#[test]
fn the_size_is_what_satoshis_per_kilobyte_charges_for_1067() {
    let inputs = [107, 107, 300];
    let outputs = [25, 25, 1];
    let fee = SatoshisPerKilobyte::new(1000)
        .compute_fee(&built(&inputs, &outputs))
        .unwrap();
    assert_eq!(fee, transaction_size(&inputs, &outputs) as u64);
}

#[test]
fn the_varint_size_bounds_are_the_references_1067() {
    for (value, size) in [
        (0u64, 1usize),
        (0xfc, 1),
        (0xfd, 3),
        (0xffff, 3),
        (0x1_0000, 5),
        (0xffff_ffff, 5),
        (0x1_0000_0000, 9),
        ((1u64 << 53) - 1, 9),
    ] {
        assert_eq!(var_uint_size(value), size, "value {value:#x}");
    }
}

#[test]
fn a_length_past_any_real_transaction_saturates_and_never_panics_1067() {
    assert_eq!(transaction_input_size(usize::MAX), usize::MAX);
    assert_eq!(transaction_output_size(usize::MAX), usize::MAX);
    assert_eq!(transaction_size(&[usize::MAX, usize::MAX], &[]), usize::MAX);
    assert_eq!(transaction_size(&[], &[usize::MAX - 5]), usize::MAX);
    assert_eq!(var_uint_size(u64::MAX), 9); // the reference refuses a value past 2^53 - 1 (stated)
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_total_past_two_to_the_53_is_exact_where_the_reference_rounds_stated_1067() {
    // The reference's own cell answers 9007199254741048, its sum of JavaScript numbers rounded.
    assert_eq!(
        transaction_size(&[9_007_199_254_740_988], &[]),
        9_007_199_254_741_047
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_length_of_two_to_the_53_is_sized_where_the_reference_refuses_it_stated_1067() {
    assert_eq!(transaction_input_size(1 << 53), (1 << 53) + 49);
    assert_eq!(
        transaction_size(&[], &[1 << 53]),
        (1 << 53) + 4 + 1 + 1 + 9 + 8 + 4
    );
}
