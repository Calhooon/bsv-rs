//! The bound action's input value read from an input that holds its spent
//! output aside (#1180).
#![cfg(test)]
#![allow(clippy::unwrap_used)] // Test assertions.

use super::input_value;
use crate::script::LockingScript;
use crate::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};

#[test]
fn an_input_holding_its_spent_output_aside_is_valued_by_it_1180() {
    let mut input = TransactionInput::new(Txid::from_hex(&"a4".repeat(32)).unwrap(), 3);
    input.set_source_output(TransactionOutput::new(1_234, LockingScript::new()));
    let mut tx = Transaction::new();
    tx.add_input(input).unwrap();
    assert_eq!(input_value(&tx, 0).unwrap(), 1_234);
}
