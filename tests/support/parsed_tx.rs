//! A `Transaction` read from its bytes whatever its amounts (#1844): `Transaction::from_binary`
//! refuses an amount of 2^53 or more, which the node's fixtures and the specification's hold.

use bsv_rs::primitives::bsv::sighash::parse_transaction;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};

pub(crate) fn parsed_tx(bytes: &[u8]) -> Transaction {
    let raw = parse_transaction(bytes).expect("the bytes are one transaction");
    let inputs = raw.inputs.iter().map(|spends| {
        let mut input =
            TransactionInput::new(Txid::from_wire_bytes(spends.txid), spends.output_index);
        input.set_unlocking_script(UnlockingScript::from_binary(&spends.script).expect("a script"));
        input.sequence = spends.sequence;
        input
    });
    let outputs = raw.outputs.iter().map(|pays| {
        let script = LockingScript::from_binary(&pays.script).expect("a script");
        TransactionOutput::new(pays.satoshis, script)
    });
    let version = raw.version.cast_unsigned();
    let tx = Transaction::with_params(version, inputs.collect(), outputs.collect(), raw.locktime);
    assert_eq!(tx.to_binary(), bytes, "the fields serialize to the bytes");
    tx
}
