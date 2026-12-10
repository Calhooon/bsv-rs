#![cfg(test)]
//! The revocation's checks of a signed transaction, each refusal in its own
//! words (`IdentityClient.ts:149-200`, `:917-932` at `ts-stack@edf6e03`):
//! an input with no source or a source the input contradicts, a template
//! moved in its header, an input, an output's amount or its script, the
//! revelation input moved and its unlocking script substituted. The
//! signable and signed transactions are written by this crate's own
//! builder; the answers are the same on the code before the checks were
//! written once with the contact spend's (#1328).

use super::*;
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{TransactionInput, TransactionOutput, Txid};

fn txid(byte: &str) -> Txid {
    byte.repeat(32).parse().unwrap()
}

/// Two inputs, the second the revelation input with its unlocking script,
/// and two outputs.
fn signed() -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new(txid("11"), 0)).unwrap();
    let mut revelation = TransactionInput::new(txid("22"), 1);
    revelation.unlocking_script = Some(UnlockingScript::from_hex("51").unwrap());
    tx.add_input(revelation).unwrap();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_hex("52").unwrap(),
    ))
    .unwrap();
    tx.add_output(TransactionOutput::new(
        2,
        LockingScript::from_hex("53").unwrap(),
    ))
    .unwrap();
    tx
}

fn outpoint() -> String {
    format!("{}.1", txid("22"))
}

fn verdict(signable: &Transaction, signed: &Transaction) -> Result<()> {
    check_signed(signable, signed, 1, &outpoint(), "51")
}

fn refused_in(words: &str) -> Result<()> {
    Err(Error::IdentityError(words.to_string()))
}

#[test]
fn the_revocations_signed_transaction_checks_refuse_in_their_own_words_1328() {
    let base = signed();
    assert_eq!(verdict(&base, &base), Ok(()));

    let mut no_source = signed();
    no_source.inputs_mut()[0].source_txid = None;
    assert_eq!(
        verdict(&no_source, &base),
        refused_in("Revelation transaction input has no canonical source ID")
    );

    let mut contradicted = signed();
    contradicted.inputs_mut()[0].source_transaction = Some(Box::new(signed()));
    assert_eq!(
        verdict(&contradicted, &base),
        refused_in("Revelation transaction input source mismatch")
    );

    let mut header = signed();
    header.set_lock_time(7);
    assert_eq!(
        verdict(&base, &header),
        refused_in("Signed revelation transaction substituted the authorized template")
    );

    let mut sequence = signed();
    sequence.inputs_mut()[0].sequence ^= 1;
    assert_eq!(
        verdict(&base, &sequence),
        refused_in("Signed revelation transaction substituted an authorized input")
    );

    // An input's outpoint moved, its sequence kept: the template's outpoint
    // clause alone refuses it.
    let mut moved = signed();
    moved.inputs_mut()[0].source_output_index = 5;
    assert_eq!(
        verdict(&base, &moved),
        refused_in("Signed revelation transaction substituted an authorized input")
    );

    let mut amount = signed();
    amount.outputs_mut()[1].satoshis = Some(3);
    assert_eq!(
        verdict(&base, &amount),
        refused_in("Signed revelation transaction substituted an authorized output")
    );

    let mut script = signed();
    script.outputs_mut()[1].locking_script = LockingScript::from_hex("54").unwrap();
    assert_eq!(
        verdict(&base, &script),
        refused_in("Signed revelation transaction substituted an authorized output")
    );

    assert_eq!(
        check_signed(&base, &base, 0, &outpoint(), "51"),
        refused_in("Signed transaction does not spend the requested revelation output.")
    );

    let mut unlocking = signed();
    unlocking.inputs_mut()[1].unlocking_script = Some(UnlockingScript::from_hex("00").unwrap());
    assert_eq!(
        verdict(&base, &unlocking),
        refused_in("Signed transaction substituted the authorized revelation script.")
    );
}

/// The signable transaction's inputs are read in the same words before
/// signAction: an input with no source refuses the search for the
/// revelation input.
#[test]
fn the_revocations_input_outpoint_refuses_in_its_own_words_1328() {
    let mut no_source = signed();
    no_source.inputs_mut()[1].source_txid = None;
    assert_eq!(
        input_outpoint(&signed(), 1).as_deref(),
        Ok(outpoint().as_str())
    );
    assert_eq!(
        input_outpoint(&no_source, 1),
        Err(Error::IdentityError(
            "Revelation transaction input has no canonical source ID".to_string()
        ))
    );
    assert_eq!(
        input_outpoint(&no_source, 2),
        Err(Error::IdentityError(
            "Revelation transaction input is malformed".to_string()
        ))
    );
}
