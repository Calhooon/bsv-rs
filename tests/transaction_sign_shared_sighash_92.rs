//! A transaction's signing shares one read of its sighash midstates among its
//! inputs (#92): every unlocking script `Transaction::sign` writes equals the
//! one the same template writes from a context made by `SigningContext::new`
//! over the unsigned bytes, which parses them, for P2PKH inputs in every scope
//! a template makes (ALL, NONE, SINGLE, each with and without ANYONECANPAY,
//! SINGLE past the outputs among them).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::templates::P2PKH;
use bsv_rs::script::{LockingScript, ScriptTemplate, SignOutputs, SigningContext};
use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};

const SCOPES: [(SignOutputs, bool); 6] = [
    (SignOutputs::All, false),
    (SignOutputs::All, true),
    (SignOutputs::None, false),
    (SignOutputs::None, true),
    (SignOutputs::Single, false),
    (SignOutputs::Single, true),
];

#[test]
fn every_input_signed_by_a_transaction_equals_the_parsed_context_signature_92() {
    let keys: Vec<PrivateKey> = (1..=12u8)
        .map(|byte| PrivateKey::from_bytes(&[byte; 32]).unwrap())
        .collect();
    let locks: Vec<LockingScript> = keys
        .iter()
        .map(|key| P2PKH::new().lock(&key.public_key().hash160()).unwrap())
        .collect();
    let mut source = Transaction::new();
    source.inputs_mut().push(TransactionInput::new(
        Txid::from_hex(&"cd".repeat(32)).unwrap(),
        3,
    ));
    *source.outputs_mut() = locks
        .iter()
        .enumerate()
        .map(|(i, lock)| TransactionOutput::new(1_000 + i as u64, lock.clone()))
        .collect();

    let mut unsigned = Transaction::new();
    for index in 0..keys.len() {
        let mut input = TransactionInput::with_source_transaction(source.clone(), index as u32);
        input.sequence = 0xffff_fff0 - index as u32;
        unsigned.inputs_mut().push(input);
    }
    // Fewer outputs than inputs: SINGLE past the outputs signs the constant one.
    for satoshis in [4_000, 3_000, 2_000] {
        unsigned
            .outputs_mut()
            .push(TransactionOutput::new(satoshis, locks[0].clone()));
    }
    let raw = unsigned.to_binary();

    let template = |index: usize| {
        let (outputs, anyone) = SCOPES[index % SCOPES.len()];
        P2PKH::unlock(&keys[index], outputs, anyone)
    };
    let mut signed = unsigned.clone();
    for (index, input) in signed.inputs_mut().iter_mut().enumerate() {
        input.unlocking_script_template = Some(Box::new(template(index)));
    }
    futures::executor::block_on(signed.sign()).unwrap();

    for (index, input) in signed.inputs().iter().enumerate() {
        let context =
            SigningContext::new(&raw, index, 1_000 + index as u64, locks[index].as_script());
        let parsed = template(index).sign(&context).unwrap();
        assert_eq!(
            input.unlocking_script.as_ref(),
            Some(&parsed),
            "input {index}, scope {:?}",
            SCOPES[index % SCOPES.len()]
        );
    }
}
