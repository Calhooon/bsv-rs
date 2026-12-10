#![no_main]
//! The two `ls_identity` parsers on one lookup output (#1328), through the
//! door `identity::lookup_output_parsers_for_test`: byte 0's low bit the
//! input's form, its seven bits above it the output index; under 0 the rest
//! is the output's BEEF, under 1 the rest is a locking script, written by
//! this crate's writer as the one output of a transaction in a BEEF proven
//! by a block of its own (the evidence the parsers admit), so an input
//! reaches the token's decoding, its record and its signatures. Never
//! panics; both parsers skip, admit or refuse the output alike, an admitted
//! output the same certificate with the same keyring, a refusal the same
//! error.
use bsv_rs::identity::lookup_output_parsers_for_test;
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use libfuzzer_sys::fuzz_target;

/// `script` as the one output of a transaction in a BEEF proven by a block
/// of its own; `None` where the writer refuses it.
fn proven_beef(script: &[u8]) -> Option<Vec<u8>> {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().ok()?, 0))
        .ok()?;
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(script).ok()?,
    ))
    .ok()?;
    let leaf = MerklePathLeaf::new_txid(0, tx.txid());
    let path = MerklePath::new(900, vec![vec![leaf]]).ok()?;
    let mut beef = Beef::new();
    let index = beef.merge_bump(path);
    beef.merge_raw_tx(tx.to_binary(), Some(index)).ok()?;
    beef.to_binary().ok()
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let output_index = u32::from(selector >> 1);
    let beef = if selector & 1 == 0 {
        rest.to_vec()
    } else {
        match proven_beef(rest) {
            Some(beef) => beef,
            None => return,
        }
    };
    let (revealed, verifiable) = lookup_output_parsers_for_test(&beef, output_index);
    match (revealed, verifiable) {
        (Ok(None), Ok(None)) => {}
        (Ok(Some(a)), Ok(Some(b))) => {
            assert_eq!(
                a.certificate.to_binary(true).ok(),
                b.certificate.to_binary(true).ok(),
                "both parsers admit the same certificate"
            );
            assert_eq!(a.keyring, b.keyring, "both parsers hold the same keyring");
        }
        (Err(a), Err(b)) => assert_eq!(a, b, "both parsers refuse in the same words"),
        (a, b) => panic!(
            "the parsers part: {:?} against {:?}",
            a.map(|c| c.is_some()),
            b.map(|c| c.is_some())
        ),
    }
});
