//! `fuzz_kvstore_global_query`'s seeds: each key-value case of
//! `tests/vectors/token_envelope_544.json` (the reference's token, one with
//! tags, a raw protocol, an unsigned one, a loose envelope, a wrong lock key
//! and a bad signature) as the locking script of a proven transaction, read by
//! `get`; the reference's token also read by `query`, at an output the
//! transaction lacks, and as the answer's BEEF given whole, that BEEF written
//! by this crate's own writers.
use super::{read, Corpus};
use bsv_rs::primitives::from_hex;
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput, Txid,
};
use serde_json::Value;
use std::path::Path;

/// The BEEF the target builds for a script: a proven transaction of one
/// made-up input carrying it at output 0.
fn beef_of(script: &[u8]) -> Vec<u8> {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new(Txid::from_wire_bytes([0x11; 32]), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(script).unwrap(),
    ))
    .unwrap();
    let leaf = MerklePathLeaf::new_txid(0, tx.txid());
    let mut beef = Beef::new();
    let index = beef.merge_bump(MerklePath::new(900, vec![vec![leaf]]).unwrap());
    beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
    beef.to_binary().unwrap()
}

fn seed(flags: u8, index: u8, rest: &[u8]) -> Vec<u8> {
    let mut input = vec![flags, index];
    input.extend_from_slice(rest);
    input
}

pub(crate) fn kvstore_global_query_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_kvstore_global_query");
    let vector: Value =
        serde_json::from_str(&read("tests/vectors/token_envelope_544.json")).unwrap();
    let cases = vector["kvstore"]["cases"].as_array().unwrap();
    for case in cases {
        let script = from_hex(case["locking_script"].as_str().unwrap()).unwrap();
        seeds.add(case["name"].as_str().unwrap(), &seed(0, 0, &script));
    }
    let reference = from_hex(cases[0]["locking_script"].as_str().unwrap()).unwrap();
    seeds.add("reference-query", &seed(4, 0, &reference));
    seeds.add("reference-missing-output", &seed(0, 1, &reference));
    seeds.add("reference-beef-given", &seed(1, 0, &beef_of(&reference)));
    seeds.report("fuzz_kvstore_global_query");
}
