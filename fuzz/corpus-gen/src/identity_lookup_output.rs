//! `fuzz_identity_lookup_output`'s seeds (#1328): byte 0's low bit the form
//! (1 a locking script the target writes into a proven BEEF, 0 that BEEF as
//! written here), its seven bits above it the output index. The scripts are
//! revelation tokens this crate's PushDrop writer locks over the
//! reference-issued certificate of `tests/vectors/certificate_field_value_261.json`
//! with the anyone keyring, signed as `publiclyRevealAttributes` signs them:
//! the token both parsers admit, the same token signed by another key, locked
//! after its fields, with a field the certificate's signature does not hold,
//! and a record that is no JSON; then the admitted token's BEEF at its own
//! index and past it.
use super::{read, Corpus};
use bsv_rs::primitives::{PrivateKey, PublicKey};
use bsv_rs::script::templates::{LockPosition, PushDrop};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{
    Beef, MerklePath, MerklePathLeaf, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::wallet::{
    Counterparty, CreateSignatureArgs, GetPublicKeyArgs, ProtoWallet, Protocol, SecurityLevel,
};
use serde_json::Value;
use std::path::Path;

/// The subject's signed revelation of `json`, as the reference's
/// `publiclyRevealAttributes` locks it (`PushDrop.lock([json], [1,
/// 'identity'], '1', 'anyone', true, true)`), at `position`.
fn revelation(subject: &PrivateKey, json: &[u8], position: LockPosition) -> Vec<u8> {
    let wallet = ProtoWallet::new(Some(subject.clone()));
    let protocol = Protocol::new(SecurityLevel::App, "identity");
    let key = wallet
        .get_public_key(GetPublicKeyArgs {
            protocol_id: Some(protocol.clone()),
            key_id: Some("1".into()),
            counterparty: Some(Counterparty::Anyone),
            for_self: Some(true),
            ..Default::default()
        })
        .unwrap()
        .public_key;
    let signature = wallet
        .create_signature(CreateSignatureArgs {
            data: Some(json.to_vec()),
            protocol_id: protocol,
            key_id: "1".into(),
            counterparty: Some(Counterparty::Anyone),
            ..Default::default()
        })
        .unwrap()
        .signature;
    PushDrop::new(
        PublicKey::from_hex(&key).unwrap(),
        vec![json.to_vec(), signature],
    )
    .with_position(position)
    .lock()
    .to_binary()
}

/// The target's form 1: `script` as the one output of a transaction in a
/// BEEF proven by a block of its own, written as the target writes it.
fn proven_beef(script: &[u8]) -> Vec<u8> {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    tx.add_output(TransactionOutput::new(
        1,
        LockingScript::from_binary(script).unwrap(),
    ))
    .unwrap();
    let leaf = MerklePathLeaf::new_txid(0, tx.txid());
    let path = MerklePath::new(900, vec![vec![leaf]]).unwrap();
    let mut beef = Beef::new();
    let index = beef.merge_bump(path);
    beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
    beef.to_binary().unwrap()
}

fn seed(selector: u8, rest: &[u8]) -> Vec<u8> {
    let mut out = vec![selector];
    out.extend_from_slice(rest);
    out
}

pub(crate) fn identity_lookup_output_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_identity_lookup_output");
    let vector: Value =
        serde_json::from_str(&read("tests/vectors/certificate_field_value_261.json")).unwrap();
    let issued = &vector["reference_issued"];
    let mut json = issued["certificate"].clone();
    json["keyring"] = issued["anyone_keyring"].clone();
    let text = serde_json::to_vec(&json).unwrap();
    // The reference certificate's subject, the scalar 37.
    let mut scalar = [0u8; 32];
    scalar[31] = 37;
    let subject = PrivateKey::from_bytes(&scalar).unwrap();

    let admitted = revelation(&subject, &text, LockPosition::Before);
    seeds.add("revelation", &seed(1, &admitted));
    let other = PrivateKey::from_bytes(&[7u8; 32]).unwrap();
    seeds.add(
        "revelation-other-signer",
        &seed(1, &revelation(&other, &text, LockPosition::Before)),
    );
    seeds.add(
        "revelation-lock-after",
        &seed(1, &revelation(&subject, &text, LockPosition::After)),
    );
    let mut altered = json.clone();
    let fields = altered["fields"].as_object_mut().unwrap();
    let name = fields.keys().next().unwrap().clone();
    fields.insert(name, Value::String("AAAA".into()));
    seeds.add(
        "revelation-field-unsigned",
        &seed(
            1,
            &revelation(
                &subject,
                &serde_json::to_vec(&altered).unwrap(),
                LockPosition::Before,
            ),
        ),
    );
    seeds.add(
        "revelation-no-json",
        &seed(1, &revelation(&subject, b"[]", LockPosition::Before)),
    );
    let beef = proven_beef(&admitted);
    seeds.add("revelation-beef", &seed(0, &beef));
    seeds.add("revelation-beef-index-past", &seed(2, &beef));
    seeds.report("fuzz_identity_lookup_output");
}
