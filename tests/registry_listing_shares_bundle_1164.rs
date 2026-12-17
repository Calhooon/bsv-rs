//! #1164: a `list_own_registry_entries` answer holds its BEEF once and every
//! returned record shares one immutable buffer (`Arc<[u8]>`), as
//! `go-sdk@2ca481c`'s `registry/methods.go:333` gives every record the one
//! `listResult.BEEF` slice; the reference's `listOwnRegistryEntries` copies
//! the BEEF into each record (`ts-stack@edf6e03` `RegistryClient.ts:443`, a
//! fresh `Array.from(beef)` per output). Each record holds a cheap handle to
//! the one buffer the listing read; the consuming doors
//! (`revoke_own_registry_entry`, `update_definition`) read that handle and
//! send the full bytes to createAction unchanged, and the record's serialized
//! form is byte for byte what the former owned-vector field produced, and the
//! listing's BEEF is judged by the one 256 MiB bound the consuming doors read.
#![cfg(feature = "registry")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;
#[path = "support/registry_token_fields_543.rs"]
mod token_fields;

use bsv_rs::primitives::from_hex;
use bsv_rs::registry::{RegistryClient, RegistryClientConfig, TokenData};
use bsv_rs::script::LockingScript;
use bsv_rs::transaction::{Beef, Transaction, TransactionOutput};
use bsv_rs::wallet::{ListOutputsResult, Outpoint, SignableTransaction, WalletOutput};
use identity_reveal_wallet::Counting;
use serde_json::Value;
use std::sync::Arc;

fn vector() -> Value {
    serde_json::from_str(include_str!("vectors/registry_unlocking_548.json")).unwrap()
}

/// The listing's BEEF, this crate's writer's, carrying the case's source
/// transaction whose output 0 is a registration token.
fn beef_of(source_hex: &str) -> Vec<u8> {
    let mut beef = Beef::new();
    beef.merge_transaction(Transaction::from_hex(source_hex).unwrap());
    beef.to_binary().expect("the BEEF is writable")
}

/// The scalar-9 wallet listing `count` copies of one output (`txid.0`, 1
/// satoshi, `script`) under one `beef`, as a wallet returns a basket's
/// outputs with one listing bundle.
fn listing(count: usize, txid: &str, script: &str, beef: Vec<u8>) -> Counting {
    let wallet = Counting::of_scalar(9);
    let output = WalletOutput {
        outpoint: Outpoint::from_string(&format!("{txid}.0")).unwrap(),
        satoshis: 1,
        locking_script: Some(from_hex(script).unwrap()),
        spendable: true,
        tags: None,
        labels: None,
        custom_instructions: None,
    };
    *wallet.listed.lock().unwrap() = Some(ListOutputsResult {
        total_outputs: count.try_into().unwrap(),
        beef: Some(beef),
        outputs: vec![output; count],
    });
    wallet
}

/// The BEEF a listing of several records holds is one buffer: every record's
/// handle points at the same allocation, and its strong count is the number
/// of records plus the one handle held here.
#[tokio::test]
async fn a_listing_of_several_records_holds_one_shared_buffer_1164() {
    let vector = vector();
    let case = &vector["cases"].as_array().unwrap()[0];
    let kind = token_fields::definition_type(case);
    let txid = case["txid"].as_str().unwrap();
    let script = case["locking_script"].as_str().unwrap();
    let count = 5;
    let wallet = listing(
        count,
        txid,
        script,
        beef_of(case["source_tx"].as_str().unwrap()),
    );

    let records = RegistryClient::new(wallet, RegistryClientConfig::new())
        .list_own_registry_entries(kind)
        .await
        .unwrap();
    assert_eq!(records.len(), count);

    // One handle held here is the only reference beyond the records.
    let shared: Arc<[u8]> = records[0]
        .token
        .beef
        .clone()
        .expect("the record carries a BEEF");
    for (i, record) in records.iter().enumerate() {
        let handle = record
            .token
            .beef
            .as_ref()
            .expect("the record carries a BEEF");
        assert!(
            Arc::ptr_eq(&shared, handle),
            "record {i} does not share the listing's buffer",
        );
    }
    assert_eq!(Arc::strong_count(&shared), records.len() + 1);
}

/// A record's token serializes byte for byte as the former `Option<Vec<u8>>`
/// field did: the BEEF a sequence of bytes when present, the member absent
/// when not, and a byte-sequence member read back into the shared buffer.
#[test]
fn a_token_serializes_byte_for_byte_as_a_vec_1164() {
    let with = TokenData::with_beef(
        "abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abc1"
            .parse()
            .unwrap(),
        0,
        1,
        "ff".to_string(),
        Arc::from(vec![1u8, 2, 3, 4]),
    );
    assert_eq!(
        serde_json::to_string(&with).unwrap(),
        r#"{"txid":"abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abc1","outputIndex":0,"satoshis":1,"lockingScript":"ff","beef":[1,2,3,4]}"#,
    );

    let without = TokenData::new(
        "abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abc1"
            .parse()
            .unwrap(),
        0,
        1,
        "ff".to_string(),
    );
    assert_eq!(
        serde_json::to_string(&without).unwrap(),
        r#"{"txid":"abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abc1","outputIndex":0,"satoshis":1,"lockingScript":"ff"}"#,
    );

    // The byte-sequence form the former field produced reads back unchanged.
    let read: TokenData = serde_json::from_str(
        r#"{"txid":"abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abc1","outputIndex":0,"satoshis":1,"lockingScript":"ff","beef":[1,2,3,4]}"#,
    )
    .unwrap();
    assert_eq!(read.beef.as_deref(), Some([1u8, 2, 3, 4].as_slice()));
    let missing: TokenData = serde_json::from_str(
        r#"{"txid":"abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abc1","outputIndex":0,"satoshis":1,"lockingScript":"ff"}"#,
    )
    .unwrap();
    assert!(missing.beef.is_none());
}

/// The consuming door reads the shared handle and sends the listing's full
/// BEEF bytes to createAction, the answer it sent before the buffer was
/// shared.
#[tokio::test]
async fn the_revoke_door_sends_the_shared_bundles_full_bytes_1164() {
    let vector = vector();
    let case = &vector["cases"].as_array().unwrap()[0];
    let kind = token_fields::definition_type(case);
    let txid = case["txid"].as_str().unwrap();
    let script = case["locking_script"].as_str().unwrap();
    let beef_bytes = beef_of(case["source_tx"].as_str().unwrap());
    let mut wallet = listing(1, txid, script, beef_bytes.clone());
    wallet.signable = Some(SignableTransaction {
        tx: from_hex(case["signable_tx"].as_str().unwrap()).unwrap(),
        reference: vec![0x52; 8],
    });

    let records = RegistryClient::new(wallet.clone(), RegistryClientConfig::new())
        .list_own_registry_entries(kind)
        .await
        .unwrap();
    assert_eq!(records.len(), 1);

    // The door reaches createAction with the shared bundle; the stub wallet's
    // signAction answers nothing after it, which is orthogonal here.
    let client = RegistryClient::new(wallet.clone(), RegistryClientConfig::new());
    drop(client.revoke_own_registry_entry(&records[0]).await);

    let creates = wallet.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 1);
    assert_eq!(
        creates[0].input_beef.as_deref(),
        Some(beef_bytes.as_slice())
    );
}

/// A listing of no outputs returns no records and does not panic:
/// the shared buffer is built, no record takes a handle, and the answer is
/// empty, the path a wallet with an empty basket reaches.
#[tokio::test]
async fn a_listing_of_no_records_returns_empty_1164() {
    let vector = vector();
    let case = &vector["cases"].as_array().unwrap()[0];
    let kind = token_fields::definition_type(case);
    let txid = case["txid"].as_str().unwrap();
    let script = case["locking_script"].as_str().unwrap();
    let wallet = listing(
        0,
        txid,
        script,
        beef_of(case["source_tx"].as_str().unwrap()),
    );

    let records = RegistryClient::new(wallet, RegistryClientConfig::new())
        .list_own_registry_entries(kind)
        .await
        .unwrap();
    assert!(records.is_empty());
}

/// Serializing a record and reading it back yields a fresh, unshared buffer:
/// the sharing is a property of a live listing, not of the serialized form,
/// whose bytes are the reference's (its JSON carries no sharing either).
#[test]
fn a_serialized_record_reads_back_into_an_unshared_buffer_1164() {
    let token = TokenData::with_beef(
        "abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abc1"
            .parse()
            .unwrap(),
        0,
        1,
        "ff".to_string(),
        Arc::from(vec![1u8, 2, 3, 4]),
    );
    let text = serde_json::to_string(&token).unwrap();
    let read: TokenData = serde_json::from_str(&text).unwrap();
    let handle = read.beef.expect("the record carries a BEEF");
    assert_eq!(handle.as_ref(), [1u8, 2, 3, 4].as_slice());
    assert_eq!(Arc::strong_count(&handle), 1);
}

/// The update door reads the same shared handle and sends the listing's full
/// BEEF bytes to createAction, as the revoke door does.
#[tokio::test]
async fn the_update_door_sends_the_shared_bundles_full_bytes_1164() {
    let vector = vector();
    let case = &vector["cases"].as_array().unwrap()[0];
    let kind = token_fields::definition_type(case);
    let txid = case["txid"].as_str().unwrap();
    let script = case["locking_script"].as_str().unwrap();
    let beef_bytes = beef_of(case["source_tx"].as_str().unwrap());
    let mut wallet = listing(1, txid, script, beef_bytes.clone());
    wallet.signable = Some(SignableTransaction {
        tx: from_hex(case["signable_tx"].as_str().unwrap()).unwrap(),
        reference: vec![0x52; 8],
    });

    let records = RegistryClient::new(wallet.clone(), RegistryClientConfig::new())
        .list_own_registry_entries(kind)
        .await
        .unwrap();
    assert_eq!(records.len(), 1);

    let client = RegistryClient::new(wallet.clone(), RegistryClientConfig::new());
    drop(
        client
            .update_definition(&records[0], records[0].definition.clone())
            .await,
    );

    let creates = wallet.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 1);
    assert_eq!(
        creates[0].input_beef.as_deref(),
        Some(beef_bytes.as_slice())
    );
}

/// The listing's BEEF is judged by the one bound the consuming doors read
/// (`registryBytes`, `RegistryClient.ts:101-118`): a BEEF that parses and is
/// one byte past 256 MiB answers no records. The case's source transaction
/// carries a second output whose script pads the BEEF to that length; its
/// token output 0 is unchanged.
#[tokio::test]
async fn a_listing_whose_beef_is_one_byte_past_256_mib_answers_no_records_1164() {
    const BOUND: usize = 256 * 1024 * 1024;
    let vector = vector();
    let case = &vector["cases"].as_array().unwrap()[0];
    let kind = token_fields::definition_type(case);
    let script = case["locking_script"].as_str().unwrap();
    let source = Transaction::from_hex(case["source_tx"].as_str().unwrap()).unwrap();

    // The BEEF's length with a padding script of `n` bytes, measured at a
    // small `n` whose length prefix is as wide as the final one's (five
    // bytes from 65,536), so that the final length is exact.
    let padded = |n: usize| {
        let mut tx = source.clone();
        tx.outputs_mut().push(TransactionOutput::new(
            0,
            LockingScript::from_binary(&vec![0u8; n]).unwrap(),
        ));
        let mut beef = Beef::new();
        beef.merge_transaction(tx.clone());
        (tx, beef.to_binary().expect("the BEEF is writable"))
    };
    let probe = 1 << 17;
    let overhead = padded(probe).1.len() - probe;
    let (tx, bytes) = padded(BOUND + 1 - overhead);
    assert_eq!(bytes.len(), BOUND + 1);
    assert!(Beef::from_binary(&bytes).is_ok(), "the BEEF parses");

    let wallet = listing(1, &tx.id(), script, bytes);
    let records = RegistryClient::new(wallet, RegistryClientConfig::new())
        .list_own_registry_entries(kind)
        .await
        .unwrap();
    assert!(records.is_empty(), "{} records", records.len());
}
