//! The JSON of the records whose transaction id became a `Txid` does not
//! move (#843): a registry record, its token and a key-value token are
//! written with the same members in the same order, the id the same 64
//! lower-case hex digits, and read back from that text.
//!
//! This file names no type of the id, so it compiles and passes before the
//! change and after it: the bytes are pinned, not the shape.
#![cfg(all(feature = "registry", feature = "kvstore"))]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use bsv_rs::kvstore::KVStoreToken;
use bsv_rs::registry::{RegistryRecord, TokenData};

const TOKEN: &str = r#"{"txid":"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b","outputIndex":3,"satoshis":1,"lockingScript":"51","beef":[1,2,3]}"#;
const TOKEN_WITHOUT_BEEF: &str = r#"{"txid":"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b","outputIndex":0,"satoshis":1,"lockingScript":"51"}"#;
const KV_TOKEN: &str = r#"{"txid":"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b","outputIndex":2,"satoshis":7,"beef":[9]}"#;
const KV_TOKEN_WITHOUT_BEEF: &str = r#"{"txid":"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b","outputIndex":0,"satoshis":1}"#;
const RECORD: &str = r#"{"definitionType":"basket","basketID":"b","name":"n","iconURL":"","description":"","documentationURL":"","registryOperator":"02aa","txid":"4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b","outputIndex":1,"satoshis":1,"lockingScript":"51"}"#;

#[test]
fn a_registry_token_and_record_write_the_json_they_read_843() {
    for text in [TOKEN, TOKEN_WITHOUT_BEEF] {
        let token: TokenData = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&token).unwrap(), text);
        assert_eq!(
            token.outpoint(),
            format!(
                "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b.{}",
                token.output_index
            )
        );
    }
    let record: RegistryRecord = serde_json::from_str(RECORD).unwrap();
    assert_eq!(serde_json::to_string(&record).unwrap(), RECORD);
    assert_eq!(
        record.outpoint(),
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b.1"
    );
}

#[test]
fn a_kvstore_token_writes_the_json_it_reads_843() {
    for text in [KV_TOKEN, KV_TOKEN_WITHOUT_BEEF] {
        let token: KVStoreToken = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&token).unwrap(), text);
        assert_eq!(
            token.outpoint_string(),
            format!(
                "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b.{}",
                token.output_index
            )
        );
    }
}
