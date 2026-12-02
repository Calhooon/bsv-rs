//! A transaction id is never public text (#843, the class of the decision
//! that made `BroadcastResponse.txid` a `Txid`): every public field,
//! parameter and return that carried a transaction's id as text holds a
//! `Txid`, each read here through its door. The broadcast answer's own two
//! fields are `tests/broadcast_answer_one_type_843.rs`'; the JSON these
//! records write is pinned, unmoved, by `tests/txid_json_bytes_843.rs`; the
//! holders that stay text, each with its reason, are the list of
//! `tests/arch_txid_text_holders_843.rs`.
#![cfg(all(feature = "registry", feature = "kvstore", feature = "auth"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::auth::clients::parse_known_txids_header;
use bsv_rs::kvstore::{GlobalKVStore, KVStoreLookupResult, KVStoreToken, LocalKVStore};
use bsv_rs::registry::{BasketDefinitionData, RegistryRecord, TokenData};
use bsv_rs::wallet::validation::ValidListOutputsArgs;
use bsv_rs::wallet::WalletInterface;
use bsv_rs::{AbortAcceptance, Error, Txid, WalletRefusalClass};

const ID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

fn id() -> Txid {
    ID.parse().unwrap()
}

/// The return types of the doors a test cannot run without a wallet's whole
/// world, held at compile time: never called.
#[allow(dead_code)]
async fn the_removal_doors_answer_txids<W>(local: &LocalKVStore<W>, global: &GlobalKVStore<W>)
where
    W: WalletInterface + std::fmt::Debug,
{
    let _: bsv_rs::Result<Vec<Txid>> = local.remove("key", None).await;
    let _: bsv_rs::Result<Txid> = global.remove("key", None).await;
}

#[allow(dead_code)]
fn the_validated_list_outputs_arguments_hold_txids(args: &ValidListOutputsArgs) -> &Vec<Txid> {
    &args.known_txids
}

#[test]
fn a_registry_token_holds_a_txid_843() {
    let token = TokenData::new(id(), 2, 1, "51".to_string());
    let held: Txid = token.txid;
    assert_eq!(held, id());
    assert_eq!(token.outpoint(), format!("{ID}.2"));
    let with_beef = TokenData::with_beef(id(), 0, 1, "51".to_string(), vec![1u8].into());
    assert_eq!(with_beef.txid, id());
    let record = RegistryRecord::basket(BasketDefinitionData::new("b", "n"), token);
    let of_record: Txid = record.txid();
    assert_eq!(of_record, id());
    assert_eq!(record.outpoint(), format!("{ID}.2"));
}

/// Text enters where it is parsed: an id in upper case names the same id and
/// is written back in lower case; any other text is no record's txid.
#[test]
fn a_record_whose_json_txid_is_no_txid_is_not_read_843() {
    let json = |txid: &str| format!(r#"{{"txid":"{txid}","outputIndex":0,"satoshis":1}}"#);
    let upper: KVStoreToken = serde_json::from_str(&json(&ID.to_ascii_uppercase())).unwrap();
    assert_eq!(upper.txid, id());
    assert_eq!(serde_json::to_string(&upper).unwrap(), json(ID));
    let token =
        |t: &str| format!(r#"{{"txid":"{t}","outputIndex":0,"satoshis":1,"lockingScript":"51"}}"#);
    let upper_token: TokenData = serde_json::from_str(&token(&ID.to_ascii_uppercase())).unwrap();
    assert_eq!(upper_token.txid, id());
    assert_eq!(serde_json::to_string(&upper_token).unwrap(), token(ID));
    for text in [
        "",
        "zz",
        "abc123",
        &ID[..63],
        &format!("{ID}0"),
        &format!(" {ID}"),
    ] {
        assert!(
            serde_json::from_str::<KVStoreToken>(&json(text)).is_err(),
            "a key-value token of txid {text:?} was read"
        );
        let token =
            format!(r#"{{"txid":"{text}","outputIndex":0,"satoshis":1,"lockingScript":"51"}}"#);
        assert!(
            serde_json::from_str::<TokenData>(&token).is_err(),
            "a registry token of txid {text:?} was read"
        );
    }
}

#[test]
fn a_kvstore_token_and_lookup_result_hold_a_txid_843() {
    let token = KVStoreToken::new(id(), 5, 1);
    let held: Txid = token.txid;
    assert_eq!(held, id());
    assert_eq!(token.outpoint_string(), format!("{ID}.5"));
    let result = KVStoreLookupResult::new(id(), 0, "51", 1);
    let held: Txid = result.txid;
    assert_eq!(held, id());
}

#[test]
fn the_known_txids_header_is_read_to_txids_843() {
    let upper = ID.to_ascii_uppercase();
    let other = "11".repeat(32);
    let header = format!(" {ID} ,zz,{upper},{other},{}", &ID[..63]);
    let ids: Vec<Txid> = parse_known_txids_header(Some(&header)).unwrap();
    // Malformed ids dropped, either case one id, the order of appearance.
    assert_eq!(ids, vec![id(), other.parse().unwrap()]);
    assert_eq!(parse_known_txids_header(Some("zz, ")), None);
    assert_eq!(parse_known_txids_header(None), None);
}

#[test]
fn an_abort_acceptance_holds_a_txid_843() {
    let mut record = AbortAcceptance::new("reference", WalletRefusalClass::InvalidOperation, "m");
    assert_eq!(record.txid, None);
    record.txid = Some(id());
    let held: Option<Txid> = record.txid;
    assert_eq!(held.map(|id| id.to_string()).as_deref(), Some(ID));
    // The record's words are the guard's string: the id moves none of them.
    assert_eq!(Error::AbortAccepted(Box::new(record)).to_string(), "m");
}

/// The verifier's refusal names the unproven transaction by its `Txid`, boxed
/// so the unified `Error` keeps its 56 bytes; its message reads the same 64
/// lower-case hex digits the text did.
#[test]
fn a_not_judged_error_names_its_transaction_by_a_txid_843() {
    let error = Error::TransactionNotJudged {
        txid: Box::new(ID.to_ascii_uppercase().parse().unwrap()),
        input_index: 0,
        cause: bsv_rs::script::NotJudgedCause::TipHeightOverflow { tip: u32::MAX },
    };
    let Error::TransactionNotJudged { txid, .. } = &error else {
        unreachable!()
    };
    let held: &Txid = txid;
    assert_eq!(*held, id());
    assert!(
        error
            .to_string()
            .starts_with(&format!("transaction {ID} input 0 not judged: ")),
        "{error}"
    );
    // The boxed txid keeps the unified error at its pinned size on each width: 56 bytes
    // where pointers are 64 bits wide, 36 where they are 32.
    let pinned = if cfg!(target_pointer_width = "64") {
        56
    } else {
        36
    };
    assert_eq!(std::mem::size_of::<Error>(), pinned);
}
