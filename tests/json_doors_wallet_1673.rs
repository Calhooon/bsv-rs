//! The HTTP JSON wallet's answers are read by their members' names alone
//! (#1670): a struct of an answer whose members stand in a JSON array is
//! refused where `serde_json`'s own reader takes that array as the struct's
//! members in order. Each test sends a value for every member, in order, and
//! asserts what `serde_json` reads of the same bytes.
//!
//! Run with: `cargo test --features "wallet,http" --test json_doors_wallet_1673`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(all(feature = "wallet", feature = "http"))]

use bsv_rs::wallet::substrates::HttpWalletJson;
use bsv_rs::wallet::{CreateActionArgs, CreateActionResult, ListActionsArgs, ListActionsResult};
use bsv_rs::Error;
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// What `serde_json`'s own reader reads of `text` as a `T`. The lint that
/// keeps the library on its one reader is the library's alone: here it is
/// the other reader the test compares with.
#[allow(clippy::disallowed_methods)]
fn json_crate_reads<T: serde::de::DeserializeOwned>(text: &str) -> serde_json::Result<T> {
    serde_json::from_str::<T>(text)
}

/// A wallet whose host answers `200` with `body` to `call`.
async fn wallet_answering(call: &str, body: &str) -> (MockServer, HttpWalletJson) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/{call}")))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body.to_owned(), "application/json"))
        .mount(&server)
        .await;
    let wallet = HttpWalletJson::new(Some("fixtures.invalid".into()), Some(server.uri())).unwrap();
    (server, wallet)
}

/// A `createAction` answer whose input stands in an array (`outpoint`,
/// `inputDescription`, `unlockingScript`, `unlockingScriptLength`,
/// `sequenceNumber`) is refused in the reader's words; the object form is
/// read.
#[tokio::test]
async fn a_create_action_answers_input_is_read_from_its_named_members_alone_1670() {
    let txid = "11".repeat(32);
    let outpoint = format!("{}.0", "00".repeat(32));
    let args: CreateActionArgs = serde_json::from_value(json!({
        "description": "a test action",
        "outputs": [{"lockingScript": "51", "satoshis": 1, "outputDescription": "an output"}],
        "options": {"returnTXIDOnly": true},
    }))
    .unwrap();
    let array = format!(r#"{{"txid":"{txid}","inputs":[["{outpoint}","desc",null,null,null]]}}"#);
    assert!(json_crate_reads::<CreateActionResult>(&array).is_ok());
    let (_server, wallet) = wallet_answering("createAction", &array).await;
    let answer = wallet.create_action(args.clone(), None).await;
    assert!(
        matches!(&answer, Err(Error::WalletError(words))
            if words.starts_with("failed to parse JSON response: invalid type: sequence, expected struct CreateActionInput")),
        "{answer:?}"
    );
    let object = format!(
        r#"{{"txid":"{txid}","inputs":[{{"outpoint":"{outpoint}","inputDescription":"desc"}}]}}"#
    );
    let (_server, wallet) = wallet_answering("createAction", &object).await;
    let read = wallet.create_action(args, None).await.unwrap();
    assert_eq!(read.inputs.unwrap()[0].input_description, "desc");
}

/// A `listActions` answer whose `actions` member is written twice, an action
/// as an array first and as an object last: the answer read is the checked
/// form, the last member's, and `serde_json`'s own reader refuses the
/// duplicate. The array alone is refused by the answer's checks.
#[tokio::test]
async fn a_list_actions_answer_written_twice_is_read_from_its_named_members_alone_1670() {
    let txid = "11".repeat(32);
    let args: ListActionsArgs = serde_json::from_value(json!({"labels": ["x"]})).unwrap();
    let as_array =
        format!(r#"[["{txid}",1,"completed",false,"a test action",null,1,0,null,null]]"#);
    let as_object = format!(
        r#"[{{"txid":"{txid}","satoshis":1,"status":"completed","isOutgoing":false,"description":"a test action","version":1,"lockTime":0}}]"#
    );
    let alone = format!(r#"{{"totalActions":1,"actions":{as_array}}}"#);
    assert!(json_crate_reads::<ListActionsResult>(&alone).is_ok());
    let (_server, wallet) = wallet_answering("listActions", &alone).await;
    let answer = wallet.list_actions(args.clone(), None).await;
    assert!(
        matches!(&answer, Err(Error::WalletError(words))
            if words == "Invalid listActions result actions[0]: expected an object"),
        "{answer:?}"
    );
    let twice = format!(r#"{{"totalActions":1,"actions":{as_array},"actions":{as_object}}}"#);
    let refused = json_crate_reads::<ListActionsResult>(&twice).unwrap_err();
    assert!(refused.to_string().starts_with("duplicate field `actions`"));
    let (_server, wallet) = wallet_answering("listActions", &twice).await;
    let read = wallet.list_actions(args, None).await.unwrap();
    assert_eq!(read.actions.len(), 1);
    assert_eq!(read.actions[0].description, "a test action");
}
