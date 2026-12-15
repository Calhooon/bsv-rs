//! #843: `wallet::ReviewActionResult.txid` is an `Option<Txid>`, the
//! reference's shape at its head (`ts-stack@11faa7d1`, `@bsv/sdk` 4.1.1,
//! `packages/sdk/src/wallet/Wallet.interfaces.ts:344-349`: "Empty only when
//! storage detects an explicit-input double spend before construction").
//!
//! `None` is that one answer. Its JSON is the empty text, as the reference's
//! wallet writes it (`wallet-toolbox/src/storage/methods/createAction.ts:588`,
//! `txid: ''`) and its client recognises it (`HTTPWalletJSON.ts:249`,
//! `result.txid === ''`); the member is required there (`:133-135`: a result
//! whose `txid` is no string is refused), so a result without it is not read
//! here either. Every other text is read, and refused, as before.
//!
//! The HTTP JSON substrate's own reader keeps the reading it had: a code-5
//! body whose result carries the empty text is refused, as at the commit
//! this crate follows (`ts-stack@edf6e03` `HTTPWalletJSON.ts:138-140`). The
//! head's client reads that body bound to the request's inputs
//! (`HTTPWalletJSON.ts:235-260,289-309`); that reading is additive and is
//! not built by this change.

#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::wallet::{ReviewActionResult, ReviewActionResultStatus, ReviewActionsRefusal, Txid};
use serde_json::{json, Value};

const TXID: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const COMPETING: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

fn read(value: Value) -> Result<ReviewActionResult, String> {
    serde_json::from_value(value).map_err(|error| error.to_string())
}

#[test]
fn a_review_made_before_construction_holds_no_txid_and_its_json_is_the_empty_text_843() {
    // The reference wallet's answer (`createAction.ts:588`), its BEEF an
    // array of byte numbers, the reference's `BEEF`.
    let answered = json!({
        "txid": "",
        "status": "doubleSpend",
        "competingTxs": [COMPETING],
        "competingBeef": [1, 2],
    });
    let result = read(answered.clone()).unwrap();
    assert_eq!(result.txid, None);
    assert_eq!(result.status, ReviewActionResultStatus::DoubleSpend);
    assert_eq!(
        result.competing_txs,
        Some(vec![COMPETING.parse::<Txid>().unwrap()])
    );
    assert_eq!(result.competing_beef, Some(vec![1, 2]));

    // Written back: the empty text, the member where it always was.
    assert_eq!(serde_json::to_value(&result).unwrap(), answered);
    assert_eq!(
        serde_json::to_string(&result).unwrap(),
        format!(
            r#"{{"txid":"","status":"doubleSpend","competingTxs":["{COMPETING}"],"competingBeef":[1,2]}}"#
        )
    );

    // Built here, it is the same value and the same text.
    let built = ReviewActionResult {
        txid: None,
        status: ReviewActionResultStatus::DoubleSpend,
        competing_txs: Some(vec![COMPETING.parse().unwrap()]),
        competing_beef: Some(vec![1, 2]),
    };
    assert_eq!(built, result);
}

#[test]
fn a_review_of_a_transaction_reads_and_writes_its_txid_as_before_843() {
    let txid: Txid = TXID.parse().unwrap();
    for text in [TXID.to_string(), TXID.to_uppercase()] {
        let result = read(json!({ "txid": text, "status": "success" })).unwrap();
        assert_eq!(result.txid, Some(txid));
        // The bytes written are the ones written before the change: the
        // id's 64 lower-case digits, the member where it always was.
        assert_eq!(
            serde_json::to_string(&result).unwrap(),
            format!(r#"{{"txid":"{TXID}","status":"success"}}"#)
        );
    }
    // The null txid is a transaction's id, not the absence of one.
    let zeros = "00".repeat(32);
    let result = read(json!({ "txid": zeros, "status": "invalidTx" })).unwrap();
    assert_eq!(result.txid, Some(zeros.parse().unwrap()));
}

#[test]
fn a_review_without_its_txid_member_is_not_read_843() {
    // The reference's client refuses a result whose `txid` is no string
    // (`HTTPWalletJSON.ts:133-135`): the member is required.
    let error = read(json!({ "status": "doubleSpend" })).unwrap_err();
    assert!(error.contains("missing field `txid`"), "{error}");
    for txid in [json!(null), json!(7), json!([]), json!({})] {
        assert!(read(json!({ "txid": txid, "status": "doubleSpend" })).is_err());
    }
}

#[test]
fn a_text_that_is_no_txid_and_not_empty_is_refused_in_the_words_it_always_was_843() {
    for (text, words) in [
        (TXID[..63].to_string(), "Odd number of digits"),
        (TXID[..62].to_string(), "expected 32 bytes for txid, got 31"),
        (format!("{TXID}ab"), "expected 32 bytes for txid, got 33"),
        (
            format!("zz{}", &TXID[2..]),
            "Invalid character 'z' at position 0",
        ),
        (" ".to_string(), "Odd number of digits"),
        (format!(" {TXID} "), "Invalid character ' ' at position 0"),
    ] {
        let error = read(json!({ "txid": text, "status": "success" })).unwrap_err();
        assert!(error.contains(words), "{text:?}: {error}");
    }
}

#[test]
fn a_refusal_carries_a_review_with_and_without_a_txid_843() {
    let txid: Txid = TXID.parse().unwrap();
    let refusal = ReviewActionsRefusal::new(vec![
        ReviewActionResult {
            txid: Some(txid),
            status: ReviewActionResultStatus::Success,
            competing_txs: None,
            competing_beef: None,
        },
        ReviewActionResult {
            txid: None,
            status: ReviewActionResultStatus::DoubleSpend,
            competing_txs: Some(vec![COMPETING.parse().unwrap()]),
            competing_beef: Some(vec![1, 2]),
        },
    ]);
    let named: Vec<Option<Txid>> = refusal
        .review_action_results
        .iter()
        .map(|result| result.txid)
        .collect();
    assert_eq!(named, [Some(txid), None]);
    // Migration: a reader that printed the id prints the JSON's text.
    let texts: Vec<String> = refusal
        .review_action_results
        .iter()
        .map(|result| result.txid.map(|txid| txid.to_string()).unwrap_or_default())
        .collect();
    assert_eq!(texts, [TXID.to_string(), String::new()]);
}

/// The HTTP JSON substrate's reader is the one it was: a code-5 body whose
/// one result carries the empty text is refused, never read as a review.
#[cfg(feature = "http")]
mod http {
    use super::{COMPETING, TXID};
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::wallet::CreateActionArgs;
    use bsv_rs::Error;
    use serde_json::{json, Value};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// createAction's answer to `args` when the wallet answers `body` at 400.
    async fn answered(args: Value, body: Value) -> Error {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/createAction"))
            .respond_with(ResponseTemplate::new(400).set_body_json(body))
            .expect(1)
            .mount(&server)
            .await;
        let wallet = HttpWalletJson::new(Some("example.com".into()), Some(server.uri())).unwrap();
        let args: CreateActionArgs = serde_json::from_value(args).unwrap();
        wallet.create_action(args, None).await.unwrap_err()
    }

    fn review(extra: &Value) -> Value {
        let mut body = json!({
            "isError": true,
            "code": 5,
            "message": "Undelayed createAction or signAction results require review.",
            "sendWithResults": [],
            "reviewActionResults": [{
                "txid": "",
                "status": "doubleSpend",
                "competingTxs": [COMPETING],
                "competingBeef": [1, 2],
            }],
        });
        for (member, value) in extra.as_object().unwrap() {
            body[member] = value.clone();
        }
        body
    }

    #[tokio::test]
    async fn the_http_json_substrate_refuses_a_review_whose_txid_is_empty_as_before_843() {
        // The answer made before construction, to a request naming an input:
        // no transaction is named, so the action's own members are refused
        // ahead of the review results, as at the commit this crate follows.
        let before = answered(
            json!({
                "description": "a spend of one named input",
                "inputs": [{
                    "outpoint": format!("{TXID}.0"),
                    "inputDescription": "the input named",
                    "unlockingScriptLength": 73,
                }],
            }),
            review(&json!({})),
        )
        .await;
        assert_eq!(
            before,
            Error::WalletError(
                "Invalid createAction result signableTransaction: expected the requested \
                 deferred-signing transaction"
                    .to_string()
            )
        );

        // With the action's members in order, the result's empty text is the
        // refusal, in the words it always had.
        let named = answered(
            json!({
                "description": "a payment with no named input",
                "options": { "returnTXIDOnly": true },
            }),
            review(&json!({ "txid": TXID })),
        )
        .await;
        assert_eq!(
            named,
            Error::WalletError("Invalid wallet error reviewActionResults[0].txid".to_string())
        );
    }
}
