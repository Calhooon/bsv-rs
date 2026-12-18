//! `HttpWalletJson` reads a wallet's code-5 body answered to
//! `internalizeAction` as `Error::WalletReviewActions` (#1058): the body the
//! reference's wallet writes when its internalizeAction is held
//! (`ts-stack@edf6e03` `wallet-toolbox/src/Wallet.ts:1543-1550`,
//! `new WERR_REVIEW_ACTIONS(ndrs, swrs, r.txid)`, written by
//! `WalletError.unknownToJson`, `WalletError.ts:31-43`) and a held body
//! without `name` in a wallet's own words, each bound to the
//! request: the txid is the subject of the request's `tx`, the send and
//! review results are for it alone, and `tx`, `noSendChange` and
//! `signableTransaction` are refused. The reference's client refuses code 5
//! for every call but createAction and signAction (`HTTPWalletJSON.ts:209-212`),
//! so the recorded `held_payment` is the one case this crate reads otherwise
//! (`wallet_http_json_review_actions_1058.json`, Node v22.18.0,
//! `tests/support/wallet_http_json_review_actions_339.mjs --internalize-1058`).
//! Every other call keeps `Invalid <call> wallet error code`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(all(feature = "wallet", feature = "http"))]

use bsv_rs::primitives::{sha256, to_hex};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};
use bsv_rs::wallet::substrates::HttpWalletJson;
use bsv_rs::wallet::*;
use bsv_rs::Error;
use serde::Deserialize;
use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[derive(Deserialize)]
struct Vector {
    subject: String,
    atomic_sha256: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    call: String,
    args: Value,
    status: u16,
    body: Value,
    reference: Value,
}

fn vector() -> Vector {
    serde_json::from_str(include_str!(
        "vectors/wallet_http_json_review_actions_1058.json"
    ))
    .unwrap()
}

/// The request's transaction, built by this crate's writer: a parent of one
/// 1,000-satoshi `OP_1` output proven alone at height 800,000 and its child
/// spending it to one 900-satoshi `OP_1` output, the child's Atomic BEEF
/// (#105's `signed` witness). Also the parent's plain BEEF, which names no
/// subject.
fn witnesses() -> (Vec<u8>, String, Vec<u8>) {
    let op_1 = || LockingScript::from_binary(&[0x51]).unwrap();
    let mut parent = Transaction::new();
    let mut funding = TransactionInput::new("44".repeat(32).parse().unwrap(), 0);
    funding.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(funding).unwrap();
    (parent.add_output(TransactionOutput::new(1000, op_1()))).unwrap();
    let mut beef = Beef::new();
    beef.merge_bump(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
    beef.merge_transaction(parent.clone());
    let plain = beef.to_binary().unwrap();
    let mut child = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(parent, 0);
    input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    child.add_input(input).unwrap();
    (child.add_output(TransactionOutput::new(900, op_1()))).unwrap();
    beef.merge_transaction(child.clone());
    (
        beef.to_binary_atomic(child.id().parse().unwrap()).unwrap(),
        child.id(),
        plain,
    )
}

fn internalize_args(tx: &[u8]) -> InternalizeActionArgs {
    serde_json::from_value(json!({
        "tx": tx,
        "outputs": [{ "outputIndex": 0, "protocol": "basket insertion",
                      "insertionRemittance": { "basket": "held payments" } }],
        "description": "a held payment",
    }))
    .unwrap()
}

/// The held payment's body, as the reference's wallet writes it.
fn held(subject: &str) -> Value {
    json!({
        "name": "WERR_REVIEW_ACTIONS",
        "message": "Undelayed createAction or signAction results require review.",
        "isError": true,
        "reviewActionResults": [{ "txid": subject, "status": "serviceError" }],
        "sendWithResults": [{ "txid": subject, "status": "sending" }],
        "txid": subject,
        "code": 5,
    })
}

/// The wallet asked once at `/call`; the server, returned beside it, checks
/// the one request when it drops.
async fn served(call: &str, status: u16, body: &Value) -> (MockServer, HttpWalletJson) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/{call}")))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;
    let wallet = HttpWalletJson::new(Some("example.com".into()), Some(server.uri())).unwrap();
    (server, wallet)
}

/// internalizeAction asked with `tx`, the body served at `status`.
async fn internalize(tx: Vec<u8>, status: u16, body: &Value) -> Result<bool, Error> {
    let (_server, wallet) = served("internalizeAction", status, body).await;
    (wallet.internalize_action(internalize_args(&tx), None).await).map(|r| r.accepted)
}

/// An outcome as the vector writes the reference's.
fn outcome(answer: Result<bool, Error>) -> Value {
    match answer {
        Ok(accepted) => json!({ "answered": { "accepted": accepted } }),
        Err(Error::WalletReviewActions(r)) => json!({ "review": {
            "message": r.message,
            "reviewActionResults": r.review_action_results.iter().map(|x| json!({
                "txid": x.txid.map(|t| t.to_string()).unwrap_or_default(),
                "status": serde_json::to_value(x.status).unwrap(),
            })).collect::<Vec<_>>(),
            "sendWithResults": serde_json::to_value(&r.send_with_results).unwrap(),
            "txid": r.txid.map(|t| t.to_string()),
        } }),
        Err(Error::WalletError(words)) => json!({ "error": words }),
        Err(other) => json!({ "other": format!("{other:?}") }),
    }
}

fn refused(answer: Result<bool, Error>) -> String {
    match answer {
        Err(Error::WalletError(words)) => words,
        other => panic!("expected a WalletError, got {other:?}"),
    }
}

/// The vector's internalizeAction bodies, each served to this crate as the
/// reference's client was asked; the held payment is the one case read
/// otherwise, its count pinned.
#[tokio::test]
async fn an_internalize_action_code_5_body_is_read_as_the_review_refusal_1058() {
    let v = vector();
    let (atomic, subject, _) = witnesses();
    assert_eq!(
        to_hex(&sha256(&atomic)),
        v.atomic_sha256,
        "the request's tx is this crate's writer's"
    );
    assert_eq!(subject, v.subject);
    assert_eq!(v.cases.len(), 4);
    let mut divergent = 0;
    for c in v.cases.iter().filter(|c| c.call == "internalizeAction") {
        assert_eq!(c.args["tx"], "$ATOMIC");
        let ours = outcome(internalize(atomic.clone(), c.status, &c.body).await);
        if c.name == "held_payment" {
            divergent += 1;
            assert_eq!(
                c.reference,
                json!({ "error": "Invalid internalizeAction wallet error code" })
            );
            assert_eq!(
                ours,
                json!({ "review": {
                    "message": "Undelayed createAction or signAction results require review.",
                    "reviewActionResults": [{ "txid": subject, "status": "serviceError" }],
                    "sendWithResults": [{ "txid": subject, "status": "sending" }],
                    "txid": subject,
                } })
            );
            continue;
        }
        assert_eq!(ours, c.reference, "{}", c.name);
    }
    assert_eq!(divergent, 1);
}

/// A held body without `name`, in the wallet's own words and without `tx`:
/// read with its statuses, the message the reference's sentence (#339's rule).
#[tokio::test]
async fn a_held_body_without_a_name_in_the_wallets_words_is_read_with_its_statuses_1058() {
    let (atomic, subject, _) = witnesses();
    let body = json!({
        "isError": true, "code": 5,
        "message": "internalizeAction: the payment is valid and held; no broadcaster took it",
        "reviewActionResults": [{ "txid": subject, "status": "serviceError" }],
        "sendWithResults": [{ "txid": subject, "status": "sending" }],
        "txid": subject,
    });
    let Err(Error::WalletReviewActions(review)) = internalize(atomic, 400, &body).await else {
        panic!("the held payment is not read as the review refusal")
    };
    assert_eq!(review.txid.unwrap().to_string(), subject);
    assert_eq!(review.tx, None);
    assert_eq!(review.no_send_change, None);
    assert_eq!(review.send_with_results.len(), 1);
    assert_eq!(review.send_with_results[0].txid.to_string(), subject);
    assert_eq!(
        review.send_with_results[0].status,
        SendWithResultStatus::Sending
    );
    assert_eq!(review.review_action_results.len(), 1);
    assert_eq!(
        review.review_action_results[0].status,
        ReviewActionResultStatus::ServiceError
    );
    assert_eq!(
        review.message,
        "Undelayed createAction or signAction results require review."
    );
}

#[tokio::test]
async fn a_held_txid_other_than_the_requests_subject_is_refused_1058() {
    let (atomic, subject, _) = witnesses();
    let mut other = held(&subject);
    other["txid"] = json!("aa".repeat(32));
    let words = refused(internalize(atomic.clone(), 400, &other).await);
    assert_eq!(words, "Invalid wallet error txid");
    let mut absent = held(&subject);
    absent.as_object_mut().unwrap().remove("txid");
    let words = refused(internalize(atomic.clone(), 400, &absent).await);
    assert_eq!(words, "Invalid wallet error txid");
    // the subject in upper case is the subject
    let upper = held(&subject.to_ascii_uppercase());
    let answer = internalize(atomic, 400, &upper).await;
    assert!(
        matches!(answer, Err(Error::WalletReviewActions(_))),
        "{answer:?}"
    );
}

/// The reference's words and order (`ts-stack@9bb8cd06`
/// `packages/sdk/src/wallet/substrates/HTTPWalletJSON.ts:332-334`, then
/// `:271-278`): `if (!Array.isArray(data.sendWithResults)) {` `throw new
/// Error('Invalid wallet error sendWithResults')`, then `if (data.tx !==
/// undefined || data.noSendChange !== undefined || data.signableTransaction
/// !== undefined) {` `throw new Error('Invalid wallet error internalizeAction
/// review')`.
#[tokio::test]
async fn a_held_body_carrying_tx_no_send_change_or_a_signable_transaction_is_refused_1058() {
    let (atomic, subject, _) = witnesses();
    for (member, value) in [
        ("tx", json!(atomic.clone())),
        ("noSendChange", json!([])),
        (
            "signableTransaction",
            json!({ "tx": [1], "reference": "UlJS" }),
        ),
    ] {
        let mut body = held(&subject);
        body[member] = value;
        let words = refused(internalize(atomic.clone(), 400, &body).await);
        assert_eq!(words, "Invalid wallet error internalizeAction review");
        // the members are judged before the txid (`:272-278` ahead of `:286-288`):
        // a body carrying both faults answers the member's words
        let mut both = body.clone();
        both["txid"] = json!(7);
        let words = refused(internalize(atomic.clone(), 400, &both).await);
        assert_eq!(
            words, "Invalid wallet error internalizeAction review",
            "{member}"
        );
        // the send results are judged an array first
        body.as_object_mut().unwrap().remove("sendWithResults");
        let words = refused(internalize(atomic.clone(), 400, &body).await);
        assert_eq!(words, "Invalid wallet error sendWithResults", "{member}");
    }
}

#[tokio::test]
async fn a_send_or_review_result_for_another_txid_is_refused_1058() {
    let (atomic, subject, _) = witnesses();
    let other = "aa".repeat(32);
    // each refused by its index in the reference's words (`ts-stack@9bb8cd06`
    // `HTTPWalletJSON.ts:292-315`)
    let sends = [
        (
            json!([{ "txid": other, "status": "sending" }]),
            "sendWithResults[0].txid",
        ),
        (
            json!([{ "txid": subject, "status": "sending" }, { "txid": subject, "status": "failed" }]),
            "sendWithResults[1].txid",
        ),
        (
            json!({ "txid": subject, "status": "sending" }),
            "sendWithResults",
        ),
        (json!([1]), "sendWithResults[0]"),
        (
            json!([{ "txid": "zz", "status": "sending" }]),
            "sendWithResults[0].txid",
        ),
        (
            json!([{ "txid": subject, "status": "done" }]),
            "sendWithResults[0].status",
        ),
        (
            Value::Array(vec![json!({ "txid": subject, "status": "sending" }); 1002]),
            "sendWithResults",
        ),
    ];
    for (send, field) in sends {
        let mut body = held(&subject);
        body["sendWithResults"] = send;
        let words = refused(internalize(atomic.clone(), 400, &body).await);
        assert_eq!(words, format!("Invalid wallet error {field}"));
    }

    let mut body = held(&subject);
    body["reviewActionResults"] = json!([{ "txid": other, "status": "serviceError" }]);
    let words = refused(internalize(atomic.clone(), 400, &body).await);
    assert_eq!(words, "Invalid wallet error reviewActionResults[0].txid");
    // an empty send list is the reference constructor's (`swrs` as given)
    let mut body = held(&subject);
    body["sendWithResults"] = json!([]);
    let answer = internalize(atomic, 400, &body).await;
    assert!(
        matches!(answer, Err(Error::WalletReviewActions(_))),
        "{answer:?}"
    );
}

/// The send results' bound at its two edges, as the reference reads it
/// (`ts-stack@9bb8cd06` `packages/sdk/src/wallet/substrates/HTTPWalletJSON.ts:294-296`,
/// `if (results.length > MAXIMUM_SEND_WITH_TRANSACTIONS + 1) {` `throw new
/// Error('Invalid wallet error sendWithResults')`, `MAXIMUM_SEND_WITH_TRANSACTIONS`
/// 1000 at `validationHelpers.ts:70`; then each entry, `:303-309`, `if (typeof
/// result.txid !== 'string' || !/^[0-9a-fA-F]{64}$/.test(result.txid))` and `if
/// (seen.has(txid) || txid !== subjectTxid)`, each refused `Invalid wallet error
/// sendWithResults[${index}].txid`): a list of 1,001 passes the
/// bound and is read as far as its second entry, the subject again, refused by
/// its index; a list of 1,002 is refused whole. A send result's txid is read on
/// each side of its form: the subject in upper case is the subject, and 63 or
/// 65 hex digits, or 64 characters that are not all hex, are refused by index.
#[tokio::test]
async fn the_send_results_bound_and_a_send_txids_form_are_read_at_their_edges_1058() {
    let (atomic, subject, _) = witnesses();
    let sending = json!({ "txid": subject, "status": "sending" });
    for (count, field) in [(1001, "sendWithResults[1].txid"), (1002, "sendWithResults")] {
        let mut body = held(&subject);
        body["sendWithResults"] = Value::Array(vec![sending.clone(); count]);
        let words = refused(internalize(atomic.clone(), 400, &body).await);
        assert_eq!(words, format!("Invalid wallet error {field}"), "{count}");
    }
    let mut body = held(&subject);
    body["sendWithResults"] =
        json!([{ "txid": subject.to_ascii_uppercase(), "status": "sending" }]);
    let Err(Error::WalletReviewActions(review)) = internalize(atomic.clone(), 400, &body).await
    else {
        panic!("the subject in upper case is not read as the subject")
    };
    assert_eq!(review.send_with_results.len(), 1);
    assert_eq!(review.send_with_results[0].txid.to_string(), subject);
    for text in [
        subject[..63].to_string(),
        format!("{subject}0"),
        format!("{}zz", &subject[..62]),
    ] {
        let mut body = held(&subject);
        body["sendWithResults"] = json!([{ "txid": text, "status": "sending" }]);
        let words = refused(internalize(atomic.clone(), 400, &body).await);
        assert_eq!(
            words, "Invalid wallet error sendWithResults[0].txid",
            "{text}"
        );
    }
}

/// A request `tx` that is no Atomic BEEF (the parent's plain BEEF, bytes
/// that are no BEEF) names no subject: a code-5 body binds to nothing and
/// is refused. On the success path the `tx` is not read (`accepted` as
/// before, green before and after).
#[tokio::test]
async fn a_request_tx_with_no_subject_binds_nothing_and_is_refused_1058() {
    let (_, subject, plain) = witnesses();
    for tx in [plain.clone(), vec![1, 2, 3]] {
        let words = refused(internalize(tx.clone(), 400, &held(&subject)).await);
        assert_eq!(words, "Invalid wallet error txid");
        let accepted = internalize(tx, 200, &json!({ "accepted": true })).await;
        assert!(accepted.unwrap());
    }
}

/// The pin, green before and after: the held body answered to any call but
/// createAction, signAction and internalizeAction is the reference client's
/// refusal, `Invalid <call> wallet error code`.
#[tokio::test]
async fn every_other_call_keeps_the_references_refusal_1058() {
    let v = vector();
    let body = held(&v.subject);
    let c = v.cases.iter().find(|c| c.call == "listOutputs").unwrap();
    assert_eq!(
        c.reference,
        json!({ "error": "Invalid listOutputs wallet error code" })
    );
    assert_eq!(c.body, body);
    let (_s1, wallet) = served("listOutputs", c.status, &c.body).await;
    let args = serde_json::from_value(c.args.clone()).unwrap();
    let words = match wallet.list_outputs(args, None).await {
        Err(Error::WalletError(words)) => words,
        other => panic!("{other:?}"),
    };
    assert_eq!(json!({ "error": words }), c.reference);
    let (_s2, wallet) = served("listActions", 400, &body).await;
    let args = serde_json::from_value(json!({ "labels": ["held"] })).unwrap();
    let answer = wallet.list_actions(args, None).await;
    assert_eq!(
        answer.unwrap_err(),
        Error::WalletError("Invalid listActions wallet error code".into())
    );
    let (_s3, wallet) = served("abortAction", 400, &body).await;
    let args = serde_json::from_value(json!({ "reference": "UlJSUlJSUlI=" })).unwrap();
    let answer = wallet.abort_action(args, None).await;
    assert_eq!(
        answer.unwrap_err(),
        Error::WalletError("Invalid abortAction wallet error code".into())
    );
    let (_s4, wallet) = served("getVersion", 400, &body).await;
    assert_eq!(
        wallet.get_version(None).await.unwrap_err(),
        Error::WalletError("Invalid getVersion wallet error code".into())
    );
}

/// A held txid that is no text of 64 hex digits is refused in the
/// reference's one sentence (`ts-stack@9bb8cd06` `HTTPWalletJSON.ts:286-288`:
/// `if (typeof data.txid !== 'string' || !/^[0-9a-fA-F]{64}$/.test(data.txid))`
/// `throw new Error('Invalid wallet error txid')`): a number, an odd-length
/// text, 31 bytes, 64 digits that are not hex.
#[tokio::test]
async fn a_held_txid_that_is_no_32_byte_hex_is_refused_as_the_reference_refuses_it_1058() {
    let (atomic, subject, _) = witnesses();
    for value in [
        json!(7),
        json!("a".repeat(63)),
        json!("aa".repeat(31)),
        json!("zz".repeat(32)),
    ] {
        let mut body = held(&subject);
        body["txid"] = value;
        let words = refused(internalize(atomic.clone(), 400, &body).await);
        assert_eq!(words, "Invalid wallet error txid");
    }
}

/// The code-5 projection keeps `signableTransaction` by its presence for the
/// internalizeAction check alone: a createAction code-5 body of #339's vector
/// (`create_txid_and_change`) carrying one is read as it is read without it
/// (green before and after).
#[tokio::test]
async fn a_create_action_code_5_body_with_a_signable_transaction_reads_as_without_it_1058() {
    let v: Value = serde_json::from_str(include_str!(
        "vectors/wallet_http_json_review_actions_339.json"
    ))
    .unwrap();
    let c = (v["cases"].as_array().unwrap().iter())
        .find(|c| c["name"] == "create_txid_and_change")
        .unwrap();
    let mut with = c["body"].clone();
    with["signableTransaction"] = json!({ "tx": [1], "reference": "UlJS" });
    let mut answers = Vec::new();
    for body in [&c["body"], &with] {
        let (_server, wallet) = served("createAction", 400, body).await;
        let args = serde_json::from_value(c["args"].clone()).unwrap();
        answers.push(wallet.create_action(args, None).await.map(|r| r.txid));
    }
    assert!(
        matches!(answers[0], Err(Error::WalletReviewActions(_))),
        "{:?}",
        answers[0]
    );
    assert_eq!(answers[0], answers[1]);
}
