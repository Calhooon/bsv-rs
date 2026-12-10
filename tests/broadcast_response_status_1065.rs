//! #1065: a success carries the service's transaction status.
//!
//! The reference's `BroadcastResponse` (`ts-stack@57c5f13`
//! `packages/sdk/src/transaction/Broadcaster.ts:118-131`) carries
//! `txStatus?: string` and `arcStatus?: number`; its ARC broadcaster sets
//! `txStatus` on every success and `arcStatus` when the body's `status` is a
//! safe integer (`broadcasters/ARC.ts:118-125`). A `RECEIVED` success means
//! taken in, not yet validated, so a caller that needs certainty reads it.
//! Until #1065 this crate's ARC verdict read `txStatus` and dropped it.
//! The reference's Teranode broadcaster sets both from a 2xx body that is
//! ARC-style JSON (`broadcasters/Teranode.ts:100-121`); its WhatsOnChain
//! broadcaster sets neither (`WhatsOnChainBroadcaster.ts:74-78`).
//!
//! Run with: `cargo test --features "full,http" --test broadcast_response_status_1065`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(all(feature = "transaction", feature = "http"))]

use bsv_rs::script::LockingScript;
#[allow(deprecated)] // ARC's wire: the deprecated ArcBroadcaster's own test (#350)
use bsv_rs::transaction::ArcBroadcaster;
use bsv_rs::transaction::{
    BroadcastFailure, BroadcastResponse, Broadcaster, TeranodeBroadcaster, Transaction,
    TransactionOutput, WhatsOnChainBroadcaster, WocBroadcastNetwork,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The transaction of `tests/broadcaster_http_tests.rs` (the Go SDK's vector).
const TEST_TX_HEX: &str = "0100000001a9b0c5a2437042e5d0c6288fad6abc2ef8725adb6fef5f1bab21b2124cfb7cf6dc9300006a47304402204c3f88aadc90a3f29669bba5c4369a2eebc10439e857a14e169d19626243ffd802205443013b187a5c7f23e2d5dd82bc4ea9a79d138a3dc6cae6e6ef68874bd23a42412103fd290068ae945c23a06775de8422ceb6010aaebab40b78e01a0af3f1322fa861ffffffff010000000000000000b1006a0963657274696861736822314c6d763150594d70387339594a556e374d3948565473446b64626155386b514e4a4032356163343531383766613035616532626436346562323632386666336432666636646338313665383335376364616366343765663862396331656433663531403064383963343363343636303262643865313831376530393137313736343134353938373337623161663865363939343930646364653462343937656338643300000000";

fn tx() -> Transaction {
    Transaction::from_hex(TEST_TX_HEX).unwrap()
}

#[allow(deprecated)] // ARC's wire (#350)
async fn arc_success(body: serde_json::Value) -> BroadcastResponse {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/tx"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .expect(1)
        .mount(&server)
        .await;
    ArcBroadcaster::new(&server.uri(), None)
        .expect("a bounded URL")
        .broadcast(&tx())
        .await
        .expect("an accepted txStatus is a success")
}

#[tokio::test]
async fn an_arc_success_surfaces_its_tx_status_and_arc_status_1065() {
    let tx = tx();
    let response = arc_success(serde_json::json!({
        "txid": tx.id(), "txStatus": "RECEIVED", "extraInfo": "",
        "competingTxs": null, "status": 200, "title": "OK"
    }))
    .await;
    assert_eq!(response.tx_status.as_deref(), Some("RECEIVED"));
    assert_eq!(response.arc_status, Some(200));
    assert_eq!(response.message, "RECEIVED");
}

#[tokio::test]
async fn an_arc_success_without_a_status_number_leaves_arc_status_none_1065() {
    let tx = tx();
    let response = arc_success(serde_json::json!({
        "txid": tx.id(), "txStatus": "SEEN_ON_NETWORK"
    }))
    .await;
    assert_eq!(response.tx_status.as_deref(), Some("SEEN_ON_NETWORK"));
    assert_eq!(response.arc_status, None);
}

/// The reference keeps the word as ARC wrote it (`txStatus`, `ARC.ts:122`);
/// the accepted set is compared in upper case (`:78`, `:102`).
#[tokio::test]
async fn an_arc_success_keeps_the_tx_status_as_written_1065() {
    let tx = tx();
    let response = arc_success(serde_json::json!({
        "txid": tx.id(), "txStatus": "mined", "status": 201
    }))
    .await;
    assert_eq!(response.tx_status.as_deref(), Some("mined"));
    assert_eq!(response.arc_status, Some(201));
}

#[tokio::test]
async fn a_bare_2xx_success_leaves_both_none_1065() {
    let server = MockServer::start().await;
    let tx = tx();
    Mock::given(method("POST"))
        .and(path("/v1/bsv/main/tx/raw"))
        .respond_with(ResponseTemplate::new(200).set_body_string(tx.id()))
        .expect(1)
        .mount(&server)
        .await;
    let response =
        WhatsOnChainBroadcaster::with_base_url(&server.uri(), WocBroadcastNetwork::Mainnet, None)
            .broadcast(&tx)
            .await
            .expect("a 2xx naming the txid is a success");
    assert_eq!(response.tx_status, None);
    assert_eq!(response.arc_status, None);
}

#[test]
fn the_constructors_leave_both_none_1065() {
    let plain = BroadcastResponse::success("ab".repeat(32).parse().unwrap(), "ok".into());
    assert_eq!((plain.tx_status, plain.arc_status), (None, None));
    let competing = BroadcastResponse::success_with_competing(
        "ab".repeat(32).parse().unwrap(),
        "ok".into(),
        Vec::new(),
    );
    assert_eq!((competing.tx_status, competing.arc_status), (None, None));
}

/// The vector's transaction with its source linked, so the Teranode door can
/// write it in Extended Format (as `tests/broadcaster_http_tests.rs` builds it).
fn ef_capable_transaction() -> Transaction {
    let mut tx = tx();
    let mut source = Transaction::new();
    for _ in 0..=tx.inputs()[0].source_output_index {
        source
            .add_output(TransactionOutput::new(
                1_000_000,
                LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac")
                    .unwrap(),
            ))
            .unwrap();
    }
    tx.inputs_mut()[0].source_transaction = Some(Box::new(source));
    tx
}

async fn teranode_success(body: &str) -> BroadcastResponse {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/tx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .expect(1)
        .mount(&server)
        .await;
    TeranodeBroadcaster::new(&server.uri(), None)
        .expect("a bounded URL")
        .broadcast(&ef_capable_transaction())
        .await
        .expect("a 2xx is a Teranode success")
}

/// `Teranode.ts:100-121`: an ARC-style 2xx body's `txStatus` as written and
/// its `status` when a safe integer; `message` stays the body, as before.
#[tokio::test]
async fn a_teranode_success_with_an_arc_style_body_surfaces_both_1065() {
    let body = r#"{"txStatus":"RECEIVED","status":200,"extraInfo":""}"#;
    let response = teranode_success(body).await;
    assert_eq!(response.tx_status.as_deref(), Some("RECEIVED"));
    assert_eq!(response.arc_status, Some(200));
    assert_eq!(response.message, body);

    let response = teranode_success(r#"{"txStatus":"seen_on_network"}"#).await;
    assert_eq!(response.tx_status.as_deref(), Some("seen_on_network"));
    assert_eq!(response.arc_status, None);

    // `Number.isSafeInteger` reads `200.0` and `2e2` as 200 and refuses 2^53.
    for (status, expected) in [
        ("200.0", Some(200)),
        ("2e2", Some(200)),
        ("9007199254740992", None),
        ("\"200\"", None),
        ("200.5", None),
    ] {
        let body = format!(r#"{{"txStatus":"MINED","status":{status}}}"#);
        let response = teranode_success(&body).await;
        assert_eq!(response.tx_status.as_deref(), Some("MINED"), "{body}");
        assert_eq!(response.arc_status, expected, "{body}");
    }
}

/// `Teranode.ts:104-106`: a bare 2xx, or a body whose `txStatus` is absent,
/// empty, past 128 bytes, unprintable or no string, is a plain success.
#[tokio::test]
async fn a_teranode_success_without_a_bounded_status_word_leaves_both_none_1065() {
    let long = format!(r#"{{"txStatus":"{}","status":200}}"#, "A".repeat(129));
    let edge = format!(r#"{{"txStatus":"{}","status":200}}"#, "A".repeat(128));
    // 43 characters of three bytes each: 129 bytes, the bound is in bytes.
    let euro = format!(r#"{{"txStatus":"{}","status":200}}"#, "\u{20ac}".repeat(43));
    for body in [
        "",
        "OK",
        "[]",
        r#"{"status":200}"#,
        r#"{"txStatus":"","status":200}"#,
        r#"{"txStatus":"MI\nNED","status":200}"#,
        r#"{"txStatus":200,"status":200}"#,
        r#"{"txStatus":"MI\u0085NED","status":200}"#,
        long.as_str(),
        euro.as_str(),
    ] {
        let response = teranode_success(body).await;
        assert_eq!(
            (response.tx_status.as_deref(), response.arc_status),
            (None, None),
            "{body:?}"
        );
    }
    let at_edge = teranode_success(&edge).await;
    assert_eq!(at_edge.tx_status.as_deref(), Some("A".repeat(128).as_str()));
    assert_eq!(at_edge.arc_status, Some(200));
}

/// `Teranode.ts:122,133`: an ARC-style success carries a well-formed
/// `competingTxs` list, lower-cased; a malformed one is ignored.
#[tokio::test]
async fn a_teranode_success_carries_a_well_formed_competing_list_1065() {
    let upper = "AB".repeat(32);
    let body = format!(r#"{{"txStatus":"SEEN_ON_NETWORK","competingTxs":["{upper}"]}}"#);
    let response = teranode_success(&body).await;
    assert_eq!(response.tx_status.as_deref(), Some("SEEN_ON_NETWORK"));
    assert_eq!(response.competing_txs, Some(vec!["ab".repeat(32)]));
    assert_eq!(response.message, body);

    for list in [
        r#"["not a txid"]"#.to_string(),
        format!(r#"["{upper}","{}"]"#, "ab".repeat(32)),
        r#""ab""#.to_string(),
        "null".to_string(),
    ] {
        let body = format!(r#"{{"txStatus":"SEEN_ON_NETWORK","competingTxs":{list}}}"#);
        let response = teranode_success(&body).await;
        assert_eq!(
            response.tx_status.as_deref(),
            Some("SEEN_ON_NETWORK"),
            "{body}"
        );
        assert_eq!(response.competing_txs, None, "{body}");
    }
    // No bounded word, no list: the plain success.
    let body = format!(r#"{{"competingTxs":["{upper}"]}}"#);
    assert_eq!(teranode_success(&body).await.competing_txs, None);
}

/// `ARC.ts:124-125`: the success keeps the body's `status` when
/// `Number.isSafeInteger` takes it, whatever its JSON spelling or range.
#[tokio::test]
async fn an_arc_success_reads_its_status_as_a_safe_integer_1065() {
    let tx = tx();
    for (status, expected) in [
        (serde_json::json!(200.0), Some(200)),
        (serde_json::json!(70000), Some(70000)),
        (serde_json::json!(-1), Some(-1)),
        (serde_json::json!(200.5), None),
        (serde_json::json!("200"), None),
    ] {
        let response = arc_success(serde_json::json!({
            "txid": tx.id(), "txStatus": "MINED", "status": status
        }))
        .await;
        assert_eq!(response.tx_status.as_deref(), Some("MINED"), "{status}");
        assert_eq!(response.arc_status, expected, "{status}");
    }
    // `2e2`, which `serde_json::json!` cannot write as such.
    let server = MockServer::start().await;
    let body = format!(
        r#"{{"txid":"{}","txStatus":"MINED","status":2e2}}"#,
        tx.id()
    );
    Mock::given(method("POST"))
        .and(path("/v1/tx"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
        .expect(1)
        .mount(&server)
        .await;
    #[allow(deprecated)] // ARC's wire (#350)
    let response = ArcBroadcaster::new(&server.uri(), None)
        .expect("a bounded URL")
        .broadcast(&tx)
        .await
        .expect("an accepted txStatus is a success");
    assert_eq!(response.arc_status, Some(200));
}

/// A non-2xx answer's code is the HTTP status, as the reference's
/// `failedArcResponse(response.status, ...)` reads it (`ts-stack@57c5f130`
/// `ARC.ts:271`, `code = status.toString()` at `:130-139`), never the body's
/// `status` member, as WhatsOnChain and Teranode already answer it. Each case
/// serves a body `status` of 465, a value that is not the HTTP status, so the
/// code proves it reads the status line.
#[tokio::test]
async fn a_non_2xx_arc_failure_names_the_http_status_as_the_reference_reads_it_1530() {
    for http_status in [400u16, 404, 410, 500] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/tx"))
            .respond_with(
                ResponseTemplate::new(http_status)
                    .set_body_json(serde_json::json!({"status": 465, "detail": "no"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        #[allow(deprecated)] // ARC's wire (#350)
        let failure = ArcBroadcaster::new(&server.uri(), None)
            .expect("a bounded URL")
            .broadcast(&tx())
            .await
            .expect_err("a non-2xx is a failure");
        assert_eq!(failure.code, http_status.to_string(), "{http_status}");
        assert_eq!(failure.description, "no", "{http_status}");
    }
}

/// A conforming ARC answer carries its HTTP status in its body's `status`
/// member too, so a non-2xx answer whose body `status` equals the HTTP status
/// answers that status as its `code` (`ts-stack@57c5f130` `ARC.ts:271`,
/// `:130-139`).
#[tokio::test]
async fn a_conforming_non_2xx_arc_answer_names_the_http_status_as_its_code_1530() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/tx"))
        .respond_with(
            ResponseTemplate::new(400)
                .set_body_json(serde_json::json!({"status": 400, "detail": "no"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    #[allow(deprecated)] // ARC's wire (#350)
    let failure = ArcBroadcaster::new(&server.uri(), None)
        .expect("a bounded URL")
        .broadcast(&tx())
        .await
        .expect_err("a non-2xx is a failure");
    assert_eq!(failure.code, "400");
    assert_eq!(failure.description, "no");
}

/// A non-2xx answer whose body is not an ARC envelope (no JSON, or a member of
/// the wrong type) answers the HTTP status as its code, with `Unknown error`
/// as its description, as `failedArcResponse` reads the code from the status
/// before the body (`ts-stack@57c5f130` `ARC.ts:271`, `:130-139`): the body
/// was parsed before the status was read until this change, so a non-envelope
/// body answered a parse error, not the status.
#[tokio::test]
async fn a_non_2xx_arc_answer_whose_body_is_no_envelope_names_the_http_status_1530() {
    for (http_status, body) in [
        (400u16, ""),
        (404, "Not Found"),
        (500, r#"{"detail": 5}"#),
        (410, r#"{"extraInfo": [1]}"#),
        // A well-formed `detail` beside a wrong-typed member: the body does not
        // decode whole, so the description is `Unknown error` and the detail is
        // dropped, where the reference reads each member on its own and keeps
        // it (`ARC.ts:145-163`; the parity note).
        (400, r#"{"detail": "x", "extraInfo": 5}"#),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/tx"))
            .respond_with(ResponseTemplate::new(http_status).set_body_string(body))
            .expect(1)
            .mount(&server)
            .await;
        #[allow(deprecated)] // ARC's wire (#350)
        let failure = ArcBroadcaster::new(&server.uri(), None)
            .expect("a bounded URL")
            .broadcast(&tx())
            .await
            .expect_err("a non-2xx is a failure");
        assert_eq!(
            failure.code,
            http_status.to_string(),
            "{http_status}: {body:?}"
        );
        assert_eq!(
            failure.description, "Unknown error",
            "{http_status}: {body:?}"
        );
        assert_eq!(failure.transport_fault(), None, "{http_status}: {body:?}");
    }
}

// #1161: a Teranode 2xx body that names a rejection is a failure, as the
// reference's head reads it (`Teranode.ts:100-135` at `ts-stack@57c5f13`); an
// unknown or unreadable body stays a success. Each answer comes from its own
// wiremock server on a loopback port (rule 4).

async fn teranode_failure(body: &str) -> BroadcastFailure {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/tx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .expect(1)
        .mount(&server)
        .await;
    TeranodeBroadcaster::new(&server.uri(), None)
        .expect("a bounded URL")
        .broadcast(&ef_capable_transaction())
        .await
        .expect_err("a 2xx body naming a rejection is a failure")
}

/// `Teranode.ts:123-131`: each ARC failure-set word on a 2xx is a failure
/// whose `code` is the word and whose `more` carries it.
#[tokio::test]
async fn a_teranode_rejection_status_on_a_2xx_is_a_failure_1161() {
    for word in [
        "DOUBLE_SPEND_ATTEMPTED",
        "REJECTED",
        "INVALID",
        "MALFORMED",
        "MINED_IN_STALE_BLOCK",
    ] {
        let failure = teranode_failure(&format!(r#"{{"txStatus":"{word}"}}"#)).await;
        assert_eq!(failure.code, word, "{word}");
        assert_eq!(failure.description, word, "{word}");
        assert_eq!(
            failure.more,
            Some(serde_json::json!({ "txStatus": word })),
            "{word}"
        );
    }
}

/// `Teranode.ts:116-121`: the failure's `description` is the word and its
/// `extraInfo`, and `more` carries the word and the body's numeric `status`.
#[tokio::test]
async fn a_teranode_rejection_carries_its_extra_info_and_status_1161() {
    let failure =
        teranode_failure(r#"{"txStatus":"REJECTED","extraInfo":"insufficient fee","status":200}"#)
            .await;
    assert_eq!(failure.code, "REJECTED");
    assert_eq!(failure.description, "REJECTED insufficient fee");
    assert_eq!(failure.txid, Some(tx().txid()));
    assert_eq!(
        failure.more,
        Some(serde_json::json!({"txStatus": "REJECTED", "arcStatus": 200}))
    );
}

/// `Teranode.ts:122,129`: a well-formed `competingTxs` list is carried into the
/// failure's `more`, lower-cased.
#[tokio::test]
async fn a_teranode_double_spend_carries_its_competing_list_1161() {
    let upper = "AB".repeat(32);
    let body = format!(r#"{{"txStatus":"DOUBLE_SPEND_ATTEMPTED","competingTxs":["{upper}"]}}"#);
    let failure = teranode_failure(&body).await;
    assert_eq!(failure.code, "DOUBLE_SPEND_ATTEMPTED");
    assert_eq!(
        failure.more,
        Some(serde_json::json!({
            "txStatus": "DOUBLE_SPEND_ATTEMPTED",
            "competingTxs": ["ab".repeat(32)],
        }))
    );
}

/// `Teranode.ts:123,127`: the failure set is matched on the upper-cased word, so a
/// lower-case rejection is a failure whose `code` is the word as written.
#[tokio::test]
async fn a_teranode_lower_case_rejection_word_is_a_failure_1161() {
    let failure = teranode_failure(r#"{"txStatus":"rejected"}"#).await;
    assert_eq!(failure.code, "rejected");
    assert_eq!(failure.description, "rejected");
}

/// `Teranode.ts:127`: a status word naming an orphan is a failure.
#[tokio::test]
async fn a_teranode_orphan_status_word_is_a_failure_1161() {
    let failure = teranode_failure(r#"{"txStatus":"SEEN_IN_ORPHAN_MEMPOOL"}"#).await;
    assert_eq!(failure.code, "SEEN_IN_ORPHAN_MEMPOOL");
}

/// `Teranode.ts:107-114`: a well-formed echoed `txid` naming another
/// transaction is `ERR_TXID_MISMATCH`, read before the failure set (so a
/// rejection naming another transaction is a mismatch too).
#[tokio::test]
async fn a_teranode_2xx_naming_another_transaction_is_a_mismatch_1161() {
    let another = "f67cfb4c12b221ab1b5f6fe6db5a72f82ebc6aad8f28c6d0e5427043a2c5b0a9";
    for word in ["SEEN_ON_NETWORK", "REJECTED"] {
        let failure =
            teranode_failure(&format!(r#"{{"txStatus":"{word}","txid":"{another}"}}"#)).await;
        assert_eq!(failure.code, "ERR_TXID_MISMATCH", "{word}");
        assert_eq!(failure.txid, None, "{word}");
        assert_eq!(failure.more, None, "{word}");
        assert_eq!(
            failure.description,
            "Teranode acknowledged a transaction other than the submitted transaction.",
            "{word}"
        );
    }
}

/// Agreement pin (`Teranode.ts:124-127`): the orphan rule reads the status word
/// alone, so an accepted transaction whose `extraInfo` mentions an orphan stays
/// a success (where ARC reads `extraInfo` too): its `message` is the body and
/// it carries the word.
#[tokio::test]
async fn a_teranode_orphan_only_in_extra_info_stays_a_success_1161() {
    let body = r#"{"txStatus":"SEEN_ON_NETWORK","extraInfo":"parent no longer ORPHANED"}"#;
    let response = teranode_success(body).await;
    assert_eq!(response.tx_status.as_deref(), Some("SEEN_ON_NETWORK"));
    assert_eq!(response.message, body);
}

/// Agreement pin (`Teranode.ts:104-106,132-134`): an accepted word, an unknown
/// word, a body echoing the submitted id, a body echoing another id with no
/// status word, and a missing or unreadable status word each stay a success.
#[tokio::test]
async fn a_teranode_body_that_names_no_rejection_stays_a_success_1161() {
    let tx = ef_capable_transaction();
    let submitted = tx.id();
    for body in [
        r#"{"txStatus":"SEEN_ON_NETWORK"}"#.to_string(),
        r#"{"txStatus":"A_WORD_NO_SET_KNOWS"}"#.to_string(),
        r#"{"txStatus":"SEEN_ON_NETWORK","txid":"not a txid"}"#.to_string(),
        format!(r#"{{"txStatus":"SEEN_ON_NETWORK","txid":"{submitted}"}}"#),
        // `Teranode.ts:104-106` returns before the mismatch: a body echoing
        // another transaction but carrying no status word stays a success.
        format!(
            r#"{{"txid":"{}"}}"#,
            "f67cfb4c12b221ab1b5f6fe6db5a72f82ebc6aad8f28c6d0e5427043a2c5b0a9"
        ),
        r#"{"status":200}"#.to_string(),
        r#"{"txStatus":""}"#.to_string(),
        "OK".to_string(),
        String::new(),
    ] {
        let response = teranode_success(&body).await;
        assert_eq!(
            response.status,
            bsv_rs::transaction::BroadcastStatus::Success,
            "{body:?}"
        );
        assert_eq!(response.txid, submitted, "{body:?}");
    }
}

/// Stated (#1161): a 2xx body naming a rejection that the reference answers
/// as a failure and this crate as a success, as before #1161. A body
/// `serde_json` refuses and `JSON.parse` reads (a lone surrogate escape, a
/// number past the double range, nesting past 128 levels) is no ARC-style
/// body here.
#[tokio::test]
async fn a_teranode_rejection_in_a_body_serde_refuses_stays_a_success_stated_1161() {
    for body in [
        r#"{"txStatus":"REJECTED","extraInfo":"\ud800"}"#.to_string(),
        r#"{"txStatus":"REJECTED","status":1e400}"#.to_string(),
        format!(
            r#"{{"txStatus":"REJECTED","x":{}{}}}"#,
            "[".repeat(129),
            "]".repeat(129)
        ),
    ] {
        let response = teranode_success(&body).await;
        assert_eq!(
            response.status,
            bsv_rs::transaction::BroadcastStatus::Success,
            "{}",
            &body[..40.min(body.len())]
        );
        assert_eq!(response.tx_status, None, "{}", &body[..40.min(body.len())]);
    }
}

/// A 2xx body past the 8 MiB response bound is refused before it is buffered
/// (#1179), as the reference's default client refuses the response
/// (`HttpClientResponseUtils.ts:3`) and its broadcaster answers a failure; a
/// success here until #1179, its body read whole.
#[tokio::test]
async fn a_teranode_body_past_the_response_bound_is_a_failure_1179() {
    let past_the_bound = format!(
        r#"{{"txStatus":"REJECTED","pad":"{}"}}"#,
        "a".repeat(8 * 1024 * 1024)
    );
    let failure = teranode_failure(&past_the_bound).await;
    assert_eq!(failure.code, "PARSE_ERROR");
    assert!(
        failure.description.contains("response limit"),
        "{}",
        failure.description
    );
}
