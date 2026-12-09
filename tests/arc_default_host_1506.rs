//! The deprecated ARC broadcaster's default host and the answer of a shut-down
//! ARC service (#1506).
//!
//! The default is the reference's default broadcaster's host
//! (`ts-stack@57c5f130` `packages/sdk/src/transaction/broadcasters/DefaultBroadcaster.ts:9`).
//! The host named until #1506 answered HTTP 410 with the body recorded below
//! on its `/v1/policy` and `/v1/health` paths, read on 2026-12-09; a loopback
//! stub serves that body on `POST /v1/tx` as the answer a caller is expected
//! to meet there, so no test here sends a request to either real host.
//!
//! Run with: `cargo test --features "full,http" --test arc_default_host_1506`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(all(feature = "transaction", feature = "http"))]

use bsv_rs::script::LockingScript;
#[allow(deprecated)] // the deprecated ARC items are the subject of these tests (#350)
use bsv_rs::transaction::{
    ArcBroadcaster, ArcConfig, BroadcastStatus, Broadcaster, Transaction, TransactionOutput,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The body the shut-down ARC service answered, as recorded on #1506.
const GONE_BODY: &str =
    r#"{"detail":"This ARC service has been shut down.","status":410,"title":"Gone"}"#;

/// The transaction status words ARC's 2xx verdict reads (the failure set and
/// the accepted set of `arc.rs`): a 410 is none of them.
const TRANSACTION_STATUS_WORDS: [&str; 17] = [
    "DOUBLE_SPEND_ATTEMPTED",
    "REJECTED",
    "INVALID",
    "MALFORMED",
    "MINED_IN_STALE_BLOCK",
    "SUCCESS",
    "RECEIVED",
    "QUEUED",
    "STORED",
    "ANNOUNCED_TO_NETWORK",
    "REQUESTED_BY_NETWORK",
    "SENT_TO_NETWORK",
    "ACCEPTED_BY_NETWORK",
    "SEEN_ON_NETWORK",
    "MINED",
    "CONFIRMED",
    "IMMUTABLE",
];

/// A one-output transaction of this crate's writer.
fn transaction() -> Transaction {
    let mut tx = Transaction::new();
    tx.add_output(TransactionOutput::new(
        1_000,
        LockingScript::from_hex("51").unwrap(),
    ))
    .unwrap();
    tx
}

#[allow(deprecated)] // ARC's default: the deprecated ArcConfig's own test (#350)
#[test]
fn the_default_arc_host_follows_the_reference_1506() {
    assert_eq!(ArcConfig::default().url, "https://arc.gorillapool.io");
    assert_eq!(
        ArcBroadcaster::default().url(),
        "https://arc.gorillapool.io"
    );
}

#[allow(deprecated)] // ARC's wire: the deprecated ArcBroadcaster's own test (#350)
#[tokio::test]
async fn a_shut_down_arc_service_is_a_failure_in_its_own_words_1506() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/tx"))
        .respond_with(
            ResponseTemplate::new(410)
                .insert_header("content-type", "application/problem+json")
                .set_body_string(GONE_BODY),
        )
        .expect(1)
        .mount(&server)
        .await;

    let tx = transaction();
    let broadcaster = ArcBroadcaster::new(&server.uri(), None).unwrap();
    let failure = broadcaster.broadcast(&tx).await.unwrap_err();

    assert_eq!(failure.status, BroadcastStatus::Error);
    assert_eq!(failure.code, "410");
    assert_eq!(failure.description, "This ARC service has been shut down.");
    assert_eq!(failure.txid, Some(tx.txid()));
    assert!(
        failure.transport_fault().is_none(),
        "a 410 is the service's answer, not a transport fault"
    );
    for word in TRANSACTION_STATUS_WORDS {
        assert_ne!(failure.code, word, "a 410 read as a transaction status");
        assert!(
            !failure.description.contains(word),
            "a 410 described by a transaction status: {}",
            failure.description
        );
    }
}
