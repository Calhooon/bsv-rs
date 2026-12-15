//! A configured party's HTTP response body is bounded before it is buffered
//! (#1179). Every broadcaster, chain tracker and fee-policy reader caps the
//! answer it reads from the service the caller pointed it at, so the client
//! holds no more than the cap whatever the service returns. The bound is the
//! reference's own (`DEFAULT_HTTP_CLIENT_MAX_RESPONSE_BYTES`, 8 MiB); a caller
//! raises it per client with `with_max_response_bytes`.
//!
//! Hermetic: a `wiremock` server on an ephemeral `127.0.0.1` port answers
//! exactly the bytes chosen. Each test lowers the cap to a few dozen bytes and
//! serves a body a few KiB long, so the over-bound case never allocates a real
//! answer. The declared `Content-Length` is past the cap, so each read is
//! refused before any body byte is buffered (the strongest form of the bound).
//!
//! Run with: `cargo test --features "full,http" --test transaction_response_bound_1179`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code
#![cfg(all(feature = "transaction", feature = "http"))]

#[allow(deprecated)] // the ARC and LivePolicy rows name the deprecated items (#350)
use bsv_rs::transaction::{
    ArcBroadcaster, BlockHeadersServiceTracker, BroadcastStatus, Broadcaster, ChainTracker,
    ChainTrackerError, LivePolicy, TeranodeBroadcaster, Transaction, TransactionOutput,
    WhatsOnChainBroadcaster, WhatsOnChainTracker, WocBroadcastNetwork, WocNetwork,
};
use bsv_rs::Error;
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A known valid transaction hex (the broadcaster HTTP tests' vector).
const TEST_TX_HEX: &str = "0100000001a9b0c5a2437042e5d0c6288fad6abc2ef8725adb6fef5f1bab21b2124cfb7cf6dc9300006a47304402204c3f88aadc90a3f29669bba5c4369a2eebc10439e857a14e169d19626243ffd802205443013b187a5c7f23e2d5dd82bc4ea9a79d138a3dc6cae6e6ef68874bd23a42412103fd290068ae945c23a06775de8422ceb6010aaebab40b78e01a0af3f1322fa861ffffffff010000000000000000b1006a0963657274696861736822314c6d763150594d70387339594a556e374d3948565473446b64626155386b514e4a4032356163343531383766613035616532626436346562323632386666336432666636646338313665383335376364616366343765663862396331656433663531403064383963343363343636303262643865313831376530393137313736343134353938373337623161663865363939343930646364653462343937656338643300000000";

/// A tiny cap, so the over-bound bodies below are a few KiB, never a real
/// allocation.
const CAP: usize = 64;

/// A body comfortably past the cap, with a recognizable marker.
fn over_body() -> String {
    "OVERSIZED-".repeat(512) // ~5 KiB, well past CAP
}

fn test_transaction() -> Transaction {
    Transaction::from_hex(TEST_TX_HEX).expect("parse test tx")
}

/// A transaction that serializes to Extended Format (the Teranode door needs
/// each input's source output).
fn ef_capable_transaction() -> Transaction {
    let mut tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
    let source_output_index = tx.inputs()[0].source_output_index;
    let mut source_tx = Transaction::new();
    for _ in 0..=source_output_index {
        source_tx
            .add_output(TransactionOutput::new(
                1_000_000,
                bsv_rs::script::LockingScript::from_hex(
                    "76a914000000000000000000000000000000000000000088ac",
                )
                .unwrap(),
            ))
            .unwrap();
    }
    tx.inputs_mut()[0].source_transaction = Some(Box::new(source_tx));
    tx
}

async fn server_answering(status: u16, body: String) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(status).set_body_string(body.clone()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(status).set_body_string(body))
        .mount(&server)
        .await;
    server
}

// --------------------------------------------------------------------------
// Broadcasters
// --------------------------------------------------------------------------

/// The WhatsOnChain broadcaster refuses a success body past its cap before it
/// is buffered. RED before: the whole body was read as the accepted txid.
#[tokio::test]
async fn a_whatsonchain_broadcast_answer_over_the_bound_is_refused_1179() {
    let server = server_answering(200, over_body()).await;
    let broadcaster =
        WhatsOnChainBroadcaster::with_base_url(&server.uri(), WocBroadcastNetwork::Mainnet, None)
            .with_max_response_bytes(CAP)
            .unwrap();
    let result = broadcaster.broadcast(&test_transaction()).await;
    let failure = result.expect_err("an over-bound answer must be refused");
    assert_eq!(failure.status, BroadcastStatus::Error);
    assert!(
        failure.description.contains("exceeds") && failure.description.contains("response limit"),
        "expected a response-limit refusal, got {failure:?}"
    );
}

/// The shared broadcaster fault-body read (every broadcaster reaches it on a
/// fault status) is bounded: an over-bound error body is dropped and the
/// description falls back to the status line. RED before: the whole error body
/// became the description.
#[tokio::test]
async fn a_broadcast_fault_body_over_the_bound_is_dropped_1179() {
    let server = server_answering(503, over_body()).await;
    let broadcaster =
        WhatsOnChainBroadcaster::with_base_url(&server.uri(), WocBroadcastNetwork::Mainnet, None)
            .with_max_response_bytes(CAP)
            .unwrap();
    let failure = broadcaster
        .broadcast(&test_transaction())
        .await
        .expect_err("a 503 is a fault");
    assert!(
        !failure.description.contains("OVERSIZED"),
        "the over-bound fault body must not be buffered into the description, got {failure:?}"
    );
    assert!(
        failure.description.starts_with("HTTP 503"),
        "the fault description falls back to the status line, got {failure:?}"
    );
}

/// The ARC broadcaster refuses a JSON answer past its cap before it is buffered
/// or deserialized. RED before: the whole body was buffered then deserialized.
#[tokio::test]
#[allow(deprecated)] // ARC's own row (#350)
async fn an_arc_broadcast_answer_over_the_bound_is_refused_1179() {
    let server = server_answering(200, over_body()).await;
    let broadcaster = ArcBroadcaster::new(&server.uri(), None)
        .unwrap()
        .with_max_response_bytes(CAP)
        .unwrap();
    let failure = broadcaster
        .broadcast(&test_transaction())
        .await
        .expect_err("an over-bound answer must be refused");
    assert!(
        failure.description.contains("exceeds") && failure.description.contains("response limit"),
        "expected a response-limit refusal, got {failure:?}"
    );
}

/// A non-2xx ARC answer whose body is past the cap stays a `PARSE_ERROR`: the
/// over-bound body is refused before the HTTP status is read as the code.
#[tokio::test]
#[allow(deprecated)] // ARC's own row (#350)
async fn a_non_2xx_arc_answer_over_the_bound_stays_a_parse_error_1530() {
    let server = server_answering(400, over_body()).await;
    let failure = ArcBroadcaster::new(&server.uri(), None)
        .unwrap()
        .with_max_response_bytes(CAP)
        .unwrap()
        .broadcast(&test_transaction())
        .await
        .expect_err("an over-bound answer must be refused");
    assert_eq!(failure.code, "PARSE_ERROR");
    assert!(
        failure.description.contains("response limit"),
        "expected a response-limit refusal, got {failure:?}"
    );
}

/// The Teranode broadcaster refuses a success body past its cap. RED before:
/// the whole body was read as the success message.
#[tokio::test]
async fn a_teranode_broadcast_answer_over_the_bound_is_refused_1179() {
    let server = server_answering(200, over_body()).await;
    let broadcaster = TeranodeBroadcaster::new(&server.uri(), None)
        .unwrap()
        .with_max_response_bytes(CAP)
        .unwrap();
    let failure = broadcaster
        .broadcast(&ef_capable_transaction())
        .await
        .expect_err("an over-bound answer must be refused");
    assert!(
        failure.description.contains("exceeds") && failure.description.contains("response limit"),
        "expected a response-limit refusal, got {failure:?}"
    );
}

// --------------------------------------------------------------------------
// Chain trackers
// --------------------------------------------------------------------------

/// The WhatsOnChain chain tracker refuses an answer past its cap before it is
/// buffered. RED before: the whole body was buffered then deserialized.
#[tokio::test]
async fn a_whatsonchain_tracker_answer_over_the_bound_is_refused_1179() {
    let server = server_answering(200, over_body()).await;
    let tracker = WhatsOnChainTracker::with_base_url(&server.uri(), WocNetwork::Mainnet)
        .with_max_response_bytes(CAP)
        .unwrap();
    let result = tracker.current_height().await;
    match result {
        Err(ChainTrackerError::InvalidResponse(m)) => {
            assert!(
                m.contains("exceeds") && m.contains("response limit"),
                "got {m}"
            );
        }
        other => panic!("expected a response-limit refusal, got {other:?}"),
    }
}

/// The Block Headers Service tracker refuses an answer past its cap. RED
/// before: the whole body was buffered then deserialized.
#[tokio::test]
async fn a_block_headers_service_answer_over_the_bound_is_refused_1179() {
    let server = server_answering(200, over_body()).await;
    let tracker = BlockHeadersServiceTracker::with_url(&server.uri())
        .unwrap()
        .with_max_response_bytes(CAP)
        .unwrap();
    let result = tracker.current_height().await;
    match result {
        Err(ChainTrackerError::InvalidResponse(m)) => {
            assert!(
                m.contains("exceeds") && m.contains("response limit"),
                "got {m}"
            );
        }
        other => panic!("expected a response-limit refusal, got {other:?}"),
    }
}

// --------------------------------------------------------------------------
// Fee policy
// --------------------------------------------------------------------------

/// The live fee-policy reader refuses an answer past its cap before it is
/// buffered. RED before: the whole body was buffered then deserialized.
#[tokio::test]
#[allow(deprecated)] // LivePolicy's own row (#350)
async fn a_fee_policy_answer_over_the_bound_is_refused_1179() {
    let server = server_answering(200, over_body()).await;
    let policy = LivePolicy::with_url(&server.uri())
        .unwrap()
        .with_max_response_bytes(CAP)
        .unwrap();
    let result = policy.refresh().await;
    match result {
        Err(Error::FeeModelError(m)) => {
            assert!(
                m.contains("exceeds") && m.contains("response limit"),
                "got {m}"
            );
        }
        other => panic!("expected a response-limit refusal, got {other:?}"),
    }
}

// --------------------------------------------------------------------------
// The honest answer under the cap is read (no honest answer is refused).
// --------------------------------------------------------------------------

/// An honest, small chain-tracker answer under the default cap is read as
/// before: the default (8 MiB) sits far above any honest answer.
#[tokio::test]
async fn an_honest_tracker_answer_under_the_default_is_read_1179() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"blocks": 800000}"#))
        .mount(&server)
        .await;
    // No `with_max_response_bytes`: the default 8 MiB cap applies.
    let tracker = WhatsOnChainTracker::with_base_url(&server.uri(), WocNetwork::Mainnet);
    let height = tracker
        .current_height()
        .await
        .expect("honest answer is read");
    assert_eq!(height, 800_000);
}

/// The WhatsOnChain tracker's root check refuses an answer past its cap.
#[tokio::test]
async fn a_whatsonchain_tracker_root_answer_over_the_bound_is_refused_1179() {
    let server = server_answering(200, over_body()).await;
    let tracker = WhatsOnChainTracker::with_base_url(&server.uri(), WocNetwork::Mainnet)
        .with_max_response_bytes(CAP)
        .unwrap();
    let result = tracker
        .is_valid_root_for_height("00".repeat(32).as_str(), 1)
        .await;
    assert!(
        matches!(&result, Err(ChainTrackerError::InvalidResponse(m))
            if m.contains("exceeds") && m.contains("response limit")),
        "expected a response-limit refusal, got {result:?}"
    );
}

/// The Block Headers Service tracker's root check refuses an answer past its
/// cap.
#[tokio::test]
async fn a_block_headers_service_root_answer_over_the_bound_is_refused_1179() {
    let server = server_answering(200, over_body()).await;
    let tracker = BlockHeadersServiceTracker::with_url(&server.uri())
        .unwrap()
        .with_max_response_bytes(CAP)
        .unwrap();
    let result = tracker
        .is_valid_root_for_height("00".repeat(32).as_str(), 1)
        .await;
    assert!(
        matches!(&result, Err(ChainTrackerError::InvalidResponse(m))
            if m.contains("exceeds") && m.contains("response limit")),
        "expected a response-limit refusal, got {result:?}"
    );
}

/// Every client's `with_max_response_bytes` refuses zero and 2^53 and takes
/// 2^53 - 1, in the reference's `RangeError` words (the 2^53 cells need a
/// 64-bit `usize`; the zero cell runs on every target, and a 32-bit target
/// takes its largest `usize`).
#[test]
#[allow(deprecated)] // the ARC and LivePolicy rows (#350)
fn every_response_bound_setter_refuses_zero_and_an_unsafe_value_1179() {
    const WORDS: &str = "maxResponseBytes must be a positive safe integer";
    let refused = |text: String, door: &str, bad: usize| {
        assert!(text.contains(WORDS), "{door} at {bad}: {text}");
    };
    #[cfg(target_pointer_width = "64")]
    let (cells, safe) = (vec![0usize, 1usize << 53], (1usize << 53) - 1);
    #[cfg(not(target_pointer_width = "64"))]
    let (cells, safe) = (vec![0usize], usize::MAX);
    for bad in cells {
        let woc = || WhatsOnChainBroadcaster::new(WocBroadcastNetwork::Mainnet, None);
        refused(
            woc()
                .with_max_response_bytes(bad)
                .err()
                .unwrap()
                .to_string(),
            "woc",
            bad,
        );
        assert!(woc().with_max_response_bytes(safe).is_ok());
        let arc = || ArcBroadcaster::new("https://arc.example", None).unwrap();
        refused(
            arc()
                .with_max_response_bytes(bad)
                .err()
                .unwrap()
                .to_string(),
            "arc",
            bad,
        );
        assert!(arc().with_max_response_bytes(safe).is_ok());
        let teranode = || TeranodeBroadcaster::new("https://teranode.example", None).unwrap();
        refused(
            teranode()
                .with_max_response_bytes(bad)
                .err()
                .unwrap()
                .to_string(),
            "teranode",
            bad,
        );
        assert!(teranode().with_max_response_bytes(safe).is_ok());
        let woc_tracker = || WhatsOnChainTracker::new(WocNetwork::Mainnet);
        refused(
            woc_tracker()
                .with_max_response_bytes(bad)
                .err()
                .unwrap()
                .to_string(),
            "woc tracker",
            bad,
        );
        assert!(woc_tracker().with_max_response_bytes(safe).is_ok());
        let headers = || BlockHeadersServiceTracker::with_url("https://headers.example").unwrap();
        refused(
            headers()
                .with_max_response_bytes(bad)
                .err()
                .unwrap()
                .to_string(),
            "headers",
            bad,
        );
        assert!(headers().with_max_response_bytes(safe).is_ok());
        let policy = || LivePolicy::with_url("https://policy.example").unwrap();
        refused(
            policy()
                .with_max_response_bytes(bad)
                .err()
                .unwrap()
                .to_string(),
            "policy",
            bad,
        );
        assert!(policy().with_max_response_bytes(safe).is_ok());
    }
}
