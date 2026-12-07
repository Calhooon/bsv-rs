//! #705: the survivors the complete mutation run of 2026-12-02 (`nightly.yml`
//! run 46886154726 at `beta` `6d0e5577`) left in the HTTP JSON substrates'
//! result validator and the wire substrate's frame reader, each killed through
//! the public door by a case the pinned reference answers
//! (`vectors/http_json_kill_705.json`, `support/http_json_kill_705.mjs`:
//! `ts-stack@edf6e03`'s `HTTPWalletJSON` and `HTTPWalletWire` on an injected
//! fetch, Node v22.18.0, whose answers bun 1.4.2 gives byte for byte). Each
//! case is named by the mutant it kills.
//!
//! - `result_values/timestamp.rs` (`date_time_parses`): a one-digit hour
//!   (`48:23`), a zone hour of 24 beside a zone minute in range (`66:13`), an
//!   empty fraction (`76:32`), a fraction after the minutes (`86:27`).
//! - `result_values/certificate.rs`: a revocation txid of 64 characters that
//!   are not hex (`91:25`), an index written `+1` (`98:25`), and the encoded
//!   length at 16 MiB with an index of 300, its CompactSize three bytes
//!   (`compact_size`'s `253..=65535` arm, `107:9`).
//! - `result_values/certificates.rs`: listCertificates' certifier filter,
//!   the certifier compared ignoring case (`158:28`), and an issuance's field
//!   names (`114:58`).
//! - `result_values/actions.rs`: a signable transaction beside a txid
//!   (`67:44`); a request creating a transaction by its outputs alone beside
//!   a sendWith (`162:9`, `162:58`); 100000 requested outputs, the bound
//!   (`149:62`, `>=` and `==`).
//! - `result_values/review_projection.rs`: a code-5 member past the double
//!   range (`96:49`, `96:55`), which the reference reads as an infinity.
//! - `http_wire.rs`: an originator of 250 bytes (`150:27`) and a frame at the
//!   256 MiB bound (`131:26`).
//! - `http_json.rs`: a request of exactly 256 MiB is sent (`159:23`, and the
//!   bound's two products, `77:50`, `77:57`), the reference's `>` at
//!   `HTTPWalletJSON.ts:304` (not recorded: the reference's argument
//!   validation refuses a createAction description of that size before its
//!   size check).
//!
//! Two of these pin a difference from the reference, stated in the root
//! guide's divergence list (the row "A call's arguments are sent unvalidated
//! by `HttpWalletJson`, ..."): this substrate validates no call's arguments but
//! internalizeAction's, where the reference's substrate runs
//! `validateWalletArgs` before every request (`HTTPWalletJSON.ts:291` at
//! `ts-stack@edf6e03`, `:376` at `57c5f130`).
//!
//! Every listener is wiremock's or the test's own, bound to `127.0.0.1:0`, and
//! each test of the test's own asserts whether it took a connection.
#![cfg(all(feature = "wallet", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: tests

#[allow(dead_code)]
#[path = "support/http_json_cases.rs"]
mod cases;
#[allow(dead_code)]
#[path = "support/fixtures/wallet_json.rs"]
mod wallet_json;

use bsv_rs::wallet::substrates::{HttpWalletJson, HttpWalletWire};
use bsv_rs::wallet::wire::WalletWire;
use bsv_rs::wallet::CreateActionArgs;
use bsv_rs::Error;
use serde_json::Value;
use wallet_json::FixtureJson;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const VECTOR: &str = include_str!("vectors/http_json_kill_705.json");

fn vector() -> Value {
    let vector: Value = serde_json::from_str(VECTOR).unwrap();
    assert_eq!(vector["source"], "ts-stack@edf6e03");
    vector
}

/// The reference's answer as this crate's: `Ok(())` or the wallet error's words.
fn reference(answer: &Value) -> Result<(), Error> {
    match answer["error"].as_str() {
        Some(words) => Err(Error::WalletError(words.to_owned())),
        None => {
            assert_eq!(answer["accepted"], true);
            Ok(())
        }
    }
}

async fn replay(group: &str) -> usize {
    let vector = vector();
    let cases: Vec<cases::Case> = vector["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["group"] == group)
        .map(|c| serde_json::from_value(c.clone()).unwrap())
        .collect();
    let server = MockServer::start().await;
    let wallet = HttpWalletJson::new(Some("fixtures.invalid".into()), Some(server.uri())).unwrap();
    for c in &cases {
        server.reset().await;
        Mock::given(method("POST"))
            .and(path(format!("/{}", c.call)))
            .respond_with(
                ResponseTemplate::new(c.status.unwrap_or(200))
                    .set_body_raw(c.body(), "application/json"),
            )
            .mount(&server)
            .await;
        assert_eq!(
            cases::invoke(&wallet, c).await,
            reference(&c.reference),
            "{}",
            c.name
        );
    }
    cases.len()
}

#[tokio::test]
async fn a_revelation_time_v8_does_not_parse_is_refused_705() {
    assert_eq!(replay("timestamp_705").await, 7);
}

#[tokio::test]
async fn a_certificate_outpoint_and_encoded_length_are_read_as_the_reference_reads_them_705() {
    assert_eq!(replay("certificate_705").await, 8);
}

#[tokio::test]
async fn an_action_result_is_bound_to_the_request_that_creates_it_705() {
    assert_eq!(replay("actions_705").await, 2);
}

#[tokio::test]
async fn a_code_five_member_past_the_double_range_is_read_as_a_number_705() {
    assert_eq!(replay("review_705").await, 2);
}

/// 100000 requested outputs pass the request bound, so a result naming no
/// transaction is refused for its txid, as the reference refuses it; at
/// 100001 both refuse, the reference at its argument validation before any
/// request, this substrate at the result check after the request is sent
/// (the stated difference of the module doc).
#[tokio::test]
async fn a_request_of_one_hundred_thousand_outputs_is_within_the_bound_705() {
    let vector = vector();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/createAction"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("{}", "application/json"))
        .mount(&server)
        .await;
    let wallet = HttpWalletJson::new(Some("fixtures.invalid".into()), Some(server.uri())).unwrap();
    let bounds = vector["outputsBound"].as_array().unwrap();
    assert_eq!(bounds.len(), 2);
    for bound in bounds {
        let count = usize::try_from(bound["count"].as_u64().unwrap()).unwrap();
        let args = serde_json::json!({
            "description": "fixture action",
            "outputs": vec![bound["output"].clone(); count],
        });
        let ours = wallet
            .create_action(FixtureJson::from_fixture(args), None)
            .await
            .map(|_| ());
        if count == 100_000 {
            assert_eq!(ours, reference(&bound["reference"]));
        } else {
            assert!(bound["reference"]["error"].is_string());
            assert_eq!(
                ours,
                Err(Error::WalletError(
                    "Invalid createAction result request.outputs: expected at most 100000 entries"
                        .into()
                ))
            );
        }
    }
}

#[tokio::test]
async fn a_wire_frame_is_judged_at_the_originator_and_frame_bounds_705() {
    let vector = vector();
    let wire = vector["wire"].as_array().unwrap();
    assert_eq!(wire.len(), 3);
    // A listener of the test's own: each frame is refused before any request,
    // as the reference's never asks (`asked` false), so it takes no connection.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let taken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = taken.clone();
    let accepting = tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    for case in wire {
        let configured = case["configured"].as_str().unwrap().to_owned();
        let transport = HttpWalletWire::new(Some(configured), Some(base.clone())).unwrap();
        let frame = match case["zeroedLength"].as_u64() {
            Some(length) => vec![0u8; usize::try_from(length).unwrap()],
            None => hex::decode(case["frameHex"].as_str().unwrap()).unwrap(),
        };
        assert_eq!(case["reference"]["asked"], false, "{}", case["name"]);
        assert_eq!(
            transport.transmit_to_wallet(&frame).await,
            Err(Error::WalletError(
                case["reference"]["error"].as_str().unwrap().to_owned()
            )),
            "{}",
            case["name"]
        );
    }
    // A frame sent is answered only after the listener took and closed its
    // connection, so the count is read after every answer.
    accepting.abort();
    assert_eq!(
        taken.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no frame reached the listener"
    );
}

/// A request of exactly 256 MiB passes the size bound, as the reference's `>`
/// passes one (`HTTPWalletJSON.ts:304` at `ts-stack@edf6e03`). The reference's
/// argument validation would refuse this request's description (5 to 2000
/// bytes, `validationHelpers.ts:768` at `57c5f130`) before its size check, a
/// check this substrate does not carry: the stated difference of the module
/// doc. The listener of the test's own takes the connection and closes it, so
/// the answer is a transport fault, never the size refusal.
#[tokio::test]
async fn a_json_request_of_exactly_256_mib_is_sent_705() {
    const MAX: usize = 256 * 1024 * 1024;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        drop(stream);
    });
    let wallet =
        HttpWalletJson::new(Some("example.com".into()), Some(format!("http://{addr}"))).unwrap();
    let mut args = CreateActionArgs {
        description: String::new(),
        input_beef: None,
        inputs: None,
        outputs: None,
        lock_time: None,
        version: None,
        labels: None,
        options: None,
    };
    let rest = serde_json::to_vec(&args).unwrap().len();
    args.description = "a".repeat(MAX - rest);
    let answer = wallet.create_action(args, None).await.map(|_| ());
    let taken = tokio::time::timeout(std::time::Duration::from_secs(30), accepted).await;
    assert!(
        matches!(taken, Ok(Ok(()))),
        "the request reached the listener"
    );
    assert!(answer.is_err());
    assert_ne!(
        answer,
        Err(Error::WalletError(
            "HTTPWalletJSON request exceeds the maximum permitted size".into()
        ))
    );
}
