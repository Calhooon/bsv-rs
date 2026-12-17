//! What each broadcaster and the fee policy send, and the words of a body
//! that could not be read, held across the broadcasters' one request (#1328):
//! ARC posts `{"rawTx":<hex>}` as JSON, Teranode the Extended Format bytes as
//! `application/octet-stream`, WhatsOnChain the hex as its body; ARC, Teranode
//! and the fee policy send `Authorization: Bearer <key>` when a key is
//! configured, WhatsOnChain the key alone, and none of them an
//! `Authorization` header when no key is; a body cut on the way is
//! `MAY_HAVE_BEEN_RECEIVED` described as `Failed to parse response: ..` at
//! ARC and `Failed to read response: ..` at Teranode and WhatsOnChain; a
//! response cap of zero is refused in the caller's own error class.
//! Hermetic: wiremock and one stub on loopback ports, no deadline under 30 s.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(all(feature = "transaction", feature = "http"))]

#[allow(deprecated)] // ARC's request stays pinned while the type is deprecated (#350)
use bsv_rs::transaction::{
    ArcBroadcaster, ArcConfig, Broadcaster, LivePolicy, LivePolicyConfig, TeranodeBroadcaster,
    TeranodeConfig, Transaction, TransactionOutput, TransportFault, WhatsOnChainBroadcaster,
    WocBroadcastConfig, WocBroadcastNetwork,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The Go SDK vector transaction `tests/broadcaster_http_tests.rs` uses.
const TEST_TX_HEX: &str = "0100000001a9b0c5a2437042e5d0c6288fad6abc2ef8725adb6fef5f1bab21b2124cfb7cf6dc9300006a47304402204c3f88aadc90a3f29669bba5c4369a2eebc10439e857a14e169d19626243ffd802205443013b187a5c7f23e2d5dd82bc4ea9a79d138a3dc6cae6e6ef68874bd23a42412103fd290068ae945c23a06775de8422ceb6010aaebab40b78e01a0af3f1322fa861ffffffff010000000000000000b1006a0963657274696861736822314c6d763150594d70387339594a556e374d3948565473446b64626155386b514e4a4032356163343531383766613035616532626436346562323632386666336432666636646338313665383335376364616366343765663862396331656433663531403064383963343363343636303262643865313831376530393137313736343134353938373337623161663865363939343930646364653462343937656338643300000000";
const KEY: &str = "a-test-key";
const TIMEOUT_MS: u64 = 30_000;

#[derive(Clone, Copy, Debug)]
enum Service {
    Arc,
    Teranode,
    WhatsOnChain,
}

const SERVICES: [Service; 3] = [Service::Arc, Service::Teranode, Service::WhatsOnChain];

/// The vector transaction with a source transaction on its input, so that
/// Teranode's Extended Format serializes it.
fn transaction() -> Transaction {
    let mut tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
    let mut source = Transaction::new();
    for _ in 0..=tx.inputs()[0].source_output_index {
        source
            .add_output(TransactionOutput::new(
                1_000_000,
                bsv_rs::script::LockingScript::from_hex(
                    "76a914000000000000000000000000000000000000000088ac",
                )
                .unwrap(),
            ))
            .unwrap();
    }
    tx.inputs_mut()[0].source_transaction = Some(Box::new(source));
    tx
}

#[allow(deprecated)] // ARC's request stays pinned while the type is deprecated (#350)
fn broadcaster(service: Service, url: &str, key: Option<&str>) -> Box<dyn Broadcaster> {
    let url = url.to_string();
    let key = key.map(str::to_string);
    match service {
        Service::Arc => Box::new(
            ArcBroadcaster::with_config(ArcConfig {
                url,
                api_key: key,
                timeout_ms: TIMEOUT_MS,
            })
            .unwrap(),
        ),
        Service::Teranode => Box::new(
            TeranodeBroadcaster::with_config(
                TeranodeConfig::new(url)
                    .with_api_key(key)
                    .with_timeout_ms(TIMEOUT_MS),
            )
            .unwrap(),
        ),
        Service::WhatsOnChain => Box::new(WhatsOnChainBroadcaster::with_config(
            WocBroadcastConfig::default()
                .with_network(WocBroadcastNetwork::Mainnet)
                .with_api_key(key)
                .with_timeout_ms(TIMEOUT_MS)
                .with_base_url(Some(url)),
        )),
    }
}

/// What a service is sent: the path, the content type and the body.
fn expected(service: Service, tx: &Transaction) -> (&'static str, &'static str, Vec<u8>) {
    match service {
        Service::Arc => (
            "/v1/tx",
            "application/json",
            format!("{{\"rawTx\":\"{}\"}}", tx.to_hex()).into_bytes(),
        ),
        Service::Teranode => ("/v1/tx", "application/octet-stream", tx.to_ef().unwrap()),
        Service::WhatsOnChain => (
            "/v1/bsv/main/tx/raw",
            "application/json",
            tx.to_hex().into_bytes(),
        ),
    }
}

/// A server answering every request with a 200 whose body is `body`.
async fn answering(body: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(wiremock::matchers::any())
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;
    server
}

fn header(request: &wiremock::Request, name: &str) -> Option<String> {
    request
        .headers
        .get(name)
        .map(|value| value.to_str().unwrap().to_string())
}

#[tokio::test]
async fn each_broadcaster_posts_its_body_and_its_key_as_it_did_1328() {
    let tx = transaction();
    for service in SERVICES {
        for key in [None, Some(KEY)] {
            let server = answering(&tx.id()).await;
            drop(
                broadcaster(service, &server.uri(), key)
                    .broadcast(&tx)
                    .await,
            );
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1, "{service:?} {key:?}: one request");
            let request = &requests[0];
            let (path, content_type, body) = expected(service, &tx);
            assert_eq!(request.method.as_str(), "POST", "{service:?}");
            assert_eq!(request.url.path(), path, "{service:?}");
            assert_eq!(
                header(request, "content-type").as_deref(),
                Some(content_type),
                "{service:?}"
            );
            assert_eq!(request.body, body, "{service:?} {key:?}: the body");
            let authorization = match (service, key) {
                (_, None) => None,
                (Service::WhatsOnChain, Some(key)) => Some(key.to_string()),
                (_, Some(key)) => Some(format!("Bearer {key}")),
            };
            assert_eq!(
                header(request, "authorization"),
                authorization,
                "{service:?} {key:?}: the Authorization header"
            );
        }
    }
}

#[tokio::test]
async fn the_fee_policy_sends_its_key_as_a_bearer_and_no_header_without_one_1328() {
    for key in [None, Some(KEY)] {
        let server = answering(r#"{"miningFee":{"satoshis":1,"bytes":1000}}"#).await;
        let policy = LivePolicy::with_config(
            LivePolicyConfig::default()
                .with_policy_url(format!("{}/v1/policy", server.uri()))
                .with_api_key(key.map(str::to_string))
                .with_timeout_ms(TIMEOUT_MS),
        )
        .unwrap();
        assert_eq!(policy.refresh().await, Ok(1), "{key:?}");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1, "{key:?}: one request");
        assert_eq!(requests[0].method.as_str(), "GET");
        assert_eq!(requests[0].url.path(), "/v1/policy");
        assert_eq!(
            header(&requests[0], "authorization"),
            key.map(|key| format!("Bearer {key}")),
            "{key:?}: the Authorization header"
        );
    }
}

/// A stub that reads each whole request, answers `200` with
/// `Content-Length: 200`, sends twelve bytes of the body and closes: the body
/// cut after the request was written. wiremock cannot cut a body.
#[cfg(not(target_arch = "wasm32"))]
mod body_cut {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn cut_body_stub() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request_read(&request) {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                          Content-Length: 200\r\n\r\n0123456789ab",
                    )
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        format!("http://{addr}")
    }

    /// Whether `request` holds its head and the body its `Content-Length`
    /// names.
    fn request_read(request: &[u8]) -> bool {
        let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
            return false;
        };
        let head = String::from_utf8_lossy(&request[..end]).to_ascii_lowercase();
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse::<usize>().ok())
            .unwrap_or(0);
        request.len() >= end + 4 + length
    }

    #[tokio::test]
    async fn a_body_cut_on_the_way_is_described_in_each_broadcasters_words_1328() {
        let url = cut_body_stub().await;
        let tx = transaction();
        for service in SERVICES {
            let failure = broadcaster(service, &url, None)
                .broadcast(&tx)
                .await
                .expect_err("a cut body is never a success");
            assert_eq!(
                failure.transport_fault(),
                Some(TransportFault::MayHaveBeenReceived),
                "{service:?}: {failure:?}"
            );
            assert_eq!(failure.txid, Some(tx.txid()), "{service:?}");
            let words = match service {
                Service::Arc => "Failed to parse response: ",
                Service::Teranode | Service::WhatsOnChain => "Failed to read response: ",
            };
            assert!(
                failure.description.starts_with(words),
                "{service:?}: {}",
                failure.description
            );
        }
    }
}

/// A response cap of zero is refused by each of the four
/// `with_max_response_bytes` in its caller's own error, with the one set of
/// words: the three broadcasters' in `TransactionError`, the fee policy's in
/// `FeeModelError`, so the shared cap check cannot move a refusal to another
/// class.
#[test]
#[allow(deprecated)] // ARC's refusal stays pinned while the type is deprecated (#350)
fn each_response_cap_refusal_keeps_its_error_class_1328() {
    use bsv_rs::Error;
    const WORDS: &str = "maxResponseBytes must be a positive safe integer";
    let refusals = [
        (
            "ARC",
            ArcBroadcaster::new("https://arc.example", None)
                .unwrap()
                .with_max_response_bytes(0)
                .err(),
        ),
        (
            "Teranode",
            TeranodeBroadcaster::new("https://teranode.example", None)
                .unwrap()
                .with_max_response_bytes(0)
                .err(),
        ),
        (
            "WhatsOnChain",
            WhatsOnChainBroadcaster::new(WocBroadcastNetwork::Mainnet, None)
                .with_max_response_bytes(0)
                .err(),
        ),
    ];
    for (name, refusal) in refusals {
        assert_eq!(
            refusal,
            Some(Error::TransactionError(WORDS.to_string())),
            "{name}"
        );
    }
    let policy = LivePolicy::new();
    assert_eq!(
        policy.with_max_response_bytes(0).err(),
        Some(Error::FeeModelError(WORDS.to_string()))
    );
}
