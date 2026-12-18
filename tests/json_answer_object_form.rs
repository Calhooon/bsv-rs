//! A service's JSON answer is read by its members' names (#1670): where the
//! answer is a JSON object, a JSON array in its place is refused at every
//! depth, as the reference reads each answer by name (`ts-stack@0eb7779e7`
//! `transaction/chaintrackers/WhatsOnChain.ts:100-112`, `ownDataProperties`;
//! `BlockHeadersService.ts`; `fee-models/LivePolicy.ts`), and never by the
//! position of an array's elements.
//!
//! Run with: `cargo test --features "full,http" --test json_answer_object_form`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(all(feature = "transaction", feature = "http"))]

#[cfg(feature = "identity")]
#[path = "support/contacts_legacy_writer_1096.rs"]
mod contacts_legacy_writer_1096;
#[cfg(feature = "identity")]
#[path = "support/contacts_replay_wallet.rs"]
mod contacts_replay_wallet;
#[cfg(feature = "kvstore")]
#[path = "support/identity_reveal_wallet.rs"]
mod identity_reveal_wallet;
#[cfg(feature = "kvstore")]
#[path = "support/kvstore_tokens_343.rs"]
mod kvstore_tokens;

use bsv_rs::transaction::{
    BlockHeadersServiceConfig, BlockHeadersServiceTracker, ChainTracker, ChainTrackerError,
    LivePolicy, WhatsOnChainTracker, WocNetwork,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ROOT: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

/// A server answering `200` with `body` at every path given.
async fn serving(paths: &[&str], body: &str) -> MockServer {
    let server = MockServer::start().await;
    for p in paths {
        Mock::given(method("GET"))
            .and(path(*p))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&server)
            .await;
    }
    server
}

fn woc(url: &str) -> WhatsOnChainTracker {
    WhatsOnChainTracker::with_base_url(url, WocNetwork::Mainnet)
}

fn headers_service(url: &str) -> BlockHeadersServiceTracker {
    BlockHeadersServiceTracker::with_config(
        BlockHeadersServiceConfig::default()
            .with_base_url(url.to_string())
            .with_auth_token(None),
    )
    .unwrap()
}

/// The answer is `InvalidResponse` in the reader's words for an array in
/// the place of the answer's struct.
fn assert_invalid_response(cell: &str, result: Result<impl std::fmt::Debug, ChainTrackerError>) {
    match result {
        Err(ChainTrackerError::InvalidResponse(words))
            if words.starts_with("invalid type: sequence, expected struct") => {}
        other => panic!("{cell}: {other:?}"),
    }
}

/// Both trackers' height question: an array holding a value for every member
/// of the answer, in order (WhatsOnChain's `blocks`; the headers service's
/// `height`, `blockHeight`, `blocks`), is no answer, the same refusal as any
/// other body that is not the question's JSON.
#[tokio::test]
async fn a_trackers_height_is_read_from_its_named_member_alone_1670() {
    let server = serving(&["/chain/info"], "[700000]").await;
    assert_invalid_response(
        "WhatsOnChain height",
        woc(&server.uri()).current_height().await,
    );
    for body in ["[700000,null,null]", "[null,null,700000]"] {
        let server = serving(&["/api/v1/chain/tip"], body).await;
        assert_invalid_response(
            &format!("BlockHeadersService height {body}"),
            headers_service(&server.uri()).current_height().await,
        );
    }
}

/// Both trackers' root question: an array holding a value for every member
/// of the answer, in order (WhatsOnChain's `merkleroot`; the headers
/// service's `merkleroot`, `merkleRoot`), is no answer.
#[tokio::test]
async fn a_trackers_root_is_read_from_its_named_member_alone_1670() {
    let server = serving(&["/block/700000/header"], &format!("[\"{ROOT}\"]")).await;
    assert_invalid_response(
        "WhatsOnChain root",
        woc(&server.uri())
            .is_valid_root_for_height(ROOT, 700_000)
            .await,
    );
    let body = format!("[\"{ROOT}\",null]");
    let server = serving(&["/api/v1/chain/header/700000"], &body).await;
    assert_invalid_response(
        "BlockHeadersService root",
        headers_service(&server.uri())
            .is_valid_root_for_height(ROOT, 700_000)
            .await,
    );
}

/// The object forms still answer: the members by name.
#[tokio::test]
async fn the_trackers_object_answers_are_read_as_before_1670() {
    let server = serving(&["/chain/info"], "{\"blocks\":700000}").await;
    assert_eq!(woc(&server.uri()).current_height().await.unwrap(), 700_000);
    let server = serving(&["/api/v1/chain/tip"], "{\"height\":700001}").await;
    assert_eq!(
        headers_service(&server.uri())
            .current_height()
            .await
            .unwrap(),
        700_001
    );
    let body = format!("{{\"merkleroot\":\"{ROOT}\"}}");
    let server = serving(&["/block/700000/header"], &body).await;
    assert!(woc(&server.uri())
        .is_valid_root_for_height(ROOT, 700_000)
        .await
        .unwrap());
}

/// The fee policy: an array in the place of the policy object, or of its
/// `miningFee`, states no rate.
#[tokio::test]
async fn a_fee_policy_is_read_from_its_named_members_alone_1670() {
    for body in [
        "[{\"satoshis\":5,\"bytes\":1000}]",
        "{\"miningFee\":[5,1000]}",
        "{\"policy\":[{\"satoshis\":5,\"bytes\":1000}]}",
        "{\"policy\":{\"miningFee\":[5,1000]}}",
    ] {
        let server = serving(&["/v1/policy"], body).await;
        let policy = LivePolicy::with_url(&format!("{}/v1/policy", server.uri())).unwrap();
        let answer = policy.refresh().await;
        assert!(answer.is_err(), "{body}: {answer:?}");
        assert_eq!(policy.cached_rate(), None, "{body}");
    }
    let server = serving(
        &["/v1/policy"],
        "{\"miningFee\":{\"satoshis\":5,\"bytes\":1000}}",
    )
    .await;
    let policy = LivePolicy::with_url(&format!("{}/v1/policy", server.uri())).unwrap();
    assert_eq!(policy.refresh().await.unwrap(), 5);
}

/// The ARC answer: an array holding the txid and a status is no answer.
#[allow(deprecated)] // ARC's wire: the deprecated ArcBroadcaster (#350)
#[tokio::test]
async fn an_arc_answer_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::transaction::{ArcBroadcaster, Broadcaster, Transaction};
    let tx = Transaction::from_json(&single_input_json()).unwrap();
    let txid = tx.id();
    for (body, accepted) in [
        (
            format!("[\"{txid}\",\"SEEN_ON_NETWORK\",null,null,null,null,null]"),
            false,
        ),
        (
            format!("{{\"txid\":\"{txid}\",\"txStatus\":\"SEEN_ON_NETWORK\"}}"),
            true,
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/tx"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body.clone(), "application/json"))
            .mount(&server)
            .await;
        let answer = ArcBroadcaster::new(&server.uri(), None)
            .unwrap()
            .broadcast(&tx)
            .await;
        assert_eq!(answer.is_ok(), accepted, "{body}: {answer:?}");
    }
}

/// A transaction's JSON, written by this crate's writer: one input, one output.
fn single_input_json() -> String {
    use bsv_rs::script::LockingScript;
    use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new(
        Txid::from_hex(&"11".repeat(32)).unwrap(),
        0,
    ))
    .unwrap();
    tx.add_output(TransactionOutput::new(
        1_000,
        LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
    ))
    .unwrap();
    tx.to_json().unwrap()
}

/// `Transaction::from_json`: the document's members as an array, in the
/// order the reader declares them, are no document.
#[test]
fn a_transaction_json_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::transaction::Transaction;
    let json = single_input_json();
    let object: serde_json::Value = serde_json::from_str(&json).unwrap();
    let written = Transaction::from_json(&json).unwrap();
    let hex = object["hex"].clone();
    for array in [
        serde_json::json!([hex]),
        serde_json::json!([null, object["inputs"], object["outputs"], 1, 0]),
    ] {
        let answer = Transaction::from_json(&array.to_string());
        assert!(answer.is_err(), "{array}: {answer:?}");
    }
    assert_eq!(
        Transaction::from_json(&serde_json::json!({ "hex": hex }).to_string())
            .unwrap()
            .id(),
        written.id()
    );
}

/// The wallet's JSON substrate: a height answered as an array is no answer.
#[cfg(feature = "wallet")]
#[tokio::test]
async fn a_wallet_answer_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::wallet::substrates::HttpWalletJson;
    for (body, height) in [("[5]", None), ("{\"height\":5}", Some(5))] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/getHeight"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&server)
            .await;
        let wallet =
            HttpWalletJson::new(Some("fixtures.invalid".into()), Some(server.uri())).unwrap();
        let answer = wallet.get_height(None).await;
        assert_eq!(answer.as_ref().ok().copied(), height, "{body}: {answer:?}");
    }
}

/// The wallet's JSON substrate: an error body whose members stand in an
/// array names no refusal class.
#[cfg(feature = "wallet")]
#[tokio::test]
async fn a_wallet_error_body_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::Error;
    for (body, class) in [
        ("[null,\"WERR_INVALID_PARAMETER\",\"bad\"]", false),
        (
            "{\"name\":\"WERR_INVALID_PARAMETER\",\"message\":\"bad\"}",
            true,
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/getHeight"))
            .respond_with(ResponseTemplate::new(400).set_body_raw(body, "application/json"))
            .mount(&server)
            .await;
        let wallet =
            HttpWalletJson::new(Some("fixtures.invalid".into()), Some(server.uri())).unwrap();
        let answer = wallet.get_height(None).await;
        assert_eq!(
            matches!(answer, Err(Error::WalletRefusal { .. })),
            class,
            "{body}: {answer:?}"
        );
    }
}

/// The auth handshake's answer: the message's members as an array, in the
/// order the reader declares them, are no message, and none is delivered.
#[cfg(feature = "auth")]
#[tokio::test]
async fn an_auth_handshake_answer_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
    use bsv_rs::primitives::PrivateKey;
    use std::sync::{Arc, Mutex};
    let key = PrivateKey::from_hex(&format!("{:064x}", 42))
        .unwrap()
        .public_key();
    let message = AuthMessage::new(MessageType::InitialRequest, key);
    let object = serde_json::to_value(&message).unwrap();
    let array = serde_json::json!([
        object["version"],
        object["messageType"],
        object["identityKey"]
    ]);
    for (body, delivered) in [(array, 0), (object, 1)] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/.well-known/auth"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(body.to_string(), "application/json"),
            )
            .mount(&server)
            .await;
        let transport = SimplifiedFetchTransport::new(&server.uri());
        let seen = Arc::new(Mutex::new(0));
        let sink = seen.clone();
        transport.set_callback(Box::new(move |_| {
            *sink.lock().unwrap() += 1;
            Box::pin(async { Ok(()) })
        }));
        let answer = transport.send(&message).await;
        assert_eq!(answer.is_ok(), delivered == 1, "{body}: {answer:?}");
        assert_eq!(*seen.lock().unwrap(), delivered, "{body}");
    }
}

#[cfg(feature = "overlay")]
#[test]
fn a_host_reputation_record_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::overlay::HostReputationTracker;
    let entry = r#"{"host":"https://h.example","totalSuccesses":3,"totalFailures":1,"consecutiveFailures":0,"avgLatencyMs":12.5,"lastLatencyMs":10,"backoffUntil":0,"lastUpdatedAt":7,"lastError":null}"#;
    let tracker = HostReputationTracker::new();
    assert!(tracker.from_json(&format!(r#"{{"https://h.example":{entry}}}"#)));
    let read = tracker.snapshot("https://h.example").expect("the record");
    assert_eq!((read.total_successes, read.total_failures), (3, 1));
    // The same members as an array, in the struct's order: refused, and
    // nothing is loaded.
    let array = r#"["https://h.example",3,1,0,12.5,10,0,7,null]"#;
    let tracker = HostReputationTracker::new();
    assert!(!tracker.from_json(&format!(r#"{{"https://h.example":{array}}}"#)));
    assert!(tracker.snapshot("https://h.example").is_none());
}

/// An auth message's members as an array, in the order the reader declares
/// them (`version`, `messageType`, `identityKey`), and the message itself.
#[cfg(feature = "auth")]
fn auth_message_forms(
    message_type: bsv_rs::auth::MessageType,
) -> (
    bsv_rs::auth::AuthMessage,
    serde_json::Value,
    serde_json::Value,
) {
    use bsv_rs::auth::AuthMessage;
    use bsv_rs::primitives::PrivateKey;
    let key = PrivateKey::from_hex(&format!("{:064x}", 42))
        .unwrap()
        .public_key();
    let message = AuthMessage::new(message_type, key);
    let object = serde_json::to_value(&message).unwrap();
    let array = serde_json::json!([
        object["version"],
        object["messageType"],
        object["identityKey"]
    ]);
    (message, object, array)
}

/// The WebSocket transport: a message whose members stand in an array is
/// skipped and none is delivered; the object form after it is delivered.
/// The server sends the array first, so the one delivery is the object's.
#[cfg(feature = "websocket")]
#[tokio::test]
async fn a_websocket_message_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::auth::transports::Transport;
    use bsv_rs::auth::{MessageType, WebSocketTransport, WebSocketTransportOptions};
    use futures_util::{SinkExt, StreamExt};
    use std::sync::{Arc, Mutex};
    use tokio_tungstenite::tungstenite::Message;

    let (sent, _, _) = auth_message_forms(MessageType::General);
    let (_, _, array) = auth_message_forms(MessageType::InitialRequest);
    let (_, object, _) = auth_message_forms(MessageType::InitialResponse);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        // The client's own message first, then the two answers.
        drop(ws.next().await);
        ws.send(Message::text(array.to_string())).await.unwrap();
        ws.send(Message::text(object.to_string())).await.unwrap();
        // Held open until the test ends.
        drop(ws.next().await);
    });

    let transport = WebSocketTransport::new(WebSocketTransportOptions::new(&url)).unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    transport.set_callback(Box::new(move |message| {
        sink.lock().unwrap().push(message.message_type);
        let _ = tx.send(());
        Box::pin(async { Ok(()) })
    }));
    // `set_callback` registers through a spawned task: the send is refused
    // with no handler until it has run.
    let mut answer = transport.send(&sent).await;
    for _ in 0..1000 {
        if answer.is_ok() {
            break;
        }
        tokio::task::yield_now().await;
        answer = transport.send(&sent).await;
    }
    answer.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(600), rx.recv())
        .await
        .expect("a delivery")
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), [MessageType::InitialResponse]);
    server.abort();
}

/// The Socket.IO dispatch: an `authMessage` event whose message stands in an
/// array is skipped and none is delivered; the object form is delivered.
#[cfg(feature = "socketio")]
#[tokio::test]
async fn a_socketio_message_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::auth::transports::socketio::codec::{EngineIoPacket, SocketIoPacket};
    use bsv_rs::auth::transports::socketio::{run_dispatch, SocketIoFrameSource, SocketIoSink};
    use bsv_rs::auth::transports::TransportCallback;
    use bsv_rs::auth::MessageType;
    use std::sync::{Arc, Mutex};

    struct Frames(Vec<EngineIoPacket>);
    #[async_trait::async_trait]
    impl SocketIoFrameSource for Frames {
        async fn recv_engineio(&mut self) -> Result<EngineIoPacket, String> {
            if self.0.is_empty() {
                return Err("closed".into());
            }
            Ok(self.0.remove(0))
        }
    }
    struct Quiet;
    impl SocketIoSink for Quiet {
        fn send_socketio(&self, _: &SocketIoPacket) -> Result<(), String> {
            Ok(())
        }
    }

    let (_, _, array) = auth_message_forms(MessageType::InitialRequest);
    let (_, object, _) = auth_message_forms(MessageType::InitialResponse);
    let frames = [array, object]
        .iter()
        .map(|m| EngineIoPacket::Message(format!("2[\"authMessage\",{m}]")))
        .collect();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let callback: Arc<Mutex<Option<Box<TransportCallback>>>> =
        Arc::new(Mutex::new(Some(Box::new(
            move |m: bsv_rs::auth::AuthMessage| -> std::pin::Pin<
                Box<dyn std::future::Future<Output = bsv_rs::Result<()>> + Send>,
            > {
                sink.lock().unwrap().push(m.message_type);
                Box::pin(async { Ok(()) })
            },
        ))));
    run_dispatch(Frames(frames), Quiet, callback).await;
    assert_eq!(*seen.lock().unwrap(), [MessageType::InitialResponse]);
}

/// The HTTP JSON wallet's busy word: an error body whose members stand in an
/// array names no busy wallet.
#[cfg(feature = "wallet")]
#[tokio::test]
async fn a_wallet_busy_body_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::wallet::substrates::HttpWalletJson;
    use bsv_rs::Error;
    for (body, busy) in [
        ("[\"STORE_BUSY\",\"held\",null]", false),
        ("{\"code\":\"STORE_BUSY\",\"message\":\"held\"}", true),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/getHeight"))
            .respond_with(ResponseTemplate::new(400).set_body_raw(body, "application/json"))
            .expect(1)
            .mount(&server)
            .await;
        let wallet =
            HttpWalletJson::new(Some("fixtures.invalid".into()), Some(server.uri())).unwrap();
        let answer = wallet.get_height(None).await;
        assert_eq!(
            matches!(answer, Err(Error::WalletBusy { .. })),
            busy,
            "{body}: {answer:?}"
        );
    }
}

/// A local key-value store's value with an expiry: the envelope's members as
/// an array are no envelope, and the stored text is the value as written.
#[cfg(feature = "kvstore")]
#[tokio::test]
async fn a_stored_expiry_is_read_from_its_named_members_alone_1670() {
    use kvstore_tokens::{setup_holding, Store};
    // An expiry in 2100.
    for (stored, read) in [
        ("{\"v\":\"x\",\"e\":4102444800}", "x"),
        ("[\"x\",4102444800]", "[\"x\",4102444800]"),
    ] {
        let h = setup_holding(false, 1, stored).await;
        let Store::Local(store) = &h.store else {
            unreachable!("a local store")
        };
        assert_eq!(
            store.get("alpha", "missing").await.unwrap(),
            read,
            "{stored}"
        );
    }
}

/// A contact the 0.8 line stored: its record's members as an array are no
/// contact, and none is found; the object form is found.
#[cfg(feature = "identity")]
#[tokio::test]
async fn a_stored_08_contact_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::identity::{ContactsManager, ContactsManagerConfig};
    use bsv_rs::primitives::PrivateKey;
    use contacts_legacy_writer_1096::{old_tag, write_old_text_with_tag, OldContact};
    use contacts_replay_wallet::Basket;

    let identity_key = PrivateKey::from_bytes(&[3; 32])
        .unwrap()
        .public_key()
        .to_hex();
    let contact = OldContact {
        identity_key: identity_key.clone(),
        name: "alice".into(),
        avatar_url: None,
        added_at: 1_700_000_000_000,
        notes: None,
        tags: vec![],
        metadata: None,
    };
    let object = serde_json::to_vec(&contact).unwrap();
    let array = serde_json::to_vec(&serde_json::json!([
        identity_key,
        "alice",
        null,
        1_700_000_000_000_u64,
        null,
        [],
        null
    ]))
    .unwrap();
    for (plaintext, found) in [(array, 0), (object, 1)] {
        let wallet = Basket::new();
        let tag = old_tag(&wallet, &identity_key).await;
        write_old_text_with_tag(&wallet, &contact, plaintext, tag).await;
        let contacts = ContactsManager::new(wallet.clone(), ContactsManagerConfig::default())
            .list_contacts_with_refresh(false)
            .await
            .unwrap();
        assert_eq!(contacts.len(), found, "{contacts:?}");
    }
}

/// The HTTP auth transport's requested-certificates header on a general
/// response: the set's members as an array are no set, the response is
/// refused in the header's own refusal and nothing is delivered; the object
/// form is delivered with the set it names.
#[cfg(feature = "auth")]
#[tokio::test]
async fn a_requested_certificates_header_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::auth::transports::{headers, HttpRequest};
    use bsv_rs::auth::{MessageType, SimplifiedFetchTransport, Transport};
    use bsv_rs::Error;
    use std::sync::{Arc, Mutex};
    let certifier = "02".to_owned() + &"11".repeat(32);
    let (mut message, _, _) = auth_message_forms(MessageType::General);
    message.signature = Some(vec![48, 0]);
    message.payload = Some(
        HttpRequest {
            request_id: [7; 32],
            method: "POST".into(),
            path: "/sendMessage".into(),
            search: String::new(),
            headers: vec![],
            body: vec![],
        }
        .to_payload(),
    );
    for (header, delivered) in [
        (format!("[[\"{certifier}\"],{{}}]"), None),
        (
            format!("{{\"certifiers\":[\"{certifier}\"],\"types\":{{}}}}"),
            Some(vec![certifier.clone()]),
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/sendMessage"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"signed".to_vec())
                    .append_header(headers::VERSION, "0.1")
                    .append_header(headers::IDENTITY_KEY, message.identity_key.to_hex())
                    .append_header(headers::SIGNATURE, "3006020101020101")
                    .append_header(headers::REQUESTED_CERTIFICATES, header.as_str()),
            )
            .mount(&server)
            .await;
        let transport = SimplifiedFetchTransport::new(&server.uri());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        transport.set_callback(Box::new(move |m| {
            sink.lock()
                .unwrap()
                .push(m.requested_certificates.map(|r| r.certifiers));
            Box::pin(async { Ok(()) })
        }));
        let answer = transport.send(&message).await;
        let seen = std::mem::take(&mut *seen.lock().unwrap());
        if delivered.is_none() {
            assert!(
                matches!(&answer, Err(Error::AuthError(words)) if words.starts_with("Failed to parse x-bsv-auth-requested-certificates")),
                "{header}: {answer:?}"
            );
            assert!(seen.is_empty(), "{header}: {seen:?}");
        } else {
            assert!(answer.is_ok(), "{header}: {answer:?}");
            assert_eq!(seen, std::slice::from_ref(&delivered), "{header}");
        }
    }
}

/// An auth message's `requestedCertificates` member in a message body: the
/// set's members as an array are no message, refused at the handshake's
/// answer with nothing delivered; the object form is delivered.
#[cfg(feature = "auth")]
#[tokio::test]
async fn a_requested_certificates_member_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::auth::{MessageType, SimplifiedFetchTransport, Transport};
    use std::sync::{Arc, Mutex};
    let (message, object, _) = auth_message_forms(MessageType::InitialRequest);
    let with = |set: serde_json::Value| {
        let mut body = object.clone();
        body["requestedCertificates"] = set;
        body
    };
    for (body, delivered) in [
        (with(serde_json::json!([[], {}])), 0),
        (with(serde_json::json!({"certifiers": [], "types": {}})), 1),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/.well-known/auth"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(body.to_string(), "application/json"),
            )
            .mount(&server)
            .await;
        let transport = SimplifiedFetchTransport::new(&server.uri());
        let seen = Arc::new(Mutex::new(0));
        let sink = seen.clone();
        transport.set_callback(Box::new(move |_| {
            *sink.lock().unwrap() += 1;
            Box::pin(async { Ok(()) })
        }));
        let answer = transport.send(&message).await;
        assert_eq!(answer.is_ok(), delivered == 1, "{body}: {answer:?}");
        assert_eq!(*seen.lock().unwrap(), delivered, "{body}");
    }
}

/// A lookup answer of the formula form: a formula whose members stand in an
/// array is no formula, and the answer's formulas are read as none, as for
/// any `formulas` member that is not a list of formulas; the object form is
/// read.
#[cfg(feature = "overlay")]
#[tokio::test]
async fn a_lookup_formula_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::overlay::{
        HttpsOverlayLookupFacilitator, LookupAnswer, LookupQuestion, OverlayLookupFacilitator,
    };
    for (formula, read) in [
        (serde_json::json!(["ab.0", "f"]), 0),
        (serde_json::json!({"outpoint": "ab.0", "historyFn": "f"}), 1),
    ] {
        let server = MockServer::start().await;
        let body = serde_json::json!({"type": "formula", "formulas": [formula]});
        Mock::given(method("POST"))
            .and(path("/lookup"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(body.to_string(), "application/json"),
            )
            .mount(&server)
            .await;
        let answer = HttpsOverlayLookupFacilitator::new(true)
            .lookup(
                &server.uri(),
                &LookupQuestion::new("ls_test", serde_json::json!({})),
                None,
            )
            .await
            .unwrap();
        let LookupAnswer::Formula { formulas } = answer else {
            panic!("{body}: {answer:?}")
        };
        assert_eq!(formulas.len(), read, "{body}");
        if let Some(first) = formulas.first() {
            assert_eq!(
                (first.outpoint.as_str(), first.history_fn.as_str()),
                ("ab.0", "f")
            );
        }
    }
}

/// A lookup answer of the output-list form (#1673): an item whose members
/// stand in an array, a value for each in order, is no item, and the answer
/// is refused as an overlay error in the facilitator's words; the object
/// form is read. The facilitator reads an item's members by name into a map
/// of its own (`src/overlay/facilitators/lookup_answer.rs`), so this door
/// refused the array before the answer's type was read through a plain
/// struct, and refuses it now.
#[cfg(feature = "overlay")]
#[tokio::test]
async fn a_lookup_output_item_is_read_from_its_named_members_alone_1673() {
    use bsv_rs::overlay::{
        HttpsOverlayLookupFacilitator, LookupAnswer, LookupQuestion, OverlayLookupFacilitator,
    };
    for (body, read) in [
        (
            r#"{"type":"output-list","outputs":[[[1,2],0,null,null]]}"#,
            Err("Malformed lookup response: output 0 is not a JSON object"),
        ),
        (
            r#"{"type":"output-list","outputs":[{"beef":[1,2],"outputIndex":0}]}"#,
            Ok(1),
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/lookup"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&server)
            .await;
        let answer = HttpsOverlayLookupFacilitator::new(true)
            .lookup(
                &server.uri(),
                &LookupQuestion::new("ls_test", serde_json::json!({})),
                None,
            )
            .await;
        let said = match &answer {
            Ok(LookupAnswer::OutputList { outputs }) => Ok(outputs.len()),
            Err(bsv_rs::Error::OverlayError(words)) => Err(words.as_str()),
            other => panic!("{body}: {other:?}"),
        };
        assert_eq!(said, read, "{body}");
    }
}

/// A host reputation record read from a storage backend: an entry whose
/// members stand in an array is no record, and the stored text is read as
/// none, as for any stored text that is not the tracker's; the object form
/// is loaded.
#[cfg(feature = "overlay")]
#[test]
fn a_stored_host_reputation_record_is_read_from_its_named_members_alone_1670() {
    use bsv_rs::overlay::{HostReputationTracker, ReputationStorage};
    struct Stored(String);
    impl ReputationStorage for Stored {
        fn get(&self, _: &str) -> Option<String> {
            Some(self.0.clone())
        }
        fn set(&self, _: &str, _: &str) {}
        fn remove(&self, _: &str) {}
    }
    let object = r#"{"host":"https://h.example","totalSuccesses":3,"totalFailures":1,"consecutiveFailures":0,"avgLatencyMs":12.5,"lastLatencyMs":10,"backoffUntil":0,"lastUpdatedAt":7,"lastError":null}"#;
    let array = r#"["https://h.example",3,1,0,12.5,10,0,7,null]"#;
    for (entry, loaded) in [(array, None), (object, Some((3, 1)))] {
        let stored = format!(r#"{{"https://h.example":{entry}}}"#);
        let tracker = HostReputationTracker::with_storage(Box::new(Stored(stored.clone())));
        let read = tracker
            .snapshot("https://h.example")
            .map(|e| (e.total_successes, e.total_failures));
        assert_eq!(read, loaded, "{stored}");
    }
}
