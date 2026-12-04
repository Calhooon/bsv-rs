//! #1071: an empty 2xx reply to a non-initial handshake message completes the
//! send. Only an initialRequest must be answered; for every other message the
//! reference's `SimplifiedFetchTransport` completes the send without reading a
//! reply (`ts-stack@57c5f130` `SimplifiedFetchTransport.ts:157-181`) and
//! go-sdk allows an empty 2xx body (`go-sdk@2a6559f4`
//! `auth/transports/simplified_http_transport.go:117-173`). A non-empty body
//! is still parsed, a non-2xx answer still refused and an empty answer to an
//! initialRequest still an error. Every exchange uses a wiremock ephemeral port.
#![cfg(all(feature = "auth", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::Error;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn key(scalar: u64) -> bsv_rs::PublicKey {
    PrivateKey::from_hex(&format!("{scalar:064x}"))
        .unwrap()
        .public_key()
}

/// Sends one message of `kind` to a host answering `status` with `body`, and
/// returns the send's result and the messages handed to the callback.
async fn exchange(
    kind: MessageType,
    status: u16,
    body: Vec<u8>,
) -> (bsv_rs::Result<()>, Vec<AuthMessage>) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/.well-known/auth"))
        .respond_with(ResponseTemplate::new(status).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;
    let transport = SimplifiedFetchTransport::new(&server.uri());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    transport.set_callback(Box::new(move |message| {
        sink.lock().unwrap().push(message);
        Box::pin(async { Ok(()) })
    }));
    let result = transport.send(&AuthMessage::new(kind, key(7))).await;
    let messages = std::mem::take(&mut *seen.lock().unwrap());
    server.verify().await;
    (result, messages)
}

#[tokio::test]
async fn an_empty_200_reply_to_a_certificate_response_completes_the_send_1071() {
    let (result, messages) = exchange(MessageType::CertificateResponse, 200, Vec::new()).await;
    assert_eq!(result, Ok(()));
    assert!(messages.is_empty(), "nothing to dispatch: {messages:?}");
}

#[tokio::test]
async fn an_empty_2xx_reply_to_every_non_initial_handshake_message_completes_the_send_1071() {
    for kind in [
        MessageType::InitialResponse,
        MessageType::CertificateRequest,
        MessageType::CertificateResponse,
    ] {
        for status in [200, 202, 204] {
            let (result, messages) = exchange(kind, status, Vec::new()).await;
            assert_eq!(result, Ok(()), "{kind} answered {status}");
            assert!(messages.is_empty(), "{kind} answered {status}");
        }
    }
}

#[tokio::test]
async fn an_empty_200_reply_to_an_initial_request_is_still_an_error_1071() {
    let (result, messages) = exchange(MessageType::InitialRequest, 200, Vec::new()).await;
    assert_eq!(
        result,
        Err(Error::AuthError("Unexpected end of JSON input".into()))
    );
    assert!(messages.is_empty());
}

#[tokio::test]
async fn a_non_empty_reply_to_a_certificate_response_is_still_parsed_1071() {
    // A body that is not JSON is refused in the parser's words.
    let (result, messages) =
        exchange(MessageType::CertificateResponse, 200, b"not json".to_vec()).await;
    assert!(
        matches!(&result, Err(Error::AuthError(_))),
        "a malformed body is refused: {result:?}"
    );
    assert!(messages.is_empty());

    // A body of one byte of white space is no empty body: parsed and refused.
    let (result, _) = exchange(MessageType::CertificateResponse, 200, b" ".to_vec()).await;
    assert_eq!(
        result,
        Err(Error::AuthError("Unexpected end of JSON input".into()))
    );

    // A message in the body is handed to the callback.
    let reply = AuthMessage::new(MessageType::CertificateRequest, key(8));
    let (result, messages) = exchange(
        MessageType::CertificateResponse,
        200,
        serde_json::to_vec(&reply).unwrap(),
    )
    .await;
    assert_eq!(result, Ok(()));
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].message_type, MessageType::CertificateRequest);
    assert_eq!(messages[0].identity_key, key(8));
}

#[tokio::test]
async fn an_empty_non_2xx_reply_to_a_certificate_response_is_still_refused_1071() {
    let (result, messages) = exchange(MessageType::CertificateResponse, 400, Vec::new()).await;
    assert!(
        matches!(&result, Err(Error::AuthError(text)) if text.contains("Received HTTP 400")),
        "{result:?}"
    );
    assert!(messages.is_empty());
}
