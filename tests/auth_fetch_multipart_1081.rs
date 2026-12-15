//! #1081: `AuthFetch` signs a `multipart/form-data` content type whole and sends
//! it so, boundary and parameters included, as the reference's
//! `authenticatedContentType` does (`ts-stack@57c5f130`
//! `packages/sdk/src/auth/clients/AuthFetch.ts:742-743`,
//! `packages/sdk/src/auth/utils/paymentTransport.ts:84-90`); every other type
//! by its media type, as before. The signed bytes against the reference's own
//! serializer are `src/auth/clients/request_multipart_1081_tests.rs`'.
#![cfg(all(feature = "auth", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test assertions.
#[path = "support/auth_fetch_423/mod.rs"]
mod support;
use bsv_rs::auth::clients::AuthFetchOptions;
use bsv_rs::auth::transports::HttpRequest;
use bsv_rs::auth::MessageType;
use support::Environment;

#[tokio::test]
async fn a_multipart_request_is_signed_and_sent_with_its_boundary_1081() {
    let env = Environment::new("plain").await;
    let body = b"--b\r\ncontent-disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--\r\n".to_vec();
    let options = AuthFetchOptions::default()
        .with_method(Some("POST".into()))
        .with_headers(
            std::iter::once((
                "Content-Type".to_string(),
                "multipart/form-data; boundary=b".to_string(),
            ))
            .collect::<Vec<(String, String)>>(),
        )
        .with_body(Some(body.clone()));
    let response = env.client.fetch(&env.url(), options).await.unwrap();
    assert!(response.ok());

    let sent = env.sent.lock().unwrap().clone();
    let general = sent
        .iter()
        .find(|m| m.message_type == MessageType::General)
        .expect("a general message");
    let signed = HttpRequest::from_payload(general.payload.as_ref().unwrap()).unwrap();
    assert_eq!(
        signed.headers,
        [(
            "content-type".to_string(),
            "multipart/form-data; boundary=b".to_string()
        )]
    );

    let requests = env.mock.received_requests().await.unwrap();
    let request = requests.last().unwrap();
    assert_eq!(
        request.headers["content-type"],
        "multipart/form-data; boundary=b"
    );
    assert_eq!(request.body, body);
}

fn post(content_type: &str, body: Vec<u8>) -> AuthFetchOptions {
    AuthFetchOptions::default()
        .with_method(Some("POST".into()))
        .with_headers(
            std::iter::once(("Content-Type".to_string(), content_type.to_string())).collect::<Vec<(
                String,
                String,
            )>>(
            ),
        )
        .with_body(Some(body))
}

/// The whole multipart value reaches the transport's UTF-8 check, as the
/// head's does (`SimplifiedFetchTransport.ts:228-235` at `ts-stack@57c5f130`):
/// a boundary naming `text/plain` over a body that is not UTF-8 is refused
/// before the general message is sent.
#[tokio::test]
async fn a_multipart_boundary_naming_text_plain_over_a_binary_body_is_refused_1081() {
    let env = Environment::new("plain").await;
    let refused = env
        .client
        .fetch(
            &env.url(),
            post("multipart/form-data; boundary=text/plain", vec![0xff]),
        )
        .await;
    assert_eq!(
        support::words(refused),
        "The encoded data was not valid for encoding utf-8"
    );
    let sent = env.sent.lock().unwrap().clone();
    assert!(sent.iter().all(|m| m.message_type != MessageType::General));
}
