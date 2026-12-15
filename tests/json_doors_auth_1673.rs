//! The auth message's certificate members are read by their members' names
//! alone (#1670): a certificate, or a requested-certificates set, whose
//! members stand in a JSON array is refused at the door. Each test sends a
//! value for every member, in order, and asserts what `serde_json`'s own
//! reader reads of the same bytes: it takes the requested-certificates set
//! as an array, and refuses a certificate of a message as an array too (a
//! `VerifiableCertificate` flattens its certificate, so it is read from an
//! object alone by either reader).
//!
//! Run with: `cargo test --features "auth,http" --test json_doors_auth_1673`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
#![cfg(all(feature = "auth", feature = "http"))]

use bsv_rs::auth::{
    AuthMessage, Certificate, MessageType, RequestedCertificateSet, SimplifiedFetchTransport,
    Transport, VerifiableCertificate,
};
use bsv_rs::primitives::{PrivateKey, PublicKey};
use bsv_rs::Error;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Does `serde_json`'s own reader take `text` as a `T`? The lint that keeps
/// the library on its one reader is the library's alone: here it is the
/// other reader the test compares with.
#[allow(clippy::disallowed_methods)]
fn json_crate_takes<T: serde::de::DeserializeOwned>(text: &str) -> bool {
    serde_json::from_str::<T>(text).is_ok()
}

fn key() -> PublicKey {
    PrivateKey::from_hex(&format!("{:064x}", 42))
        .unwrap()
        .public_key()
}

/// A certificate's members, in the order its reader declares them (`type`,
/// `serialNumber`, `subject`, `certifier`, `revocationOutpoint`, `fields`;
/// `signature` a default), as an array.
fn certificate_as_array() -> Value {
    let written = serde_json::to_value(Certificate::new([1; 32], [2; 32], key(), key())).unwrap();
    let names = [
        "type",
        "serialNumber",
        "subject",
        "certifier",
        "revocationOutpoint",
        "fields",
    ];
    Value::Array(names.iter().map(|n| written[n].clone()).collect())
}

/// The handshake's answer, `body`, to an initial request: what the transport
/// answers, and how many messages it delivered.
async fn handshake(body: &Value) -> (bsv_rs::Result<()>, usize) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/.well-known/auth"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body.to_string(), "application/json"))
        .mount(&server)
        .await;
    let transport = SimplifiedFetchTransport::new(&server.uri());
    let seen = Arc::new(Mutex::new(0));
    let sink = seen.clone();
    transport.set_callback(Box::new(move |_| {
        *sink.lock().unwrap() += 1;
        Box::pin(async { Ok(()) })
    }));
    let answer = transport
        .send(&AuthMessage::new(MessageType::InitialRequest, key()))
        .await;
    let delivered = *seen.lock().unwrap();
    (answer, delivered)
}

/// An auth message's `certificates` member in a handshake's answer: a
/// certificate whose members stand in an array is no message, refused in the
/// reader's words with nothing delivered, as `serde_json` refuses it; an
/// empty list is delivered.
#[tokio::test]
async fn a_certificates_member_is_read_from_its_named_members_alone_1670() {
    let object =
        serde_json::to_value(AuthMessage::new(MessageType::InitialResponse, key())).unwrap();
    let with = |certificates: Value| {
        let mut body = object.clone();
        body["certificates"] = certificates;
        body
    };
    let certificates = json!([certificate_as_array()]);
    assert!(json_crate_takes::<Vec<Certificate>>(
        &certificates.to_string()
    ));
    assert!(!json_crate_takes::<Vec<VerifiableCertificate>>(
        &certificates.to_string()
    ));
    let (answer, delivered) = handshake(&with(certificates)).await;
    assert!(
        matches!(&answer, Err(Error::AuthError(words))
            if words.contains("certificates: invalid type: sequence, expected struct VerifiableCertificate")),
        "{answer:?}"
    );
    assert_eq!(delivered, 0);
    let (answer, delivered) = handshake(&with(json!([]))).await;
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(delivered, 1);
}

/// A message whose `certificates` or `requestedCertificates` text is
/// `text`, beside a value, serialized: the carried text is sent while it
/// reads back to the value, and a text whose struct places hold arrays reads
/// back to nothing, so the value's own serialization is sent.
fn sent(member: &str, text: &str) -> String {
    use serde_json::value::RawValue;
    let mut message = AuthMessage::new(MessageType::CertificateRequest, key());
    let text = Some(RawValue::from_string(text.to_owned()).unwrap());
    if member == "certificates" {
        message.certificates = Some(Vec::new());
        message.certificates_text = text;
    } else {
        message.requested_certificates = Some(RequestedCertificateSet::default());
        message.requested_certificates_text = text;
    }
    serde_json::to_string(&message).unwrap()
}

/// An auth message's carried `certificates` text: a certificate whose
/// members stand in an array does not read back, as `serde_json` does not
/// read it, and the value is sent; a text that reads back is sent as carried.
#[test]
fn a_carried_certificates_text_is_read_from_its_named_members_alone_1670() {
    let array = json!([certificate_as_array()]).to_string();
    assert!(!json_crate_takes::<Vec<VerifiableCertificate>>(&array));
    let refused = sent("certificates", &array);
    assert!(refused.contains(r#""certificates":[]"#), "{refused}");
    let kept = sent("certificates", "[ ]");
    assert!(kept.contains(r#""certificates":[ ]"#), "{kept}");
}

/// An auth message's carried `requestedCertificates` text: the set's members
/// as an array (`certifiers`, `types`) do not read back, and the value is
/// sent; a text that reads back is sent as carried.
#[test]
fn a_carried_requested_certificates_text_is_read_from_its_named_members_alone_1670() {
    assert!(json_crate_takes::<RequestedCertificateSet>("[[],{}]"));
    let refused = sent("requestedCertificates", "[[],{}]");
    assert!(
        refused.contains(r#""requestedCertificates":{"certifiers":[],"types":{}}"#),
        "{refused}"
    );
    let kept = sent("requestedCertificates", r#"{"types":{},"certifiers":[]}"#);
    assert!(
        kept.contains(r#""requestedCertificates":{"types":{},"certifiers":[]}"#),
        "{kept}"
    );
}
