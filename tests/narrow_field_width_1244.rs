//! A 64-bit value a reader takes from outside is judged at full width against
//! its field's stated type before it is narrowed, on every target, so a value
//! past the field is refused in the field's own words rather than folded to its
//! low bits. Two doors read such a value into a fixed narrower field:
//!
//! * the wallet HTTP-JSON substrate's `WalletInterface::get_height` reads the
//!   `getHeight` answer's `u64` height into `GetHeightResult`'s `u32` field, and
//!   refuses a value past `u32` with the same words the `WalletClient` door uses
//!   (`wallet height exceeds u32`);
//! * the authenticated transport's `HttpResponse::from_payload` reads the status
//!   varint into a `u16` status field, and refuses a value past `u16`.
//!
//! Run with:
//! `cargo test --features "auth,http" --test narrow_field_width_1244`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg(all(feature = "auth", feature = "http"))]

use bsv_rs::auth::transports::http::HttpResponse;
use bsv_rs::wallet::substrates::HttpWalletJson;
use bsv_rs::wallet::*;
use bsv_rs::Error;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// A wallet that serves the given JSON for `getHeight`.
async fn height_wallet(answer: serde_json::Value) -> (MockServer, HttpWalletJson) {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/getHeight"))
        .respond_with(ResponseTemplate::new(200).set_body_json(answer))
        .mount(&server)
        .await;
    let wallet = HttpWalletJson::new(Some("app.example.com".into()), Some(server.uri()))
        .expect("the substrate is configured");
    (server, wallet)
}

#[tokio::test]
async fn a_served_wallet_height_past_u32_is_refused_before_the_narrowing_1244() {
    // The getHeight answer's height is bounded to [1, u32::MAX] at full width by
    // the response validator, so an out-of-range height is refused there and the
    // trait door's narrowing never folds it. The door's conversion is checked
    // (the same `wallet height exceeds u32` the client door answers) for the
    // same field read through either door.
    let (_server, wallet) = height_wallet(serde_json::json!({ "height": 4_294_967_296u64 })).await;
    let err = WalletInterface::get_height(&wallet, Some("app.example.com"))
        .await
        .expect_err("a height past u32 is refused");
    assert_eq!(
        err,
        Error::WalletError(
            "Invalid getHeight result height: expected an integer from 1 to 4294967295".to_string()
        )
    );
}

#[tokio::test]
async fn a_served_wallet_height_within_u32_is_returned_1244() {
    // The field's full domain is held unchanged: no valid height is refused.
    let (_server, wallet) = height_wallet(serde_json::json!({ "height": 800_000u64 })).await;
    let result = WalletInterface::get_height(&wallet, Some("app.example.com"))
        .await
        .expect("a height within u32 is returned");
    assert_eq!(result.height, 800_000);
}

/// A response payload: a 32-byte request id, the status varint, a zero header
/// count and a zero body length, so the reader reaches the end with no trailing
/// bytes. Only `status` varies.
fn response_payload(status_varint: &[u8]) -> Vec<u8> {
    let mut payload = vec![0u8; 32];
    payload.extend_from_slice(status_varint);
    payload.push(0x00); // header count
    payload.push(0x00); // body length
    payload
}

#[test]
fn an_authenticated_response_status_past_u16_is_refused_1244() {
    // 65536 as a 4-byte varint: one past the u16 status field, so the checked
    // conversion refuses it in the field's own words.
    let payload = response_payload(&[0xFE, 0x00, 0x00, 0x01, 0x00]);
    let err = HttpResponse::from_payload(&payload).expect_err("a status past u16 has no form");
    assert_eq!(
        err,
        Error::AuthError("authenticated response status out of range: 65536".to_string())
    );
}

#[test]
fn an_authenticated_response_status_sentinel_is_refused_1244() {
    // The 0xFF varint prefix with eight 0xFF bytes is the reader's missing-field
    // sentinel, which decodes to -1 (an i64): no u16 status, so the checked
    // conversion refuses it, naming the full-width value.
    let payload = response_payload(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    let err = HttpResponse::from_payload(&payload).expect_err("the sentinel status has no form");
    assert_eq!(
        err,
        Error::AuthError("authenticated response status out of range: -1".to_string())
    );
}

#[test]
fn an_authenticated_response_status_within_u16_reads_back_1244() {
    // The field's full domain is held unchanged: the largest u16 status reads back.
    let payload = response_payload(&[0xFE, 0xFF, 0xFF, 0x00, 0x00]);
    let response = HttpResponse::from_payload(&payload).expect("a status within u16 reads back");
    assert_eq!(response.status, u16::MAX);
}
