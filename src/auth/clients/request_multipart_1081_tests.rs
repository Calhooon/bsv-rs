#![cfg(test)]
//! #1081: a `multipart/form-data` content type is signed whole, boundary and
//! parameters included, and every other type by its media type, as the
//! reference's `authenticatedContentType` does (`ts-stack@57c5f130`
//! `packages/sdk/src/auth/clients/AuthFetch.ts:742-743`,
//! `packages/sdk/src/auth/utils/paymentTransport.ts:84-90`). The expected
//! bytes are the reference's own `serializeRequest`, recorded by
//! `tests/support/auth_fetch_multipart_1081.mjs`.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use super::*;
use crate::primitives::from_hex;

const VECTOR: &str = include_str!("../../../tests/vectors/auth_fetch_multipart_1081.json");

fn cases() -> Vec<serde_json::Value> {
    let vector: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    vector["cases"].as_array().unwrap().clone()
}

fn payload_of(case: &serde_json::Value) -> Vec<u8> {
    let vector: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let url = url::Url::parse(vector["url"].as_str().unwrap()).unwrap();
    let headers = case["headers"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
        .collect::<Vec<(String, String)>>();
    let options = AuthFetchOptions::default()
        .with_method(case["method"].as_str().map(str::to_owned))
        .with_headers(headers)
        .with_body(case["body"].as_str().map(|hex| from_hex(hex).unwrap()));
    serialize(&url, &options).unwrap()
}

#[test]
fn a_multipart_content_type_is_signed_whole_with_its_boundary_1081() {
    let mut seen = 0;
    for case in cases() {
        let expected = from_hex(case["payload"].as_str().unwrap()).unwrap();
        // The request ID is random per request; the reference's was fixed.
        assert_eq!(
            payload_of(&case)[32..],
            expected[32..],
            "case {}",
            case["name"]
        );
        seen += 1;
    }
    assert_eq!(seen, 11);
}

#[test]
fn only_multipart_form_data_keeps_its_parameters_1081() {
    for (value, expected) in [
        (
            "multipart/form-data; boundary=b",
            "multipart/form-data; boundary=b",
        ),
        (
            "MULTIPART/FORM-DATA;boundary=b",
            "MULTIPART/FORM-DATA;boundary=b",
        ),
        (
            " multipart/form-data ; boundary=b ",
            " multipart/form-data ; boundary=b ",
        ),
        ("multipart/mixed; boundary=b", "multipart/mixed"),
        ("multipart/form-datax; boundary=b", "multipart/form-datax"),
        ("application/json; charset=utf-8", "application/json"),
    ] {
        let mut options = AuthFetchOptions::default();
        options.headers.insert("content-type".into(), value.into());
        assert_eq!(
            included_headers(&options).unwrap(),
            [("content-type".into(), expected.into())],
            "{value}"
        );
    }
}

/// Stated, older than #1081: a header name beginning with `content-type` is
/// read as the content type, as at the pin `ts-stack@edf6e03`
/// (`AuthFetch.ts:591`), where the head takes the name `content-type` alone
/// (`AuthFetch.ts:742-747`).
#[test]
fn a_content_type_prefixed_name_is_taken_as_the_content_type_stated_1081() {
    let mut options = AuthFetchOptions::default();
    options.headers.insert(
        "content-type-x".into(),
        "multipart/form-data; boundary=b".into(),
    );
    assert_eq!(
        included_headers(&options).unwrap(),
        [(
            "content-type-x".into(),
            "multipart/form-data; boundary=b".into()
        )]
    );
}
