#![cfg(test)]
//! #1488: the client's preparation and limits against the reference's
//! recording (`tests/vectors/payment_multipart_1488.json`, written by
//! `tests/support/payment_multipart_1488.mjs`); the builder and the reader
//! are held through the public doors by `tests/payment_multipart_1488.rs`.

use super::*;
use crate::primitives::SeededIndexMap;
use serde_json::Value;

const VECTOR: &str = include_str!("../../../tests/vectors/payment_multipart_1488.json");

fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

fn bytes(value: &Value) -> Option<Vec<u8>> {
    value
        .as_str()
        .map(|text| crate::primitives::from_hex(text).unwrap())
}

fn limits(given: &Value) -> PaymentTransportLimits {
    let read = |name: &str, default: usize| {
        given[name]
            .as_u64()
            .map_or(default, |n| usize::try_from(n).unwrap())
    };
    PaymentTransportLimits::default()
        .with_max_payment_header_bytes(read(
            "maxPaymentHeaderBytes",
            DEFAULT_MAX_PAYMENT_HEADER_BYTES,
        ))
        .with_max_request_header_bytes(read(
            "maxRequestHeaderBytes",
            DEFAULT_MAX_REQUEST_HEADER_BYTES,
        ))
        .with_max_payment_bytes(read("maxPaymentBytes", DEFAULT_MAX_PAYMENT_BYTES))
        .with_max_body_bytes(read("maxBodyBytes", DEFAULT_MAX_BODY_BYTES))
}

#[test]
fn the_limits_are_checked_as_the_reference_checks_them_1488() {
    let vector = vector();
    for case in vector["limits"].as_array().unwrap() {
        let got = limits(&case["given"]).check();
        match case["outcome"]["error"]["message"].as_str() {
            Some(words) => assert_eq!(
                got,
                Err(crate::Error::AuthError(words.into())),
                "{}",
                case["name"]
            ),
            None => assert_eq!(got, Ok(()), "{}", case["name"]),
        }
    }
}

#[test]
fn a_paid_request_is_prepared_as_the_reference_prepares_it_1488() {
    let vector = vector();
    let boundary = vector["prepare_boundary"].as_str().unwrap();
    let cases = vector["prepare"].as_array().unwrap();
    assert_ne!(cases.as_slice(), <[serde_json::Value; 0]>::default());
    for case in cases {
        let name = &case["name"];
        let headers: SeededIndexMap<String, String> = case["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        let offered = case["transports"].as_str().unwrap();
        let transports = (
            offered.split(',').any(|t| t == "header"),
            offered.split(',').any(|t| t == "multipart"),
        );
        let got = prepare_payment_transport(
            case["payment_json"].as_str().unwrap(),
            case["method"].as_str().unwrap(),
            &headers,
            bytes(&case["body"]).as_deref(),
            transports,
            &limits(&case["limits"]),
            boundary,
        );
        let outcome = &case["outcome"];
        match got {
            Ok(prepared) => {
                let ok = &outcome["ok"];
                assert!(ok.is_object(), "{name}: the reference refused, {outcome}");
                assert_eq!(prepared.multipart, ok["transport"] == "multipart", "{name}");
                let expected: Vec<(String, String)> = ok["headers"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
                    .collect();
                let mut got: Vec<_> = prepared.headers.into_iter().collect();
                let mut expected = expected;
                got.sort();
                expected.sort();
                assert_eq!(got, expected, "{name}");
                assert_eq!(prepared.body, bytes(&ok["body"]), "{name}");
            }
            Err(error) => {
                assert_eq!(
                    error.message(),
                    outcome["error"]["message"].as_str().unwrap_or("<accepted>"),
                    "{name}"
                );
                assert_eq!(error.code(), outcome["error"]["code"], "{name}");
            }
        }
    }
}
