//! #1490: the public signed header lists of a BRC-104 request and response
//! (`auth::transports::signed_request_headers`, `signed_response_headers`)
//! give the recorded signed bytes from each recorded message's raw headers,
//! handed over in shuffled orders and in mixed case, as a server without a
//! `Peer` holds them; every list they return is one the payload readers
//! read back (a signed name given twice refused, in the request reader's
//! words), and no other source of the auth clients or transports selects or
//! orders a signed header.
#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use bsv_rs::auth::transports::{
    signed_request_headers, signed_response_headers, HttpRequest, HttpResponse,
};
use bsv_rs::primitives::from_hex;
use bsv_rs::Error;
use serde_json::Value;

const MULTIPART_1081: &str = include_str!("vectors/auth_fetch_multipart_1081.json");
const AUTH_FETCH_423: &str = include_str!("vectors/auth_fetch_423.json");
const COLLATION_369: &str = include_str!("vectors/transport_header_collation_369.json");

/// Headers that no message signs, added beside the recorded ones: a server
/// hands over every header it received.
const UNSIGNED: [(&str, &str); 3] = [
    ("Accept", "text/plain"),
    ("X-BSV-Auth-Nonce", "not signed"),
    ("x-bsv-auth-request-id", "not signed"),
];

/// Every name with its ASCII letters in another case, and the list in an
/// order drawn from `seed`.
fn shuffled(headers: &[(String, String)], seed: u64) -> Vec<(String, String)> {
    let mut state = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    let mut out: Vec<(String, String)> = headers
        .iter()
        .enumerate()
        .map(|(n, (name, value))| {
            let name = name
                .chars()
                .enumerate()
                .map(|(i, c)| {
                    if (i + n + seed as usize).is_multiple_of(2) {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    }
                })
                .collect();
            (name, value.clone())
        })
        .collect();
    for i in (1..out.len()).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let j = (state >> 33) as usize % (i + 1);
        out.swap(i, j);
    }
    out
}

fn with_unsigned(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .cloned()
        .chain(
            UNSIGNED
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned())),
        )
        .collect()
}

fn pairs(object: &Value) -> Vec<(String, String)> {
    object
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, value)| (name.clone(), value.as_str().unwrap().to_owned()))
        .collect()
}

#[test]
fn the_request_list_gives_the_recorded_request_payloads_1490() {
    let vector: Value = serde_json::from_str(MULTIPART_1081).unwrap();
    let mut checked = 0;
    for case in vector["cases"].as_array().unwrap() {
        let recorded = from_hex(case["payload"].as_str().unwrap()).unwrap();
        let mut request = HttpRequest::from_payload(&recorded).unwrap();
        let raw = with_unsigned(&pairs(&case["headers"]));
        for seed in 0..8 {
            let built = signed_request_headers(shuffled(&raw, seed)).unwrap();
            assert_eq!(built, request.headers, "case {}, seed {seed}", case["name"]);
            request.headers = built;
            assert_eq!(request.to_payload(), recorded, "case {}", case["name"]);
            checked += 1;
        }
    }
    assert_eq!(checked, 11 * 8);
}

#[test]
fn the_request_list_gives_the_reference_clients_signed_headers_1490() {
    let vector: Value = serde_json::from_str(AUTH_FETCH_423).unwrap();
    let mut checked = 0;
    for case in vector["cases"].as_array().unwrap() {
        let Some(given) = case["options"].get("headers") else {
            continue;
        };
        // The general request the reference's client sent: its signed headers
        // stand ahead of the auth headers, in the order it signed them.
        let Some(sent) = case["requests"].as_array().unwrap().iter().find(|r| {
            !r["url"].as_str().unwrap().ends_with("/.well-known/auth") && r.get("headers").is_some()
        }) else {
            continue;
        };
        let expected: Vec<_> = pairs(&sent["headers"])
            .into_iter()
            .filter(|(name, _)| !name.starts_with("x-bsv-auth"))
            .collect();
        let raw = with_unsigned(&pairs(given));
        for seed in 0..8 {
            assert_eq!(
                signed_request_headers(shuffled(&raw, seed)).unwrap(),
                expected,
                "case {}, seed {seed}",
                case["name"]
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 2 * 8);
}

#[test]
fn the_response_list_gives_the_recorded_response_payloads_1490() {
    let vector: Value = serde_json::from_str(COLLATION_369).unwrap();
    let mut checked = 0;
    for case in vector["cases"].as_array().unwrap() {
        let raw: Vec<(String, String)> = serde_json::from_value(case["headers"].clone()).unwrap();
        let included: Vec<(String, String)> =
            serde_json::from_value(case["included_headers"].clone()).unwrap();
        let recorded = from_hex(case["payload_hex"].as_str().unwrap()).unwrap();
        let mut response = HttpResponse::from_payload(&recorded).unwrap();
        assert_eq!(response.headers, included, "case {}", case["name"]);
        let raw = with_unsigned(&raw);
        for seed in 0..8 {
            let built = signed_response_headers(shuffled(&raw, seed)).unwrap();
            assert_eq!(built, included, "case {}, seed {seed}", case["name"]);
            response.headers = built;
            assert_eq!(response.to_payload(), recorded, "case {}", case["name"]);
            checked += 1;
        }
    }
    assert_eq!(checked, 3 * 8);
}

#[test]
fn a_response_signs_no_content_type_and_a_request_signs_its_media_type_1490() {
    let given = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("X-Bsv-Z", " spaced "),
        ("Authorization", "t"),
    ];
    assert_eq!(
        signed_request_headers(given).unwrap(),
        [
            ("authorization".to_owned(), "t".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
            ("x-bsv-z".to_owned(), " spaced ".to_owned()),
        ]
    );
    assert_eq!(
        signed_response_headers(given).unwrap(),
        [
            ("authorization".to_owned(), "t".to_owned()),
            ("x-bsv-z".to_owned(), " spaced ".to_owned()),
        ]
    );
}

#[test]
fn a_signed_name_given_twice_is_refused_in_the_request_readers_words_1490() {
    let given = [("X-Bsv-B", "2"), ("x-bsv-a", "1"), ("x-bsv-b", "3")];
    let words = "Authenticated request contains duplicate header: x-bsv-b";
    assert_eq!(
        signed_request_headers(given).unwrap_err(),
        Error::AuthError(words.into())
    );
    assert_eq!(
        signed_response_headers(given).unwrap_err(),
        Error::AuthError(words.into())
    );
    // A name past 64 bytes is written as its length, one of 64 bytes whole
    // (#1671).
    for (length, shown) in [
        (64, format!("x-bsv-{}", "m".repeat(58))),
        (65, "a header name of 65 characters".to_owned()),
    ] {
        let name = format!("x-bsv-{}", "m".repeat(length - 6));
        let twice = [(name.as_str(), "1"), (name.as_str(), "2")];
        assert_eq!(
            signed_request_headers(twice).unwrap_err(),
            Error::AuthError(format!(
                "Authenticated request contains duplicate header: {shown}"
            ))
        );
    }
    // A content type given twice is a request's refusal and not a response's,
    // which signs none.
    let twice = [("Content-Type", "a/b"), ("content-type", "c/d")];
    assert!(signed_request_headers(twice).is_err());
    assert_eq!(signed_response_headers(twice).unwrap(), []);
    // A name no rule signs is left out however often it is given.
    let unsigned = [("Accept", "a"), ("accept", "b"), ("", "c"), ("", "d")];
    assert_eq!(signed_request_headers(unsigned).unwrap(), []);
}

/// A name that begins with `content-type` and is not `content-type`
/// (`Content-Type-Options`) is no content type: a request's list leaves it
/// out with every other unsigned header, as the reference's server does
/// (`authMiddlewareHelpers.ts:120-131` at `ts-stack@57c5f130`, the name
/// `content-type` alone), and a response's list leaves it out as it leaves
/// out the content type itself (#1501).
#[test]
fn a_name_beginning_with_content_type_is_no_content_type_1501() {
    let given = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Type-Options", "nosniff"),
        ("content-typex", "a/b"),
        ("X-Bsv-A", "1"),
    ];
    assert_eq!(
        signed_request_headers(given).unwrap(),
        [
            ("content-type".to_owned(), "application/json".to_owned()),
            ("x-bsv-a".to_owned(), "1".to_owned()),
        ]
    );
    assert_eq!(
        signed_response_headers(given).unwrap(),
        [("x-bsv-a".to_owned(), "1".to_owned())]
    );
    // Beside the content type, such a name is no second content type: the
    // list is not refused as one name given twice.
    let beside = [("content-type", "a/b"), ("content-type-x", "c/d")];
    assert_eq!(
        signed_request_headers(beside).unwrap(),
        [("content-type".to_owned(), "a/b".to_owned())]
    );
    // Alone, it is left out.
    assert_eq!(
        signed_request_headers([("Content-Type-Options", "nosniff")]).unwrap(),
        []
    );
}

/// The names and values the generated header sets are drawn from: case
/// variants of one name, every class of the rule, the content type's three
/// shapes, an empty name, and text past ASCII.
const NAMES: [&str; 14] = [
    "x-bsv-a",
    "X-BSV-A",
    "x-bsv-b",
    "X-Bsv-Payment",
    "authorization",
    "Authorization",
    "content-type",
    "Content-Type",
    "content-typex",
    "x-bsv-auth-nonce",
    "accept",
    "",
    "x-bsv-\u{e9}",
    "x-bsv-_",
];
const VALUES: [&str; 7] = [
    "",
    "v",
    " v ",
    "multipart/form-data; boundary=x",
    "application/json ; charset=utf-8",
    "\u{fc}",
    "a;b",
];

/// The plain definition, sharing no code with the functions: the signed
/// lower-cased names of the given headers, and whether one stands twice.
fn oracle(given: &[(String, String)], request: bool) -> (Vec<String>, bool) {
    let mut names: Vec<String> = given
        .iter()
        .map(|(name, _)| name.to_lowercase())
        .filter(|name| {
            let signed = (name.starts_with("x-bsv-") && !name.starts_with("x-bsv-auth"))
                || name == "authorization";
            signed || (request && name == "content-type")
        })
        .collect();
    let count = names.len();
    names.sort();
    names.dedup();
    let repeated = names.len() != count;
    (names, repeated)
}

#[test]
fn every_list_the_functions_return_is_one_the_readers_read_back_1490() {
    let mut state: u64 = 0x1490;
    let mut next = |bound: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % bound
    };
    let (mut refused, mut read) = (0, 0);
    for _ in 0..4000 {
        let given: Vec<(String, String)> = (0..next(7))
            .map(|_| {
                (
                    NAMES[next(NAMES.len())].to_owned(),
                    VALUES[next(VALUES.len())].to_owned(),
                )
            })
            .collect();
        for request in [true, false] {
            let (names, repeated) = oracle(&given, request);
            let built = if request {
                signed_request_headers(given.iter().map(|(n, v)| (n, v)))
            } else {
                signed_response_headers(given.iter().map(|(n, v)| (n, v)))
            };
            let list = match built {
                Err(error) => {
                    assert!(repeated, "refused with no name twice: {given:?} {error}");
                    refused += 1;
                    continue;
                }
                Ok(list) => list,
            };
            assert!(!repeated, "a name twice kept: {given:?} {list:?}");
            let mut held: Vec<String> = list.iter().map(|(name, _)| name.clone()).collect();
            assert!(held.iter().all(|name| !name.is_empty()));
            assert!(held.iter().all(|name| *name == name.to_lowercase()));
            held.sort();
            assert_eq!(held, names, "{given:?}");
            if request {
                let written = HttpRequest {
                    request_id: [1; 32],
                    method: "POST".into(),
                    path: "/p".into(),
                    search: String::new(),
                    headers: list,
                    body: b"b".to_vec(),
                };
                let back = HttpRequest::from_payload(&written.to_payload()).unwrap();
                assert_eq!(back.headers, written.headers, "{given:?}");
            } else {
                let written = HttpResponse {
                    request_id: [1; 32],
                    status: 200,
                    headers: list,
                    body: b"b".to_vec(),
                };
                let back = HttpResponse::from_payload(&written.to_payload()).unwrap();
                assert_eq!(back.headers, written.headers, "{given:?}");
            }
            read += 1;
        }
    }
    // The alphabet reaches both answers often.
    assert!(
        refused > 1000 && read > 1000,
        "{refused} refused, {read} read"
    );
}

#[test]
fn a_refused_list_is_refused_in_the_words_the_reader_gives_its_payload_1490() {
    // The list kept as it was before the refusal (the name twice, in the signed
    // order), written and read: the reader's refusal is the function's.
    let given = [("x-bsv-a", "1"), ("authorization", "t"), ("X-BSV-A", "2")];
    let kept = vec![
        ("authorization".to_owned(), "t".to_owned()),
        ("x-bsv-a".to_owned(), "1".to_owned()),
        ("x-bsv-a".to_owned(), "2".to_owned()),
    ];
    let written = HttpRequest {
        request_id: [1; 32],
        method: "GET".into(),
        path: "/".into(),
        search: String::new(),
        headers: kept,
        body: Vec::new(),
    };
    assert_eq!(
        HttpRequest::from_payload(&written.to_payload()).unwrap_err(),
        signed_request_headers(given).unwrap_err()
    );
}

#[test]
fn no_other_auth_source_selects_or_orders_a_signed_header_1490() {
    let mut found = Vec::new();
    let mut dirs = vec![
        std::path::PathBuf::from("src/auth/clients"),
        std::path::PathBuf::from("src/auth/transports"),
    ];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            if path.extension().is_none_or(|e| e != "rs")
                || path.ends_with("http/signed_headers.rs")
                || path.ends_with("http/general.rs")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (n, line) in text.lines().enumerate() {
                if [
                    "sort_field_names",
                    "starts_with(\"x-bsv-",
                    "starts_with(\"content-type",
                ]
                .iter()
                .any(|w| line.contains(w))
                {
                    found.push(format!("{}:{}", path.display(), n + 1));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "a second copy of the signed header rule: {found:?}"
    );
}
