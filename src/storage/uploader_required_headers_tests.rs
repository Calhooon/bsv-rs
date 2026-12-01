//! The upload route's required headers are validated as the reference's
//! uploader validates them, before any of them is sent (`ts-stack@57c5f13`
//! `packages/sdk/src/storage/StorageUploader.ts:245-300`, `validateUploadHeaders`,
//! called at `:405-408`; `providerRecord`, `:163-172`): an unsafe name, a
//! `content-length` other than the file's size, a value that is no string or
//! carries a CR or LF, more than 64 KiB of names and values and a member that
//! is no object are refused in the reference's words with no PUT sent; the
//! names kept are lowercased, one value a name, the later in a JavaScript
//! object's walk order.
//!
//! Each answer is written as raw JSON text, so its member order is the
//! test's own.
//!
//! Moved from `tests/storage_upload_required_headers.rs` when #1066 landed on
//! `beta`: `StorageUploader::new` refuses a storage URL that is not a public `https:` origin, as the
//! reference's constructor does, so these tests build the uploader through
//! its crate-private `holding`, which takes the server's `http:` loopback URL.

#![cfg(test)]

use super::{StorageUploader, StorageUploaderConfig};
use crate::storage::UploadableFile;
use crate::Error;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The file uploaded: four bytes.
const FILE: &[u8] = b"data";

/// One upload against a route whose `requiredHeaders` member is the JSON text
/// given (`None`: the member absent). Answers the upload's outcome and the
/// PUT's headers when one was sent.
async fn upload(
    required_headers: Option<&str>,
) -> (crate::Result<()>, Option<Vec<(String, String)>>) {
    let server = MockServer::start().await;
    let put_url = format!("{}/put-file", server.uri());
    let member = required_headers
        .map(|text| format!(r#","requiredHeaders":{text}"#))
        .unwrap_or_default();
    let body = format!(r#"{{"status":"success","uploadURL":"{put_url}"{member}}}"#);
    Mock::given(method("POST"))
        .and(path("/upload"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/put-file"))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
        .mount(&server)
        .await;

    let uploader =
        StorageUploader::holding(StorageUploaderConfig::new(server.uri()).with_allow_http(true));
    let file = UploadableFile::new(FILE.to_vec(), "text/plain");
    let outcome = uploader.publish_file(&file, None).await.map(|_| ());

    let requests = server.received_requests().await.unwrap();
    let put = requests
        .iter()
        .find(|r| r.method.as_str() == "PUT")
        .map(|r| {
            r.headers
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_string(),
                        value.to_str().unwrap().to_string(),
                    )
                })
                .collect()
        });
    (outcome, put)
}

/// Every value the PUT carried under `name`.
fn values(headers: &[(String, String)], name: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
        .collect()
}

/// The text is refused in the reference's words and no PUT is sent.
async fn refused(required_headers: &str, words: &str) {
    let (outcome, put) = upload(Some(required_headers)).await;
    let shown: String = required_headers.chars().take(80).collect();
    assert_eq!(
        outcome,
        Err(Error::OverlayError(words.to_string())),
        "{shown}"
    );
    assert!(put.is_none(), "a PUT was sent for {shown}");
}

const UNSAFE_NAME: &str = "Upload route returned an unsafe required header name.";

#[tokio::test]
async fn an_unsafe_required_header_name_is_refused_before_any_is_sent() {
    for name in [
        "host",
        "Host",
        "connection",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "Transfer-Encoding",
        "upgrade",
        "__proto__",
        "constructor",
        "prototype",
        "",
        "x a",
        "x:a",
        "x\\u0000a",
        "caf\u{e9}",
    ] {
        refused(&format!(r#"{{"x-ok":"v","{name}":"v"}}"#), UNSAFE_NAME).await;
    }
}

#[tokio::test]
async fn a_name_the_reference_lowercases_to_a_token_is_sent_lowercased() {
    // `Constructor` is no reserved name before it is lowercased.
    let (outcome, put) = upload(Some(r#"{"Constructor":"v","X-Amz-Acl":"public-read"}"#)).await;
    outcome.unwrap();
    let put = put.unwrap();
    assert_eq!(values(&put, "constructor"), ["v"]);
    assert_eq!(values(&put, "x-amz-acl"), ["public-read"]);
}

const MISMATCHED: &str = "Upload route returned a mismatched Content-Length header.";

#[tokio::test]
async fn a_required_content_length_other_than_the_files_size_is_refused() {
    for value in [
        r#""5""#,
        r#""04""#,
        r#""4.0""#,
        r#"" 4""#,
        r#""+4""#,
        r#""""#,
        "5",
        "-4",
        "4.5",
        "true",
        "null",
        "[4]",
        "9007199254740993",
    ] {
        refused(&format!(r#"{{"Content-Length":{value}}}"#), MISMATCHED).await;
    }
}

#[tokio::test]
async fn a_required_content_length_equal_to_the_files_size_is_sent_once() {
    for value in [r#""4""#, "4", "4.0"] {
        let (outcome, put) = upload(Some(&format!(r#"{{"Content-Length":{value}}}"#))).await;
        outcome.unwrap();
        assert_eq!(values(&put.unwrap(), "content-length"), ["4"], "{value}");
    }
}

#[tokio::test]
async fn a_required_header_value_that_is_no_string_is_refused() {
    for value in ["1", "true", "null", "{}", "[\"v\"]"] {
        refused(
            &format!(r#"{{"x-amz-acl":{value}}}"#),
            "Upload route returned an invalid required header.",
        )
        .await;
    }
}

#[tokio::test]
async fn a_required_header_value_carrying_a_line_break_is_refused() {
    for value in ["a\\rb", "a\\nb", "a\\r\\nX-Injected: 1", "\\n"] {
        refused(
            &format!(r#"{{"x-amz-acl":"{value}"}}"#),
            "Upload route returned an unsafe required header value.",
        )
        .await;
    }
}

/// A control character other than a CR, an LF or a tab passes the validator
/// and is refused by the HTTP client before any request: no PUT is sent. A
/// tab is sent as given.
#[tokio::test]
async fn a_required_header_value_with_another_control_character_sends_no_put() {
    for text in [
        r#"{"x-a":"a\u0000b"}"#,
        r#"{"x-a":"a\u0001b"}"#,
        r#"{"x-a":"a\u007fb"}"#,
    ] {
        let (outcome, put) = upload(Some(text)).await;
        assert!(
            matches!(&outcome, Err(Error::OverlayError(w)) if w.starts_with("File upload failed")),
            "{text}: {outcome:?}"
        );
        assert!(put.is_none(), "a PUT was sent for {text}");
    }
    let (outcome, put) = upload(Some(r#"{"x-a":"a\tb"}"#)).await;
    outcome.unwrap();
    assert_eq!(values(&put.unwrap(), "x-a"), ["a\tb"]);
}

#[tokio::test]
async fn more_than_64_kib_of_required_header_bytes_is_refused() {
    // Two names of 5 bytes and values summing to 65,526: 65,536 bytes, read.
    let at_bound = format!(
        r#"{{"x-aaa":"{}","x-bbb":"{}"}}"#,
        "v".repeat(32_763),
        "v".repeat(32_763)
    );
    let (outcome, put) = upload(Some(&at_bound)).await;
    outcome.unwrap();
    assert!(put.is_some());
    // One byte more.
    let past = format!(
        r#"{{"x-aaa":"{}","x-bbb":"{}"}}"#,
        "v".repeat(32_763),
        "v".repeat(32_764)
    );
    refused(
        &past,
        "Upload route returned too many required header bytes.",
    )
    .await;
}

#[tokio::test]
async fn a_required_headers_member_that_is_no_object_is_refused() {
    for text in ["null", "[]", r#""content-type""#, "1", "true"] {
        refused(text, "Storage provider returned a malformed JSON object.").await;
    }
    // Absent: no extra header, the file's type sent.
    let (outcome, put) = upload(None).await;
    outcome.unwrap();
    assert_eq!(values(&put.unwrap(), "content-type"), ["text/plain"]);
}

#[tokio::test]
async fn two_names_that_lowercase_alike_send_one_value_the_later() {
    let (outcome, put) = upload(Some(
        r#"{"Content-Type":"application/a","content-type":"application/b"}"#,
    ))
    .await;
    outcome.unwrap();
    assert_eq!(
        values(&put.unwrap(), "content-type"),
        ["application/b".to_string()]
    );
    let (outcome, put) = upload(Some(r#"{"x-amz-acl":"one","X-AMZ-ACL":"two"}"#)).await;
    outcome.unwrap();
    assert_eq!(values(&put.unwrap(), "x-amz-acl"), ["two".to_string()]);
}

#[tokio::test]
async fn the_members_are_judged_in_a_javascript_objects_walk_order() {
    // An array-index name walks ahead: its bad value is named, not the
    // unsafe name written ahead of it.
    refused(
        r#"{"host":"x","7":"a\nb"}"#,
        "Upload route returned an unsafe required header value.",
    )
    .await;
    // Without an index name the earliest member written is named.
    refused(r#"{"host":"x","x-a":"a\nb"}"#, UNSAFE_NAME).await;
}

#[tokio::test]
async fn a_member_past_the_answers_one_mib_bound_is_refused_with_no_put() {
    // One name written again and again: one header, its text past 1 MiB, the
    // reference's bound on the whole answer (`StorageUploader.ts:7`,
    // `readProviderJSON`).
    let member = r#""x-a":"v""#;
    let count = 1024 * 1024 / member.len() + 1;
    refused(
        &format!("{{{}}}", vec![member; count].join(",")),
        "Storage provider response exceeds the configured size limit.",
    )
    .await;
    // Under the bound the same name written as often is one header, sent.
    let (outcome, put) = upload(Some(&format!("{{{}}}", vec![member; count / 2].join(",")))).await;
    outcome.unwrap();
    assert_eq!(values(&put.unwrap(), "x-a"), ["v".to_string()]);
}
