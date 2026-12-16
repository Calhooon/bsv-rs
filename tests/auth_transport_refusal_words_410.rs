//! #410: replay the reference transport's refusal words, recorded under
//! Node 22.18.0 with fake fetch (native fetch + `MockAgent` for redirects).
//! Where a recorded sentence holds a sample of the refused text, this
//! crate's words are the sentence by one stated transform (`without_sample`,
//! #1671); the vector is not edited.
//! All HTTP here uses wiremock's ephemeral listeners, never a default URL.
#![cfg(all(feature = "auth", feature = "http"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bsv_rs::auth::transports::HttpRequest;
use bsv_rs::auth::{AuthMessage, MessageType, SimplifiedFetchTransport, Transport};
use bsv_rs::primitives::{from_hex, PrivateKey};
use bsv_rs::{Error, TransportFault};
use serde::Deserialize;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[derive(Deserialize)]
struct Witness {
    references: Vec<Reference>,
}

#[derive(Deserialize)]
struct Reference {
    reference: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    #[serde(default)]
    general: bool,
    #[serde(default)]
    redirect: bool,
    status: u16,
    headers: BTreeMap<String, String>,
    #[serde(default)]
    body: String,
    body_hex: String,
    error: Option<Vec<RecordedError>>,
    reached_on_data: bool,
    requested_certificates_padding: Option<usize>,
    delivered: Option<Delivery>,
}

#[derive(Deserialize)]
struct Delivery {
    message_type: String,
    signature: Vec<u8>,
    requested_certificates: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RecordedError {
    name: String,
    message: String,
}

fn references() -> Vec<Reference> {
    serde_json::from_str::<Witness>(include_str!(
        "vectors/auth_transport_refusal_words_410.json"
    ))
    .unwrap()
    .references
}

fn message(general: bool) -> AuthMessage {
    let mut message = AuthMessage::new(
        MessageType::InitialRequest,
        PrivateKey::from_hex(&format!("{:064x}", 42))
            .unwrap()
            .public_key(),
    );
    if general {
        message.message_type = MessageType::General;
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
    }
    message
}

async fn exchange(case: &Case) -> (bsv_rs::Result<()>, Vec<AuthMessage>, String) {
    let server = MockServer::start().await;
    let at = if case.general {
        "/sendMessage"
    } else {
        "/.well-known/auth"
    };
    let mut answer =
        ResponseTemplate::new(case.status).set_body_bytes(from_hex(&case.body_hex).unwrap());
    for (name, value) in &case.headers {
        // Fetch's Headers holds ByteStrings: U+00E9 is one Latin-1 byte,
        // not the two bytes of its UTF-8 encoding.
        let bytes: Vec<u8> = value
            .chars()
            .map(|c| u8::try_from(u32::from(c)).unwrap())
            .collect();
        answer = answer.insert_header(
            name.as_str(),
            reqwest::header::HeaderValue::from_bytes(&bytes).unwrap(),
        );
    }
    if let Some(padding) = case.requested_certificates_padding {
        let value = format!(
            "{{\"certifiers\":[],\"types\":{{{}}}}}",
            " ".repeat(padding)
        );
        assert_eq!(value.len(), 262_145);
        answer = answer.insert_header("x-bsv-auth-requested-certificates", value);
    }
    if case.redirect {
        answer = answer.insert_header("location", format!("{}/never-replayed", server.uri()));
    }
    Mock::given(method("POST"))
        .and(path(at))
        .respond_with(answer)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/never-replayed"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let transport = SimplifiedFetchTransport::new(&server.uri());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    transport.set_callback(Box::new(move |message| {
        sink.lock().unwrap().push(message);
        Box::pin(async { Ok(()) })
    }));
    let result = transport.send(&message(case.general)).await;
    let messages = std::mem::take(&mut *seen.lock().unwrap());
    (result, messages, server.uri())
}

async fn replay(case: &Case) -> (Error, String) {
    let (result, messages, origin) = exchange(case).await;
    assert!(messages.is_empty(), "{} reached the callback", case.name);
    (result.expect_err(&case.name), origin)
}

/// The header whose value a stated difference names.
const CERTIFICATES: &str = "x-bsv-auth-requested-certificates";

/// The recorded cells where this crate names a requested-certificates
/// header that does not parse as `a header value of N characters`, its kind
/// and its length (#1671), by the cell's name, each recorded once under each
/// of the two references (12 cells), beside this crate's whole sentence at
/// the cell.
const STATED_DIFFERENCES: [(&str, &str); 6] = [
    ("header_0", "Failed to parse x-bsv-auth-requested-certificates returned by {url}/sendMessage: a header value of 8 characters. Unexpected token 'o' at position 1, a text of 8 characters is not valid JSON"),
    ("header_1", "Failed to parse x-bsv-auth-requested-certificates returned by {url}/sendMessage: a header value of 1 characters. Expected property name or '}' in JSON at position 1 (line 1 column 2)"),
    ("header_2", "Failed to parse x-bsv-auth-requested-certificates returned by {url}/sendMessage: a header value of 8 characters. Expected double-quoted property name in JSON at position 7 (line 1 column 8)"),
    ("header_3", "Failed to parse x-bsv-auth-requested-certificates returned by {url}/sendMessage: a header value of 1 characters. Unexpected token 'é' at position 0, a text of 1 characters is not valid JSON"),
    ("header_4", "Failed to parse x-bsv-auth-requested-certificates returned by {url}/sendMessage: a header value of 0 characters. Unexpected end of JSON input"),
    ("header_on_general", "Failed to parse x-bsv-auth-requested-certificates returned by {url}/sendMessage: a header value of 8 characters. Unexpected token 'o' at position 1, a text of 8 characters is not valid JSON"),
];

/// The cells the sample transform changes, both references counted: every
/// recorded sentence that holds a sample of the refused text (#1671).
const SAMPLE_CELLS: usize = 44;
/// Of those, the cells that are stated differences too (`header_0`,
/// `header_3` and `header_on_general`, each recorded twice).
const SAMPLE_CELLS_STATED: usize = 6;
/// The recorded cells whose text is one of the four fixed words, named by
/// that word in the recorded sentence and in this crate's: equal byte for
/// byte, no sample (`body_5`, `body_6`, `body_7`, each recorded twice).
const FIXED_WORD_CELLS: usize = 6;

/// The text a cell's JSON refusal is about: the header's value at a cell
/// that refuses the header, else the body without a leading byte order mark.
fn refused_text(case: &Case) -> &str {
    let recorded = &case.error.as_ref().unwrap()[0].message;
    if recorded.starts_with(&format!("Failed to parse {CERTIFICATES} returned by ")) {
        case.headers.get(CERTIFICATES).map_or("", String::as_str)
    } else {
        case.body.strip_prefix('\u{feff}').unwrap_or(&case.body)
    }
}

/// The sample a recorded sentence holds for a character at `at` of `units`:
/// the whole text when it is at most 20 UTF-16 units long, else the ten
/// units before the character and the ten from it, `...` on a side that is
/// cut.
fn recorded_sample(units: &[u16], at: usize) -> String {
    let (start, end, before) = if units.len() <= 20 {
        (0, units.len(), "")
    } else {
        let before = if at >= 10 { "..." } else { "" };
        (at.saturating_sub(10), units.len().min(at + 10), before)
    };
    let after = if end < units.len() { "..." } else { "" };
    format!(
        "{before}\"{}\"{after}",
        String::from_utf16_lossy(&units[start..end])
    )
}

/// THE ONE TRANSFORM (#1671): a recorded sentence that names a character it
/// could not read beside a sample of the text, with the sample replaced as
/// this crate writes it: the character's position in UTF-16 units and the
/// text's length in characters, every other word kept. The position is read
/// from the recorded cell alone: the first place of the cell's text where
/// the recorded character stands and the recorded sample is the sample of
/// that place (one place at every cell but `body_46`, whose two halves of
/// one pair print alike). `None` for a sentence that holds no sample.
fn without_sample(recorded: &str, text: &str) -> Option<String> {
    let (head, rest) = recorded.split_once("Unexpected token '")?;
    let (token, sample) = rest.strip_suffix(" is not valid JSON")?.split_once("', ")?;
    let units: Vec<u16> = text.encode_utf16().collect();
    let place = (0..units.len()).find(|&at| {
        String::from_utf16_lossy(&units[at..=at]) == token && recorded_sample(&units, at) == sample
    });
    Some(format!(
        "{head}Unexpected token '{token}' at position {}, a text of {} characters is not valid JSON",
        place.unwrap_or_else(|| panic!("{recorded}: no place holds the recorded sample")),
        text.chars().count()
    ))
}

/// A stated difference's first step: the header's value replaced by its
/// kind and its length in characters.
fn without_header_value(case: &Case) -> String {
    let recorded = &case.error.as_ref().unwrap()[0].message;
    if !STATED_DIFFERENCES
        .iter()
        .any(|(name, _)| *name == case.name)
    {
        return recorded.clone();
    }
    let value = &case.headers[CERTIFICATES];
    let ours = recorded.replacen(
        &format!("sendMessage: {value}. "),
        &format!(
            "sendMessage: a header value of {} characters. ",
            value.chars().count()
        ),
        1,
    );
    assert_ne!(&ours, recorded, "{}", case.name);
    ours
}

/// The words a cell is held to: the recorded sentence, its header value
/// replaced at a stated difference, its sample replaced where it holds one.
fn expected_words(case: &Case) -> String {
    let words = without_header_value(case);
    without_sample(&words, refused_text(case)).unwrap_or(words)
}

/// Each stated difference names a recorded cell of both references, and
/// this crate's words at it are the cell's with the header's value written
/// as its kind and length and its sample, where it holds one, replaced
/// (#1671).
#[test]
fn every_stated_difference_names_a_recorded_cell_of_both_references_1671() {
    let mut cells = 0;
    for reference in references() {
        for (name, ours) in STATED_DIFFERENCES {
            let case = reference.cases.iter().find(|c| c.name == name).unwrap();
            assert_eq!(expected_words(case), ours, "{name}");
            cells += 1;
        }
    }
    assert_eq!(cells, 12);
}

/// The sample transform changes a pinned count of recorded cells, each a
/// sentence that held a sample and holds none after; the cells whose text is
/// a fixed word and every other cell are equal byte for byte, beside the
/// stated differences (#1671).
#[test]
fn the_sample_transform_changes_a_pinned_count_of_recorded_cells_1671() {
    let (mut changed, mut changed_and_stated, mut fixed_words, mut differing) = (0, 0, 0, 0);
    for reference in references() {
        for case in reference.cases.iter().filter(|case| case.error.is_some()) {
            let recorded = &case.error.as_ref().unwrap()[0].message;
            let stated = STATED_DIFFERENCES
                .iter()
                .any(|(name, _)| *name == case.name);
            let ours = expected_words(case);
            if &ours != recorded {
                differing += 1;
            }
            if let Some(mended) = without_sample(recorded, refused_text(case)) {
                assert_ne!(&mended, recorded, "{}", case.name);
                assert!(ours.ends_with(" characters is not valid JSON"), "{ours}");
                changed += 1;
                changed_and_stated += usize::from(stated);
            } else {
                assert_eq!(stated, &ours != recorded, "{}", case.name);
                if recorded.ends_with(" is not valid JSON") {
                    assert_eq!(recorded, &format!("\"{}\" is not valid JSON", case.body));
                    fixed_words += 1;
                }
            }
        }
    }
    assert_eq!(changed, SAMPLE_CELLS);
    assert_eq!(changed_and_stated, SAMPLE_CELLS_STATED);
    assert_eq!(fixed_words, FIXED_WORD_CELLS);
    assert_eq!(differing, SAMPLE_CELLS + 12 - SAMPLE_CELLS_STATED);
}

async fn assert_words(case: &Case) {
    let (error, origin) = replay(case).await;
    let expected = expected_words(case).replace("{url}", &origin);
    let fault = match case.status {
        429 => Some(TransportFault::RateLimited {
            retry_after_ms: Some(7000),
        }),
        503 => Some(TransportFault::MayHaveBeenReceived),
        _ => None,
    };
    assert_eq!(error.transport_fault(), fault, "{}", case.name);
    match error {
        Error::AuthError(text) | Error::TransportFault { detail: text, .. } => {
            assert_eq!(text, expected, "{}", case.name);
        }
        other => panic!("{}: unexpected error {other:?}", case.name),
    }
    assert!(!case.reached_on_data);
}

#[tokio::test]
async fn issue_410_a_404_handshake_uses_the_reference_status_url_and_header_message() {
    for reference in references() {
        for case in reference
            .cases
            .iter()
            .filter(|case| case.name.starts_with("handshake_404"))
        {
            assert_words(case).await;
        }
    }
}

#[tokio::test]
async fn issue_410_a_non_auth_body_uses_nodes_unwrapped_json_error() {
    for reference in references() {
        assert_words(
            reference
                .cases
                .iter()
                .find(|case| case.name == "body_0")
                .unwrap(),
        )
        .await;
    }
}

#[tokio::test]
async fn issue_410_well_formed_non_auth_json_keeps_the_documented_typed_refusal() {
    for reference in references() {
        let case = reference
            .cases
            .iter()
            .find(|case| case.name == "schema_non_auth")
            .unwrap();
        assert!(case.error.is_none() && case.reached_on_data);
        let (error, _) = replay(case).await;
        assert_eq!(error, Error::AuthError(
            "Failed to parse auth response: missing field `version` at line 1 column 11 - body: 11 bytes".into()
        ));
    }
}

#[tokio::test]
async fn issue_410_a_307_uses_the_fetch_wrapper_without_replaying_the_request() {
    let reference = references().remove(0);
    assert_eq!(reference.reference, "ts-stack@edf6e03");
    for case in reference.cases.iter().filter(|case| case.redirect) {
        let chain = case.error.as_ref().unwrap();
        assert_eq!(
            (&*chain[1].name, &*chain[1].message),
            ("TypeError", "fetch failed")
        );
        assert_eq!(
            (&*chain[2].name, &*chain[2].message),
            ("Error", "unexpected redirect")
        );
        assert_words(case).await;
    }
    let older = references().remove(1);
    assert_eq!(older.reference, "ts-sdk@9e3ede6b");
    for case in older.cases.iter().filter(|case| case.redirect) {
        assert!(
            case.error.is_none() && case.reached_on_data,
            "the older reference follows"
        );
    }
}

#[tokio::test]
async fn issue_410_malformed_headers_use_the_header_wrapper_even_on_a_general_reply() {
    for reference in references() {
        for case in reference
            .cases
            .iter()
            .filter(|case| case.name.starts_with("header_"))
        {
            assert_words(case).await;
        }
    }
}

#[tokio::test]
async fn issue_410_handshake_status_words_preserve_transport_fault_classes() {
    for case in references()
        .remove(0)
        .cases
        .iter()
        .filter(|case| matches!(case.status, 401 | 429 | 503))
    {
        assert_words(case).await;
    }
}

#[tokio::test]
async fn issue_410_replays_every_recorded_json_syntax_error() {
    let mut mismatches = Vec::new();
    for case in references()
        .remove(0)
        .cases
        .iter()
        .filter(|case| case.name.starts_with("body_"))
    {
        let (error, _) = replay(case).await;
        let expected = expected_words(case);
        if error != Error::AuthError(expected.clone()) {
            mismatches.push(format!(
                "{}: got {error:?}; expected {expected:?}",
                case.name
            ));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

async fn assert_depth_words(depth: usize) {
    for reference in references() {
        let cases: Vec<_> = reference
            .cases
            .iter()
            .filter(|case| case.name.starts_with(&format!("depth_{depth}_")))
            .collect();
        assert_eq!(cases.len(), 4);
        for case in cases {
            assert_words(case).await;
        }
    }
}

#[tokio::test]
async fn issue_410_json_syntax_at_depth_127_uses_the_reference_words() {
    assert_depth_words(127).await;
}

#[tokio::test]
async fn issue_410_json_syntax_at_depth_200_uses_the_reference_words() {
    assert_depth_words(200).await;
}

#[tokio::test]
async fn issue_416_oversized_certificate_header_matches_the_newer_reference_refusal() {
    for reference in references() {
        let case = reference
            .cases
            .iter()
            .find(|c| c.name == "mapping_oversized")
            .unwrap();
        if reference.reference == "ts-stack@edf6e03" {
            assert_eq!(case.error.as_ref().unwrap()[0].message,
                "Failed to parse x-bsv-auth-requested-certificates returned by {url}/sendMessage: [oversized]. header exceeds its byte limit");
            assert!(!case.reached_on_data);
            assert_words(case).await;
        } else {
            assert!(case.error.is_none() && case.reached_on_data);
            assert_eq!(
                case.delivered.as_ref().unwrap().requested_certificates,
                Some(serde_json::json!({"certifiers": [], "types": {}}))
            );
        }
    }
}

#[tokio::test]
async fn issue_416_base64_signature_matches_the_newer_reference_refusal() {
    let reference = references().remove(0);
    let case = reference
        .cases
        .iter()
        .find(|c| c.name == "mapping_signature")
        .unwrap();
    assert_eq!(case.error.as_ref().unwrap()[0].message,
        "Failed to parse x-bsv-auth-signature returned by {url}/sendMessage: [invalid]. signature must be bounded even-length hexadecimal");
    assert!(!case.reached_on_data);
    assert_words(case).await;
}

#[tokio::test]
async fn issue_416_certificate_request_type_matches_both_references() {
    for reference in references() {
        let case = reference
            .cases
            .iter()
            .find(|c| c.name == "mapping_certificate_request")
            .unwrap();
        assert!(case.error.is_none() && case.reached_on_data);
        let delivered = case.delivered.as_ref().unwrap();
        assert_eq!(delivered.message_type, "certificateRequest");
        assert_eq!(delivered.signature, vec![48, 6, 2, 1, 1, 2, 1, 1]);
        let (result, messages, _) = exchange(case).await;
        result.unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].message_type, MessageType::CertificateRequest);
    }
}
