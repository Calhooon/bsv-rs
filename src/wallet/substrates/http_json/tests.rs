//! The JSON substrate's unit tests, moved to their own file by moves alone (#1388).
#![cfg(test)]

use super::*;

#[test]
fn test_protocol_to_json() {
    use crate::wallet::SecurityLevel;

    let protocol = Protocol::new(SecurityLevel::App, "my test protocol");
    let json = protocol_to_json(&protocol);
    assert_eq!(json, (1, "my test protocol".to_string()));
}

#[test]
fn test_counterparty_to_string() {
    assert_eq!(counterparty_to_string(&Counterparty::Self_), "self");
    assert_eq!(counterparty_to_string(&Counterparty::Anyone), "anyone");
}

#[test]
fn test_default_url() {
    let client = HttpWalletJson::new(None, None).unwrap();
    assert_eq!(client.base_url(), "http://localhost:3321");
}

#[test]
fn retry_after_delta_seconds_reads_as_milliseconds() {
    assert_eq!(parse_retry_after_ms("2"), Some(2000));
    assert_eq!(parse_retry_after_ms(" 0 "), Some(0));
    assert_eq!(parse_retry_after_ms("99999999999999999999"), Some(u64::MAX));
}

#[test]
fn retry_after_http_date_or_junk_reads_as_none() {
    assert_eq!(parse_retry_after_ms("Wed, 21 Oct 2026 07:28:00 GMT"), None);
    assert_eq!(parse_retry_after_ms(""), None);
    assert_eq!(parse_retry_after_ms("-1"), None);
    assert_eq!(parse_retry_after_ms("1.5"), None);
}

#[test]
fn a_busy_code_without_message_or_description_is_its_own_detail() {
    assert_eq!(
        wallet_busy_from_response(r#"{"code":"STORE_BUSY"}"#, None, written()),
        Some(Error::WalletBusy {
            detail: "STORE_BUSY".into(),
            retry_after_ms: None,
        })
    );
    assert_eq!(
        wallet_busy_from_response(
            r#"{"code":"STORE_BUSY","message":""}"#,
            Some("3"),
            written()
        ),
        Some(Error::WalletBusy {
            detail: "STORE_BUSY".into(),
            retry_after_ms: Some(3000),
        })
    );
}

#[test]
fn a_body_without_a_busy_code_is_not_busy() {
    assert_eq!(
        wallet_busy_from_response("store contended", None, written()),
        None
    );
    assert_eq!(wallet_busy_from_response("", Some("1"), written()), None);
    assert_eq!(
        wallet_busy_from_response(r#"{"message":"busy"}"#, None, written()),
        None
    );
    assert_eq!(
        wallet_busy_from_response(r#"{"code":1,"description":"writer held"}"#, None, written()),
        None
    );
    assert_eq!(
        wallet_busy_from_response(
            r#"{"code":"INSUFFICIENT_FUNDS","message":"x"}"#,
            None,
            written()
        ),
        None
    );
}

#[test]
fn test_custom_url() {
    let client = HttpWalletJson::new(None, Some("https://wallet.example.com".into())).unwrap();
    assert_eq!(client.base_url(), "https://wallet.example.com");
}

/// The decision for an answer whose URLs hold no secret part: its words are
/// written as received.
fn written() -> crate::util::debug_redact::AnswerText {
    crate::util::debug_redact::AnswerText::for_answer(
        "http://localhost:3321/createAction",
        "http://localhost:3321/createAction",
    )
}
