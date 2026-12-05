#![cfg(test)]
//! #1060: the wait a paid request reads from an answer to its payment, and
//! the id of the payment it hands back. The end-to-end cases, on signed
//! answers, are in `tests/auth_fetch_payment_wait_1060.rs`; these hold the
//! reading itself, an unsigned answer among them, which the fallback never
//! hands the paid loop with a 503 status.

use super::*;

fn answer(status: u16, body: &str) -> Response {
    Response::new(
        status,
        [("retry-after".to_string(), "1".to_string())],
        body.as_bytes().to_vec(),
    )
}

const BUSY: &str =
    r#"{"status":"error","code":"ERR_PAYMENT_IN_PROGRESS","retryable":true,"retryAfterSeconds":2}"#;

#[test]
fn a_signed_503_naming_a_wait_inside_the_ceiling_is_that_wait_1060() {
    let within = NamedWait::Within(2000);
    assert_eq!(named_wait(&answer(503, BUSY), true, Some(2000)), within);
    assert_eq!(named_wait(&answer(503, BUSY), true, Some(u64::MAX)), within);
    let bare = r#"{"retryAfterSeconds":0}"#;
    assert_eq!(
        named_wait(&answer(503, bare), true, Some(0)),
        NamedWait::Within(0)
    );
}

#[test]
fn a_signed_wait_above_the_ceiling_is_named_above_1060() {
    assert_eq!(
        named_wait(&answer(503, BUSY), true, Some(1999)),
        NamedWait::Above(2)
    );
}

#[test]
fn a_wait_no_timer_holds_is_above_any_ceiling_1060() {
    let holds = r#"{"retryAfterSeconds":2147483}"#;
    assert_eq!(
        named_wait(&answer(503, holds), true, Some(u64::MAX)),
        NamedWait::Within(2_147_483_000)
    );
    for seconds in ["2147484", "18446744073709551615"] {
        let body = format!(r#"{{"retryAfterSeconds":{seconds}}}"#);
        assert_eq!(
            named_wait(&answer(503, &body), true, Some(u64::MAX)),
            NamedWait::Above(seconds.parse().unwrap()),
            "{seconds}"
        );
    }
}

#[test]
fn no_ceiling_reads_no_wait_1060() {
    assert_eq!(named_wait(&answer(503, BUSY), true, None), NamedWait::None);
}

#[test]
fn an_unsigned_answer_names_no_wait_1060() {
    assert_eq!(
        named_wait(&answer(503, BUSY), false, Some(60_000)),
        NamedWait::None
    );
}

#[test]
fn another_status_names_no_wait_1060() {
    for status in [200, 402, 429, 500, 502, 504] {
        assert_eq!(
            named_wait(&answer(status, BUSY), true, Some(60_000)),
            NamedWait::None,
            "{status}"
        );
    }
}

#[test]
fn a_body_that_names_no_wait_is_no_wait_1060() {
    for body in [
        "",
        "busy",
        "[]",
        "{}",
        r#"{"retryable":true}"#,
        r#"{"retryAfterSeconds":"2"}"#,
        r#"{"retryAfterSeconds":2.5}"#,
        r#"{"retryAfterSeconds":-1}"#,
        r#"{"retryAfterSeconds":null}"#,
        r#"{"retryAfterSeconds":2,"retryable":false}"#,
        r#"{"retryAfterSeconds":2,"retryable":"yes"}"#,
        r#"{"retry-after":2}"#,
    ] {
        assert_eq!(
            named_wait(&answer(503, body), true, Some(60_000)),
            NamedWait::None,
            "{body}"
        );
    }
}

#[test]
fn the_wallets_txid_is_the_payments_and_else_the_atomic_subject_1060() {
    let reported = Txid::from_hex(&"07".repeat(32)).unwrap();
    // The prefix holds the subject in wire order: the display text reversed.
    let subject = Txid::from_hex(&format!("{}09", "00".repeat(31))).unwrap();
    let mut atomic = vec![1, 1, 1, 1, 9];
    atomic.extend([0; 31]);
    atomic.extend([0xef, 0xbe, 0, 2]);
    assert_eq!(payment_txid(Some(reported), &atomic), Some(reported));
    assert_eq!(payment_txid(None, &atomic), Some(subject));
    assert_eq!(payment_txid(None, &atomic[..35]), None);
    assert_eq!(payment_txid(None, &[1, 2, 3]), None);
    assert_eq!(payment_txid(None, &atomic[4..]), None);
}
