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
    // A `null` `retryable` reads as absent: the wait stands.
    let null = r#"{"retryAfterSeconds":2,"retryable":null}"#;
    assert_eq!(named_wait(&answer(503, null), true, Some(2000)), within);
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
        // An array of the members' values in order: serde reads a struct
        // from one, so only the object check refuses it.
        r#"[2,true]"#,
        r#"[2,null]"#,
        r#"[2]"#,
        " \n[2,true]",
        "2",
        r#""2""#,
        "null",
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
    // The Atomic BEEF is this crate's writer's, so the fixture cannot drift
    // from the wire format; its prefix names the subject in wire order.
    let tx = crate::transaction::Transaction::from_hex(TX_HEX).unwrap();
    let subject = tx.txid();
    let mut beef = crate::transaction::Beef::new();
    beef.merge_transaction(tx);
    let atomic = beef.to_binary_atomic(subject).unwrap();
    let reported = Txid::from_hex(&"07".repeat(32)).unwrap();
    assert_eq!(payment_txid(Some(reported), &atomic), Some(reported));
    assert_eq!(payment_txid(None, &atomic), Some(subject));
    assert_eq!(payment_txid(None, &atomic[..36]), Some(subject));
    assert_eq!(payment_txid(None, &atomic[..35]), None);
    assert_eq!(payment_txid(None, &[1, 2, 3]), None);
    assert_eq!(payment_txid(None, &atomic[4..]), None);
}

/// A one-input, two-output transaction (the fixture of `beef_tx.rs`' tests).
const TX_HEX: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";
