//! The one transport-fault classifier (Calhooon/bsv-rs#87).
//!
//! Every HTTP site of the wallet substrates, the auth transports, the
//! broadcasters, the chain trackers and the overlay facilitators (#98) asks
//! these functions what a failure
//! was; none classifies by text. The class reads the error's kind and the
//! answer's status, before the body: a connection never made is
//! [`TransportFault::NeverSent`]; a timeout, a connection lost or a body cut
//! (a decode error whose source is not `serde_json`'s) after the request
//! was written, and a 502, 503 or 504, are
//! [`TransportFault::MayHaveBeenReceived`]; a 429, and a 503 carrying
//! `Retry-After`, is [`TransportFault::RateLimited`] with its wait. Every
//! other status is the far side's answer (`None`), read by the site.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use reqwest::header::HeaderMap;
use reqwest::{Response, StatusCode};
use serde_json::json;

use crate::error::TransportFault;
use crate::transaction::broadcasters::http_response;
use crate::transaction::{BroadcastFailure, BroadcastStatus, ChainTrackerError, Txid};

/// An HTTP client error in an error's text: the client's own words, the
/// request URL they carry (` for url (<url>)`) printed through `crate::util::debug_redact::Url`. The
/// one place an HTTP client error becomes text.
pub(crate) struct HttpError<'a>(pub(crate) &'a reqwest::Error);

impl std::fmt::Display for HttpError<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = self.0.url().map(reqwest::Url::as_str);
        f.write_str(&crate::util::debug_redact::url_redacted_in(
            &self.0.to_string(),
            url,
        ))
    }
}

/// Whether the connection was refused, reset or not made before any byte of
/// the request left. On wasm32 the fetch API does not say, so it is never
/// read as unsent there.
#[cfg(not(target_arch = "wasm32"))]
fn not_connected(e: &reqwest::Error) -> bool {
    e.is_connect()
}

#[cfg(target_arch = "wasm32")]
fn not_connected(_: &reqwest::Error) -> bool {
    false
}

/// Whether any byte of the request may have left: `NeverSent` only for a
/// request that could not be built or a connection never made; every other
/// error (a timeout included) may follow the written body.
pub(crate) fn delivery(e: &reqwest::Error) -> TransportFault {
    if e.is_builder() || not_connected(e) {
        TransportFault::NeverSent
    } else {
        TransportFault::MayHaveBeenReceived
    }
}

/// The fault of a send or body-read error, as `request_error` of the JSON
/// substrate reads one: a connection error, a timeout, a request or body
/// failure, and a body cut. `None` for a request that could not be built, a
/// redirect refused and a body that is not the expected shape, which are not
/// faults of the way.
pub(crate) fn error_fault(e: &reqwest::Error) -> Option<TransportFault> {
    let way = not_connected(e) || e.is_timeout() || e.is_request() || e.is_body();
    (way || body_cut(e)).then(|| delivery(e))
}

/// Whether a body read failed on the way: reqwest's `bytes`, `text` and
/// `json` give every failure of the read the decode kind (0.12.28,
/// `async_impl/response.rs:290-296`), so the kind cannot tell a cut from a
/// body that is not JSON; the source's type does. A decode error whose
/// source is a `serde_json::Error` is the parse failure it is.
fn body_cut(e: &reqwest::Error) -> bool {
    e.is_decode()
        && !std::error::Error::source(e)
            .is_some_and(<dyn std::error::Error + 'static>::is::<serde_json::Error>)
}

/// The fault an answer's status reports, read before its body; `None` when
/// the status is the far side's answer.
pub(crate) fn status_fault(status: StatusCode, headers: &HeaderMap) -> Option<TransportFault> {
    super::fault_class::status_class(status.as_u16(), retry_after(headers))
}

/// The `Retry-After` value (the one sent earliest when repeated), when it is
/// visible text (`fault_class::retry_after_header`, the one reader).
pub(crate) fn retry_after(headers: &HeaderMap) -> Option<&str> {
    super::fault_class::retry_after_header(headers)
}

/// The wait an answer's `Retry-After` names, in milliseconds
/// (`fault_class::named_wait_ms`, the reading a 429's wait has, a wallet
/// substrate's gateway answer and busy answer read by it): delta
/// seconds or an HTTP date, a date passed 0, saturating; `None` with no
/// header or one unreadable.
#[cfg(feature = "wallet")]
pub(crate) fn named_wait_ms(headers: &HeaderMap) -> Option<u64> {
    super::fault_class::named_wait_ms(retry_after(headers))
}

// ---------------------------------------------------------------------------
// The crate's error at the wallet substrates and the auth transports
// ---------------------------------------------------------------------------

/// [`crate::Error::TransportFault`] when there is a fault, with the answer's
/// status when one arrived, else `otherwise(detail)`.
pub(crate) fn fault_or(
    fault: Option<TransportFault>,
    status: Option<StatusCode>,
    detail: String,
    otherwise: fn(String) -> crate::Error,
) -> crate::Error {
    match fault {
        Some(fault) => crate::Error::TransportFault {
            fault,
            status: status.map(|status| status.as_u16()),
            detail,
        },
        None => otherwise(detail),
    }
}

/// The auth transports' error of a failed send or body read:
/// [`crate::Error::TransportFault`] when it is a fault, else
/// [`crate::Error::AuthError`], both `"{context}: <error>"`, the error's
/// request URL printed through `Url`.
#[cfg(feature = "auth")]
pub(crate) fn auth_error(e: &reqwest::Error, context: &str) -> crate::Error {
    context_error(e, context, crate::Error::AuthError)
}

/// `"{context}: <error>"`, the error's request URL printed through `Url`:
/// [`crate::Error::TransportFault`] when the error is a fault, else
/// `otherwise`.
#[cfg(any(feature = "auth", feature = "overlay"))]
fn context_error(
    e: &reqwest::Error,
    context: &str,
    otherwise: fn(String) -> crate::Error,
) -> crate::Error {
    fault_or(
        error_fault(e),
        None,
        format!("{context}: {}", HttpError(e)),
        otherwise,
    )
}

/// The wallet substrates' error of a failed send or body read:
/// [`crate::Error::WalletTransport`] with no status when it is a fault (0.8.2's
/// shape), else [`crate::Error::WalletError`].
#[cfg(feature = "wallet")]
pub(crate) fn wallet_error(e: &reqwest::Error, detail: String) -> crate::Error {
    match error_fault(e) {
        Some(_) => crate::Error::WalletTransport {
            status: None,
            detail,
            retry_after_ms: None,
        },
        None => crate::Error::WalletError(detail),
    }
}

/// The overlay facilitators' error of a failed send or body read (#98):
/// [`crate::Error::TransportFault`] when it is a fault, else
/// [`crate::Error::OverlayError`], both `"{context}: <error>"`, the words the
/// facilitators wrote before, the error's request URL printed through `Url`.
#[cfg(feature = "overlay")]
pub(crate) fn overlay_error(e: &reqwest::Error, context: &str) -> crate::Error {
    context_error(e, context, crate::Error::OverlayError)
}

/// The overlay facilitators' error for an answer that is not a success, the
/// status read before the body (#98): [`crate::Error::TransportFault`] with
/// the status when the status is a fault (a 429, a 503 with `Retry-After`, a
/// 502, 503 or 504), else [`crate::Error::OverlayError`], the host's own
/// refusal; both `detail`.
#[cfg(feature = "overlay")]
pub(crate) fn overlay_status_error(response: &Response, detail: String) -> crate::Error {
    let status = response.status();
    fault_or(
        status_fault(status, response.headers()),
        Some(status),
        detail,
        crate::Error::OverlayError,
    )
}

// ---------------------------------------------------------------------------
// The broadcasters' failure
// ---------------------------------------------------------------------------

fn broadcast_fault(
    fault: TransportFault,
    txid: Txid,
    description: String,
    more: Option<serde_json::Value>,
) -> BroadcastFailure {
    BroadcastFailure {
        status: BroadcastStatus::Error,
        code: fault.code().to_string(),
        txid: Some(txid),
        description,
        more,
    }
}

/// A broadcaster's failure to send: `NEVER_SENT` or `MAY_HAVE_BEEN_RECEIVED`.
pub(crate) fn send_failure(e: &reqwest::Error, txid: Txid) -> BroadcastFailure {
    broadcast_fault(
        delivery(e),
        txid,
        format!("Network error: {}", HttpError(e)),
        None,
    )
}

/// A broadcaster's refusal of an answer body past its response-size cap, read
/// before the allocation it would need (the configured-party response bound).
pub(crate) fn broadcast_body_too_large(txid: Txid, max: usize) -> BroadcastFailure {
    BroadcastFailure {
        status: BroadcastStatus::Error,
        code: "PARSE_ERROR".to_string(),
        txid: Some(txid),
        description: format!("Response body exceeds the {max}-byte response limit"),
        more: None,
    }
}

/// A broadcaster's failure to decode the bounded body: `PARSE_ERROR` with
/// `context`, as `body_failure` builds it for a decode error.
pub(crate) fn broadcast_parse_error(txid: Txid, context: &str, detail: &str) -> BroadcastFailure {
    BroadcastFailure {
        status: BroadcastStatus::Error,
        code: "PARSE_ERROR".to_string(),
        txid: Some(txid),
        description: format!("{context}: {detail}"),
        more: None,
    }
}

/// A broadcaster's failure to read the answer's body: the fault when the
/// way failed, else `PARSE_ERROR` with `context`.
pub(crate) fn body_failure(e: &reqwest::Error, txid: Txid, context: &str) -> BroadcastFailure {
    let description = format!("{context}: {}", HttpError(e));
    match error_fault(e) {
        Some(fault) => broadcast_fault(fault, txid, description, None),
        None => BroadcastFailure {
            status: BroadcastStatus::Error,
            code: "PARSE_ERROR".to_string(),
            txid: Some(txid),
            description,
            more: None,
        },
    }
}

/// The answer back when its status is the service's word; when the status
/// is a fault, the failure, whatever the body is: `RATE_LIMITED` with
/// `more` `{"status", "retry_after_ms"}` (`null` when unknown), or
/// `MAY_HAVE_BEEN_RECEIVED` with `more` `{"status"}`. The body, read after
/// the status, is the description (the status line when it is empty), as
/// `shown` writes it (`debug_redact::AnswerText`).
pub(crate) async fn answered(
    response: Response,
    txid: Txid,
    max_response_bytes: usize,
    shown: crate::util::debug_redact::AnswerText,
) -> Result<Response, BroadcastFailure> {
    let status = response.status();
    let Some(fault) = status_fault(status, response.headers()) else {
        return Ok(response);
    };
    let more = match fault {
        TransportFault::RateLimited { retry_after_ms } => {
            json!({ "status": status.as_u16(), "retry_after_ms": retry_after_ms })
        }
        _ => json!({ "status": status.as_u16() }),
    };
    // Bound the fault body before buffering it: an over-declared or over-long
    // error body is dropped (the description falls back to the status line),
    // so an over-bound error body is not buffered on the fault path either.
    let body = http_response::bounded_body(response, max_response_bytes, || (), |_| ())
        .await
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let description = if body.is_empty() {
        format!("HTTP {status}")
    } else {
        shown.of(&body).into_owned()
    };
    Err(broadcast_fault(fault, txid, description, Some(more)))
}

// ---------------------------------------------------------------------------
// The chain trackers' error
// ---------------------------------------------------------------------------

fn tracker_fault(fault: TransportFault, status: Option<u16>, detail: String) -> ChainTrackerError {
    ChainTrackerError::TransportFault {
        fault,
        status,
        detail,
    }
}

/// A tracker's failure to send: `TransportFault`, `NeverSent` or
/// `MayHaveBeenReceived`.
pub(crate) fn tracker_send_error(e: &reqwest::Error) -> ChainTrackerError {
    tracker_fault(delivery(e), None, HttpError(e).to_string())
}

/// A tracker's failure to read the body: `TransportFault` when the way
/// failed, else `InvalidResponse`.
pub(crate) fn tracker_body_error(e: &reqwest::Error) -> ChainTrackerError {
    match error_fault(e) {
        Some(fault) => tracker_fault(fault, None, HttpError(e).to_string()),
        None => ChainTrackerError::InvalidResponse(HttpError(e).to_string()),
    }
}

/// A tracker's refusal of an answer body past its response-size cap, read
/// before the allocation it would need (the configured-party response bound).
pub(crate) fn tracker_body_too_large(max: usize) -> ChainTrackerError {
    ChainTrackerError::InvalidResponse(format!(
        "Response body exceeds the {max}-byte response limit"
    ))
}

/// A tracker's refusal to decode the bounded body as the expected JSON.
pub(crate) fn tracker_parse_error(detail: String) -> ChainTrackerError {
    ChainTrackerError::InvalidResponse(detail)
}

/// A tracker's error for an answer that is not a success, the status read
/// before the body: `TransportFault` with the status when the status is a
/// fault, else `InvalidResponse`, both `"HTTP {status}"`.
pub(crate) fn tracker_status_error(response: &Response) -> ChainTrackerError {
    let status = response.status();
    let detail = format!("HTTP {status}");
    match status_fault(status, response.headers()) {
        Some(fault) => tracker_fault(fault, Some(status.as_u16()), detail),
        None => ChainTrackerError::InvalidResponse(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::super::fault_class::{http_date_secs, retry_after_ms, two_digit_year};
    use super::*;

    const NOW: u64 = 1_792_000_000; // 2026-10-14T17:46:40Z

    #[test]
    fn retry_after_reads_delta_seconds_saturating() {
        assert_eq!(retry_after_ms("5", NOW), Some(5000));
        assert_eq!(retry_after_ms(" 0 ", NOW), Some(0));
        assert_eq!(retry_after_ms("99999999999999999999", NOW), Some(u64::MAX));
    }

    #[test]
    fn retry_after_reads_the_three_http_date_forms() {
        // 1_792_000_005 is 2026-10-14T17:46:45Z, five seconds after NOW
        for date in [
            "Wed, 14 Oct 2026 17:46:45 GMT",
            "Wednesday, 14-Oct-26 17:46:45 GMT",
            "Wed Oct 14 17:46:45 2026",
        ] {
            assert_eq!(retry_after_ms(date, NOW), Some(5000), "{date}");
        }
        assert_eq!(
            http_date_secs("Sun, 06 Nov 1994 08:49:37 GMT", NOW),
            Some(784_111_777)
        );
        assert_eq!(
            http_date_secs("Sun Nov  6 08:49:37 1994", NOW),
            Some(784_111_777)
        );
    }

    #[test]
    fn a_retry_after_date_passed_is_no_wait() {
        assert_eq!(
            retry_after_ms("Wed, 21 Oct 2015 07:28:00 GMT", NOW),
            Some(0)
        );
        assert_eq!(
            retry_after_ms("Mon, 01 Jan 1900 00:00:00 GMT", NOW),
            Some(0)
        );
    }

    #[test]
    fn an_unreadable_retry_after_is_none() {
        for value in [
            "",
            "-1",
            "1.5",
            "soon",
            "Thu, 15 Oct 2026 15:06:45 UTC",
            "Thu, 15 Foo 2026 15:06:45 GMT",
            "Thu, 32 Oct 2026 15:06:45 GMT",
            "Thu, 15 Oct 2026 24:00:00 GMT",
            "Thu, 15 Oct 2026 15:06 GMT",
            "Thu, 15 Oct 2026 15:06:45:00 GMT",
        ] {
            assert_eq!(retry_after_ms(value, NOW), None, "{value:?}");
        }
    }

    #[test]
    fn a_two_digit_year_more_than_fifty_years_ahead_is_in_the_past_century() {
        assert_eq!(two_digit_year(26, NOW), 2026);
        assert_eq!(two_digit_year(76, NOW), 2076);
        assert_eq!(two_digit_year(77, NOW), 1977);
        assert_eq!(two_digit_year(94, NOW), 1994);
    }

    #[test]
    fn statuses_classify_before_the_body() {
        let none = HeaderMap::new();
        let mut waiting = HeaderMap::new();
        waiting.insert(
            reqwest::header::RETRY_AFTER,
            reqwest::header::HeaderValue::from_static("5"),
        );
        let at = |code: u16, headers: &HeaderMap| {
            StatusCode::from_u16(code)
                .ok()
                .and_then(|status| status_fault(status, headers))
        };
        let limited = |ms| Some(TransportFault::RateLimited { retry_after_ms: ms });
        assert_eq!(at(429, &none), limited(None));
        assert_eq!(at(429, &waiting), limited(Some(5000)));
        assert_eq!(at(503, &waiting), limited(Some(5000)));
        for code in [502, 503, 504] {
            assert_eq!(at(code, &none), Some(TransportFault::MayHaveBeenReceived));
        }
        for code in [200, 400, 404, 500, 501] {
            assert_eq!(at(code, &waiting), None, "{code} is the far side's answer");
        }
    }

    /// Where the answer's text is withheld, what a failure writes is what
    /// this crate knows, never what it received: a `code` and a `txStatus`
    /// the service sent only where they are, byte for byte, one of the
    /// broadcaster's fixed words, each id of `competingTxs` that parses as
    /// a transaction id, a `code` this crate made as made; every other
    /// text, a text of 64 hex digits under any other member included, is
    /// the fixed words with its length, and a number of `more`, at any
    /// depth, is left out. Where the URLs hold no secret part the failure
    /// is written as built (#1671).
    #[test]
    fn a_withheld_failure_writes_only_fixed_words_and_parsed_ids_1671() {
        use crate::transaction::broadcasters::answer_redacted;
        use crate::util::debug_redact::AnswerText;
        let failure = |url: &str, word: &str| BroadcastFailure {
            status: BroadcastStatus::Error,
            code: word.to_owned(),
            txid: None,
            description: format!("{word} seen at {url}"),
            more: Some(json!({
                "txStatus": word,
                "extraInfo": format!("asked {url}"),
                "competingTxs": [format!("at {url}"), "ab".repeat(32)],
                "detail": "cd".repeat(32),
                "arcStatus": 4_815_162_342_424_242_i64,
                "nested": [{"n": 4_815_162_342_424_242_i64}, 4_815_162_342_424_242_i64],
            })),
        };
        let known: fn(&str) -> bool = |word| word == "REJECTED";
        let url = "https://a.invalid/v1/tx?key=MARKER1671";
        let secret = AnswerText::for_answer(url, url);
        let withheld = |text: &str| {
            format!(
                "an answer text of {} bytes is withheld: the request URL holds a secret part",
                text.len()
            )
        };
        let word = "ORPHAN http://u:SECRET12@host/v1/tx";
        let shown = answer_redacted(failure(url, word), secret, Some(known));
        assert_eq!(shown.code, withheld(word));
        assert_eq!(
            shown.description,
            withheld(&format!("{word} seen at {url}"))
        );
        assert_eq!(
            shown.more,
            Some(json!({
                "txStatus": withheld(word),
                "extraInfo": withheld(&format!("asked {url}")),
                "competingTxs": [withheld(&format!("at {url}")), "ab".repeat(32)],
                "detail": withheld(&"cd".repeat(32)),
                "nested": [{}],
            }))
        );
        // A fixed word is written; a code this crate made is written as made.
        let fixed = answer_redacted(failure(url, "REJECTED"), secret, Some(known));
        assert_eq!(fixed.code, "REJECTED");
        assert_eq!(fixed.more.unwrap()["txStatus"], "REJECTED");
        let made = answer_redacted(failure(url, "500"), secret, None);
        assert_eq!(made.code, "500");
        assert_eq!(made.more.unwrap()["txStatus"], withheld("500"));
        // An answer from another URL than the one given is withheld too,
        // in the words that say so.
        let plain = "https://a.invalid/v1/tx?k=SVN77";
        let redirected = AnswerText::for_answer(plain, url);
        assert_eq!(
            answer_redacted(failure(plain, word), redirected, Some(known)).code,
            format!(
                "an answer text of {} bytes is withheld: the answer came from another URL than \
                 the one given",
                word.len()
            )
        );
        let kept = answer_redacted(
            failure(plain, word),
            AnswerText::for_answer(plain, plain),
            Some(known),
        );
        let built = failure(plain, word);
        assert_eq!(
            (kept.code, kept.description, kept.more),
            (built.code, built.description, built.more)
        );
    }
}
