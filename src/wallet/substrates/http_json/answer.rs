//! The wallet's answer read, moved out of `http_json.rs` (#339): an error
//! status's body by its busy word, its code-5 results (`review_actions`),
//! a 429's wait, its class by name or code (#137) and a gateway status, in
//! that order; a success body's value checks (`result_values`, #408),
//! then its type, a form it refuses read again from the checked
//! snapshot's normalized text (#365, #1305).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::result_values;
use super::review_actions::{self, ReviewRequest};
use super::{wallet_busy_from_response, wallet_error_from_body};
use crate::transaction::broadcasters::transport_fault as fault;
use crate::util::debug_redact::AnswerText;
use crate::util::json;
use crate::{Error, TransportFault};
use reqwest::{Response, StatusCode};
use serde::Deserialize;

/// The error an answer with an error status is, read against `review`, the
/// createAction, signAction or internalizeAction asked, when its body is a
/// code-5 one. What it writes of the answer's words is decided from `url`,
/// the URL the request was given, and the URL the answer came from
/// (`AnswerText`, #1671); no verdict reads the decision.
pub(super) async fn refusal(
    response: Response,
    url: &str,
    method: &str,
    review: Option<&ReviewRequest<'_>>,
    binding: &serde_json::Value,
    budget: &crate::transaction::BeefParseBudget,
) -> Error {
    let status = response.status();
    let shown = AnswerText::for_answer(url, response.url().as_str());
    let transport = fault::status_fault(status, response.headers());
    let wait = fault::named_wait_ms(response.headers());
    let text = match result_values::response_bytes(
        response,
        "HTTPWalletJSON",
        "failed to parse JSON response",
    )
    .await
    {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) => return error,
    };
    if let Err(error) = result_values::snapshot(method, text.as_bytes()) {
        return error;
    }

    // The body's busy word, at any status, is the wallet's promise
    // that it took no action; the status alone promises nothing
    if let Some(busy) = wallet_busy_from_response(&text, wait, shown) {
        return busy;
    }
    // A 400's code-5 body with its results is the reference's
    // WERR_REVIEW_ACTIONS, every member read as it reads them (#339)
    if let Some(body) = result_values::review_body(&text) {
        if review_actions::is_review_body(status.as_u16(), &body) {
            return review_actions::read(&body, method, review, binding, budget);
        }
    }
    classified(status, transport, wait, &text, method, shown)
}

/// The error an answer with an error status is once neither its busy word nor
/// its code-5 results name it: a 429's wait, the wallet's class by name or
/// code (#137), a gateway status with the wait its `Retry-After` names
/// (`wait`, #94), or the wallet's error with the answer's text.
fn classified(
    status: StatusCode,
    transport: Option<TransportFault>,
    wait: Option<u64>,
    text: &str,
    method: &str,
    shown: AnswerText,
) -> Error {
    let detail = format!("HTTP {status} for {method}: {}", shown.of(text));

    // A 429, whatever the body, is a rate limit with its wait
    if let (Some(fault @ TransportFault::RateLimited { .. }), StatusCode::TOO_MANY_REQUESTS) =
        (transport, status)
    {
        let status = Some(status.as_u16());
        return Error::TransportFault {
            fault,
            status,
            detail,
        };
    }

    // The wallet's error body: its class by name or code (#137), else
    // a numeric code with its description
    if let Some(error) = wallet_error_from_body(text, shown) {
        return error;
    }

    // A gateway status without the wallet's word is the edge's
    // answer: the way failed, and nothing is promised
    if transport.is_some() {
        return Error::WalletTransport {
            status: Some(status.as_u16()),
            detail,
            retry_after_ms: wait,
        };
    }

    Error::WalletError(detail)
}

/// A success answer's value checks, then its reading as `R`; one the typed
/// reading refuses read again from the checked snapshot's normalized text
/// (#339, #365).
pub(super) async fn success<R: for<'de> Deserialize<'de>>(
    response: Response,
    call: &str,
    request: &serde_json::Value,
) -> Result<R, Error> {
    // #408 borrows field slices and checks ordinary bytes without a Value
    // per byte, and the checked snapshot holds a byte array by its length,
    // not a value per byte. A form the typed reading refuses (an array's
    // byte written `1.0`; a number past serde Value's range or a depth past
    // its bound in unrelated data; #365) is read again from that snapshot's
    // (the historical object form the typed reading takes itself, #1859)
    // normalized text, which already carries its byte fields and token
    // spellings normalized, so `R` is read straight from the text with no
    // Value tree built for the body here either.
    let text =
        result_values::response_bytes(response, "HTTPWalletJSON", "failed to parse JSON response")
            .await?;
    let snapshot = result_values::validate(call, &text, request)?;
    let typed = match json::from_slice::<R>(&text) {
        Ok(result) => return Ok(result),
        Err(e) => e,
    };
    let parse_error = |e| Error::WalletError(format!("failed to parse JSON response: {e}"));
    match snapshot {
        Some(snapshot) => json::from_str(&snapshot.normalized()).map_err(parse_error),
        None => Err(parse_error(typed)),
    }
}
