//! The one request a chain tracker makes of its service.
//!
//! Both trackers ask their service the same way: one GET, bounded by the
//! tracker's per-request timeout, its status read before its body, the body
//! read under the tracker's response cap before it is buffered, then decoded
//! as the JSON answer the call expects. What differs per call is the URL, the
//! headers the tracker adds to the request it hands over, whether a 404 names
//! a block that is not there, and the shape of the answer; each is an argument
//! here, so the steps and their refusals are written once.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::util::json;
use serde::de::DeserializeOwned;

use crate::transaction::broadcasters::http_response::{bounded_body, validate_max};
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::ChainTrackerError;

/// A caller's cap on a tracker's response body, judged as the reference's
/// setter judges `maxResponseBytes`: zero, or a value above JavaScript's
/// maximum safe integer, refused as `ChainTrackerError::Other`.
pub(super) fn response_cap(max_response_bytes: usize) -> Result<usize, ChainTrackerError> {
    validate_max(max_response_bytes).map_err(|m| ChainTrackerError::Other(m.to_string()))
}

/// Send `request` under `timeout_ms` and read its answer as a `T`.
///
/// A failure to send is the tracker's send error (a transport fault). With
/// `not_found` naming a height, a 404 is `BlockNotFound` of that height; any
/// other status that is not a success is the tracker's status error, read
/// before the body. The body is bounded at `max_response_bytes` before it is
/// buffered (an over-bound answer is refused before the allocation), and a
/// body that is not the expected JSON is the tracker's parse error.
pub(super) async fn read_answer<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    timeout_ms: u64,
    not_found: Option<u32>,
    max_response_bytes: usize,
) -> Result<T, ChainTrackerError> {
    let response = request
        .timeout(std::time::Duration::from_millis(timeout_ms))
        .send()
        .await
        .map_err(|e| fault::tracker_send_error(&e))?;

    if let Some(height) = not_found {
        if response.status().as_u16() == 404 {
            return Err(ChainTrackerError::BlockNotFound(height));
        }
    }

    if !response.status().is_success() {
        return Err(fault::tracker_status_error(&response));
    }

    let bytes = bounded_body(
        response,
        max_response_bytes,
        || fault::tracker_body_too_large(max_response_bytes),
        |e| fault::tracker_body_error(&e),
    )
    .await?;
    json::from_slice(&bytes).map_err(|e| fault::tracker_parse_error(e.to_string()))
}
