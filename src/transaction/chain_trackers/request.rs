//! The one request a chain tracker makes of its service.
//!
//! Both trackers ask their service the same way: one GET, bounded by the
//! tracker's per-request timeout, its status read before its body, the body
//! read under the tracker's response cap before it is buffered, then decoded
//! as the JSON answer the call expects. What differs per call is the URL, the
//! bearer token the tracker adds, if any, whether a 404 names a block that is
//! not there, and the shape of the answer; each is an argument here, so the
//! steps and their refusals are written once, and so is the answer of a build
//! without the `http` feature.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use serde::de::DeserializeOwned;

#[cfg(feature = "http")]
use crate::transaction::broadcasters::http_response::bounded_body;
#[cfg(feature = "http")]
use crate::transaction::broadcasters::request::{with_bearer, Outward};
#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::ChainTrackerError;
#[cfg(feature = "http")]
use crate::util::json;

/// A tracker's way to its service: with the `http` feature the shared
/// outward client and the cap on an answer's body (default 8 MiB); without
/// it nothing, and every question is answered that the feature is off.
pub(super) struct Service {
    #[cfg(feature = "http")]
    http: Outward,
}

impl Service {
    /// The shared outward client and the default cap.
    pub(super) fn new() -> Self {
        Self {
            #[cfg(feature = "http")]
            http: Outward::new(),
        }
    }

    /// Set the cap on an answer's body, judged as the reference's setter
    /// judges `maxResponseBytes`: zero, or a value above JavaScript's maximum
    /// safe integer, refused as `ChainTrackerError::Other` and the cap left
    /// as it was.
    #[cfg(feature = "http")]
    pub(super) fn set_cap(&mut self, max_response_bytes: usize) -> Result<(), ChainTrackerError> {
        self.http
            .set_cap_or(max_response_bytes, ChainTrackerError::Other)
    }

    /// A GET of `url`, with `Authorization: Bearer <token>` when `bearer`
    /// names one, read as a `T` by [`read_answer`] under `timeout_ms` and the
    /// cap.
    #[cfg(feature = "http")]
    pub(super) async fn ask<T: DeserializeOwned>(
        &self,
        url: &str,
        bearer: Option<&str>,
        timeout_ms: u64,
        not_found: Option<u32>,
    ) -> Result<T, ChainTrackerError> {
        let request = with_bearer(self.http.get(url), bearer);
        read_answer(request, timeout_ms, not_found, self.http.cap()).await
    }

    /// Without the `http` feature: the tracker's answer, ready at once, that
    /// it has no way to ask.
    #[cfg(not(feature = "http"))]
    pub(super) fn ask<T: DeserializeOwned>(
        &self,
        _url: &str,
        _bearer: Option<&str>,
        _timeout_ms: u64,
        _not_found: Option<u32>,
    ) -> std::future::Ready<Result<T, ChainTrackerError>> {
        let Self {} = self; // a build without `http` holds no way to ask
        std::future::ready(Err(super::http_not_enabled()))
    }
}

/// Send `request` under `timeout_ms` and read its answer as a `T`.
///
/// A failure to send is the tracker's send error (a transport fault). With
/// `not_found` naming a height, a 404 is `BlockNotFound` of that height; any
/// other status that is not a success is the tracker's status error, read
/// before the body. The body is bounded at `max_response_bytes` before it is
/// buffered (an over-bound answer is refused before the allocation), and a
/// body that is not the expected JSON is the tracker's parse error.
#[cfg(feature = "http")]
async fn read_answer<T: DeserializeOwned>(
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
