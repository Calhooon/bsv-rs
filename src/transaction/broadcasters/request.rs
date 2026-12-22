//! The one request a broadcaster makes of its service, and the request pieces
//! the fee policy shares with them.
//!
//! The three broadcasters submit the same way: one POST, bounded by the
//! broadcaster's per-request timeout, a failure to send classified as a
//! transport fault, the status asked for a fault before the body is read, then
//! the body read under the broadcaster's response cap before it is buffered.
//! What differs per broadcaster is the request it hands over (its URL, headers
//! and body), the words of a body that could not be read, and the verdict on
//! the status and the bytes, which each broadcaster keeps; each is an argument
//! here or the caller's, so the steps and their refusals are written once.
//! Each broadcaster holds its client and its response cap as one [`Outward`].
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use reqwest::{RequestBuilder, StatusCode};

use crate::transaction::broadcasters::http_response::{
    bounded_body, validate_max, DEFAULT_MAX_RESPONSE_BYTES,
};
use crate::transaction::broadcasters::transport_fault as fault;
use crate::transaction::{BroadcastFailure, Txid};
use crate::util::debug_redact::AnswerText;

/// `request` with `Authorization: Bearer <api_key>` when a key is configured,
/// and no `Authorization` header when none is.
pub(crate) fn with_bearer(request: RequestBuilder, api_key: Option<&str>) -> RequestBuilder {
    match api_key {
        Some(api_key) => request.header("Authorization", format!("Bearer {api_key}")),
        None => request,
    }
}

/// A caller's cap on a configured service's response body, judged as the
/// reference's setter judges `maxResponseBytes`: zero, or a value above
/// JavaScript's maximum safe integer, refused as the error `refusal` builds.
pub(crate) fn response_cap<E>(
    max_response_bytes: usize,
    refusal: fn(String) -> E,
) -> Result<usize, E> {
    validate_max(max_response_bytes).map_err(|m| refusal(m.to_string()))
}

/// A configured service's client, built by the shared no-redirect builder,
/// and the cap on its response body before it is buffered (default 8 MiB,
/// changed by the holder's `with_max_response_bytes`): held by each
/// broadcaster and each chain tracker.
pub(crate) struct Outward {
    client: reqwest::Client,
    max_response_bytes: usize,
}

impl Outward {
    /// The shared outward client and the default cap.
    pub(crate) fn new() -> Self {
        Self {
            client: crate::outward_client::outward_client(),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// A POST to `url` on this client.
    pub(super) fn post(&self, url: &str) -> RequestBuilder {
        self.client.post(url)
    }

    /// A GET of `url` on this client.
    pub(crate) fn get(&self, url: &str) -> RequestBuilder {
        self.client.get(url)
    }

    /// The cap on the response body.
    pub(crate) fn cap(&self) -> usize {
        self.max_response_bytes
    }

    /// Set the cap after judging it as [`response_cap`] does, refused as
    /// `Error::TransactionError` and the cap left as it was.
    pub(super) fn set_cap(&mut self, max_response_bytes: usize) -> crate::Result<()> {
        self.set_cap_or(max_response_bytes, crate::Error::TransactionError)
    }

    /// Set the cap after judging it as [`response_cap`] does, refused as the
    /// error `refusal` builds and the cap left as it was.
    pub(crate) fn set_cap_or<E>(
        &mut self,
        max_response_bytes: usize,
        refusal: fn(String) -> E,
    ) -> Result<(), E> {
        self.max_response_bytes = response_cap(max_response_bytes, refusal)?;
        Ok(())
    }

    /// Send `request` for the transaction `txid` under `timeout_ms` and read
    /// its answer: the status and the body's bytes.
    ///
    /// A failure to send is the broadcaster's send failure (`NEVER_SENT` or
    /// `MAY_HAVE_BEEN_RECEIVED`). A status that is a fault of the way is that
    /// fault, read before the body; every other status is the service's word
    /// and is returned with the body. The body is bounded at the cap before it
    /// is buffered (an over-bound answer is `PARSE_ERROR` before the
    /// allocation), and a body that could not be read is the fault of the way
    /// or `PARSE_ERROR`, its description opening with `read_context`. What
    /// an error writes of the answer's text is decided here, once, from
    /// `url` and the URL the answer came from (`AnswerText::for_answer`),
    /// and returned with the status and the bytes.
    pub(super) async fn submit(
        &self,
        request: RequestBuilder,
        timeout_ms: u64,
        txid: Txid,
        read_context: &str,
        url: &str,
    ) -> Result<(StatusCode, Vec<u8>, AnswerText), BroadcastFailure> {
        let max_response_bytes = self.max_response_bytes;
        let response = request
            .timeout(std::time::Duration::from_millis(timeout_ms))
            .send()
            .await
            .map_err(|e| fault::send_failure(&e, txid))?;

        let shown = AnswerText::for_answer(url, response.url().as_str());
        // The status before the body: a fault is not the service's word
        let response = fault::answered(response, txid, max_response_bytes, shown).await?;
        let status_code = response.status();
        // Bound the body before buffering it (the configured-party response
        // reader): an over-bound answer is refused before the allocation.
        let bytes = bounded_body(
            response,
            max_response_bytes,
            || fault::broadcast_body_too_large(txid, max_response_bytes),
            |e| fault::body_failure(&e, txid, read_context),
        )
        .await?;
        Ok((status_code, bytes, shown))
    }
}
