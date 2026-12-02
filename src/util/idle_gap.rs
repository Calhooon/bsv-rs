//! An idle-gap bound for an HTTP exchange: the exchange ends once no byte has
//! moved in either direction for the bound, however long a steady transfer
//! takes (#1162).
//!
//! `reqwest`'s own `read_timeout` runs from the request's start until the
//! answer's head arrives, so it would cut a large upload still in progress;
//! its `timeout` is a total bound. Neither is the bound the reference's
//! uploader carries on Node, a socket-inactivity timeout (`request.setTimeout`,
//! `ts-stack@39c431636` `packages/sdk/src/storage/PublicHTTPSFetch.ts:47,361`).
//! Here the request body is handed to the connection in chunks through
//! [`request_body`], each chunk the connection takes moving the clock, the
//! answer's body is read in chunks that move it too, and [`within_idle_gap`]
//! ends the exchange when the clock has stood still for the bound.
//!
//! The clock moves when the connection takes the next chunk of the body
//! (16 KiB) and when a chunk of the answer arrives. It does not see the last
//! bytes of a body leave the connection's write buffer and the host's socket
//! send buffer: after the connection has taken the last chunk, the drain of
//! those buffers counts toward the gap, as it does for the reference's
//! socket-inactivity timer once its last write is accepted. A link so slow
//! that those buffers take longer than the bound to drain is read as idle;
//! such a caller raises the bound.
//!
//! Native-only (`http` is refused on wasm32, `build.rs`).

use hyper::body::{Bytes, Frame};
use std::convert::Infallible;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// The chunk the request body is handed to the connection in.
const CHUNK_BYTES: usize = 16 * 1024;

/// The instant a byte last moved, shared by the request body, the answer's
/// reader and the watch.
#[derive(Clone, Debug)]
pub(crate) struct Activity(Arc<Mutex<Instant>>);

impl Activity {
    /// A clock started now.
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())))
    }

    /// A byte moved now.
    pub(crate) fn touch(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    fn last(&self) -> Instant {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A request body for `bytes`, handed to the connection in chunks of
/// [`CHUNK_BYTES`], each chunk taken moving the [`Activity`] clock (a stream
/// of frames, `http_body_util`'s `StreamBody` and `map_frame`); the empty body
/// as `reqwest` writes it. Its length is not its size hint: [`with_body`]
/// names it in a `Content-Length`.
pub(crate) fn request_body(bytes: impl Into<Bytes>, activity: &Activity) -> reqwest::Body {
    use http_body_util::{BodyExt, StreamBody};
    let bytes = bytes.into();
    if bytes.is_empty() {
        return reqwest::Body::from(bytes);
    }
    let mut frames: Vec<Result<Frame<Bytes>, Infallible>> = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        let end = (start + CHUNK_BYTES).min(bytes.len());
        frames.push(Ok(Frame::data(bytes.slice(start..end))));
        start = end;
    }
    let activity = activity.clone();
    let body = StreamBody::new(futures::stream::iter(frames)).map_frame(move |frame| {
        activity.touch();
        frame
    });
    reqwest::Body::wrap(body)
}

/// `request` carrying `bytes` through [`request_body`], with its
/// `Content-Length` unless `length_named` (the caller's headers name one
/// already), so the body is sent with its length, never chunked.
pub(crate) fn with_body(
    request: reqwest::RequestBuilder,
    bytes: impl Into<Bytes>,
    activity: &Activity,
    length_named: bool,
) -> reqwest::RequestBuilder {
    let bytes = bytes.into();
    let request = if length_named || bytes.is_empty() {
        request
    } else {
        request.header("content-length", bytes.len())
    };
    request.body(request_body(bytes, activity))
}

/// Runs `exchange` until it ends or no byte has moved on `activity` for
/// `idle`: `Some` of its output, or `None` when the gap ran out. `None` for
/// `idle` is no bound. A gap of zero ends at the next tick a byte does not
/// move.
pub(crate) async fn within_idle_gap<F: Future>(
    activity: &Activity,
    idle: Option<Duration>,
    exchange: F,
) -> Option<F::Output> {
    let Some(idle) = idle else {
        return Some(exchange.await);
    };
    let watch = async {
        loop {
            let last = activity.last();
            match last.checked_add(idle) {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
            if activity.last() == last {
                return;
            }
        }
    };
    futures::pin_mut!(exchange);
    futures::pin_mut!(watch);
    match futures::future::select(exchange, watch).await {
        futures::future::Either::Left((output, _)) => Some(output),
        futures::future::Either::Right(((), _)) => None,
    }
}

/// Reads an answer's body whole, each chunk moving `activity`; `limit` the
/// most bytes kept, a longer body `Err(None)`, a failed read `Err(Some)`.
pub(crate) async fn read_body(
    mut response: reqwest::Response,
    activity: &Activity,
    limit: usize,
) -> Result<Vec<u8>, Option<reqwest::Error>> {
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(None);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(Some)? {
        activity.touch();
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(feature = "storage")]
/// The request builder an exchange sends: the one name of it a caller outside
/// a transport home writes.
pub(crate) type Request = reqwest::RequestBuilder;

#[cfg(feature = "storage")]
/// What one exchange answered: its status, its `Retry-After` text (the one
/// sent earliest when repeated), read before the body so the one classifier
/// can read the status (#98), and its whole body.
#[derive(Debug)]
pub(crate) struct Answer {
    pub(crate) status: reqwest::StatusCode,
    pub(crate) retry_after: Option<String>,
    pub(crate) body: Result<Vec<u8>, BodyFailure>,
}

#[cfg(feature = "storage")]
/// Why an answer's body was not read whole: longer than the limit, or a
/// read that failed, kept as its error so its kind is classified (#98).
#[derive(Debug)]
pub(crate) enum BodyFailure {
    /// The body, or its declared `Content-Length`, passed the size bound.
    TooLarge,
    /// The read of the body failed.
    Read(reqwest::Error),
}

#[cfg(feature = "storage")]
/// How one exchange under the idle gap ended.
#[derive(Debug)]
pub(crate) enum Exchanged {
    /// The answer, read whole.
    Answered(Answer),
    /// The request could not be sent, or no answer's head came back.
    NotSent(reqwest::Error),
    /// No byte moved in either direction for the idle gap.
    Idle,
}

/// The reference uploader's refusal of a storage service answer past its size
/// bound (`StorageUploader.ts:179,197`), answered as it is, unprefixed.
#[cfg(feature = "storage")]
pub(crate) const PROVIDER_RESPONSE_TOO_LARGE: &str =
    "Storage provider response exceeds the configured size limit.";

#[cfg(feature = "storage")]
/// One exchange under the idle gap: the request `build` makes (its body, when
/// it carries one, through [`request_body`] with the clock it is handed), sent,
/// and its answer read whole up to `limit` bytes (a longer body, or a declared
/// `Content-Length` past it, the body's `Err` before the allocation it would
/// need, in the reference uploader's words, `StorageUploader.ts:179,197`).
pub(crate) async fn exchange(
    build: impl FnOnce(&Activity) -> reqwest::RequestBuilder,
    idle: Option<Duration>,
    limit: usize,
) -> Exchanged {
    let activity = Activity::new();
    let request = build(&activity);
    within_idle_gap(&activity, idle, async {
        let response = match request.send().await {
            Ok(response) => response,
            Err(e) => return Exchanged::NotSent(e),
        };
        activity.touch();
        let status = response.status();
        let retry_after =
            crate::transaction::broadcasters::transport_fault::retry_after(response.headers())
                .map(str::to_owned);
        let body = read_body(response, &activity, limit)
            .await
            .map_err(|e| e.map_or(BodyFailure::TooLarge, BodyFailure::Read));
        Exchanged::Answered(Answer {
            status,
            retry_after,
            body,
        })
    })
    .await
    .unwrap_or(Exchanged::Idle)
}

#[cfg(feature = "storage")]
/// A JSON request: the body `serde_json` writes, through the idle clock, with
/// the `content-type` `RequestBuilder::json` sets.
pub(crate) fn json_request(
    request: reqwest::RequestBuilder,
    body: &serde_json::Value,
    activity: &Activity,
) -> reqwest::RequestBuilder {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    with_body(
        request.header("content-type", "application/json"),
        bytes,
        activity,
        false,
    )
}

#[cfg(test)]
#[path = "idle_gap_tests.rs"]
mod tests;
