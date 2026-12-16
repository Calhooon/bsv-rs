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
//! [`request_body`](crate::util::idle_gap::request_body), each chunk the
//! connection takes moving the clock, the answer's body is read in chunks that
//! move it too, and [`within_idle_gap`](crate::util::idle_gap::within_idle_gap)
//! ends the exchange when the clock has stood still for the bound.
//!
//! The clock moves when the connection takes the next chunk of the body
//! (16 KiB) and when a chunk of the answer arrives. It does not see the last
//! bytes of a body leave the two sockets' buffers: after the connection has
//! taken the last chunk, up to a few megabytes may still be draining toward
//! the host (the most when the host reads slower than its link, the case
//! measured; on a slow link the sockets hold what the congestion window lets
//! them, which is less). So from the body's last chunk until the answer's
//! first byte the exchange is cut only once nothing has moved for the gap
//! plus a drain allowance,
//! `min(body length, DRAIN_WINDOW_BYTES) / FLOOR_RATE_BYTES_PER_SEC`
//! (a 1 MiB body: the gap plus 131 s; 16 MiB or more: the gap plus about
//! 35 minutes). The allowance follows the body's length, not the bytes still
//! buffered, which no clock here sees: it is the longest an honest drain of
//! that body takes at the floor rate, so on a fast link it is generous, and
//! a host that stops moving is still cut, later after a large body. Any byte
//! of the answer returns the clock to the plain gap for good: once one has
//! come no allowance is armed again, also when the connection takes the
//! body's last chunk after it (a host that answers early and then stalls is
//! cut at the plain gap). The reference's socket-inactivity timer has no such
//! allowance: it reads the drain as idle once its last write is accepted
//! (read at the lines above, not run).
//!
//! Native-only (`http` is refused on wasm32, `build.rs`).

use hyper::body::Frame;
use std::convert::Infallible;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// The chunk the request body is handed to the connection in.
const CHUNK_BYTES: usize = 16 * 1024;

/// The most bytes a request body's drain is allowed for: above any default
/// pair of kernel socket buffers (a sender's and a receiver's; macOS
/// autotunes each to 4 MiB, Linux's `tcp_wmem` reaches 4 MiB and `tcp_rmem`
/// 6 MiB), so the allowance covers whatever the sockets still hold when the
/// connection has taken the body's last chunk (measured on 2026-12-02: up to
/// 3.8 MB still buffered at the last chunk of a 16 MiB upload on loopback).
const DRAIN_WINDOW_BYTES: u64 = 16 * 1024 * 1024;

/// The slowest link an upload is carried over, 64 kbit/s: the buffered bytes
/// are allowed this long to drain. Measured on 2026-12-02 at the 30 s gap: a
/// 1 MiB body was cut at 256 kbit/s and at 64 kbit/s, and 4 MiB at
/// 256 kbit/s, each answered by the stable line (no bound there).
const FLOOR_RATE_BYTES_PER_SEC: u64 = 8_000;

/// How long a body of `length` bytes is allowed to drain after its last
/// chunk is taken: `min(length, DRAIN_WINDOW_BYTES) / FLOOR_RATE_BYTES_PER_SEC`
/// (125 microseconds a byte), never past the window's.
fn drain_allowance(length: usize) -> Duration {
    let bytes = u64::try_from(length)
        .unwrap_or(u64::MAX)
        .min(DRAIN_WINDOW_BYTES);
    Duration::from_micros(bytes.saturating_mul(1_000_000) / FLOOR_RATE_BYTES_PER_SEC)
}

/// When the watch cuts: `last` plus the gap plus the drain allowance, `None`
/// (no cut) past the clock's range; the sum saturates.
fn deadline(last: Instant, idle: Duration, allowance: Duration) -> Option<Instant> {
    last.checked_add(idle.saturating_add(allowance))
}

/// One exchange's clock: the instant a byte last moved, the drain allowance in
/// force from it, and whether a byte of the answer has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    at: Instant,
    allowance: Duration,
    answered: bool,
}

/// The clock of one exchange, shared by the request body, the answer's reader
/// and the watch, and the watch's wake for a byte that ends an allowance (the
/// deadline moving earlier, which the watch's sleep would not see until the
/// later one).
#[derive(Clone, Debug)]
pub(crate) struct Activity(Arc<(Mutex<State>, tokio::sync::Notify)>);

impl Activity {
    /// A clock started now.
    pub(crate) fn new() -> Self {
        Self(Arc::new((
            Mutex::new(State {
                at: Instant::now(),
                allowance: Duration::ZERO,
                answered: false,
            }),
            tokio::sync::Notify::new(),
        )))
    }

    /// A byte of the answer came now: the plain gap from now, and no drain
    /// allowance for the rest of the exchange.
    pub(crate) fn touch(&self) {
        let ended_allowance = {
            let mut state = self
                .0
                 .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let draining = !state.allowance.is_zero();
            *state = State {
                at: Instant::now(),
                allowance: Duration::ZERO,
                answered: true,
            };
            draining
        };
        if ended_allowance {
            self.0 .1.notify_waiters();
        }
    }

    /// A chunk of the body before its last was taken now: the plain gap from
    /// now.
    fn chunk_taken(&self) {
        let mut state = self
            .0
             .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (state.at, state.allowance) = (Instant::now(), Duration::ZERO);
    }

    /// The last chunk of a body of `length` bytes was taken now: the gap plus
    /// its drain allowance from now, until a byte of the answer. Where a byte
    /// of the answer has come already (a host that answers before the
    /// connection takes the last chunk), the plain gap from now.
    fn body_taken(&self, length: usize) {
        let mut state = self
            .0
             .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let allowance = if state.answered {
            Duration::ZERO
        } else {
            drain_allowance(length)
        };
        (state.at, state.allowance) = (Instant::now(), allowance);
    }

    fn last(&self) -> State {
        *self
            .0
             .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A request body for `bytes`, handed to the connection in chunks of
/// [`CHUNK_BYTES`], each chunk taken moving the [`Activity`] clock and the
/// last one starting the body's drain allowance (a stream of frames,
/// `http_body_util`'s `StreamBody` and `map_frame`); the empty body as
/// `reqwest` writes it. Its length is not its size hint: [`with_body`] names
/// it in a `Content-Length`.
pub(crate) fn request_body(
    bytes: impl Into<hyper::body::Bytes>,
    activity: &Activity,
) -> reqwest::Body {
    use http_body_util::{BodyExt, StreamBody};
    let bytes = bytes.into();
    if bytes.is_empty() {
        return reqwest::Body::from(bytes);
    }
    let mut frames: Vec<Result<Frame<hyper::body::Bytes>, Infallible>> = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        let end = (start + CHUNK_BYTES).min(bytes.len());
        frames.push(Ok(Frame::data(bytes.slice(start..end))));
        start = end;
    }
    let activity = activity.clone();
    let (count, length) = (frames.len(), bytes.len());
    let mut taken = 0usize;
    let body = StreamBody::new(futures::stream::iter(frames)).map_frame(move |frame| {
        taken = taken.saturating_add(1);
        if taken >= count {
            activity.body_taken(length);
        } else {
            activity.chunk_taken();
        }
        frame
    });
    reqwest::Body::wrap(body)
}

/// `request` carrying `bytes` through [`request_body`], with its
/// `Content-Length` unless `length_named` (the caller's headers name one
/// already), so the body is sent with its length, never chunked.
pub(crate) fn with_body(
    request: reqwest::RequestBuilder,
    bytes: impl Into<hyper::body::Bytes>,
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
/// `idle`: `Some` of its output, or `None` when the gap ran out. From a
/// request body's last chunk until the answer's first byte, the gap is
/// `idle` plus the body's drain allowance. `None` for `idle` is no bound. A
/// gap of zero ends at the next tick a byte does not move (no body
/// draining).
pub(crate) async fn within_idle_gap<F: Future>(
    activity: &Activity,
    idle: Option<Duration>,
    exchange: F,
) -> Option<F::Output> {
    within_idle_gap_timed(activity, idle, exchange).await.ok()
}

/// [`within_idle_gap`], a gap that ran out answered as `Err` of the time that
/// passed with no byte moved: `idle`, plus the drain allowance when the cut
/// came after a request body's last chunk and before any byte of the answer.
pub(crate) async fn within_idle_gap_timed<F: Future>(
    activity: &Activity,
    idle: Option<Duration>,
    exchange: F,
) -> Result<F::Output, Duration> {
    let Some(idle) = idle else {
        return Ok(exchange.await);
    };
    let watch = async {
        loop {
            // Registered before the state is read, so a byte that ends an
            // allowance after the read still wakes the watch.
            let woken = activity.0 .1.notified();
            futures::pin_mut!(woken);
            woken.as_mut().enable();
            let last = activity.last();
            let sleep = async {
                match deadline(last.at, idle, last.allowance) {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };
            futures::pin_mut!(sleep);
            if let futures::future::Either::Left(((), _)) =
                futures::future::select(sleep, woken).await
            {
                if activity.last() == last {
                    return idle.saturating_add(last.allowance);
                }
            }
        }
    };
    futures::pin_mut!(exchange);
    futures::pin_mut!(watch);
    match futures::future::select(exchange, watch).await {
        futures::future::Either::Left((output, _)) => Ok(output),
        futures::future::Either::Right((stood_still, _)) => Err(stood_still),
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
/// can read the status (#98), its whole body, and the URL it came from (the
/// client's own record, `reqwest::Response::url`), read by the decision on
/// what an error writes of its text (`debug_redact::AnswerText`, #1671).
pub(crate) struct Answer {
    pub(crate) status: reqwest::StatusCode,
    pub(crate) url: reqwest::Url,
    pub(crate) retry_after: Option<String>,
    pub(crate) body: Result<Vec<u8>, BodyFailure>,
}

#[cfg(feature = "storage")]
impl Answer {
    /// What an error writes of this answer's text, decided from `given`,
    /// the URL the request was sent to, and the URL the answer came from
    /// (`debug_redact::AnswerText`, #1671).
    pub(crate) fn shown(&self, given: &str) -> crate::util::debug_redact::AnswerText {
        crate::util::debug_redact::AnswerText::for_answer(given, self.url.as_str())
    }

    /// [`Answer::shown`] where a query `public` accepts is no secret
    /// part (`AnswerText::for_answer_with_public_query`).
    pub(crate) fn shown_with_public_query(
        &self,
        given: &str,
        public: fn(&str) -> bool,
    ) -> crate::util::debug_redact::AnswerText {
        crate::util::debug_redact::AnswerText::for_answer_with_public_query(
            given,
            self.url.as_str(),
            public,
        )
    }
}

#[cfg(feature = "storage")]
/// Why an answer's body was not read whole: longer than the limit, or a
/// read that failed, kept as its error so its kind is classified (#98).
pub(crate) enum BodyFailure {
    /// The body, or its declared `Content-Length`, passed the size bound.
    TooLarge,
    /// The read of the body failed.
    Read(reqwest::Error),
}

#[cfg(feature = "storage")]
/// How one exchange under the idle gap ended.
pub(crate) enum Exchanged {
    /// The answer, read whole.
    Answered(Answer),
    /// The request could not be sent, or no answer's head came back.
    NotSent(reqwest::Error),
    /// No byte moved in either direction for this long: the idle gap, plus
    /// the drain allowance when the cut came after a request body's last
    /// chunk and before any byte of the answer.
    Idle(Duration),
}

// The `Debug` of an exchange (#1671): the answer's body as its length, and
// an HTTP client error with its request URL redacted
// (`debug_redact::url_redacted_in`, as `transport_fault::HttpError` writes
// it); every other part as the derive printed it.
#[cfg(feature = "storage")]
impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answer")
            .field("status", &self.status)
            .field("url", &crate::util::debug_redact::Url(self.url.as_str()))
            .field("retry_after", &self.retry_after)
            .field(
                "body",
                &self
                    .body
                    .as_ref()
                    .map(|b| crate::util::debug_redact::Bytes(b)),
            )
            .finish()
    }
}

#[cfg(feature = "storage")]
impl std::fmt::Debug for BodyFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyFailure::TooLarge => f.write_str("TooLarge"),
            BodyFailure::Read(e) => f.debug_tuple("Read").field(&HttpErrorText(e)).finish(),
        }
    }
}

#[cfg(feature = "storage")]
impl std::fmt::Debug for Exchanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Exchanged::Answered(answer) => f.debug_tuple("Answered").field(answer).finish(),
            Exchanged::NotSent(e) => f.debug_tuple("NotSent").field(&HttpErrorText(e)).finish(),
            Exchanged::Idle(gap) => f.debug_tuple("Idle").field(gap).finish(),
        }
    }
}

/// An HTTP client error for `Debug`: its text with its request URL redacted,
/// as `transport_fault::HttpError` writes it, quoted.
#[cfg(feature = "storage")]
struct HttpErrorText<'a>(&'a reqwest::Error);

#[cfg(feature = "storage")]
impl std::fmt::Debug for HttpErrorText<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = self.0.to_string();
        let url = self.0.url().map(reqwest::Url::as_str);
        std::fmt::Debug::fmt(&crate::util::debug_redact::url_redacted_in(&text, url), f)
    }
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
    within_idle_gap_timed(&activity, idle, async {
        let response = match request.send().await {
            Ok(response) => response,
            Err(e) => return Exchanged::NotSent(e),
        };
        activity.touch();
        let status = response.status();
        let url = response.url().clone();
        let retry_after =
            crate::transaction::broadcasters::transport_fault::retry_after(response.headers())
                .map(str::to_owned);
        let body = read_body(response, &activity, limit)
            .await
            .map_err(|e| e.map_or(BodyFailure::TooLarge, BodyFailure::Read));
        Exchanged::Answered(Answer {
            status,
            url,
            retry_after,
            body,
        })
    })
    .await
    .unwrap_or_else(Exchanged::Idle)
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
