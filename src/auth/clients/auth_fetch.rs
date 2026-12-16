//! The reference's `AuthFetch` client (`ts-stack@edf6e03`, AuthFetch.ts).
//!
//! BRC-104 supplies the transport framing; request correlation, certificate
//! queues, fallback validation and BRC-105 payment retries belong to this client.
//! The owned [`Response`] is the native equivalent of Fetch's buffered response.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{
    payment::PaymentContext, retry::RetryBudget, shared_wallet::SharedWallet, state::PeerState,
};
use crate::auth::{
    Peer, RequestedCertificateSet, SessionManager, SimplifiedFetchTransport, Transport,
};
use crate::primitives::{SeededHashMap, SeededIndexMap};
use crate::wallet::WalletInterface;
use crate::{Error, Result};
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{oneshot, Mutex as AsyncMutex};

pub use super::response::Response;

type TransportFactory<T> = dyn Fn(&str, usize) -> Result<T> + Send + Sync;

/// Options for one authenticated HTTP request.
///
/// A record that grows (the reference's has seven members,
/// `AuthFetch.ts:33-49` at `ts-stack@edf6e03`), so it is
/// `#[non_exhaustive]` (#843d8a): build it with [`Default`] and the `with_`
/// setters; the fields stay readable, and a pattern over it ends in `..`.
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::auth::AuthFetchOptions) -> bsv_rs::auth::AuthFetchOptions {
///     bsv_rs::auth::AuthFetchOptions { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::auth::AuthFetchOptions) -> bsv_rs::auth::AuthFetchOptions {
///     value
/// }
/// ```
// Debug redacts every header value but the public names (auth/header_debug.rs).
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct AuthFetchOptions {
    /// Method as supplied; defaults to `GET` (its case is signed unchanged).
    pub method: Option<String>,
    /// Insertion-ordered headers; only content-type, authorization and x-bsv-*.
    pub headers: SeededIndexMap<String, String>,
    /// Body bytes. `None` applies the reference's method/content-type default;
    /// `Some(vec![])` corresponds to an empty typed array, not a JS empty string.
    pub body: Option<Vec<u8>>,
    /// Remaining fetch attempts; decremented on entry, refused at zero.
    pub retry_counter: Option<u32>,
    /// Maximum paid attempts; zero/absent selects the reference default of three.
    pub payment_retry_attempts: Option<u32>,
    /// Caller labels appended after the automatic `brc105 <hex> <hex>` label.
    pub labels: Vec<String>,
    /// The longest single wait, in milliseconds, this request accepts from a
    /// signed 503 that answers its payment and names one (#1060). `None`
    /// (the default) returns such a 503 to the caller, as every other signed
    /// answer. `Some(ceiling)`: the client waits the named time and presents
    /// the identical `x-bsv-payment` header again, inside
    /// `payment_retry_attempts` and the request's retry counter (three once a
    /// payment is made, when `retry_counter` is unset; one a presentation),
    /// with one payment action in all, so more than three presentations need
    /// both raised; a named wait above the ceiling, or above 2,147,483,647 ms
    /// (the longest delay every target's timer holds), gives up with
    /// [`crate::Error::PaymentUnresolved`], as spent attempts do. The wait is
    /// read from the signed body alone: a JSON object whose
    /// `retryAfterSeconds` is a non-negative integer and whose `retryable`,
    /// when present and not `null`, is `true`. No header names a wait. A
    /// payment the caller presents itself (an `x-bsv-payment` header in
    /// `headers`) is not waited for: a signed 503 answering it is returned,
    /// and a 402 answering it is refused before any wallet call, no new
    /// payment authorized.
    pub payment_wait_ceiling_ms: Option<u64>,
    /// The reference's payment transport, off by default (#1488). `None`
    /// (the default): the payment is made and carried as the published
    /// client makes it: one `createAction` that the wallet sends, its payment
    /// in the `x-bsv-payment` header, and a 402 that does not offer the
    /// header transport refused before any wallet call. The client's own
    /// request reader holds an `x-bsv-payment` value, and a request's header
    /// names and values together, to 262,144 bytes (`MAX_REQUEST_HEADER_BYTES`
    /// of `transports/http/payload.rs`). A payment past that bound is refused
    /// at the send, after the wallet has made and sent it: every presentation
    /// is refused the same way, and once the attempts are spent the caller is
    /// handed [`crate::Error::PaymentUnresolved`] with the payment's id and
    /// its header text, in `Paid request to <origin> failed after <n>/<m>
    /// attempts. Sent <satoshis> satoshis to <server>.`. A server may also
    /// refuse a request whose headers pass its own, smaller limit; the
    /// multipart transport of `Some(limits)` is for both cases.
    /// `Some(limits)` turns on, together, what the reference's head does: the
    /// payment carried in the header or as the `x-bsv-payment` part of a
    /// `multipart/form-data` body by the reference's rule (when the payment
    /// JSON is past the header bound, the server does not offer the header
    /// transport, or the request is itself `multipart/form-data`), under
    /// these limits; and the payment prepared unsent (`noSend`), aborted when
    /// the request cannot carry it, then submitted by `sendWith` before it is
    /// presented. Two things must be true before a caller turns it on (see
    /// [`AuthFetchOptions::with_payment_transport`]): what the wallet must do
    /// with `noSend` and `sendWith`, and what the paid door must sign. A
    /// payment header the caller itself sets on a request is the caller's own
    /// and is not held to the transport's header bound: that bound is on the
    /// payment the client builds and chooses a transport for. The caller's
    /// header is sent as written within the request reader's 262,144 bytes,
    /// past which the request is refused before it is sent.
    pub payment_transport: Option<crate::auth::PaymentTransportLimits>,
}

crate::util::non_exhaustive::assert_no_drop!(AuthFetchOptions, bsv_rs::auth::AuthFetchOptions);

impl AuthFetchOptions {
    /// Sets the method (`GET` when `None`).
    #[must_use]
    pub fn with_method(mut self, value: Option<String>) -> Self {
        self.method = value;
        self
    }

    /// Sets the insertion-ordered headers.
    #[must_use]
    pub fn with_headers(mut self, value: impl IntoIterator<Item = (String, String)>) -> Self {
        self.headers = value.into_iter().collect();
        self
    }

    /// Sets the body bytes.
    #[must_use]
    pub fn with_body(mut self, value: Option<Vec<u8>>) -> Self {
        self.body = value;
        self
    }

    /// Sets the remaining fetch attempts.
    #[must_use]
    pub fn with_retry_counter(mut self, value: Option<u32>) -> Self {
        self.retry_counter = value;
        self
    }

    /// Sets the maximum paid attempts.
    #[must_use]
    pub fn with_payment_retry_attempts(mut self, value: Option<u32>) -> Self {
        self.payment_retry_attempts = value;
        self
    }

    /// Turns on the reference's payment transport under these limits
    /// (#1488): the payment carried in the `x-bsv-payment` header or as a
    /// part of a `multipart/form-data` body, by the reference's rule and
    /// bounds, and the payment prepared unsent, aborted when the request
    /// cannot carry it, then submitted before it is presented. The two go
    /// together: the bounds can only be judged once the wallet has made the
    /// payment, so the transport is never on without the order that keeps a
    /// payment the request cannot carry from being broadcast.
    /// [`crate::auth::PaymentTransportLimits::default`] holds the
    /// reference's figures. Off by default: without this call the payment is
    /// made and carried as the published client makes it, in the
    /// `x-bsv-payment` header, up to the 262,144 bytes the client's own
    /// request reader holds that header and a request's headers together to.
    /// A payment past that bound is refused at the send after the wallet has
    /// made and sent it, and once the attempts are spent the caller is handed
    /// [`crate::Error::PaymentUnresolved`] with the payment's id and header
    /// text (see [`AuthFetchOptions::payment_transport`]); a server may also
    /// refuse a request whose headers pass its own, smaller limit. The
    /// multipart transport is for both cases. A payment header the caller
    /// itself sets on a request is the caller's own and is not held to the
    /// transport's header bound; it is sent as written within the request
    /// reader's 262,144 bytes, past which the request is refused before it
    /// is sent.
    ///
    /// Before turning it on, two things must be true:
    ///
    /// - **The wallet** must answer a `createAction` carrying `noSend` by
    ///   making the transaction unsent, and a later `createAction` that names
    ///   that transaction in `sendWith` and carries no input and no output by
    ///   sending that transaction and answering one `unproven` result that
    ///   names it. A wallet that answers the second call by making a new
    ///   transaction leaves the payment unsent, and the caller is handed
    ///   [`crate::Error::PaymentUnresolved`].
    /// - **The paid door** must check a `multipart/form-data` request's
    ///   signature over the content type whole, boundary included, as
    ///   [`crate::auth::utils::authenticated_content_type`] signs it. A 402's
    ///   `x-bsv-payment-transports` says which transports a door offers, not
    ///   which signing form it reads, so a caller cannot learn this from the
    ///   answer and must know its door: a door that reads the media type
    ///   alone refuses the request after the payment was submitted.
    #[must_use]
    pub fn with_payment_transport(mut self, value: crate::auth::PaymentTransportLimits) -> Self {
        self.payment_transport = Some(value);
        self
    }

    /// Sets the caller labels.
    #[must_use]
    pub fn with_labels(mut self, value: Vec<String>) -> Self {
        self.labels = value;
        self
    }

    /// Sets the longest single wait, in milliseconds, accepted from a signed
    /// 503 that names one (`None`: such a 503 is returned).
    #[must_use]
    pub fn with_payment_wait_ceiling_ms(mut self, value: Option<u64>) -> Self {
        self.payment_wait_ceiling_ms = value;
        self
    }
}

/// An authenticated client sharing a wallet and session manager across origins.
///
/// `new` uses [`SimplifiedFetchTransport`] (`http` enables network I/O).
/// [`Self::with_transport_factory`] also supports an embedder's transport on wasm,
/// without starting a runtime, thread, server or background task.
pub struct AuthFetch<W: WalletInterface, T: Transport = SimplifiedFetchTransport> {
    pub(super) wallet: Arc<W>,
    pub(super) requested_certificates: Option<RequestedCertificateSet>,
    pub(super) session_manager: crate::auth::SessionManagerHandle,
    pub(super) peers: AsyncMutex<SeededHashMap<String, Arc<PeerState<W, T>>>>,
    pub(super) transport: Box<TransportFactory<T>>,
    pub(super) received: Arc<Mutex<VecDeque<crate::auth::VerifiableCertificate>>>,
    pending: AtomicUsize,
    pub(super) originator: Option<String>,
    pub(super) response_timeout_ms: u64,
    pub(super) max_response_bytes: usize,
    #[cfg(feature = "http")]
    pub(super) http_client: crate::auth::transports::fetch_client::NativeFetchClient,
    /// The fallback's idle gap: the default client's 30 s, none for a caller's
    /// client (`with_client`), whose own bounds are used as given.
    #[cfg(feature = "http")]
    fallback_idle_gap: Option<std::time::Duration>,
}

// The client's settings; the wallet, the transport and the peers are not printed.
impl<W: WalletInterface, T: Transport> fmt::Debug for AuthFetch<W, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthFetch")
            .field("originator", &self.originator)
            .field("response_timeout_ms", &self.response_timeout_ms)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish_non_exhaustive()
    }
}

impl<W: WalletInterface + 'static> AuthFetch<W> {
    /// Creates a client with optional handshake certificate policy and sessions.
    pub fn new(
        wallet: W,
        requested_certificates: Option<RequestedCertificateSet>,
        session_manager: Option<SessionManager>,
    ) -> Self {
        Self::with_response_transport_factory(
            wallet,
            requested_certificates,
            session_manager,
            |origin, _limit| {
                let transport = SimplifiedFetchTransport::new(origin);
                #[cfg(feature = "http")]
                let transport = transport.with_max_response_bytes(_limit)?;
                Ok(transport)
            },
        )
    }

    /// Uses the caller's HTTP client for transport and unauthenticated fallback.
    /// The caller owns its redirect policy, as with the transport's `with_client`,
    /// and its time bounds: the fallback through this client carries none of
    /// its own, where the default client's fallback bounds its connect phase and
    /// a 30 s idle gap (#1162; from a request body's last chunk until the
    /// answer's first byte, the gap plus `min(body length, 16 MiB) / 8,000`
    /// seconds for the buffered bytes to drain); a client built with a total
    /// `timeout` bounds the total.
    ///
    /// The client is named as `reqwest::Client` (the reference's `fetchClient`,
    /// `AuthFetch.ts:197` at `ts-stack@edf6e03`: the caller's own instance);
    /// the alias `NativeFetchClient` left the public surface with #843dforeign:
    ///
    /// ```compile_fail,E0432
    /// use bsv_rs::auth::transports::NativeFetchClient;
    /// ```
    #[cfg(feature = "http")]
    pub fn with_client(
        wallet: W,
        requested_certificates: Option<RequestedCertificateSet>,
        session_manager: Option<SessionManager>,
        client: reqwest::Client,
    ) -> Self {
        let transport_client = client.clone();
        let mut fetch = Self::with_response_transport_factory(
            wallet,
            requested_certificates,
            session_manager,
            move |origin, limit| {
                SimplifiedFetchTransport::with_client(origin, transport_client.clone())
                    .with_max_response_bytes(limit)
            },
        );
        fetch.http_client = client;
        fetch.fallback_idle_gap = None;
        fetch
    }
}

impl<W: WalletInterface + 'static, T: Transport + 'static> AuthFetch<W, T> {
    /// Supplies a transport per URL origin. The factory must not start a worker;
    /// its send future delivers responses to the callback installed by `Peer`.
    pub fn with_transport_factory(
        wallet: W,
        requested_certificates: Option<RequestedCertificateSet>,
        session_manager: Option<SessionManager>,
        transport: impl Fn(&str) -> T + Send + Sync + 'static,
    ) -> Self {
        Self::with_response_transport_factory(
            wallet,
            requested_certificates,
            session_manager,
            move |origin, _| Ok(transport(origin)),
        )
    }

    fn with_response_transport_factory(
        wallet: W,
        requested_certificates: Option<RequestedCertificateSet>,
        session_manager: Option<SessionManager>,
        transport: impl Fn(&str, usize) -> Result<T> + Send + Sync + 'static,
    ) -> Self {
        Self {
            wallet: Arc::new(wallet),
            requested_certificates,
            session_manager: crate::auth::SessionManagerHandle::new(
                session_manager.unwrap_or_default(),
            ),
            peers: AsyncMutex::new(SeededHashMap::default()),
            transport: Box::new(transport),
            received: Arc::new(Mutex::new(VecDeque::new())),
            pending: AtomicUsize::new(0),
            originator: None,
            response_timeout_ms: 30_000,
            max_response_bytes: 16 * 1024 * 1024,
            #[cfg(feature = "http")]
            http_client: crate::auth::transports::fetch_client::default_client(),
            #[cfg(feature = "http")]
            fallback_idle_gap: Some(std::time::Duration::from_millis(
                crate::auth::transports::fetch_client::DEFAULT_FETCH_IDLE_TIMEOUT_MS,
            )),
        }
    }

    /// The fallback's idle gap: the default client's, none for a caller's.
    #[cfg(feature = "http")]
    pub(super) fn fallback_idle_gap(&self) -> Option<std::time::Duration> {
        self.fallback_idle_gap
    }

    /// Sets the optional wallet originator before using the client.
    #[must_use]
    pub fn with_originator(mut self, originator: Option<String>) -> Self {
        self.originator = originator;
        self
    }

    /// Configures the response deadline in milliseconds (default 30,000).
    #[must_use]
    pub fn with_response_timeout_ms(mut self, milliseconds: u64) -> Self {
        self.response_timeout_ms = milliseconds;
        self
    }

    /// Configures the response body limit (default 16 MiB) for parsing, native
    /// HTTP transport and fallback, and the corresponding Peer payload bound.
    /// A custom factory owns its transport's I/O limits. Existing peers are reset.
    ///
    /// # Errors
    /// Refuses zero or a limit above JavaScript's maximum safe integer.
    pub fn with_max_response_bytes(mut self, bytes: usize) -> Result<Self> {
        super::response::validate_limit(bytes)?;
        self.max_response_bytes = bytes;
        self.peers.get_mut().clear();
        Ok(self)
    }

    /// Mutually authenticates, sends a request, and handles bounded payment retries.
    ///
    /// Every answer that followed a payment this client made, success or not,
    /// carries it in [`Response::payment`]: its transaction id and the
    /// `x-bsv-payment` text as presented, to present again (#1496).
    ///
    /// # Errors
    /// Propagates authentication, transport, body, wallet and payment refusals;
    /// also refuses exhausted retries or a response deadline. On the
    /// unauthenticated fallback a fault of the way, or a status 429, 502, 503
    /// or 504, is [`crate::Error::TransportFault`] (#98); a host that never
    /// answers the connect inside the fallback's idle gap is read
    /// `MayHaveBeenReceived`, the gap's watcher starting before the connect
    /// bound. A paid request that gives up after its payment action (attempts
    /// spent, payment requirements changed, a signed wait above
    /// [`AuthFetchOptions::payment_wait_ceiling_ms`], or a wallet failure
    /// after the action) is [`crate::Error::PaymentUnresolved`], whose record
    /// hands back the payment's id and the `x-bsv-payment` header's text
    /// (#1060).
    pub async fn fetch(&self, url: &str, options: AuthFetchOptions) -> Result<Response> {
        let retry = RetryBudget::new(options.retry_counter);
        self.fetch_inner(url, options, None, retry)
            .await
            .map(|answer| answer.response)
    }

    pub(super) async fn fetch_inner(
        &self,
        url: &str,
        options: AuthFetchOptions,
        payment: Option<PaymentContext>,
        retry: RetryBudget,
    ) -> Result<Answer> {
        retry.enter()?;
        let parsed = url::Url::parse(url).map_err(|_| Error::AuthError("Invalid URL".into()))?;
        let origin = parsed.origin().ascii_serialization();
        let state = self.get_peer(&origin).await?;
        let unsigned = |response| Answer {
            response,
            signed: false,
        };
        let answer = if *state.mutual.read().await == Some(false) {
            unsigned(self.fallback(url, &options, &state).await?)
        } else {
            let payload = super::request::serialize(&parsed, &options)?;
            match self.authenticated(&state, &payload).await {
                Ok(response) => Answer {
                    response,
                    signed: true,
                },
                Err(error) => {
                    if Self::stale(&error, &state).await {
                        self.peers.lock().await.remove(&origin);
                        retry.initialize();
                        return Box::pin(self.fetch_inner(url, options, payment, retry)).await;
                    }
                    if error
                        .to_string()
                        .contains("HTTP server failed to authenticate")
                    {
                        unsigned(self.fallback(url, &options, &state).await?)
                    } else {
                        return Err(error);
                    }
                }
            }
        };
        if answer.response.status == 402 {
            self.pay_and_retry(url, options, answer.response, payment, retry)
                .await
        } else {
            Ok(answer)
        }
    }

    async fn stale(error: &Error, state: &PeerState<W, T>) -> bool {
        let text = error.to_string();
        crate::auth::session_manager::names_no_session(&text)
            || (text.contains("without valid BSV authentication")
                && state.identity.read().await.is_some()
                && text.contains("HTTP 401 "))
    }

    async fn authenticated(
        &self,
        state: &Arc<PeerState<W, T>>,
        payload: &[u8],
    ) -> Result<Response> {
        super::transport::validate_payload(payload.len(), self.max_response_bytes)?;
        let previous = self.pending.fetch_add(1, Ordering::AcqRel);
        let _pending = Pending(&self.pending);
        if previous >= 1000 {
            return Err(Error::AuthError(
                "Authentication request capacity exceeded.".into(),
            ));
        }
        let request_id: [u8; 32] = payload
            .first_chunk()
            .copied()
            .ok_or_else(|| Error::AuthError("Invalid request ID".into()))?;
        let (send, receive) = oneshot::channel();
        let listener = self.listen_for_response(state, request_id, send).await;
        let work = async {
            state.wait_for_certificates().await?;
            let identity = state.identity.read().await.clone();
            state
                .peer
                .to_peer(payload, identity.as_deref(), None)
                .await?;
            receive.await.map_err(|_| {
                Error::AuthError("Timed out waiting for authenticated response.".into())
            })?
        };
        let result = crate::auth::peer::wait_with_timeout(work, self.response_timeout_ms)
            .await
            .map_err(|_| Error::AuthError("Timed out waiting for authenticated response.".into()));
        state
            .peer
            .stop_listening_for_general_messages(listener)
            .await;
        result?
    }
    async fn listen_for_response(
        &self,
        state: &Arc<PeerState<W, T>>,
        request_id: [u8; 32],
        send: oneshot::Sender<Result<Response>>,
    ) -> u32 {
        let send = Arc::new(Mutex::new(Some(send)));
        let weak = Arc::downgrade(state);
        let limit = self.max_response_bytes;
        state
            .peer
            .listen_for_general_messages(move |sender, payload| {
                let weak = weak.clone();
                let send = Arc::clone(&send);
                Box::pin(async move {
                    // The reference commits the identity on an in-bounds ID
                    // match, before parsing the status, headers or body.
                    if matches!(
                        super::response::matches_request(&payload, &request_id, limit),
                        Ok(true)
                    ) {
                        if let Some(state) = weak.upgrade() {
                            *state.identity.write().await = Some(sender.to_hex());
                            *state.mutual.write().await = Some(true);
                        }
                    }
                    let parsed = Response::from_authenticated_payload(
                        &payload,
                        &request_id,
                        &sender.to_hex(),
                        limit,
                    );
                    if matches!(parsed, Ok(None)) {
                        return Ok(());
                    }
                    let taken = send
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    if let Some(send) = taken {
                        let result = parsed.and_then(|value| {
                            value.ok_or_else(|| Error::AuthError("Invalid request ID".into()))
                        });
                        let _ = send.send(result);
                    }
                    Ok(())
                })
            })
            .await
    }
}

/// An answer with how it arrived: `signed` when the peer authenticated it,
/// `false` for the unauthenticated fallback's. The paid loop reads a wait
/// from a signed answer alone (#1060). The fallback answers no 503 today (it
/// reads a 503 as a fault of the way, `fallback.rs`), so the flag guards a
/// later change; `named_wait`'s unit tests pin its reading.
#[derive(Debug)]
pub(super) struct Answer {
    pub response: Response,
    pub signed: bool,
}

struct Pending<'a>(&'a AtomicUsize);
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) type ClientPeer<W, T> = Peer<SharedWallet<W>, super::transport::FetchTransport<T>>;
