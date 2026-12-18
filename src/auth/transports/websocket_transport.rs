//! WebSocket transport for auth messages.
//!
//! This module provides a WebSocket-based transport for authentication messages,
//! matching the Go SDK's `WebSocketTransport` implementation. Connection is
//! established lazily on the first `send()` call, and a background task handles
//! receiving incoming messages.
//!
//! ## Usage
//!
//! ```rust,ignore
//! use bsv_rs::auth::transports::websocket_transport::{WebSocketTransport, WebSocketTransportOptions};
//!
//! let transport = WebSocketTransport::new(
//!     WebSocketTransportOptions::new("ws://localhost:8080").with_read_deadline_secs(Some(30)),
//! )?;
//! ```

use crate::auth::types::AuthMessage;
use crate::util::json;
use crate::{Error, Result};
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use tokio_tungstenite::tungstenite::Message;

use super::http::{Transport, TransportCallback};

/// Default WebSocket connect-handshake timeout, in milliseconds (30 s).
///
/// It is this
/// crate's own bound: go-sdk's `websocket.Dial` carries none and the reference
/// has no WebSocket auth transport. The handshake is bounded by this timeout,
/// so a server that is slow to complete the WebSocket handshake, or does not
/// complete it, yields `Error::TransportFault` of class `TransportFault::NeverSent`
/// at the limit (`TransportError` until #98). Change it per transport with
/// [`WebSocketTransport::with_connect_timeout_ms`]. Native-only: the `websocket`
/// feature does not build for `wasm32`.
pub const DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_MS: u64 = 30_000;

/// Configuration options for [`WebSocketTransport`].
///
/// A record that grows (go-sdk's `WebSocketTransportOptions`,
/// `auth/transports/websocket_transport.go:30-33` at `2ca481c`; no TypeScript
/// twin), so it is `#[non_exhaustive]` (#843d8a): build it with
/// [`Self::new`] and the `with_` setter; the fields stay readable, and a
/// pattern over it ends in `..`.
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::auth::WebSocketTransportOptions) -> bsv_rs::auth::WebSocketTransportOptions {
///     bsv_rs::auth::WebSocketTransportOptions { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::auth::WebSocketTransportOptions) -> bsv_rs::auth::WebSocketTransportOptions {
///     value
/// }
/// ```
// Debug prints the URL through `debug_redact::Url` (below).
#[derive(Clone)]
#[non_exhaustive]
pub struct WebSocketTransportOptions {
    /// WebSocket URL to connect to (must start with `ws://` or `wss://`).
    pub base_url: String,
    /// Read deadline in seconds. Defaults to 30 if `None` or 0.
    pub read_deadline_secs: Option<u64>,
}

crate::util::non_exhaustive::assert_no_drop!(
    WebSocketTransportOptions,
    bsv_rs::auth::WebSocketTransportOptions
);

/// The write half of a tokio-tungstenite WebSocket connection.
type WsSink = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Message,
>;

/// WebSocket-based transport for BRC-31 authentication messages.
///
/// Implements the [`Transport`] trait for full-duplex WebSocket communication.
/// Connection is established lazily on the first [`send`](Transport::send) call,
/// and a background tokio task handles receiving incoming messages and dispatching
/// them to registered callbacks.
///
/// This implementation matches the Go SDK's `WebSocketTransport` behavior:
/// - Lazy connection on first send
/// - Background receive loop
/// - JSON-serialized `AuthMessage` payloads
/// - Connection dropped on send/receive errors
/// - A read deadline (`read_deadline_secs`, 30 s by default, Go's figure),
///   reset here by each inbound message or control frame where Go's is set at each send
pub struct WebSocketTransport {
    /// WebSocket URL.
    base_url: String,
    /// Write half of the WebSocket connection (established lazily).
    sink: Arc<Mutex<Option<WsSink>>>,
    /// Callbacks for incoming messages.
    on_data_callbacks: Arc<RwLock<Vec<Box<TransportCallback>>>>,
    /// Read deadline in seconds.
    read_deadline_secs: u64,
    /// Connect-handshake timeout in milliseconds (the outward-request bound).
    /// Defaults to [`DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_MS`]; set it
    /// with [`Self::with_connect_timeout_ms`].
    connect_timeout_ms: u64,
    /// The connection the stored sink belongs to: `connect` moves it on before
    /// it stores a new sink, so a receive loop of an earlier connection, ending
    /// at its deadline, its close or its error, clears no later connection's
    /// sink.
    generation: Arc<std::sync::atomic::AtomicU64>,
}

impl WebSocketTransportOptions {
    /// The options for `base_url`, with no read deadline (30 seconds).
    #[must_use]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            read_deadline_secs: None,
        }
    }

    /// Sets the read deadline in seconds (30 when `None` or 0).
    #[must_use]
    pub fn with_read_deadline_secs(mut self, value: Option<u64>) -> Self {
        self.read_deadline_secs = value;
        self
    }
}

impl std::fmt::Debug for WebSocketTransportOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocketTransportOptions")
            .field("base_url", &crate::util::debug_redact::Url(&self.base_url))
            .field("read_deadline_secs", &self.read_deadline_secs)
            .finish()
    }
}

impl std::fmt::Debug for WebSocketTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebSocketTransport")
            .field("base_url", &crate::util::debug_redact::Url(&self.base_url))
            .field("read_deadline_secs", &self.read_deadline_secs)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .finish_non_exhaustive()
    }
}

impl WebSocketTransport {
    /// Creates a new WebSocket transport with the given options.
    ///
    /// # Arguments
    /// * `options` - Configuration including the WebSocket URL and optional read deadline
    ///
    /// # Errors
    /// Returns an error if `base_url` is empty or does not start with `ws://` or `wss://`.
    pub fn new(options: WebSocketTransportOptions) -> Result<Self> {
        if options.base_url.is_empty() {
            return Err(Error::TransportError(
                "base_url is required for WebSocket transport".into(),
            ));
        }

        // Validate WebSocket URL scheme
        if !options.base_url.starts_with("ws://") && !options.base_url.starts_with("wss://") {
            return Err(Error::TransportError(
                "WebSocket URL must start with ws:// or wss://".into(),
            ));
        }

        // Validate the URL is parseable
        url_parse_check(&options.base_url)?;

        let read_deadline_secs = match options.read_deadline_secs {
            Some(s) if s > 0 => s,
            _ => 30,
        };

        Ok(Self {
            base_url: options.base_url,
            sink: Arc::new(Mutex::new(None)),
            on_data_callbacks: Arc::new(RwLock::new(Vec::new())),
            read_deadline_secs,
            connect_timeout_ms: DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_MS,
            generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        })
    }

    /// Returns the base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the read deadline in seconds.
    #[must_use]
    pub fn read_deadline_secs(&self) -> u64 {
        self.read_deadline_secs
    }

    /// Sets the connect-handshake timeout, in milliseconds: the connect resolves
    /// as a bounded transport error once a server is this slow to complete the
    /// WebSocket handshake.
    ///
    /// `0` is the timer's next tick (never "no bound"); `u64::MAX` is in effect
    /// unbounded. The default is [`DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_MS`].
    #[must_use]
    pub fn with_connect_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.connect_timeout_ms = timeout_ms;
        self
    }

    /// Returns the connect-handshake timeout in milliseconds.
    #[must_use]
    pub fn connect_timeout_ms(&self) -> u64 {
        self.connect_timeout_ms
    }

    /// The transport's reading of an upgrade answer, with no socket: the
    /// request [`Self::connect`] forms for this URL is written to a stream
    /// that swallows it and then reads `answer` to its end, through the
    /// handshake the connect runs over its socket, and a failure is classed
    /// by [`connect_error`], as the connect classes it. `Ok` is an upgrade
    /// completed; `None` is a handshake that waited, which a stream held in
    /// memory never makes. No connection is kept, no task is started and no
    /// time bound is set (nothing waits). For this repository's fuzz crate
    /// alone, no part of the API (`internal-test-doors`,
    /// `tests/arch_test_doors_869.rs`; the target `fuzz_websocket_upgrade`,
    /// #1215). `tokio`'s `io-util`, which the in-memory stream is built from,
    /// is on wherever `tokio-tungstenite` is.
    #[cfg(any(test, feature = "internal-test-doors"))]
    #[doc(hidden)]
    #[must_use]
    pub fn upgrade_answer_for_test(&self, answer: &[u8]) -> Option<Result<()>> {
        use futures_util::FutureExt;
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let request = match self.base_url.as_str().into_client_request() {
            Ok(request) => request,
            Err(e) => {
                return Some(Err(Error::TransportError(format!(
                    "failed to connect to WebSocket: {e}"
                ))))
            }
        };
        let stream = tokio::io::join(std::io::Cursor::new(answer.to_vec()), tokio::io::sink());
        tokio_tungstenite::client_async_with_config(request, stream, Some(connection_config()))
            .now_or_never()
            .map(|upgrade| upgrade.map(|_| ()).map_err(|e| connect_error(&e)))
    }

    /// Establishes the WebSocket connection and starts the background receive loop.
    ///
    /// Returns the write-half sink for sending messages. The read-half stream is
    /// consumed by a spawned tokio task that dispatches incoming messages to callbacks.
    async fn connect(&self) -> Result<()> {
        // Bound the handshake: the connect resolves as a bounded transport
        // error once a server is this slow to complete the WebSocket upgrade.
        // Native-only: the `websocket` feature does not build for wasm32, so
        // `tokio::time` here never compiles for that target. The request is
        // formed before the connect, so a URL the library cannot request is
        // refused here and an HTTP format error after it is the answer's.
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let request =
            self.base_url.as_str().into_client_request().map_err(|e| {
                Error::TransportError(format!("failed to connect to WebSocket: {e}"))
            })?;
        let (ws_stream, _response) = tokio::time::timeout(
            std::time::Duration::from_millis(self.connect_timeout_ms),
            tokio_tungstenite::connect_async_with_config(request, Some(connection_config()), false),
        )
        .await
        .map_err(|_| {
            never_sent(format!(
                "WebSocket connect timed out after {} ms",
                self.connect_timeout_ms
            ))
        })?
        .map_err(|e| connect_error(&e))?;

        let (sink, stream) = ws_stream.split();

        // Store the write half under a new generation, so the receive loop of
        // an earlier connection cannot clear it.
        let connection = {
            let mut sink_guard = self.sink.lock().await;
            let connection = self
                .generation
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            *sink_guard = Some(sink);
            connection
        };

        // Spawn background receive loop
        let ends = ConnectionEnd {
            sink: self.sink.clone(),
            generation: self.generation.clone(),
            connection,
        };
        let callbacks = self.on_data_callbacks.clone();
        let deadline = self.read_deadline_secs;

        tokio::spawn(async move {
            receive_loop(stream, callbacks, ends, deadline).await;
        });

        Ok(())
    }
}

/// The bounds of a connection, each set by name: the message and frame sizes
/// a peer may send (64 MiB and 16 MiB), the write buffer (written to the
/// socket once 128 KiB wait, and at every flush; no cap on what waits), the
/// protocol's masking rule as written, and reads taken 4 KiB at a time. These
/// are the figures the transport has always connected with, written here so
/// that a release of the WebSocket library that moves its defaults moves none
/// of them.
pub(crate) fn connection_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(WEBSOCKET_MAX_MESSAGE_BYTES))
        .max_frame_size(Some(WEBSOCKET_MAX_FRAME_BYTES))
        .write_buffer_size(WEBSOCKET_WRITE_BUFFER_BYTES)
        .max_write_buffer_size(usize::MAX)
        .read_buffer_size(WEBSOCKET_READ_BUFFER_BYTES)
        .accept_unmasked_frames(false)
}

/// The largest message a peer may send on a connection, in bytes (64 MiB).
const WEBSOCKET_MAX_MESSAGE_BYTES: usize = 64 << 20;
/// The largest frame a peer may send on a connection, in bytes (16 MiB).
const WEBSOCKET_MAX_FRAME_BYTES: usize = 16 << 20;
/// The write buffer of a connection, in bytes (128 KiB).
const WEBSOCKET_WRITE_BUFFER_BYTES: usize = 128 * 1024;
/// The size of one read from a connection's socket, in bytes (4 KiB).
const WEBSOCKET_READ_BUFFER_BYTES: usize = 4 * 1024;

/// What a receive loop clears when its connection ends: the stored sink, only
/// while it is still this connection's.
struct ConnectionEnd {
    sink: Arc<Mutex<Option<WsSink>>>,
    generation: Arc<std::sync::atomic::AtomicU64>,
    connection: u64,
}

impl ConnectionEnd {
    async fn drop_connection(&self) {
        let mut sink_guard = self.sink.lock().await;
        if self.generation.load(std::sync::atomic::Ordering::SeqCst) == self.connection {
            *sink_guard = None;
        }
    }
}

/// Background receive loop that reads messages from the WebSocket stream
/// and dispatches them to registered callbacks.
async fn receive_loop(
    mut stream: futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    callbacks: Arc<RwLock<Vec<Box<TransportCallback>>>>,
    ends: ConnectionEnd,
    deadline: u64,
) {
    loop {
        // Bound the inbound read: honour the documented read deadline
        // (`read_deadline_secs`, default 30 s, the figure of Go's
        // `WebSocketTransport` option, whose deadline is set at each send and
        // is not moved by a received frame). The timer is reset each iteration,
        // so each inbound message or control frame (including an auto-handled
        // Ping, which tungstenite surfaces to the stream) keeps the connection;
        // the loop drops the connection once the deadline elapses with no such
        // item. Native-only: the `websocket` feature does not build for wasm32,
        // so `tokio::time` here never compiles for that target.
        let Ok(frame) =
            tokio::time::timeout(std::time::Duration::from_secs(deadline), stream.next()).await
        else {
            // Read deadline elapsed with no message or control frame: drop the
            // connection (clear the stored sink, as the stream-end and error
            // arms below do) and exit the loop.
            ends.drop_connection().await;
            return;
        };
        match frame {
            Some(Ok(msg)) => {
                let text = match msg {
                    Message::Text(t) => t.as_str().to_owned(),
                    Message::Binary(b) => match std::str::from_utf8(&b) {
                        Ok(s) => s.to_owned(),
                        Err(_) => continue,
                    },
                    Message::Close(_) => {
                        // Connection closed by server
                        ends.drop_connection().await;
                        return;
                    }
                    // Ping/Pong handled automatically by tungstenite
                    _ => continue,
                };

                // Deserialize incoming JSON as AuthMessage
                let auth_message: AuthMessage = match json::from_str(&text) {
                    Ok(m) => m,
                    Err(_) => continue, // Skip malformed messages (matches Go behavior)
                };

                // Dispatch to all registered callbacks
                dispatch(&callbacks, &auth_message).await;
            }
            Some(Err(_)) => {
                // Connection error - drop connection and exit
                ends.drop_connection().await;
                return;
            }
            None => {
                // Stream ended
                ends.drop_connection().await;
                return;
            }
        }
    }
}

/// Hands a received message to every callback in the list, in the list's
/// order, under one read of the callback list.
async fn dispatch(callbacks: &RwLock<Vec<Box<TransportCallback>>>, auth_message: &AuthMessage) {
    let cbs = callbacks.read().await;
    for cb in cbs.iter() {
        drop(cb(auth_message.clone()).await);
    }
}

/// A fault of the way before any byte of the message left (#98): the
/// connection was never made, its upgrade was not completed, or it was
/// dropped before the frame was written. The caller may send again.
fn never_sent(detail: String) -> Error {
    Error::TransportFault {
        fault: crate::TransportFault::NeverSent,
        status: None,
        detail,
    }
}

/// The class of a failed connect (#98). The message is written only after
/// the upgrade, so no byte of it left: every failure of the way is
/// [`crate::TransportFault::NeverSent`], save an upgrade answered 429, or 503
/// with `Retry-After`, which is [`crate::TransportFault::RateLimited`] with
/// its wait, the one classifier's reading (`transport_fault::status_fault`);
/// a 502, 503 or 504 answered to the upgrade is `NeverSent` with its status.
/// Any other status answered to the upgrade is the host's own refusal and
/// stays [`Error::TransportError`], in the words it always had, and so does
/// a request the transport cannot form (a URL the library cannot request, a
/// request it cannot build, refused before the connect), as a request reqwest
/// cannot build is no fault of the way at the HTTP doors. An HTTP format
/// error met during the connect is the answer's (a status below 100, which
/// the library cannot hold): `NeverSent`.
fn connect_error(e: &tokio_tungstenite::tungstenite::Error) -> Error {
    use tokio_tungstenite::tungstenite::Error as WsError;
    let detail = format!("failed to connect to WebSocket: {e}");
    let WsError::Http(response) = e else {
        return match e {
            WsError::Url(_) => Error::TransportError(detail),
            _ => never_sent(detail),
        };
    };
    let status = response.status().as_u16();
    let retry_after =
        crate::transaction::broadcasters::fault_class::retry_after_header(response.headers());
    let fault =
        match crate::transaction::broadcasters::fault_class::status_class(status, retry_after) {
            // The message is written after the upgrade: none of it left
            Some(crate::TransportFault::MayHaveBeenReceived) => crate::TransportFault::NeverSent,
            Some(fault) => fault,
            None => return Error::TransportError(detail),
        };
    Error::TransportFault {
        fault,
        status: Some(status),
        detail,
    }
}

/// The class of a failed frame write (#98): a write the library refused
/// before any byte of the frame left ([`crate::TransportFault::NeverSent`]:
/// a connection already closed, a write after this side closed, a write
/// buffer full, a frame past the size the library takes); any other failure
/// may follow part of the frame ([`crate::TransportFault::MayHaveBeenReceived`],
/// as the Socket.IO sink's failure is read). tungstenite answers
/// `WriteBufferFull` before it formats this message's frame into its buffer
/// (`FrameCodec::buffer_frame`), and keeps a pending pong that does not fit
/// for later rather than returning it, so that arm left none of this message.
fn send_error(e: &tokio_tungstenite::tungstenite::Error) -> Error {
    use tokio_tungstenite::tungstenite::error::ProtocolError;
    use tokio_tungstenite::tungstenite::Error as WsError;
    let fault = match e {
        WsError::AlreadyClosed
        | WsError::ConnectionClosed
        | WsError::WriteBufferFull(_)
        | WsError::Capacity(_)
        | WsError::Protocol(ProtocolError::SendAfterClosing) => crate::TransportFault::NeverSent,
        _ => crate::TransportFault::MayHaveBeenReceived,
    };
    Error::TransportFault {
        fault,
        status: None,
        detail: format!("failed to send WebSocket message: {e}"),
    }
}

/// Writes one frame through the held sink (#98): no sink left is
/// [`crate::TransportFault::NeverSent`]; a failed write drops the connection
/// and answers [`send_error`]'s class.
async fn write_frame(sink: &mut Option<WsSink>, json: String) -> Result<()> {
    let Some(open) = sink.as_mut() else {
        return Err(never_sent("WebSocket connection not available".into()));
    };
    if let Err(e) = open.send(Message::Text(json.into())).await {
        // Drop connection on error (matches Go behavior)
        *sink = None;
        return Err(send_error(&e));
    }
    Ok(())
}

/// Validates that a string is a parseable URL.
fn url_parse_check(url: &str) -> Result<()> {
    // Basic validation: try to parse as a URL by checking structure
    // We already validated the scheme above, so check for a host component
    let after_scheme = if let Some(rest) = url.strip_prefix("wss://") {
        rest
    } else if let Some(rest) = url.strip_prefix("ws://") {
        rest
    } else {
        return Err(Error::TransportError("invalid WebSocket URL".into()));
    };

    if after_scheme.is_empty() {
        return Err(Error::TransportError(
            "WebSocket URL must include a host".into(),
        ));
    }

    Ok(())
}

#[async_trait]
impl Transport for WebSocketTransport {
    async fn send(&self, message: &AuthMessage) -> Result<()> {
        // Check that at least one callback is registered (matches Go behavior)
        {
            let cbs = self.on_data_callbacks.read().await;
            if cbs.is_empty() {
                return Err(Error::TransportError("no handler registered".into()));
            }
        }

        // Lazy connection: connect on first send
        {
            let sink_guard = self.sink.lock().await;
            if sink_guard.is_none() {
                drop(sink_guard);
                self.connect().await?;
            }
        }

        // Serialize the message to JSON
        let json_data = serde_json::to_string(message)
            .map_err(|e| Error::TransportError(format!("failed to marshal auth message: {e}")))?;

        // Send the message
        write_frame(&mut *self.sink.lock().await, json_data).await
    }

    fn set_callback(&self, callback: Box<TransportCallback>) {
        let callbacks = self.on_data_callbacks.clone();
        tokio::spawn(async move {
            let mut cbs = callbacks.write().await;
            cbs.push(callback);
        });
    }

    fn clear_callback(&self) {
        let callbacks = self.on_data_callbacks.clone();
        tokio::spawn(async move {
            let mut cbs = callbacks.write().await;
            cbs.clear();
        });
    }
}

#[cfg(all(test, feature = "websocket"))]
#[path = "websocket_transport_tests.rs"]
mod tests;

#[cfg(all(test, feature = "websocket"))]
#[path = "websocket_upgrade_door_1215_tests.rs"]
mod upgrade_door_1215_tests;

#[cfg(test)]
#[path = "websocket_bounds_1338_tests.rs"]
mod bounds_1338_tests;
