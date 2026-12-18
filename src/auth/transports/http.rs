//! HTTP transport for auth messages (`SimplifiedFetchTransport`).
//!
//! This module provides HTTP-based transport for authentication messages,
//! implementing BRC-104 headers for authenticated HTTP communication.
//!
//! ## BRC-104 Protocol
//!
//! - Handshake messages (`InitialRequest`, `InitialResponse`, `CertificateRequest`, `CertificateResponse`)
//!   are sent as JSON POST to `/.well-known/auth`
//! - General messages deserialize the payload into HTTP request components (method, URL, headers, body),
//!   add auth headers, and make actual HTTP requests
//!
//! ## Payload Format for General Messages
//!
//! Request payload: `[request_id: 32][method: varint+str][url: varint+str][headers: varint+pairs][body: varint+bytes]`
//! Response payload: `[request_id: 32, if present][status: varint][headers: varint+pairs][body: varint+bytes]`

use crate::auth::types::AuthMessage;

#[cfg(feature = "http")]
use crate::auth::types::MessageType;
use crate::{Error, Result};
use async_trait::async_trait;
use std::sync::Arc;
use std::sync::RwLock as StdRwLock;
use tokio::sync::RwLock;

#[cfg(feature = "http")]
mod body;
#[cfg(feature = "http")]
mod client;
#[cfg(feature = "http")]
mod general;
#[cfg(feature = "http")]
mod handshake;
#[cfg(feature = "http")]
mod json_syntax;
#[cfg(feature = "http")]
mod response_bounds;
#[cfg(feature = "http")]
mod unauthenticated;

mod payload;
pub use payload::{HttpRequest, HttpResponse};

mod signed_headers;
pub(crate) use signed_headers::{header_class, HeaderClass, WRITTEN_HEADER_NAME_BYTES};
pub use signed_headers::{signed_request_headers, signed_response_headers};

/// Transport trait for sending/receiving auth messages.
#[async_trait]
pub trait Transport: Send + Sync {
    /// Sends an authentication message.
    ///
    /// # Errors
    ///
    /// An `Err` says `send` did not complete; it does not say the far side did not receive
    /// the message. An `Error::TransportFault`'s class says what may be assumed of the far
    /// side; a host's refused or malformed answer, and an `Err` of the registered callback
    /// on that answer, come after the far side has the message. `Peer` returns the `Err`
    /// to its caller as it came. This crate's implementations: `SimplifiedFetchTransport`
    /// returns `Error::TransportFault` for a connection error, a timeout or an unsigned
    /// 429, 502, 503 or 504 answer, `Error::AuthError` for a message it cannot send (a
    /// general message without a payload, or a payload that does not read) and for any
    /// other refused or malformed answer, and the `Err` of the registered callback (a
    /// `Peer`'s handling of the answer) as it came (without the `http` feature it always
    /// returns `Error::AuthError`);
    /// `SocketIoTransport` returns `Error::AuthError` when the message does not serialize
    /// and `Error::TransportFault` when its sink refuses the frame; `WebSocketTransport`
    /// returns `Error::TransportError` when no handler is registered, the URL cannot be
    /// requested, the message does not serialize or the upgrade is refused with any status
    /// but 429, 502, 503 or 504, and `Error::TransportFault` for any other failed connect
    /// or a frame not written; `MockTransport` returns the `Err` of the registered
    /// callback as it came.
    async fn send(&self, message: &AuthMessage) -> Result<()>;

    /// Registers a callback for incoming messages.
    ///
    /// The callback is invoked asynchronously when a message is received.
    fn set_callback(&self, callback: Box<TransportCallback>);

    /// Clears the registered callback.
    fn clear_callback(&self);
}

/// Type alias for transport callback function.
pub type TransportCallback = dyn Fn(AuthMessage) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
    + Send
    + Sync;

/// BRC-104 HTTP header names for authenticated requests.
pub mod headers {
    /// Auth protocol version.
    pub const VERSION: &str = "x-bsv-auth-version";
    /// Sender's identity public key (hex).
    pub const IDENTITY_KEY: &str = "x-bsv-auth-identity-key";
    /// Sender's nonce (base64).
    pub const NONCE: &str = "x-bsv-auth-nonce";
    /// Recipient's nonce from previous message (base64).
    pub const YOUR_NONCE: &str = "x-bsv-auth-your-nonce";
    /// Response signature (nonempty, even-length hex, at most 2048 characters).
    pub const SIGNATURE: &str = "x-bsv-auth-signature";
    /// Message type.
    pub const MESSAGE_TYPE: &str = "x-bsv-auth-message-type";
    /// Request ID for correlating requests/responses (base64).
    pub const REQUEST_ID: &str = "x-bsv-auth-request-id";
    /// Requested certificates specification (JSON).
    pub const REQUESTED_CERTIFICATES: &str = "x-bsv-auth-requested-certificates";
}

/// The words a malformed `x-bsv-auth-signature` value is refused in, by the
/// message-header helper alone and inside the live response reader's sentence.
const SIGNATURE_HEADER_FORM: &str = "signature must be bounded even-length hexadecimal";

/// The one check of the `x-bsv-auth-signature` header's form, read by the
/// message-header helper and the live response reader (`http/response_bounds.rs`):
/// a nonempty, even-length hex string of at most 2048 characters, as the reference
/// reads it (SimplifiedFetchTransport.ts:325-338), decoded to its bytes; any
/// other value is refused in `SIGNATURE_HEADER_FORM`.
fn decode_signature_header(value: &str) -> Result<Vec<u8>> {
    if value.is_empty()
        || value.len() > 2048
        || !value.len().is_multiple_of(2)
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(Error::AuthError(SIGNATURE_HEADER_FORM.into()));
    }
    crate::primitives::from_hex(value)
}

/// HTTP-based transport for authentication.
///
/// Sends auth messages to `.well-known/auth` endpoint for handshake,
/// and general messages as HTTP requests with auth headers. A general answer without
/// `x-bsv-auth-version`, `x-bsv-auth-identity-key` or `x-bsv-auth-signature` is refused in the
/// reference's words before its body becomes a message (#354): an unsigned 429, 502, 503 or
/// 504 is a transport fault of #73's and #87's classes (a gateway or a limiter answered), any
/// other status `Error::AuthError`, the named host's own answer.
pub struct SimplifiedFetchTransport {
    /// Base URL of the remote server.
    base_url: String,
    /// HTTP client (only available with `http` feature).
    #[cfg(feature = "http")]
    client: reqwest::Client,
    #[cfg(feature = "http")]
    limits: body::ResponseLimits,
    /// Callback for incoming messages (uses std `RwLock` for synchronous access).
    callback: Arc<StdRwLock<Option<Box<TransportCallback>>>>,
}

impl std::fmt::Debug for SimplifiedFetchTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimplifiedFetchTransport")
            .field("base_url", &crate::util::debug_redact::Url(&self.base_url))
            .finish_non_exhaustive()
    }
}

impl SimplifiedFetchTransport {
    /// Creates a new HTTP transport with this crate's client: a 30 s request
    /// timeout (`REQUEST_TIMEOUT`) and a 10 s connect timeout, no idle
    /// connection reuse, and no redirect followed (a redirect status is
    /// refused, bsv-rs#320). To set the client's policy, use
    /// [`SimplifiedFetchTransport::with_client`].
    ///
    /// # Arguments
    /// * `base_url` - Base URL of the remote server (e.g., `https://example.com`)
    #[must_use]
    pub fn new(base_url: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            #[cfg(feature = "http")]
            client: client::default_client(),
            #[cfg(feature = "http")]
            limits: body::ResponseLimits::default(),
            callback: Arc::new(StdRwLock::new(None)),
        }
    }

    /// Returns the base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the auth endpoint URL.
    #[cfg_attr(
        not(feature = "http"),
        allow(dead_code, reason = "used with `http` alone")
    )]
    fn auth_url(&self) -> String {
        format!("{}/.well-known/auth", self.base_url)
    }

    /// Converts an `AuthMessage` to HTTP headers for general messages: the identity
    /// key and the signature as hex (the signature even-length), the nonces as given.
    pub fn message_to_headers(&self, message: &AuthMessage) -> Vec<(String, String)> {
        let mut headers = Vec::new();

        headers.push((headers::VERSION.to_string(), message.version.clone()));
        headers.push((
            headers::IDENTITY_KEY.to_string(),
            message.identity_key.to_hex(),
        ));
        headers.push((
            headers::MESSAGE_TYPE.to_string(),
            message.message_type.as_str().to_string(),
        ));

        if let Some(ref nonce) = message.nonce {
            headers.push((headers::NONCE.to_string(), nonce.clone()));
        }

        if let Some(ref your_nonce) = message.your_nonce {
            headers.push((headers::YOUR_NONCE.to_string(), your_nonce.clone()));
        }

        if let Some(ref sig) = message.signature {
            headers.push((
                headers::SIGNATURE.to_string(),
                crate::primitives::to_hex(sig),
            ));
        }

        if let Some(ref req_certs) = message.requested_certificates {
            if let Ok(json) = serde_json::to_string(req_certs) {
                headers.push((headers::REQUESTED_CERTIFICATES.to_string(), json));
            }
        }

        headers
    }

    /// Parses HTTP headers into `AuthMessage` fields: the nonces as given, the
    /// signature read as nonempty, even-length hex of at most 2048 characters and
    /// refused otherwise (`signature must be bounded even-length hexadecimal`).
    ///
    /// # Errors
    ///
    /// `Error::AuthError` with that text when a signature header is empty, longer than 2048
    /// characters, of odd length or holds a character that is not a hex digit.
    pub fn headers_to_message_fields(
        &self,
        header_map: &[(String, String)],
    ) -> Result<(Option<String>, Option<String>, Option<Vec<u8>>)> {
        #![allow(clippy::type_complexity, reason = "three optional header fields")]
        let mut nonce = None;
        let mut your_nonce = None;
        let mut signature = None;

        for (key, value) in header_map {
            match key.to_lowercase().as_str() {
                k if k == headers::NONCE.to_lowercase() => {
                    nonce = Some(value.clone());
                }
                k if k == headers::YOUR_NONCE.to_lowercase() => {
                    your_nonce = Some(value.clone());
                }
                k if k == headers::SIGNATURE.to_lowercase() => {
                    signature = Some(decode_signature_header(value)?);
                }
                _ => {}
            }
        }

        Ok((nonce, your_nonce, signature))
    }

    /// Invokes the callback with a message.
    #[cfg_attr(
        not(feature = "http"),
        allow(dead_code, reason = "used with `http` alone")
    )]
    async fn invoke_callback(&self, message: AuthMessage) -> Result<()> {
        // Get a future to execute from the callback (while holding lock briefly)
        let future_opt = {
            let guard = self
                .callback
                .read()
                .map_err(|_| Error::AuthError("Failed to acquire callback lock".into()))?;
            (*guard).as_ref().map(|cb| cb(message))
        };

        // Execute the future outside the lock
        if let Some(future) = future_opt {
            future.await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Transport for SimplifiedFetchTransport {
    async fn send(&self, message: &AuthMessage) -> Result<()> {
        #[cfg(not(feature = "http"))]
        {
            let _ = message;
            return Err(Error::AuthError(
                "HTTP transport requires the 'http' feature".into(),
            ));
        }

        #[cfg(feature = "http")]
        {
            match message.message_type {
                MessageType::InitialRequest
                | MessageType::InitialResponse
                | MessageType::CertificateRequest
                | MessageType::CertificateResponse => {
                    self.send_auth_message(message).await?;
                }
                MessageType::General => {
                    self.send_general_message(message).await?;
                }
            }

            Ok(())
        }
    }

    fn set_callback(&self, callback: Box<TransportCallback>) {
        // Use synchronous RwLock to avoid race conditions
        if let Ok(mut cb) = self.callback.write() {
            *cb = Some(callback);
        }
    }

    fn clear_callback(&self) {
        // Use synchronous RwLock to avoid race conditions
        if let Ok(mut cb) = self.callback.write() {
            *cb = None;
        }
    }
}

/// A mock transport for testing.
#[derive(Default)]
pub struct MockTransport {
    /// Messages that have been sent.
    sent_messages: Arc<RwLock<Vec<AuthMessage>>>,
    /// Messages to return in response.
    response_queue: Arc<RwLock<Vec<AuthMessage>>>,
    /// Callback for incoming messages.
    callback: Arc<RwLock<Option<Box<TransportCallback>>>>,
}

impl std::fmt::Debug for MockTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockTransport")
            .field("sent_messages", &"<messages>")
            .field("response_queue", &"<queue>")
            .field("callback", &"<callback>")
            .finish()
    }
}

impl MockTransport {
    /// Creates a new mock transport.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues a response message.
    pub async fn queue_response(&self, message: AuthMessage) {
        let mut queue = self.response_queue.write().await;
        queue.push(message);
    }

    /// Gets all sent messages.
    pub async fn get_sent_messages(&self) -> Vec<AuthMessage> {
        let sent = self.sent_messages.read().await;
        sent.clone()
    }

    /// Clears sent messages.
    pub async fn clear_sent(&self) {
        let mut sent = self.sent_messages.write().await;
        sent.clear();
    }

    /// Simulates receiving a message from the remote peer.
    ///
    /// # Errors
    ///
    /// The `Err` of the registered callback, as it came; with no callback set, none.
    pub async fn receive_message(&self, message: AuthMessage) -> Result<()> {
        let callback = self.callback.read().await;
        if let Some(ref cb) = *callback {
            cb(message).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl Transport for MockTransport {
    async fn send(&self, message: &AuthMessage) -> Result<()> {
        // Store sent message
        {
            let mut sent = self.sent_messages.write().await;
            sent.push(message.clone());
        }

        // If there's a queued response, invoke callback
        let response = {
            let mut queue = self.response_queue.write().await;
            if queue.is_empty() {
                None
            } else {
                Some(queue.remove(0))
            }
        };

        if let Some(resp) = response {
            let callback = self.callback.read().await;
            if let Some(ref cb) = *callback {
                cb(resp).await?;
            }
        }

        Ok(())
    }

    fn set_callback(&self, callback: Box<TransportCallback>) {
        let callback_store = self.callback.clone();
        tokio::spawn(async move {
            let mut cb = callback_store.write().await;
            *cb = Some(callback);
        });
    }

    fn clear_callback(&self) {
        let callback_store = self.callback.clone();
        tokio::spawn(async move {
            let mut cb = callback_store.write().await;
            *cb = None;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "http"))]
    use crate::auth::types::MessageType;

    #[test]
    fn test_simplified_fetch_transport_new() {
        let transport = SimplifiedFetchTransport::new("https://example.com/");
        assert_eq!(transport.base_url(), "https://example.com");
        assert_eq!(transport.auth_url(), "https://example.com/.well-known/auth");
    }

    #[test]
    fn test_simplified_fetch_transport_trailing_slash() {
        let transport = SimplifiedFetchTransport::new("https://example.com///");
        assert_eq!(transport.base_url(), "https://example.com");
    }

    #[tokio::test]
    async fn test_mock_transport_send_and_receive() {
        let transport = MockTransport::new();

        // Set callback
        let received = Arc::new(RwLock::new(Vec::new()));
        let received_clone = received.clone();
        transport.set_callback(Box::new(move |msg| {
            let received = received_clone.clone();
            Box::pin(async move {
                let mut r = received.write().await;
                r.push(msg);
                Ok(())
            })
        }));

        // Wait for callback to be set
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Queue a response
        let response = AuthMessage::new(
            MessageType::InitialResponse,
            crate::primitives::PrivateKey::random().public_key(),
        );
        transport.queue_response(response.clone()).await;

        // Send a message
        let request = AuthMessage::new(
            MessageType::InitialRequest,
            crate::primitives::PrivateKey::random().public_key(),
        );
        transport.send(&request).await.unwrap();

        // Check sent messages
        let sent = transport.get_sent_messages().await;
        assert_eq!(sent.len(), 1);

        // Wait for callback to be invoked
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Check received messages
        let recv = received.read().await;
        assert_eq!(recv.len(), 1);
    }
}
