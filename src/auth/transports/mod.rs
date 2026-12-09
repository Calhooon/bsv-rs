//! Transport implementations for auth messages.
//!
//! This module provides transport layer implementations for sending
//! and receiving authentication messages.
//!
//! ## Available Transports
//!
//! - [`SimplifiedFetchTransport`] - HTTP-based transport (requires `http` feature)
//! - `WebSocketTransport` - WebSocket-based transport (requires `websocket` feature)
//! - `SocketIoTransport` - Socket.IO + BRC-103 transport, generic over a
//!   WS substrate (requires `socketio` feature). See [`socketio`].
//! - [`MockTransport`] - Mock transport for testing
//!
//! ## Custom Transports
//!
//! Implement the [`Transport`] trait to create custom transports:
//!
//! ```rust,ignore
//! use bsv_rs::auth::transports::Transport;
//!
//! struct MyTransport;
//!
//! #[async_trait]
//! impl Transport for MyTransport {
//!     async fn send(&self, message: &AuthMessage) -> Result<()> {
//!         // Send the message
//!         Ok(())
//!     }
//!
//!     fn set_callback(&self, callback: Box<TransportCallback>) {
//!         // Store the callback
//!     }
//!
//!     fn clear_callback(&self) {
//!         // Clear the callback
//!     }
//! }
//! ```

pub mod http;

#[cfg(feature = "http")]
pub(crate) mod fetch_client;

#[cfg(feature = "websocket")]
pub mod websocket_transport;

#[cfg(feature = "socketio")]
pub mod socketio;

pub use http::{
    headers, signed_request_headers, signed_response_headers, HttpRequest, HttpResponse,
    MockTransport, SimplifiedFetchTransport, Transport, TransportCallback,
};

#[cfg(feature = "websocket")]
pub use websocket_transport::{
    WebSocketTransport, WebSocketTransportOptions, DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_MS,
};

#[cfg(feature = "socketio")]
pub use socketio::{
    install_app_event_listener, run_dispatch, run_dispatch_with_idle_timeout_secs, AppEvent,
    AppEventReceiver, SocketIoFrameSource, SocketIoSink, SocketIoTransport,
    DEFAULT_SOCKETIO_IDLE_TIMEOUT_SECS,
};
