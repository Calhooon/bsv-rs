//! # Auth Module
//!
//! Peer-to-peer authentication using BRC-31 (Authrite) protocol.
//!
//! ## Overview
//!
//! This module provides mutual authentication between peers using
//! cryptographic handshakes and optional certificate exchange.
//!
//! ## Components
//!
//! - [`Peer`] - Main authentication handler
//! - [`SessionManager`] - Concurrent session management
//! - [`certificates`] - BRC-52/53 certificate handling
//! - [`transports`] - Transport layer implementations
//!
//! ## Authentication Flow
//!
//! 1. **Initial Handshake**: Peers exchange nonces and establish session
//! 2. **Certificate Exchange** (optional): Peers exchange identity certificates
//! 3. **General Messages**: Authenticated message exchange
//!
//! ## Example
//!
//! ```rust,ignore
//! use bsv_rs::auth::{Peer, PeerOptions, SimplifiedFetchTransport};
//! use bsv_rs::wallet::ProtoWallet;
//! use bsv_rs::primitives::PrivateKey;
//!
//! // Create wallet and transport
//! let wallet = ProtoWallet::new(Some(PrivateKey::random()));
//! let transport = SimplifiedFetchTransport::new("https://example.com");
//!
//! // Create peer
//! let peer = Peer::new(
//!     PeerOptions::new(wallet, transport)
//!         .with_auto_persist_last_session(false)
//!         .with_originator(Some("myapp.com".into())),
//! );
//!
//! // Send authenticated message
//! peer.to_peer(b"Hello!", Some(&recipient_key), None).await?;
//!
//! // Listen for incoming messages
//! let callback_id = peer.listen_for_general_messages(|sender, payload| {
//!     Box::pin(async move {
//!         println!("Received from {}: {:?}", sender.to_hex(), payload);
//!         Ok(())
//!     })
//! }).await;
//! ```
//!
//! ## BRC Standards
//!
//! This module implements:
//! - **BRC-31**: Authrite peer-to-peer authentication
//! - **BRC-52**: Certificate issuance and structure
//! - **BRC-53**: Certificate verification with selective disclosure
//! - **BRC-104**: HTTP headers for authenticated requests

pub mod certificates;
pub mod clients;
pub(crate) mod compact_size;
mod header_debug;
pub mod peer;
mod requested_certificates_json;
pub mod session_handle;
pub mod session_manager;
pub mod transports;
pub mod types;
pub mod utils;

// Re-exports
pub use certificates::{Certificate, CertificateType, MasterCertificate, VerifiableCertificate};
pub use clients::{AuthFetch, AuthFetchOptions, PresentedPayment, Response};
pub use peer::{Peer, PeerOptions};
pub use session_handle::{SessionManagerHandle, SessionManagerReadGuard, SessionManagerWriteGuard};
pub use session_manager::SessionManager;
#[cfg(feature = "socketio")]
pub use transports::{
    install_app_event_listener, run_dispatch, run_dispatch_with_idle_timeout_secs, AppEvent,
    AppEventReceiver, SocketIoFrameSource, SocketIoSink, SocketIoTransport,
    DEFAULT_SOCKETIO_IDLE_TIMEOUT_SECS,
};
pub use transports::{MockTransport, SimplifiedFetchTransport, Transport};
#[cfg(feature = "websocket")]
pub use transports::{
    WebSocketTransport, WebSocketTransportOptions, DEFAULT_WEBSOCKET_CONNECT_TIMEOUT_MS,
};
pub use types::{
    current_time_ms, AuthMessage, MessageType, PeerSession, RequestedCertificateSet,
    RequestedCertificateTypes, AUTH_PROTOCOL_ID, AUTH_VERSION,
};
pub use utils::{
    assert_auth_identity_key, assert_requested_certificate_set, build_multipart_payment,
    create_nonce, parse_multipart_payment, validate_certificate_encoding, validate_certificates,
    validate_requested_certificate_set, verify_nonce, verify_nonce_with_options, MultipartPayment,
    NonceVerifyOptions, PaymentTransportError, PaymentTransportLimits,
};
