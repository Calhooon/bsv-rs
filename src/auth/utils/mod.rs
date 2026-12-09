//! Utility functions for authentication.
//!
//! This module provides utilities for:
//! - Nonce creation and verification
//! - Certificate validation

mod identity_key;
mod nonce;
mod payment_transport;
mod received_message;
mod requested_set;
mod validation;
mod verifiable;

pub use identity_key::assert_auth_identity_key;
pub use nonce::{
    create_nonce, get_nonce_random, validate_nonce_format, verify_nonce, verify_nonce_with_options,
    NonceVerifyOptions, NONCE_PROTOCOL,
};
pub use payment_transport::{
    authenticated_content_type, build_multipart_payment, is_multipart_payment_type,
    parse_multipart_payment, payment_boundary, MultipartPayment, PaymentTransportError,
    PaymentTransportLimits, BODY_PART_NAME, DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_PAYMENT_BYTES,
    DEFAULT_MAX_PAYMENT_HEADER_BYTES, DEFAULT_MAX_REQUEST_HEADER_BYTES, PAYMENT_PART_NAME,
};
pub(crate) use payment_transport::{fresh_boundary, prepare_payment_transport, PreparedRequest};
pub(crate) use received_message::{check_received_message, MAX_CERTIFICATES};
pub use requested_set::assert_requested_certificate_set;
pub(crate) use requested_set::check_received_requested_certificates;
pub use validation::{
    certificates_match_request, validate_certificate, validate_certificate_encoding,
    validate_certificates, validate_requested_certificate_set,
};
pub use verifiable::get_verifiable_certificates;

/// One Promise continuation turn without a runtime or timer. Certificate
/// checks and wallet decryptions retain the reference's await boundaries,
/// including when a Rust wallet future completes on its opening poll.
pub(crate) async fn certificate_continuation() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            std::task::Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}
