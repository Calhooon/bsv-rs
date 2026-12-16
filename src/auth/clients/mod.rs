//! Authenticated fetch clients over the BRC-104 transport.

mod fallback;
mod labels;
mod payment;
mod payment_wait;
mod presented_payment;
mod request;
mod response;
mod retry;
mod shared_wallet;
mod state;
mod transport;

pub mod auth_fetch;
pub use auth_fetch::{AuthFetch, AuthFetchOptions};
pub use payment::{parse_known_txids_header, payment_transports_header};
pub use presented_payment::PresentedPayment;
pub use response::Response;

/// The paid client's reading of the wait an answer's body names, for this
/// repository's fuzz crate alone, no part of the API (`internal-test-doors`,
/// `tests/arch_test_doors_869.rs`; the target `fuzz_auth_messages`, #1060):
/// `Some((true, milliseconds))` a wait within the ceiling,
/// `Some((false, seconds))` one above it, `None` no wait.
#[cfg(any(test, feature = "internal-test-doors"))]
#[doc(hidden)]
#[must_use]
pub fn named_wait_for_test(
    status: u16,
    body: &[u8],
    signed: bool,
    ceiling_ms: Option<u64>,
) -> Option<(bool, u64)> {
    use payment_wait::{named_wait, NamedWait};
    match named_wait(
        &Response::new(status, [], body.to_vec()),
        signed,
        ceiling_ms,
    ) {
        NamedWait::None => None,
        NamedWait::Within(milliseconds) => Some((true, milliseconds)),
        NamedWait::Above(seconds) => Some((false, seconds)),
    }
}
