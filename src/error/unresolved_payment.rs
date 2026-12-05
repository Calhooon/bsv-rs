//! The payment a paid request hands back to its caller when it gives up.

use crate::transaction::Txid;
use thiserror::Error;

/// A payment that was made for a request and not answered: the record
/// [`super::Error::PaymentUnresolved`] carries when the paid client gives up
/// (#1060).
///
/// The client made one payment action for the request and stopped before an
/// answer settled it (its attempts spent, the server's payment requirements
/// changed, or a signed wait longer than the caller accepts). The payment may
/// have been received, so the caller keeps it: `header` is the text of the
/// `x-bsv-payment` request header exactly as it was sent, and presenting it
/// again on the same request (a header of that name in
/// [`crate::auth::AuthFetchOptions`]) asks the server for the answer.
///
/// The reference's `PaymentTransportError.payment` names the transaction id
/// and a state (`ts-stack@85a1a4a6`
/// `packages/sdk/src/auth/utils/paymentTransport.ts:30-46`, built on giving up
/// at `packages/sdk/src/auth/clients/AuthFetch.ts:1488-1499`); this record
/// carries the id and the header's text, and no state.
///
/// `header` holds the payment transaction, so `Debug` never prints it:
///
/// ```
/// let record = bsv_rs::UnresolvedPayment::new(None, "{\"transaction\":\"AQID\"}", "gave up");
/// let shown = format!("{record:?}");
/// assert!(shown.contains("<redacted>") && !shown.contains("AQID"));
/// assert_eq!(record.to_string(), "gave up");
/// ```
///
/// A record this crate produces, so it is `#[non_exhaustive]`: read the
/// fields, and build one (a test double's) with [`UnresolvedPayment::new`].
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::UnresolvedPayment) -> bsv_rs::UnresolvedPayment {
///     bsv_rs::UnresolvedPayment { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::UnresolvedPayment) -> bsv_rs::UnresolvedPayment {
///     value
/// }
/// let record = bsv_rs::UnresolvedPayment::new(None, String::new(), String::new());
/// assert_eq!(kept(record).txid, None);
/// ```
#[derive(Error, Clone, PartialEq, Eq)]
#[error("{message}")]
#[non_exhaustive]
pub struct UnresolvedPayment {
    /// The payment transaction's id: the one the wallet reported for the
    /// action, else the subject an Atomic BEEF transaction names, else `None`.
    pub txid: Option<Txid>,
    /// The `x-bsv-payment` request header's text, byte for byte as sent.
    pub header: String,
    /// Why the client gave up, with the attempts made, the amount and the
    /// paid server's identity key.
    pub message: String,
}

crate::util::non_exhaustive::assert_no_drop!(UnresolvedPayment, bsv_rs::UnresolvedPayment);

impl UnresolvedPayment {
    /// A record of a payment with its id when known, the header's text as
    /// sent and the reason the request stopped.
    pub fn new(txid: Option<Txid>, header: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            txid,
            header: header.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Debug for UnresolvedPayment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnresolvedPayment")
            .field("txid", &self.txid)
            .field("header", &format_args!("<redacted>"))
            .field("message", &self.message)
            .finish()
    }
}
