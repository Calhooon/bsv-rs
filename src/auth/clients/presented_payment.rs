//! The payment the paid client made and presented, carried on its answers.

use crate::transaction::Txid;

/// The payment this client made for a request and presented with it, carried
/// on every answer that followed it.
///
/// [`super::Response::payment`] is `Some` on every answer that followed a
/// payment this client made, success or not (a signed 200, 400, 401 or 409,
/// an answer after a presentation lost in transit, a signed 503 the client
/// did not wait for), and `None` when the client made no payment: an unpaid
/// answer, or an answer to a payment the caller presented itself in its own
/// `x-bsv-payment` header. Presenting `header` again on the same request
/// asks the server for its answer once more and makes no new payment action
/// (#1496). In the caller's own `x-bsv-payment` header the text is held, with
/// the request's other header names and values, to 262,144 bytes
/// (`MAX_REQUEST_HEADER_BYTES` of `transports/http/payload.rs`, read at every
/// send), so a longer text, which only the opt-in transport's multipart part
/// carries, is refused there. The names are [`crate::UnresolvedPayment`]'s, the record the
/// client hands back when it gives up, so one piece of caller code reads
/// both.
///
/// `header` holds the payment transaction and its derivation parts, so
/// `Debug` prints the transaction id and never the header's text:
///
/// ```
/// let record = bsv_rs::auth::PresentedPayment::new(None, "{\"transaction\":\"AQID\"}");
/// let shown = format!("{record:?}");
/// assert!(shown.contains("<redacted>") && !shown.contains("AQID"));
/// assert_eq!(record.header, "{\"transaction\":\"AQID\"}");
/// ```
///
/// A record this crate produces, so it is `#[non_exhaustive]`: read the
/// fields, and build one (a test double's) with [`PresentedPayment::new`].
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::auth::PresentedPayment) -> bsv_rs::auth::PresentedPayment {
///     bsv_rs::auth::PresentedPayment { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::auth::PresentedPayment) -> bsv_rs::auth::PresentedPayment {
///     value
/// }
/// let record = bsv_rs::auth::PresentedPayment::new(None, String::new());
/// assert_eq!(kept(record).txid, None);
/// ```
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PresentedPayment {
    /// The id of the transaction the client built: the one the wallet
    /// reported for the action, else the subject an Atomic BEEF transaction
    /// names in its prefix. `None` when the wallet named no transaction id and
    /// the transaction carries no Atomic BEEF prefix. No answer carries a
    /// transaction id on the wire, so the client is the only party that can
    /// give it.
    pub txid: Option<Txid>,
    /// The `x-bsv-payment` text exactly as presented: the same text whether
    /// it travelled as the `x-bsv-payment` request header or as the
    /// `x-bsv-payment` part of the opt-in multipart transport.
    pub header: String,
}

crate::util::non_exhaustive::assert_no_drop!(PresentedPayment, bsv_rs::auth::PresentedPayment);

/// Shared across threads with the `Response` that carries it: a `RefCell`
/// added under it fails every build.
const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<PresentedPayment>();
};

impl PresentedPayment {
    /// A record of a presented payment with its transaction id when known
    /// and the `x-bsv-payment` text as presented.
    #[must_use]
    pub fn new(txid: Option<Txid>, header: impl Into<String>) -> Self {
        Self {
            txid,
            header: header.into(),
        }
    }
}

impl std::fmt::Debug for PresentedPayment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresentedPayment")
            .field("txid", &self.txid)
            .field("header", &format_args!("<redacted>"))
            .finish()
    }
}
