//! The prepared payment's two ends: the abort of a payment whose request
//! cannot be carried, and the submission of one that can, as the reference's
//! head ends them (`ts-stack@57c5f130` `AuthFetch.ts:1224-1275`).

use super::{payment_txid, unresolved, Carriage, PaymentData, PaymentTransports};
use crate::auth::clients::auth_fetch::AuthFetch;
use crate::auth::clients::auth_fetch::AuthFetchOptions;
use crate::auth::clients::response::words;
use crate::auth::clients::{request, transport};
use crate::auth::Transport;
use crate::primitives::to_base64;
use crate::transaction::Txid;
use crate::wallet::{
    AbortActionArgs, CreateActionArgs, CreateActionOptions, CreateActionResult,
    SendWithResultStatus, WalletInterface,
};
use crate::Result;
use crate::{Error, UnresolvedPayment};

/// The refusal of every preparation that cannot carry the request, once its
/// action is created and before anything is sent: the action is aborted and
/// the request refused in the reference's one sentence
/// (`AuthFetch.ts:1229-1235`), whatever the preparation's own words.
pub(super) const PREPARATION_REFUSED: &str =
    "Payment preparation could not produce a deliverable request; no broadcast was requested.";

/// The refusal of a submission the wallet did not confirm: the payment may
/// be broadcast, so it is handed back to be reconciled
/// (`AuthFetch.ts:1247-1275`).
pub(super) const SUBMISSION_UNCONFIRMED: &str =
    "Payment submission was not confirmed. Reconcile this transaction before retrying.";

/// The words added to [`PREPARATION_REFUSED`] where the wallet did not
/// confirm the abort (its call failed, it answered that nothing was aborted,
/// or the action named nothing to abort): the action is left as the wallet
/// holds it, and the caller is told so with its name.
pub(super) fn abort_unconfirmed(reference: Option<&str>) -> String {
    match reference {
        Some(reference) => format!(
            "{PREPARATION_REFUSED} The wallet did not confirm the abort of action {reference}: \
             it may still stand in the wallet and was not aborted."
        ),
        None => format!(
            "{PREPARATION_REFUSED} The wallet named no action to abort: \
             the action may still stand in the wallet and was not aborted."
        ),
    }
}

/// What names a created action: its payment's id, the wallet's reported one
/// or else the subject of its transaction's Atomic BEEF prefix where the
/// transaction is present and at most 16 MiB (the head reassigns `txid` to
/// the prepared payment's subject, `AuthFetch.ts:1175-1186`); and the
/// reference an abort names, that id as text, else the signable
/// transaction's reference as base64 (`txid ?? reference`,
/// `AuthFetch.ts:1233`). A reference of `None` is an action nothing names.
pub(super) fn action_names(action: &CreateActionResult) -> (Option<Txid>, Option<String>) {
    let transaction = action
        .tx
        .as_deref()
        .filter(|tx| tx.len() <= MAX_PAYMENT_TRANSACTION_BYTES)
        .unwrap_or_default();
    let txid = payment_txid(action.txid, transaction);
    let reference = txid.map(|txid| txid.to_string()).or_else(|| {
        action
            .signable_transaction
            .as_ref()
            .map(|signable| to_base64(&signable.reference))
            .filter(|reference| !reference.is_empty())
    });
    (txid, reference)
}

/// The prepared payment transaction's bound (`MAX_PAYMENT_TRANSACTION_BYTES`,
/// `AuthFetch.ts:1180-1184`).
pub(super) const MAX_PAYMENT_TRANSACTION_BYTES: usize = 16 * 1024 * 1024;

impl<W: WalletInterface + 'static, T: Transport + 'static> AuthFetch<W, T> {
    /// The prepared action aborted; `true` only where the wallet answers
    /// that it aborted it. A failed abort is not the caller's error, but its
    /// refusal says the action was not aborted (`abortPreparedPayment`,
    /// `AuthFetch.ts:1229-1245`).
    pub(super) async fn abort_prepared(&self, reference: Option<String>) -> bool {
        let Some(reference) = reference else {
            return false;
        };
        self.wallet
            .abort_action(AbortActionArgs { reference }, self.originator.as_deref())
            .await
            .is_ok_and(|answer| answer.aborted)
    }

    /// The created action's payment carried to a request that can be sent:
    /// prepared with the payment and its frame within the payload bound, both
    /// judged before anything is submitted (`AuthFetch.ts:1186-1202`). A
    /// preparation that fails aborts the action and is refused in
    /// [`PREPARATION_REFUSED`]; where the wallet does not confirm the abort,
    /// the refusal names the action and says it may still stand: a payment
    /// whose id is known is handed back ([`Error::PaymentUnresolved`], its
    /// header as it would have been sent, or empty where none was written),
    /// any other action named in the words ([`abort_unconfirmed`]).
    #[allow(
        clippy::too_many_arguments,
        reason = "each part of the payment's delivery is its own argument"
    )]
    pub(super) async fn deliverable(
        &self,
        url: &str,
        options: &AuthFetchOptions,
        held: Option<PaymentData>,
        carriage: Carriage,
        transports: PaymentTransports,
        (txid, reference): (Option<Txid>, Option<String>),
    ) -> Result<(PaymentData, Carriage)> {
        let carried = held
            .as_ref()
            .and_then(|data| super::carry(data, carriage, transports))
            .filter(|carriage| self.fits_payload(url, options, carriage));
        if let (Some(data), Some(carriage)) = (held.as_ref(), carried) {
            return Ok((data.clone(), carriage));
        }
        if self.abort_prepared(reference.clone()).await {
            return Err(words(PREPARATION_REFUSED));
        }
        let message = abort_unconfirmed(reference.as_deref());
        Err(match txid {
            Some(txid) => Error::PaymentUnresolved(Box::new(UnresolvedPayment::new(
                Some(txid),
                held.and_then(|data| data.header().ok()).unwrap_or_default(),
                message,
            ))),
            None => words(&message),
        })
    }

    /// Whether the prepared request's frame is within the general-payload
    /// bound the authenticated send judges (the request's frame as
    /// `request::serialize` writes it, against the client's configured
    /// response bound), so that refusal cannot come after the submission of
    /// the request prepared here (the head runs its transport's decoder over
    /// the frame before `sendWith`, `AuthFetch.ts:1194-1202`). It judges the
    /// frame's length alone, not what a decoder would read of it. A later
    /// 402's re-preparation (`carry_again`) is not judged here: the payment
    /// is submitted by then, and a refusal of that frame by the send gives
    /// the payment back through the attempts' end.
    fn fits_payload(&self, url: &str, options: &AuthFetchOptions, carriage: &Carriage) -> bool {
        let mut sent = options.clone();
        sent.headers.clone_from(&carriage.sent.headers);
        sent.body.clone_from(&carriage.sent.body);
        url::Url::parse(url)
            .ok()
            .and_then(|url| request::serialize(&url, &sent).ok())
            .is_some_and(|frame| {
                transport::validate_payload(frame.len(), self.max_response_bytes).is_ok()
            })
    }

    /// The prepared transaction sent by `sendWith`, accepted only when the
    /// wallet answers one result naming it as `unproven`
    /// (`submitPreparedPayment`, `AuthFetch.ts:1247-1275`); any other answer
    /// hands the payment back to be reconciled, never aborted or replaced.
    pub(super) async fn submit_prepared(&self, payment: &PaymentData) -> Result<()> {
        let Some(txid) = payment.txid else {
            return Err(unresolved(payment, SUBMISSION_UNCONFIRMED.into()));
        };
        let args = CreateActionArgs {
            description: "Submit prepared HTTP payment".into(),
            options: Some(CreateActionOptions {
                send_with: Some(vec![txid]),
                accept_delayed_broadcast: Some(false),
                ..Default::default()
            }),
            input_beef: None,
            inputs: None,
            outputs: None,
            labels: None,
            lock_time: None,
            version: None,
        };
        let answer = self
            .wallet
            .create_action(args, self.originator.as_deref())
            .await;
        let confirmed = answer.is_ok_and(|result| {
            matches!(
                result.send_with_results.as_deref(),
                Some([sent]) if sent.txid == txid && sent.status == SendWithResultStatus::Unproven
            )
        });
        if confirmed {
            Ok(())
        } else {
            Err(unresolved(payment, SUBMISSION_UNCONFIRMED.into()))
        }
    }
}
