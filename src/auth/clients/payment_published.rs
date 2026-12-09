//! The payment as the published client makes it, the default (#1488): one
//! `createAction` that the wallet sends, the payment carried in the
//! `x-bsv-payment` header, the client's identity asked after the action
//! (`AuthFetch.ts:711-969` at `ts-stack@edf6e03`). The opt-in transport's
//! order is `payment.rs`' `create_payment` and `payment_submit.rs`.

use super::{payment_txid, refuse_presented_payment, unresolved, PaymentContext, PaymentData};
use crate::auth::clients::auth_fetch::{AuthFetch, AuthFetchOptions};
use crate::auth::clients::response::words;
use crate::auth::clients::Response;
use crate::auth::Transport;
use crate::primitives::to_base64;
use crate::wallet::{GetPublicKeyArgs, WalletInterface};
use crate::Result;

impl<W: WalletInterface + 'static, T: Transport + 'static> AuthFetch<W, T> {
    /// The payment made as the published client makes it: the presented
    /// payment refused before any wallet call, the suffix and the derived key
    /// asked, one action created with the published options (the wallet
    /// sends it), its transaction read, then the client's identity asked.
    pub(super) async fn create_published_payment(
        &self,
        url: &str,
        options: &AuthFetchOptions,
        response: &Response,
        wanted: (u64, &str, &str),
    ) -> Result<PaymentContext> {
        refuse_presented_payment(options)?;
        let (satoshis, server, prefix) = wanted;
        let (suffix, action) = self
            .payment_action(url, options, response, wanted, false)
            .await?;
        let transaction = action
            .tx
            .filter(|tx| !tx.is_empty() && tx.len() <= 16 * 1024 * 1024)
            .ok_or_else(|| {
                words(
            "BRC-105 payment transaction must be a dense byte array of at most 16777216 bytes.")
            })?;
        let data = PaymentData {
            satoshis,
            server: server.into(),
            prefix: prefix.into(),
            suffix,
            txid: payment_txid(action.txid, &transaction),
            transaction: to_base64(&transaction),
            attempts: 0,
            maximum: options
                .payment_retry_attempts
                .filter(|n| *n > 0)
                .unwrap_or(3),
        };
        self.confirm_identity(url, data).await
    }

    /// The client identity is asked after the action, as at `ts-stack@edf6e03`
    /// (`AuthFetch.ts:885,922`; the head asks it before). The payment is made
    /// by then, so a failure here hands it back rather than dropping it
    /// (#1060).
    async fn confirm_identity(&self, url: &str, data: PaymentData) -> Result<PaymentContext> {
        if let Err(error) = self
            .wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    ..Default::default()
                },
                self.originator.as_deref(),
            )
            .await
        {
            return Err(unresolved(
                &data,
                format!(
                    "Paid request to {} could not be sent after its payment was made: {error}",
                    super::origin(url)
                ),
            ));
        }
        Ok(PaymentContext::new(data, None))
    }
}
