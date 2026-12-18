//! PushDrop's wallet-aware unlock (#803): the reference's
//! `new PushDrop(wallet, originator).unlock(protocolID, keyID, counterparty,
//! signOutputs, anyoneCanPay, sourceSatoshis, lockingScript)` (`ts-stack@edf6e03`
//! `packages/sdk/src/script/templates/PushDrop.ts:205-262`), one public door
//! beside the raw [`PushDrop::unlock`], which is unchanged, and the spend of
//! what [`PushDrop::lock_with_wallet`] (#782) locks.
//!
//! The reference's template: `sign(tx, inputIndex)` computes the scope
//! (`computeSignatureScope`, `SignatureUtils.ts:44-68`: `SIGHASH_FORKID` with
//! ALL, NONE or SINGLE, `SIGHASH_ANYONECANPAY` or-ed in), builds the BIP143
//! preimage of the input, asks the wallet's `createSignature` with `data`
//! SHA-256 of the preimage for the protocol, key ID and counterparty
//! (`:245-254`; the wallet hashes once more, so the signature is over the
//! double hash a CHECKSIG verifies), reads the answer with
//! `Signature.fromDER` and pushes its DER and the scope byte (`:255-258`);
//! `estimateLength` answers 73 (`:260`).
//!
//! Three choices of this crate's shape, stated: (a) the borrowed template is
//! [`PushDropWalletUnlock`], whose `sign` returns a future as the reference's
//! returns a promise (the context by value, the future `Send`),
//! and not a [`ScriptTemplateUnlock`],
//! which owns what it holds: it borrows its wallet, so `Transaction::sign`
//! does not drive it and a caller signs the input and sets its unlocking
//! script. The owned form, [`PushDrop::unlock_with_owned_wallet`] (#816), is
//! a `ScriptTemplateUnlock` whose signature is awaited: an input carries it,
//! the fee model sizes it and `Transaction::sign` awaits it, the inputs one
//! after another in input order, where the reference starts every input's
//! template at once (`Promise.all`, `Transaction.ts:994` at
//! `ts-stack@85a1a4a6`). (b) The source amount and locking
//! script are the [`SigningContext`]'s, as at every template of this crate,
//! where the reference takes them as two optional arguments or from the
//! input's linked source and refuses a disagreement of the two
//! (`resolveSourceDetails`, `SignatureUtils.ts:74-184`); the context names
//! one of each, so there is nothing to disagree. (c) A scriptCode named by
//! [`SigningContext::with_script_code`] is the one signed, as every
//! template's `sign` reads it; the reference signs the locking script.
//!
//! One residue, stated: a wallet's high-S answer is written in its low-S
//! form by this crate's DER writer, where the reference pushes it as
//! answered (`tests/vectors/pushdrop_wallet_unlock_803.json`,
//! `answer_high_s`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::pushdrop::PushDrop;
use crate::primitives::bsv::sighash::{parse_transaction, RawTransaction, SighashParams};
use crate::script::template::{
    compute_sighash_scope, ScriptTemplateUnlock, SignFuture, SignOutputs, SigningContext,
};
use crate::script::UnlockingScript;
use crate::wallet::{Counterparty, Protocol, WalletInterface};
use crate::{Error, Result};
use std::future::Future;
use std::sync::Arc;

/// The reference's bound on a source amount, 21e14 satoshis
/// (`MAX_SATOSHIS`, `SignatureUtils.ts:6`).
const MAX_SATOSHIS: u64 = 2_100_000_000_000_000;

/// The reference's `estimateLength` (`PushDrop.ts:260`): one push opcode and
/// a 72-byte signature with its scope byte.
const ESTIMATED_LENGTH: usize = 73;

/// The template [`PushDrop::unlock_with_wallet`] returns: the reference's
/// `{ sign, estimateLength }` (`PushDrop.ts:225-228` at `ts-stack@edf6e03`),
/// its signature asked of a wallet.
///
/// It borrows the wallet and the originator, so it lives no longer than
/// either; build it where the input is signed.
///
/// `Transaction::sign` does not drive it. The form an input carries as its
/// `unlocking_script_template`, sized by `fee` and awaited by
/// `Transaction::sign`, is [`PushDrop::unlock_with_owned_wallet`].
pub struct PushDropWalletUnlock<'a, W: WalletInterface + ?Sized> {
    wallet: &'a W,
    originator: Option<&'a str>,
    protocol_id: Protocol,
    key_id: String,
    counterparty: Counterparty,
    scope: u32,
}

impl PushDrop {
    /// Creates the template that unlocks a PushDrop output with a signature
    /// asked of `wallet`, the reference's `new PushDrop(wallet,
    /// originator).unlock(protocolID, keyID, counterparty, signOutputs,
    /// anyoneCanPay)` (`PushDrop.ts:205-262` at `ts-stack@edf6e03`; its
    /// defaults are `sign_outputs` [`SignOutputs::All`] and `anyone_can_pay`
    /// false). The reference's two further arguments, the source amount and
    /// locking script, are the [`SigningContext`]'s here.
    ///
    /// Nothing is asked of the wallet until
    /// [`sign`](PushDropWalletUnlock::sign). The protocol, key ID and
    /// counterparty are those the output was locked under
    /// ([`lock_with_wallet`](Self::lock_with_wallet)); the scope byte is
    /// `SIGHASH_FORKID` with ALL, NONE or SINGLE, `SIGHASH_ANYONECANPAY`
    /// or-ed in when `anyone_can_pay` (`0x41`, `0x42`, `0x43`, `0xc1`,
    /// `0xc2`, `0xc3`).
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use bsv_rs::script::template::{SignOutputs, SigningContext};
    /// use bsv_rs::script::templates::PushDrop;
    /// use bsv_rs::script::LockingScript;
    /// use bsv_rs::wallet::{Counterparty, Protocol, ProtoWallet, SecurityLevel};
    ///
    /// # async fn spend(wallet: &ProtoWallet, raw_tx: &[u8], lock: &LockingScript) -> bsv_rs::Result<()> {
    /// let template = PushDrop::unlock_with_wallet(
    ///     wallet,
    ///     None,
    ///     Protocol::new(SecurityLevel::Counterparty, "my tokens"),
    ///     "1",
    ///     Counterparty::Self_,
    ///     SignOutputs::All,
    ///     false,
    /// );
    /// // Input 0 of `raw_tx` spends a 1-satoshi token locked by `lock`.
    /// let unlocking_script = template
    ///     .sign(SigningContext::new(raw_tx, 0, 1, lock.as_script()))
    ///     .await?;
    /// # let _ = unlocking_script;
    /// # Ok(())
    /// # }
    /// ```
    pub fn unlock_with_wallet<'a, W: WalletInterface + ?Sized>(
        wallet: &'a W,
        originator: Option<&'a str>,
        protocol_id: Protocol,
        key_id: &str,
        counterparty: Counterparty,
        sign_outputs: SignOutputs,
        anyone_can_pay: bool,
    ) -> PushDropWalletUnlock<'a, W> {
        PushDropWalletUnlock {
            wallet,
            originator,
            protocol_id,
            key_id: key_id.to_string(),
            counterparty,
            scope: compute_sighash_scope(sign_outputs, anyone_can_pay),
        }
    }

    /// [`unlock_with_wallet`](Self::unlock_with_wallet) with the reference's
    /// defaults for its two optional arguments: `sign_outputs`
    /// [`SignOutputs::All`] and `anyone_can_pay` false, the scope byte `0x41`
    /// (`unlock(protocolID, keyID, counterparty, signOutputs = 'all',
    /// anyoneCanPay = false)`, `PushDrop.ts:219-224` at the reference's head
    /// `ts-stack@57c5f130`, `:217-222` at `edf6e03`). The reference's call
    /// with three arguments.
    ///
    /// Nothing is asked of the wallet until
    /// [`sign`](PushDropWalletUnlock::sign).
    pub fn unlock_with_wallet_defaults<'a, W: WalletInterface + ?Sized>(
        wallet: &'a W,
        originator: Option<&'a str>,
        protocol_id: Protocol,
        key_id: &str,
        counterparty: Counterparty,
    ) -> PushDropWalletUnlock<'a, W> {
        Self::unlock_with_wallet(
            wallet,
            originator,
            protocol_id,
            key_id,
            counterparty,
            SignOutputs::All,
            false,
        )
    }

    /// [`unlock_with_wallet`](Self::unlock_with_wallet) over a wallet the
    /// template owns, as a [`ScriptTemplateUnlock`]: the template an input
    /// carries as its `unlocking_script_template`, so that
    /// `Transaction::fee` sizes the input (73 bytes, the reference's
    /// `estimateLength`) and `Transaction::sign` signs it, awaiting the
    /// wallet. This is the reference's shape, where the template
    /// `unlock` returns is set on the input and `tx.sign()` awaits its
    /// `sign` (`packages/sdk/src/script/templates/PushDrop.ts:219-264`,
    /// `packages/sdk/src/transaction/Transaction.ts:939-1043` at
    /// `ts-stack@85a1a4a6`).
    ///
    /// The wallet is asked as [`PushDropWalletUnlock::sign`] asks it, with
    /// the same refusals, and the unlocking script is byte for byte the one
    /// that door writes for the same input. The source amount and locking
    /// script are those of the input's spent output, which `Transaction::sign`
    /// reads. Nothing is asked of the wallet until the transaction is signed.
    ///
    /// `Transaction::sign` awaits the inputs one after another, in input
    /// order, each wallet answered before the next is asked, where the
    /// reference starts every input's template at once (`Promise.all`,
    /// `Transaction.ts:994`). An error ends the signing at its input: the
    /// unlocking scripts of the inputs before it stay written, where the
    /// reference writes none unless every template answers (`:994-1039`).
    /// The template stays on its input, after an error too, so a
    /// transaction can be signed again.
    ///
    /// A source amount past 21e14 is refused by the template, before the
    /// wallet is asked, in the words of the reference's template
    /// (`sourceSatoshis must be a valid number of satoshis`); the
    /// reference's `sign` refuses a linked source's amount ahead of every
    /// template in words of its own (`Transaction.ts:969`), and this
    /// crate's `sign` judges no source amount itself.
    ///
    /// The template's own [`ScriptTemplateUnlock::sign`] is synchronous and
    /// cannot await a wallet: it refuses this template, asking the wallet
    /// nothing. That refusal names the door that signs the template and is
    /// no verdict on a script.
    ///
    /// The future the template answers is `Send` and owns what it holds (the
    /// wallet behind its `Arc`, the originator), on every target, as the
    /// wallet trait's own futures are; so the future of `Transaction::sign`
    /// stays `Send`.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use bsv_rs::script::template::SignOutputs;
    /// use bsv_rs::script::templates::PushDrop;
    /// use bsv_rs::transaction::{ChangeDistribution, Transaction};
    /// use bsv_rs::wallet::{Counterparty, Protocol, ProtoWallet, SecurityLevel};
    /// use std::sync::Arc;
    ///
    /// # async fn spend(wallet: Arc<ProtoWallet>, mut tx: Transaction) -> bsv_rs::Result<()> {
    /// // Input 0 of `tx` spends a token; its source output is linked or held.
    /// let template = PushDrop::unlock_with_owned_wallet(
    ///     wallet,
    ///     None,
    ///     Protocol::new(SecurityLevel::Counterparty, "my tokens"),
    ///     "1",
    ///     Counterparty::Self_,
    ///     SignOutputs::All,
    ///     false,
    /// );
    /// tx.inputs_mut()[0].unlocking_script_template = Some(Box::new(template));
    /// tx.fee(None, ChangeDistribution::Equal).await?;
    /// tx.sign().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn unlock_with_owned_wallet<W: WalletInterface + ?Sized + 'static>(
        wallet: Arc<W>,
        originator: Option<String>,
        protocol_id: Protocol,
        key_id: &str,
        counterparty: Counterparty,
        sign_outputs: SignOutputs,
        anyone_can_pay: bool,
    ) -> ScriptTemplateUnlock {
        let key_id = key_id.to_string();
        let scope = compute_sighash_scope(sign_outputs, anyone_can_pay);
        ScriptTemplateUnlock::awaited(
            move |context: &SigningContext<'_>| -> SignFuture {
                // Read before the future starts: it holds none of the context.
                let read = Read::of(context);
                let wallet = Arc::clone(&wallet);
                let originator = originator.clone();
                let (protocol_id, key_id) = (protocol_id.clone(), key_id.clone());
                let counterparty = counterparty.clone();
                Box::pin(async move {
                    read?
                        .sign(
                            &*wallet,
                            originator.as_deref(),
                            protocol_id,
                            key_id,
                            counterparty,
                            scope,
                        )
                        .await
                })
            },
            || ESTIMATED_LENGTH,
        )
    }
}

impl<W: WalletInterface + ?Sized> PushDropWalletUnlock<'_, W> {
    /// Signs the context's input: the wallet's `createSignature` is asked
    /// once, with `data` SHA-256 of the input's BIP143 preimage under the
    /// template's scope, for its protocol, key ID and counterparty, carrying
    /// its originator; the answer is read as DER and pushed with the scope
    /// byte, one push (`PushDrop.ts:230-259`).
    ///
    /// The scriptCode is the context's locking script, or the one
    /// [`SigningContext::with_script_code`] names.
    ///
    /// # Errors
    ///
    /// Before the wallet is asked: the transaction bytes that do not parse
    /// (this crate's parser's error); an input index past the inputs, in the
    /// reference's words, `inputIndex N is outside the transaction input
    /// range`; a source amount past 21e14, `sourceSatoshis must be a valid
    /// number of satoshis` (both [`Error::TransactionError`]). A wallet error
    /// is returned as it came. An answer that is not a DER signature is
    /// refused by [`Signature::from_der`](crate::primitives::Signature::from_der),
    /// in the reference's `Signature.fromDER` words.
    ///
    /// One residue, stated: a wallet that answers a signature whose S is in
    /// the upper half of the order has it pushed as answered by the
    /// reference (on the recorded case a 72-byte DER, the script 74 bytes),
    /// where this crate's
    /// [`Signature::to_der`](crate::primitives::Signature::to_der) writes
    /// the low-S form of the same signature (73 bytes at most), which every
    /// mode of the interpreter accepts.
    ///
    /// The context is taken by value and read before the future starts, so
    /// the future holds none of it and is `Send`, on every target, as the
    /// wallet trait's own futures are: it borrows the template and awaits
    /// owned data alone. A refusal made before the wallet is asked is still
    /// answered by the future, when it is awaited.
    ///
    /// # What the caller owns across the await
    ///
    /// The future is `Send`. Since #843d1 a `Script` is `Send` and `Sync`, so
    /// a `&LockingScript`, a `&Script` or a `SigningContext` held across the
    /// await leaves the caller's own future `Send` (until then a script's
    /// caches were `RefCell`s, a reference to one did not cross threads, and a
    /// caller whose future had to be `Send`, a method under `#[async_trait]`
    /// or a handler a multi-threaded runtime spawns, held each locking script
    /// OWNED across the await). The owned form, which compiles on either side
    /// of that change:
    ///
    /// ```rust,no_run
    /// use bsv_rs::script::template::{SignOutputs, SigningContext};
    /// use bsv_rs::script::templates::PushDrop;
    /// use bsv_rs::script::{LockingScript, UnlockingScript};
    /// use bsv_rs::wallet::{Counterparty, Protocol, SecurityLevel, WalletInterface};
    ///
    /// /// Signs each `(input index, locking script hex)` of `raw_tx`.
    /// async fn sign_tokens<W: WalletInterface + ?Sized>(
    ///     wallet: &W,
    ///     raw_tx: &[u8],
    ///     tokens: &[(usize, String)],
    /// ) -> bsv_rs::Result<Vec<UnlockingScript>> {
    ///     let template = PushDrop::unlock_with_wallet(
    ///         wallet,
    ///         None,
    ///         Protocol::new(SecurityLevel::Counterparty, "my tokens"),
    ///         "1",
    ///         Counterparty::Self_,
    ///         SignOutputs::All,
    ///         false,
    ///     );
    ///     let mut scripts = Vec::new();
    ///     for (input_index, lock_hex) in tokens {
    ///         // Owned inside the loop: held across the await, it leaves
    ///         // the future `Send` before #843d1 and since.
    ///         let lock = LockingScript::from_hex(lock_hex)?;
    ///         let context = SigningContext::new(raw_tx, *input_index, 1, lock.as_script());
    ///         scripts.push(template.sign(context).await?);
    ///     }
    ///     Ok(scripts)
    /// }
    ///
    /// // The caller's future crosses threads.
    /// fn is_send<T: Send>(_: T) {}
    /// # fn check(wallet: &bsv_rs::wallet::ProtoWallet, raw_tx: &[u8], tokens: &[(usize, String)]) {
    /// is_send(sign_tokens(wallet, raw_tx, tokens));
    /// # }
    /// ```
    #[allow(
        clippy::needless_pass_by_value,
        reason = "a public signature, which a borrow would retype (#1368)"
    )]
    pub fn sign(
        &self,
        context: SigningContext<'_>,
    ) -> impl Future<Output = Result<UnlockingScript>> + Send + '_ {
        let read = Read::of(&context);
        async move {
            read?
                .sign(
                    self.wallet,
                    self.originator,
                    self.protocol_id.clone(),
                    self.key_id.clone(),
                    self.counterparty.clone(),
                    self.scope,
                )
                .await
        }
    }

    /// The reference's `estimateLength`, 73 bytes (`PushDrop.ts:260`): the
    /// push opcode, a DER signature of at most 71 bytes and the scope byte.
    /// An estimate, not a ceiling. No script [`sign`](Self::sign) writes for
    /// an answer whose S is below the curve's order is longer: a high-S
    /// answer is written in its low-S form (the residue stated on `sign`).
    /// An answer whose S is at or past the order is no signature (it
    /// verifies under no key) and is written as given, `Signature::to_low_s`
    /// folding a canonical S alone: beside an R of 32 bytes with its top bit
    /// set the script is 74 bytes, one past the estimate.
    #[must_use]
    pub fn estimate_length(&self) -> usize {
        ESTIMATED_LENGTH
    }
}

/// What `sign` reads of its context before its future starts: owned data
/// alone, judged in the reference's order (the index, then the amount,
/// `SignatureUtils.ts:89-91`, `:16-21`).
struct Read {
    tx: RawTransaction,
    input_index: usize,
    source_satoshis: u64,
    subscript: Vec<u8>,
}

impl Read {
    /// Asks `wallet` for the signature over what was read and writes the
    /// unlocking script: one push of the DER signature and the scope byte.
    async fn sign<W: WalletInterface + ?Sized>(
        self,
        wallet: &W,
        originator: Option<&str>,
        protocol_id: Protocol,
        key_id: String,
        counterparty: Counterparty,
        scope: u32,
    ) -> Result<UnlockingScript> {
        let script = crate::wallet::pushdrop::sign(
            wallet,
            &SighashParams {
                version: self.tx.version,
                inputs: &self.tx.inputs,
                outputs: &self.tx.outputs,
                locktime: self.tx.locktime,
                input_index: self.input_index,
                subscript: &self.subscript,
                satoshis: self.source_satoshis,
                scope,
            },
            protocol_id,
            key_id,
            counterparty,
            originator,
        )
        .await?;
        UnlockingScript::from_binary(&script)
    }

    fn of(context: &SigningContext<'_>) -> Result<Self> {
        let tx = parse_transaction(context.raw_tx)?;
        if context.input_index >= tx.inputs.len() {
            return Err(Error::TransactionError(format!(
                "inputIndex {} is outside the transaction input range",
                context.input_index
            )));
        }
        if context.source_satoshis > MAX_SATOSHIS {
            return Err(Error::TransactionError(
                "sourceSatoshis must be a valid number of satoshis".to_string(),
            ));
        }
        Ok(Self {
            tx,
            input_index: context.input_index,
            source_satoshis: context.source_satoshis,
            subscript: context
                .script_code
                .unwrap_or(context.locking_script)
                .to_binary(),
        })
    }
}

/// The scope and the estimate alone: no wallet, key ID, counterparty or
/// originator is printed.
impl<W: WalletInterface + ?Sized> std::fmt::Debug for PushDropWalletUnlock<'_, W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushDropWalletUnlock")
            .field("scope", &self.scope)
            .field("estimate_length", &ESTIMATED_LENGTH)
            .finish_non_exhaustive()
    }
}
