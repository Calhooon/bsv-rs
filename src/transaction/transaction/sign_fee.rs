//! `Transaction`'s signing and fee doors, with the size and the totals they read.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{ChangeDistribution, Transaction};
use crate::primitives::bsv::sighash::{parse_transaction, TxSighashCache};
use crate::script::template::{with_lent_sighash, Signing};
use crate::script::{ScriptTemplateUnlock, SigningContext};
use crate::Result;
use std::cell::OnceCell;
use std::sync::Arc;

/// The bytes one signing signs, and the midstates every input's digest
/// shares (#92): read from one parse of the bytes on the earliest input that
/// asks, in place of a parse an input. Bytes that do not parse leave each
/// context to parse and refuse them as before.
struct SigningBytes {
    raw_tx: Vec<u8>,
    shared: OnceCell<Option<Arc<TxSighashCache>>>,
}

impl SigningBytes {
    fn new(raw_tx: Vec<u8>) -> Self {
        Self {
            raw_tx,
            shared: OnceCell::new(),
        }
    }

    /// The context that signs input `input_index` of these bytes.
    fn context<'a>(
        &'a self,
        input_index: usize,
        source_satoshis: u64,
        locking_script: &'a crate::script::Script,
    ) -> SigningContext<'a> {
        SigningContext::new(&self.raw_tx, input_index, source_satoshis, locking_script)
    }

    /// Begins `template`'s signing from `context`, a context over these
    /// bytes, with the midstates lent while it begins: a template that signs
    /// at once reads them, and the lend ends before anything is awaited.
    fn begin(&self, template: &ScriptTemplateUnlock, context: &SigningContext<'_>) -> Signing {
        let shared = self.shared.get_or_init(|| {
            parse_transaction(&self.raw_tx).ok().map(|tx| {
                Arc::new(TxSighashCache::new(
                    tx.version,
                    tx.inputs,
                    tx.outputs,
                    tx.locktime,
                ))
            })
        });
        match shared {
            Some(cache) => {
                with_lent_sighash(&self.raw_tx, Arc::clone(cache), || template.begin(context))
            }
            None => template.begin(context),
        }
    }
}

impl Transaction {
    /// Signs the transaction by hydrating unlocking scripts from templates.
    ///
    /// Each input that has an `unlocking_script_template` is signed by it, in
    /// input order; a template that asks a wallet is awaited in its turn.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Any output is missing a satoshi amount (except change outputs)
    /// - Change outputs haven't been computed (call `fee()` first)
    /// - An input's `source_txid` (64 hex digits) is not the id of its linked
    ///   source, and that source has an input or a merkle path (#848, the
    ///   reference's refusal and words, `Transaction.ts:964-984`); no template
    ///   runs and no field moves
    /// - Template signing fails: the signing ends at that input, the unlocking
    ///   scripts of the inputs before it stay written, and every template stays
    ///   on its input, so the transaction can be signed again
    pub async fn sign(&mut self) -> Result<()> {
        // Validate all outputs have amounts
        for output in self.outputs() {
            if output.satoshis.is_none() {
                if output.change {
                    return Err(crate::Error::TransactionError(
                        "There are still change outputs with uncomputed amounts. Use the fee() \
                         method to compute the change amounts and transaction fees prior to signing."
                            .to_string(),
                    ));
                }
                return Err(crate::Error::TransactionError(
                    "One or more transaction outputs is missing an amount. Ensure all output \
                     amounts are provided before signing."
                        .to_string(),
                ));
            }
        }

        // No complete source linked under another txid is signed (#848).
        super::source_link::refuse_at_sign(self.inputs())?;

        // Sign each input with a template
        let bytes = SigningBytes::new(self.to_binary());

        for i in 0..self.inputs().len() {
            let Some(input) = self.inputs().get(i) else {
                continue;
            };
            let Some(template) = &input.unlocking_script_template else {
                continue;
            };
            let source_satoshis = input.source_satoshis().ok_or_else(|| {
                crate::Error::TransactionError(format!(
                    "Input {i} is missing source satoshis for signing"
                ))
            })?;
            // Clone the locking script to avoid borrow issues
            let locking_script = input
                .source_locking_script()
                .ok_or_else(|| {
                    crate::Error::TransactionError(format!(
                        "Input {i} is missing source locking script for signing"
                    ))
                })?
                .clone();

            // The template stays on its input: it begins the signing
            // from the context, and what it answers is awaited after the
            // borrow ends, one input after another (a wallet's signature).
            let context = bytes.context(i, source_satoshis, locking_script.as_script());
            let unlocking = bytes.begin(template, &context).finish().await?;
            if let Some(input) = self.inputs_mut().get_mut(i) {
                input.unlocking_script = Some(unlocking);
            }
        }

        Ok(())
    }

    /// Computes fees and distributes change, as the reference's `fee` does
    /// (`ts-stack@edf6e03` `Transaction.ts:770-862`).
    ///
    /// # Arguments
    ///
    /// * `fee_sats` - The fee in satoshis. If `None`, one satoshi per byte of
    ///   [`Transaction::estimate_size`], where the reference's default is its
    ///   live fee policy (a stated difference, #871).
    /// * `change_distribution` - How to distribute change among change outputs.
    ///
    /// # Errors
    ///
    /// In the reference's order and words (#871): a fee past 21e14 satoshis;
    /// then for each input in turn, no source transaction, a source output
    /// that does not exist, a source output with no amount or one past 21e14,
    /// an input total past 21e14; then for each output that is not a change
    /// output, no amount or one past 21e14, an output total past 21e14; then
    /// inputs that cannot pay the outputs and the fee
    /// (`Transaction inputs are insufficient for the requested outputs and fee.`).
    /// With [`ChangeDistribution::Random`], a failed draw of the platform's random
    /// source (`CryptoError`, `the platform random source failed: ...`), drawn before
    /// any change output is written.
    /// The transaction is unchanged on `Err`.
    #[allow(
        clippy::unused_async,
        reason = "a public signature, which dropping `async` would retype (#1368)"
    )]
    pub async fn fee(
        &mut self,
        fee_sats: Option<u64>,
        change_distribution: ChangeDistribution,
    ) -> Result<()> {
        let fee = super::amount::require_satoshi_amount(
            Some(fee_sats.unwrap_or_else(|| self.estimate_size() as u64)),
            "Computed transaction fee",
        )?;
        let change = self.calculate_change(fee)?;

        if change == 0 {
            // Remove change outputs if no change
            self.outputs_mut().retain(|o| !o.change);
            return Ok(());
        }

        // Distribute change
        self.distribute_change(change, change_distribution)
    }

    /// The input total of every source output, each checked as an amount
    /// (`Input N source amount`), refused where an input has no source
    /// transaction (`missing_source`, the caller's words) or names a source
    /// output that does not exist (`Transaction.ts:836-848`, `:904-919`).
    fn source_total(&self, missing_source: &str) -> Result<u64> {
        let mut total: u64 = 0;
        for (index, input) in self.inputs().iter().enumerate() {
            // The output held aside, or the one at `source_output_index` of a
            // linked source (source wins); an input with a linked source whose
            // output index is out of bounds keeps the reference's refusal.
            let output = match (&input.source_transaction, &input.source_output) {
                (Some(_), _) => input.spent_output().ok_or_else(|| {
                    crate::Error::TransactionError(format!(
                        "Input {index} references a source output that does not exist."
                    ))
                })?,
                (None, Some(output)) => output,
                (None, None) => {
                    return Err(crate::Error::TransactionError(missing_source.to_string()))
                }
            };
            let amount = super::amount::require_satoshi_amount(
                output.satoshis,
                &format!("Input {index} source amount"),
            )?;
            total = super::amount::add_amount(total, amount, "Transaction input total")?;
        }
        Ok(total)
    }

    /// The reference's `#calculateChange` (`Transaction.ts:832-862`): the
    /// inputs less the outputs that are not change less `fee`, refused when
    /// the inputs cannot pay them (#871; saturated to 0 until then).
    fn calculate_change(&self, fee: u64) -> Result<u64> {
        let total_in = self.source_total(
            "Source transactions are required for all inputs during fee computation",
        )?;
        let mut total_out: u64 = 0;
        for (index, output) in self.outputs().iter().enumerate() {
            if !output.change {
                let amount = super::amount::require_satoshi_amount(
                    output.satoshis,
                    &format!("Output {index} amount"),
                )?;
                total_out =
                    super::amount::add_amount(total_out, amount, "Transaction output total")?;
            }
        }
        // Both at most 21e14: the sum fits.
        if total_out + fee > total_in {
            return Err(crate::Error::TransactionError(
                "Transaction inputs are insufficient for the requested outputs and fee."
                    .to_string(),
            ));
        }
        Ok(total_in - total_out - fee)
    }

    /// Distributes change among change outputs, as the reference's
    /// `#distributeChange` does (`ts-stack@edf6e03` `Transaction.ts:864-897`):
    /// equal, `floor(change / n)` to each and the remainder to the last; random,
    /// a Benford portion of what remains to each but the last, the rest to the
    /// last. An output may receive 0 satoshis, as there (#868).
    fn distribute_change(&mut self, change: u64, distribution: ChangeDistribution) -> Result<()> {
        let change_outputs: Vec<usize> = (self.outputs().iter().enumerate())
            .filter_map(|(i, output)| output.change.then_some(i))
            .collect();
        let Some((&last, rest)) = change_outputs.split_last() else {
            return Ok(());
        };
        let per_output = change / change_outputs.len() as u64;
        // The random digits are drawn before any output is written, so a failed
        // draw leaves the outputs as they were.
        let digits: Vec<Option<u8>> = match distribution {
            ChangeDistribution::Equal => vec![None; rest.len()],
            ChangeDistribution::Random => rest
                .iter()
                .map(|_| crate::primitives::random::try_digit_1_to_9().map(Some))
                .collect::<std::result::Result<_, _>>()?,
        };
        let mut remaining = change;
        for (&idx, digit) in rest.iter().zip(digits) {
            let portion = match digit {
                None => per_output,
                Some(digit) => Self::benford_number(remaining, digit),
            };
            if let Some(output) = self.outputs_mut().get_mut(idx) {
                output.satoshis = Some(portion);
            }
            remaining -= portion;
        }
        if let Some(output) = self.outputs_mut().get_mut(last) {
            output.satoshis = Some(remaining);
        }
        Ok(())
    }

    /// The reference's `#benfordNumber(0, max)`: `floor(max * log10(1 + 1/d) / log10(10))`
    /// for a digit `d` of 1 to 9, never above `max` (the factor is at most log10(2)).
    /// The digit is drawn uniformly by rejection over a byte (`primitives::random`), where the
    /// reference takes `Random(1)[0] % 9 + 1`.
    /// Until #868 it divided by `log10(1)`, zero.
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss,
        reason = "scaled float within u64 range: the reference's arithmetic in a double, and the factor is in 0..=log10(2), so the floor is in 0..=max"
    )]
    fn benford_number(max: u64, digit: u8) -> u64 {
        let d: f64 = f64::from(digit);
        let factor = (1.0 + 1.0 / d).log10() / 10_f64.log10();
        (max as f64 * factor).floor() as u64
    }

    /// Returns the current fee based on inputs and outputs, as the
    /// reference's `getFee` (`Transaction.ts:899-933`).
    ///
    /// # Errors
    ///
    /// In the reference's order and words (#871): for each input, no source
    /// transaction, a source output that does not exist, a source amount
    /// absent or past 21e14, an input total past 21e14; then for each output,
    /// a change output's included, no amount or one past 21e14, an output
    /// total past 21e14. Where the outputs exceed the inputs the answer is 0,
    /// where the reference answers a negative number (stated: a `u64`, and
    /// `fee` refuses that transaction).
    pub fn get_fee(&self) -> Result<u64> {
        let total_in = self.source_total(
            "Source transactions or sourceSatoshis are required for all inputs to calculate fee",
        )?;
        let mut total_out: u64 = 0;
        for (index, output) in self.outputs().iter().enumerate() {
            let amount = super::amount::require_satoshi_amount(
                output.satoshis,
                &format!("Output {index} amount"),
            )?;
            total_out = super::amount::add_amount(total_out, amount, "Transaction output total")?;
        }
        Ok(total_in.saturating_sub(total_out))
    }

    /// Estimates the transaction size in bytes.
    pub fn estimate_size(&self) -> usize {
        // An input with neither script nor template counts a script of 0 bytes.
        let inputs: Vec<usize> = self
            .inputs()
            .iter()
            .map(|input| {
                input
                    .unlocking_script
                    .as_ref()
                    .map(|s| s.as_script().serialized_len())
                    .or_else(|| {
                        input
                            .unlocking_script_template
                            .as_ref()
                            .map(|t| t.estimate_length())
                    })
                    .unwrap_or(0)
            })
            .collect();
        let outputs: Vec<usize> = self
            .outputs()
            .iter()
            .map(|o| o.locking_script.as_script().serialized_len())
            .collect();
        super::transaction_size(&inputs, &outputs)
    }

    /// Returns the number of inputs.
    pub fn input_count(&self) -> usize {
        self.inputs().len()
    }

    /// Returns the number of outputs.
    pub fn output_count(&self) -> usize {
        self.outputs().len()
    }

    /// Returns true if this is a coinbase transaction.
    ///
    /// A coinbase transaction has exactly one input with a null TXID
    /// (all zeros) and output index of 0xFFFFFFFF.
    pub fn is_coinbase(&self) -> bool {
        let [input] = self.inputs() else {
            return false;
        };
        if input.source_output_index != 0xFFFF_FFFF {
            return false;
        }
        // Check if source TXID is all zeros
        input.source_txid.is_some_and(|txid| txid.is_null())
    }

    /// Returns true if this transaction has any data-only outputs (`OP_RETURN`).
    ///
    /// Checks each output's locking script using `Script::is_data()`.
    pub fn has_data_outputs(&self) -> bool {
        self.outputs()
            .iter()
            .any(|o| o.locking_script.as_script().is_data())
    }

    /// Returns the total satoshis of all inputs that have source transaction data.
    ///
    /// Returns an error if any input is missing its source transaction, since
    /// the satoshi value cannot be determined without it.
    ///
    /// # Errors
    ///
    /// `Error::TransactionError` for an input whose amount is not known and
    /// when the total does not fit a `u64`.
    pub fn total_input_satoshis(&self) -> Result<u64> {
        let mut total: u64 = 0;
        for (i, input) in self.inputs().iter().enumerate() {
            match input.source_satoshis() {
                Some(sats) => {
                    total = total.checked_add(sats).ok_or_else(|| {
                        crate::Error::TransactionError("Input satoshis overflow".to_string())
                    })?;
                }
                None => {
                    return Err(crate::Error::TransactionError(format!(
                        "Input {i} is missing source transaction data"
                    )));
                }
            }
        }
        Ok(total)
    }

    /// Returns the total satoshis of all outputs.
    pub fn total_output_satoshis(&self) -> u64 {
        // Saturating: a sum past `u64` panicked in a debug build (#868's class).
        self.outputs()
            .iter()
            .filter_map(|o| o.satoshis)
            .fold(0, u64::saturating_add)
    }
}

#[cfg(test)]
#[path = "sign_shared_sighash_92_tests.rs"]
mod sign_shared_sighash_92_tests;
