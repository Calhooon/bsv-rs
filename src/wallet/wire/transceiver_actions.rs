//! The transceiver's action and output calls, createAction to relinquishOutput.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::encoding::{WireReader, WireWriter};
use super::result_validation::Binding;
use super::transceiver::frame_error;
use super::{WalletCall, WalletWire, WalletWireTransceiver};
use crate::primitives::bounded_capacity;
use crate::primitives::{from_base64, from_hex};
use crate::wallet::{
    AbortActionArgs, AbortActionResult, CreateActionArgs, CreateActionResult,
    InternalizeActionArgs, InternalizeActionResult, ListActionsArgs, ListActionsResult,
    ListOutputsArgs, ListOutputsResult, RelinquishOutputArgs, RelinquishOutputResult,
    SignActionArgs, SignActionResult, SignableTransaction, TrustSelf,
};
use crate::Error;

/// `walletErrors.abortRefused` (`WalletError.ts:79` at `ts-stack@edf6e03`).
const ABORT_REFUSED: u8 = 8;

impl<T: WalletWire> WalletWireTransceiver<T> {
    // =========================================================================
    // Action methods
    // =========================================================================

    /// Creates a new transaction action.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class `InvalidParameter`, before a byte is
    /// sent, for an `input_beef` over 256 MiB or not one complete BEEF
    /// envelope; [`Error::WalletError`], in the reference's words, for an
    /// answer whose presence flags are not 0 or 1, whose txid, transaction,
    /// `noSendChange`, `sendWithResults` or signable transaction the reader
    /// refuses, or that the reference's result rules refuse for the request
    /// sent; the call path's errors (the type's doc).
    pub async fn create_action(
        &self,
        args: CreateActionArgs,
        originator: Option<&str>,
    ) -> Result<CreateActionResult, Error> {
        let binding = Binding::create_action(&args)?;
        let mut writer = WireWriter::new();
        write_create_action_inputs(&mut writer, &args);
        write_create_action_outputs(&mut writer, &args);
        write_create_action_options(&mut writer, &args);

        let response = self
            .transmit(WalletCall::CreateAction, originator, writer.as_bytes())
            .await?;

        let mut reader = WireReader::new(&response);

        // The txid and the tx behind their presence flags, 0 or 1
        // (`WalletWireTransceiver.ts:238-244`; #1002)
        let (txid, tx) = reader.read_flagged_txid_and_tx("createAction")?;

        let no_send_change = read_no_send_change(&mut reader)?;

        // Parse send_with_results
        let send_with_results = reader.read_send_with_result_array()?;

        let signable_transaction = read_signable_transaction(&mut reader)?;

        binding.check(CreateActionResult {
            txid,
            tx,
            no_send_change,
            send_with_results,
            signable_transaction,
            input_type: None,
            inputs: None,
            reference_number: None,
            beef: None,
        })
    }

    /// Signs a previously created transaction.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `reference` that is not base64, before a
    /// byte is sent, and, in the reference's words, for an answer whose
    /// presence flags are not 0 or 1, whose txid, transaction or
    /// `sendWithResults` the reader refuses, or that the reference's result
    /// rules refuse for the request sent; the call path's errors (the type's
    /// doc).
    pub async fn sign_action(
        &self,
        args: SignActionArgs,
        originator: Option<&str>,
    ) -> Result<SignActionResult, Error> {
        let binding = Binding::new("signAction", &args)?;
        let mut writer = WireWriter::new();

        // Spends map
        writer.write_sign_action_spends(&args.spends);

        // Reference (base64 string -> bytes)
        let reference_bytes = from_base64(&args.reference)
            .map_err(|e| Error::WalletError(format!("invalid reference base64: {e}")))?;
        writer.write_var_int(reference_bytes.len() as u64);
        writer.write_bytes(&reference_bytes);

        // Options
        if let Some(options) = &args.options {
            writer.write_i8(1);
            writer.write_optional_bool(options.accept_delayed_broadcast);
            writer.write_optional_bool(options.return_txid_only);
            writer.write_optional_bool(options.no_send);

            if let Some(txids) = &options.send_with {
                writer.write_var_int(txids.len() as u64);
                for txid in txids {
                    writer.write_txid(txid);
                }
            } else {
                writer.write_var_int(u64::MAX);
            }
        } else {
            writer.write_i8(0);
        }

        let response = self
            .transmit(WalletCall::SignAction, originator, writer.as_bytes())
            .await?;

        let mut reader = WireReader::new(&response);

        // The txid and the tx behind their presence flags, 0 or 1
        // (`WalletWireTransceiver.ts:310-315`; #1002)
        let (txid, tx) = reader.read_flagged_txid_and_tx("signAction")?;

        // Parse send_with_results
        let send_with_results = reader.read_send_with_result_array()?;

        binding.check(SignActionResult {
            txid,
            tx,
            send_with_results,
        })
    }

    /// Aborts an in-progress action.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a `reference` that is not base64, before a
    /// byte is sent, and, in the reference's words, for an answer that is not
    /// empty; the call path's errors (the type's doc), but for an error frame
    /// of code 8 (`abortRefused`), which is `aborted: false` and no error.
    pub async fn abort_action(
        &self,
        args: AbortActionArgs,
        originator: Option<&str>,
    ) -> Result<AbortActionResult, Error> {
        let reference_bytes = from_base64(&args.reference)
            .map_err(|e| Error::WalletError(format!("invalid reference base64: {e}")))?;

        // Nothing after the error byte for an abort; code 8 (`abortRefused`)
        // is the wallet's refusal, `aborted: false`, and every other error
        // frame the error it is (`WalletWireTransceiver.ts:334-341` at
        // `ts-stack@edf6e03`; bsv-rs#206)
        match self
            .exchange(WalletCall::AbortAction, originator, &reference_bytes)
            .await?
        {
            Ok(response) => {
                super::require_response_length(&response, 0, "abortAction")?;
                Ok(AbortActionResult { aborted: true })
            }
            Err((ABORT_REFUSED, _)) => Ok(AbortActionResult { aborted: false }),
            Err((code, message)) => Err(frame_error(code, message)),
        }
    }

    /// Lists wallet actions (transactions).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for an answer whose
    /// total is above `u32::MAX`, that holds more actions than `limit` (10 when
    /// absent) or than its total, or whose action the reader refuses
    /// ([`WireReader::read_wallet_action`]); the call path's errors (the type's
    /// doc).
    pub async fn list_actions(
        &self,
        args: ListActionsArgs,
        originator: Option<&str>,
    ) -> Result<ListActionsResult, Error> {
        let mut writer = WireWriter::new();

        // Labels
        writer.write_string_array(&args.labels);

        // Label query mode
        writer.write_optional_query_mode(args.label_query_mode);

        // Include options
        writer.write_optional_bool(args.include_labels);
        writer.write_optional_bool(args.include_inputs);
        writer.write_optional_bool(args.include_input_source_locking_scripts);
        writer.write_optional_bool(args.include_input_unlocking_scripts);
        writer.write_optional_bool(args.include_outputs);
        writer.write_optional_bool(args.include_output_locking_scripts);

        // Limit and offset
        writer.write_optional_var_int(args.limit.map(u64::from));
        writer.write_optional_var_int(args.offset.map(u64::from));

        // Seek permission
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::ListActions, originator, writer.as_bytes())
            .await?;

        let mut reader = WireReader::new(&response);

        reader.read_actions_page(args.limit)
    }

    /// Internalizes an external transaction.
    ///
    /// # Errors
    ///
    /// The argument refusals of
    /// [`validate_internalize_action_args`](crate::wallet::validation::validate_internalize_action_args),
    /// before a byte is sent; [`Error::InvalidHex`] for a sender identity key
    /// that is not hex and [`Error::WalletError`] for a derivation prefix or
    /// suffix that is not base64; the call path's errors (the type's doc).
    pub async fn internalize_action(
        &self,
        args: InternalizeActionArgs,
        originator: Option<&str>,
    ) -> Result<InternalizeActionResult, Error> {
        crate::wallet::validation::validate_internalize_action_args(&args)?;
        let mut writer = WireWriter::new();
        // Transaction
        writer.write_var_int(args.tx.len() as u64);
        writer.write_bytes(&args.tx);

        // Outputs
        writer.write_var_int(args.outputs.len() as u64);
        // Validation above guarantees exactly the protocol's remittance (#393).
        for output in &args.outputs {
            writer.write_var_int(u64::from(output.output_index));

            if output.protocol == "wallet payment" {
                writer.write_u8(1);
                if let Some(payment) = &output.payment_remittance {
                    let sender_key_bytes = from_hex(&payment.sender_identity_key)?;
                    writer.write_bytes(&sender_key_bytes);
                    let prefix_bytes = from_base64(&payment.derivation_prefix).map_err(|e| {
                        Error::WalletError(format!("invalid derivation_prefix: {e}"))
                    })?;
                    writer.write_var_int(prefix_bytes.len() as u64);
                    writer.write_bytes(&prefix_bytes);
                    let suffix_bytes = from_base64(&payment.derivation_suffix).map_err(|e| {
                        Error::WalletError(format!("invalid derivation_suffix: {e}"))
                    })?;
                    writer.write_var_int(suffix_bytes.len() as u64);
                    writer.write_bytes(&suffix_bytes);
                }
            } else {
                writer.write_u8(2); // basket insertion
                if let Some(insertion) = &output.insertion_remittance {
                    writer.write_string(&insertion.basket);
                    writer.write_optional_string(insertion.custom_instructions.as_deref());
                    let tags = insertion.tags.as_deref().unwrap_or(&[]);
                    writer.write_string_array(tags);
                }
            }
        }

        // Labels
        writer.write_optional_string_array(args.labels.as_deref());

        // Description
        writer.write_string(&args.description);

        // Seek permission
        writer.write_optional_bool(args.seek_permission);

        self.transmit(WalletCall::InternalizeAction, originator, writer.as_bytes())
            .await?;

        Ok(InternalizeActionResult { accepted: true })
    }

    // =========================================================================
    // Output methods
    // =========================================================================

    /// Lists wallet outputs.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class `InvalidParameter` for a `limit` of 0
    /// or above 10,000, and [`Error::WalletError`] naming `offset` for an
    /// `offset` below -1, each before a byte is sent; [`Error::WalletError`], in
    /// the reference's words, for an answer whose total the reader refuses (a count
    /// above `u32::MAX`; a balance query's total may be any 64-bit value),
    /// whose BEEF or output the reader refuses
    /// ([`WireReader::read_wallet_output`]), that holds more outputs than
    /// `limit` (10 when absent) or than its total, or that the reference's
    /// result rules refuse for the request sent; the call path's errors (the
    /// type's doc).
    pub async fn list_outputs(
        &self,
        args: ListOutputsArgs,
        originator: Option<&str>,
    ) -> Result<ListOutputsResult, Error> {
        crate::wallet::validation::client::limit(args.limit)?;
        let binding = Binding::new("listOutputs", &args)?;
        let mut writer = WireWriter::new();

        // Basket
        writer.write_string(&args.basket);

        // Tags
        let tags = args.tags.as_deref().unwrap_or(&[]);
        writer.write_string_array(tags);

        // Tag query mode (encoded differently in TypeScript: all=1, any=2)
        if args.tag_query_mode == Some(crate::wallet::QueryMode::All) {
            writer.write_i8(1);
        } else if args.tag_query_mode == Some(crate::wallet::QueryMode::Any) {
            writer.write_i8(2);
        } else {
            writer.write_i8(-1);
        }

        // Include mode (encoded differently: locking scripts=1, entire transactions=2)
        if args.include == Some(crate::wallet::OutputInclude::LockingScripts) {
            writer.write_i8(1);
        } else if args.include == Some(crate::wallet::OutputInclude::EntireTransactions) {
            writer.write_i8(2);
        } else {
            writer.write_i8(-1);
        }

        writer.write_optional_bool(args.include_custom_instructions);
        writer.write_optional_bool(args.include_tags);
        writer.write_optional_bool(args.include_labels);

        writer.write_optional_var_int(args.limit.map(u64::from));
        writer.write_signed_var_int("offset", args.offset.map_or(-1, i64::from))?;
        writer.write_optional_bool(args.seek_permission);

        let response = self
            .transmit(WalletCall::ListOutputs, originator, writer.as_bytes())
            .await?;

        let mut reader = WireReader::new(&response);

        let balance = crate::wallet::balance_query::is_balance_query(&args.basket);
        binding.check(reader.read_outputs_page(args.limit, balance)?)
    }

    /// Relinquishes an output from a basket.
    ///
    /// # Errors
    ///
    /// The call path's errors (the type's doc).
    pub async fn relinquish_output(
        &self,
        args: RelinquishOutputArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishOutputResult, Error> {
        let mut writer = WireWriter::new();

        writer.write_string(&args.basket);
        writer.write_outpoint(&args.output);

        self.transmit(WalletCall::RelinquishOutput, originator, writer.as_bytes())
            .await?;

        Ok(RelinquishOutputResult { relinquished: true })
    }
}

/// Writes createAction's description, input BEEF and inputs.
fn write_create_action_inputs(writer: &mut WireWriter, args: &CreateActionArgs) {
    // Description
    writer.write_string(&args.description);

    // Input BEEF
    writer.write_optional_bytes(args.input_beef.as_deref());

    // Inputs
    if let Some(inputs) = &args.inputs {
        writer.write_var_int(inputs.len() as u64);
        for input in inputs {
            // Outpoint
            writer.write_outpoint(&input.outpoint);

            // Unlocking script (or length)
            if let Some(unlocking_script) = &input.unlocking_script {
                writer.write_var_int(unlocking_script.len() as u64);
                writer.write_bytes(unlocking_script);
            } else {
                writer.write_var_int(u64::MAX);
                writer.write_var_int(u64::from(input.unlocking_script_length.unwrap_or(0)));
            }

            // Input description
            writer.write_string(&input.input_description);

            // Sequence number
            writer.write_optional_var_int(input.sequence_number.map(u64::from));
        }
    } else {
        writer.write_var_int(u64::MAX);
    }
}

/// Writes createAction's outputs, lock time, version and labels.
fn write_create_action_outputs(writer: &mut WireWriter, args: &CreateActionArgs) {
    // Outputs
    if let Some(outputs) = &args.outputs {
        writer.write_var_int(outputs.len() as u64);
        for output in outputs {
            // Locking script
            writer.write_var_int(output.locking_script.len() as u64);
            writer.write_bytes(&output.locking_script);

            // Satoshis
            writer.write_var_int(output.satoshis);

            // Output description
            writer.write_string(&output.output_description);

            // Basket
            writer.write_optional_string(output.basket.as_deref());

            // Custom instructions
            writer.write_optional_string(output.custom_instructions.as_deref());

            // Tags
            writer.write_optional_string_array(output.tags.as_deref());
        }
    } else {
        writer.write_var_int(u64::MAX);
    }

    // Lock time
    writer.write_optional_var_int(args.lock_time.map(u64::from));

    // Version
    writer.write_optional_var_int(args.version.map(u64::from));

    // Labels
    writer.write_optional_string_array(args.labels.as_deref());
}

/// Writes createAction's options behind their presence flag.
fn write_create_action_options(writer: &mut WireWriter, args: &CreateActionArgs) {
    // Options
    if let Some(options) = &args.options {
        writer.write_i8(1); // Options present

        writer.write_optional_bool(options.sign_and_process);
        writer.write_optional_bool(options.accept_delayed_broadcast);

        // Trust self
        if options.trust_self == Some(TrustSelf::Known) {
            writer.write_i8(1);
        } else {
            writer.write_i8(-1);
        }

        // Known txids
        if let Some(txids) = &options.known_txids {
            writer.write_var_int(txids.len() as u64);
            for txid in txids {
                writer.write_txid(txid);
            }
        } else {
            writer.write_var_int(u64::MAX);
        }

        writer.write_optional_bool(options.return_txid_only);
        writer.write_optional_bool(options.no_send);

        // No send change
        if let Some(outpoints) = &options.no_send_change {
            writer.write_var_int(outpoints.len() as u64);
            for outpoint in outpoints {
                writer.write_outpoint(outpoint);
            }
        } else {
            writer.write_var_int(u64::MAX);
        }

        // Send with
        if let Some(txids) = &options.send_with {
            writer.write_var_int(txids.len() as u64);
            for txid in txids {
                writer.write_txid(txid);
            }
        } else {
            writer.write_var_int(u64::MAX);
        }

        writer.write_optional_bool(options.randomize_outputs);
    } else {
        writer.write_i8(0); // Options not present
    }
}

/// Reads a createAction result's `noSendChange`, its count checked before its entries.
fn read_no_send_change(
    reader: &mut WireReader<'_>,
) -> Result<Option<Vec<crate::wallet::Outpoint>>, Error> {
    // Parse no_send_change (Go uses VarInt(MaxUint64) for nil)
    let no_send_change_len =
        reader.read_response_count("createAction noSendChange", 100_000, 33)?;
    let no_send_change = if no_send_change_len == u64::MAX {
        None
    } else {
        let mut outpoints = Vec::with_capacity(bounded_capacity(
            crate::primitives::saturating_usize(no_send_change_len),
            reader.remaining(),
            36,
        ));
        for _ in 0..no_send_change_len {
            outpoints.push(reader.read_outpoint()?);
        }
        Some(outpoints)
    };
    Ok(no_send_change)
}

/// Reads a createAction result's `signableTransaction` behind its presence flag.
fn read_signable_transaction(
    reader: &mut WireReader<'_>,
) -> Result<Option<SignableTransaction>, Error> {
    // Parse signable_transaction, its presence flag 0 or 1 (`:263`; #1002)
    let signable = reader.read_boolean_flag("createAction signableTransaction present")?;
    let signable_transaction = if signable {
        let tx_len = reader.read_length()?;
        let tx_bytes = reader.read_bytes(tx_len)?.to_vec();
        let ref_len = reader.read_length()?;
        let reference = reader.read_bytes(ref_len)?.to_vec();
        Some(SignableTransaction {
            tx: tx_bytes,
            reference,
        })
    } else {
        None
    };
    Ok(signable_transaction)
}
