//! The validated argument records of createAction, signAction, listOutputs and listActions with their validators, and the certificate field, keyring revealer and protocol validators.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::raw::{
    self, CreateActionArgsRaw, CreateActionOptionsRaw, CreateActionOutputRaw, SignActionSpendRaw,
};
use super::{
    parse_wallet_outpoint, validate_create_action_input, validate_description_5_2000,
    validate_hex_string, validate_label, validate_optional_basket, validate_satoshis,
    validate_string_length, validate_tag, QueryMode,
};
use crate::error::{Error, Result};
use crate::primitives::{SeededIndexMap, SeededState};
use crate::transaction::Txid;
use crate::wallet::types::{Outpoint, Protocol, SecurityLevel, TrustSelf};

// =============================================================================
// Action Input/Output Validation
// =============================================================================

/// Validated create action input.
#[derive(Debug, Clone)]
pub struct ValidCreateActionInput {
    /// The outpoint being consumed.
    pub outpoint: Outpoint,
    /// Description of this input.
    pub input_description: String,
    /// Sequence number for the input.
    pub sequence_number: u32,
    /// Optional unlocking script (bytes).
    pub unlocking_script: Option<Vec<u8>>,
    /// Length of the unlocking script.
    pub unlocking_script_length: u32,
}

/// Validated create action output.
#[derive(Clone)]
pub struct ValidCreateActionOutput {
    /// The locking script (bytes).
    pub locking_script: Vec<u8>,
    /// The satoshi value.
    pub satoshis: u64,
    /// Description of this output.
    pub output_description: String,
    /// Optional basket name.
    pub basket: Option<String>,
    /// Optional custom instructions.
    pub custom_instructions: Option<String>,
    /// Tags for this output.
    pub tags: Vec<String>,
}

/// Validated create action options.
#[derive(Debug, Clone)]
pub struct ValidCreateActionOptions {
    /// Whether to sign and process immediately.
    pub sign_and_process: bool,
    /// Whether to accept delayed broadcast.
    pub accept_delayed_broadcast: bool,
    /// `trustSelf`, absent or `known` (`validationHelpers.ts:655-657`; #843).
    pub trust_self: Option<TrustSelf>,
    /// Known transaction IDs.
    pub known_txids: Vec<Txid>,
    /// Whether to return only the txid.
    pub return_txid_only: bool,
    /// Whether to skip sending the transaction.
    pub no_send: bool,
    /// Change outpoints from prior noSend actions.
    pub no_send_change: Vec<Outpoint>,
    /// TXIDs to send with this transaction.
    pub send_with: Vec<Txid>,
    /// Whether to randomize output order.
    pub randomize_outputs: bool,
}

impl Default for ValidCreateActionOptions {
    fn default() -> Self {
        Self {
            sign_and_process: true,
            accept_delayed_broadcast: true,
            trust_self: None,
            known_txids: Vec::new(),
            return_txid_only: false,
            no_send: false,
            no_send_change: Vec::new(),
            send_with: Vec::new(),
            randomize_outputs: true,
        }
    }
}

/// Validated create action arguments.
#[derive(Debug, Clone)]
pub struct ValidCreateActionArgs {
    /// Description of this action.
    pub description: String,
    /// Optional input BEEF data.
    pub input_beef: Option<Vec<u8>>,
    /// Validated inputs.
    pub inputs: Vec<ValidCreateActionInput>,
    /// Validated outputs.
    pub outputs: Vec<ValidCreateActionOutput>,
    /// Transaction lock time.
    pub lock_time: u32,
    /// Transaction version.
    pub version: u32,
    /// Labels for this action.
    pub labels: Vec<String>,
    /// Validated options.
    pub options: ValidCreateActionOptions,
    /// True if this is a sendWith batch.
    pub is_send_with: bool,
    /// True if delayed broadcast is accepted.
    pub is_delayed: bool,
    /// True if noSend is enabled.
    pub is_no_send: bool,
    /// True if there is a new transaction.
    pub is_new_tx: bool,
    /// True if this is a remix change request.
    pub is_remix_change: bool,
    /// True if signing is required.
    pub is_sign_action: bool,
}

/// Validates a create action output.
///
/// # Errors
///
/// [`Error::WalletError`] for a `lockingScript` that is not hex (as
/// [`validate_hex_string`] refuses it), satoshis above
/// [`MAX_SATOSHIS`](crate::wallet::types::MAX_SATOSHIS), an `outputDescription`
/// outside 5 to 2000 bytes, and a basket or a tag that is empty or longer than
/// 300 bytes, trimmed and lower-cased.
pub fn validate_create_action_output(
    output: &CreateActionOutputRaw,
) -> Result<ValidCreateActionOutput> {
    let locking_script = validate_hex_string(&output.locking_script, "lockingScript", None, None)?;
    let locking_script_bytes = crate::primitives::from_hex(&locking_script)
        .map_err(|_| Error::WalletError("Invalid lockingScript hex".to_string()))?;

    Ok(ValidCreateActionOutput {
        locking_script: locking_script_bytes,
        satoshis: validate_satoshis(output.satoshis, "satoshis", None)?,
        output_description: validate_description_5_2000(
            &output.output_description,
            "outputDescription",
        )?,
        basket: validate_optional_basket(output.basket.as_deref())?,
        custom_instructions: output.custom_instructions.clone(),
        tags: output
            .tags
            .iter()
            .map(|t| validate_tag(t))
            .collect::<Result<_>>()?,
    })
}

/// Validates create action options.
///
/// # Errors
///
/// [`Error::WalletRefusal`] of class `InvalidParameter` for a `trustSelf` other
/// than `known`; [`Error::WalletError`] for a `knownTxids` or `sendWith` entry
/// that is not 64 hex digits, and for a `noSendChange` entry
/// [`parse_wallet_outpoint`] refuses. `None` refuses nothing.
pub fn validate_create_action_options(
    options: Option<&CreateActionOptionsRaw>,
) -> Result<ValidCreateActionOptions> {
    let Some(options) = options else {
        return Ok(ValidCreateActionOptions::default());
    };

    Ok(ValidCreateActionOptions {
        sign_and_process: options.sign_and_process.unwrap_or(true),
        accept_delayed_broadcast: options.accept_delayed_broadcast.unwrap_or(true),
        trust_self: raw::trust_self(options.trust_self.as_deref())?,
        known_txids: options
            .known_txids
            .iter()
            .map(|t| {
                let hex = validate_hex_string(t, "knownTxid", Some(64), Some(64))?;
                Txid::from_hex(&hex)
                    .map_err(|_| Error::WalletError("Invalid knownTxid hex".to_string()))
            })
            .collect::<Result<_>>()?,
        return_txid_only: options.return_txid_only.unwrap_or(false),
        no_send: options.no_send.unwrap_or(false),
        no_send_change: options
            .no_send_change
            .iter()
            .map(|o| parse_wallet_outpoint(o))
            .collect::<Result<_>>()?,
        send_with: options
            .send_with
            .iter()
            .map(|t| {
                let hex = validate_hex_string(t, "sendWith", Some(64), Some(64))?;
                Txid::from_hex(&hex)
                    .map_err(|_| Error::WalletError("Invalid sendWith hex".to_string()))
            })
            .collect::<Result<_>>()?,
        randomize_outputs: options.randomize_outputs.unwrap_or(true),
    })
}

/// Validates create action arguments.
///
/// # Errors
///
/// The earliest refusal met, in this order: a `description` outside 5 to 2000
/// bytes ([`Error::WalletError`]), each input as
/// [`validate_create_action_input`] refuses it, each output as
/// [`validate_create_action_output`] refuses it, a label that is empty or
/// longer than 300 bytes ([`Error::WalletError`]), and the options as
/// [`validate_create_action_options`] refuses them.
pub fn validate_create_action_args(args: &CreateActionArgsRaw) -> Result<ValidCreateActionArgs> {
    let description = validate_description_5_2000(&args.description, "description")?;

    let inputs: Vec<ValidCreateActionInput> = args
        .inputs
        .iter()
        .map(validate_create_action_input)
        .collect::<Result<_>>()?;

    let outputs: Vec<ValidCreateActionOutput> = args
        .outputs
        .iter()
        .map(validate_create_action_output)
        .collect::<Result<_>>()?;

    let labels: Vec<String> = args
        .labels
        .iter()
        .map(|l| validate_label(l))
        .collect::<Result<_>>()?;

    let options = validate_create_action_options(args.options.as_ref())?;

    let is_send_with = !options.send_with.is_empty();
    let is_remix_change = !is_send_with && inputs.is_empty() && outputs.is_empty();
    let is_new_tx = is_remix_change || !inputs.is_empty() || !outputs.is_empty();
    let is_sign_action = is_new_tx
        && (!options.sign_and_process || inputs.iter().any(|i| i.unlocking_script.is_none()));

    Ok(ValidCreateActionArgs {
        description,
        input_beef: args.input_beef.clone(),
        inputs,
        outputs,
        lock_time: args.lock_time.unwrap_or(0),
        version: args.version.unwrap_or(1),
        labels,
        options,
        is_send_with,
        is_delayed: true,
        is_no_send: false,
        is_new_tx,
        is_remix_change,
        is_sign_action,
    })
}

// =============================================================================
// Sign Action Validation
// =============================================================================

/// Validated sign action spend.
#[derive(Debug, Clone)]
pub struct ValidSignActionSpend {
    /// The unlocking script (bytes).
    pub unlocking_script: Vec<u8>,
    /// The sequence number.
    pub sequence_number: u32,
}

/// Validates a sign action spend.
///
/// # Errors
///
/// [`Error::WalletError`] for an `unlockingScript` that is not hex, as
/// [`validate_hex_string`] refuses it.
pub fn validate_sign_action_spend(spend: &SignActionSpendRaw) -> Result<ValidSignActionSpend> {
    let hex = validate_hex_string(&spend.unlocking_script, "unlockingScript", None, None)?;
    let bytes = crate::primitives::from_hex(&hex)
        .map_err(|_| Error::WalletError("Invalid unlockingScript hex".to_string()))?;

    Ok(ValidSignActionSpend {
        unlocking_script: bytes,
        sequence_number: spend.sequence_number.unwrap_or(0xffff_ffff),
    })
}

/// Validates a query mode string: absent or `"any"` is [`QueryMode::Any`],
/// `"all"` is [`QueryMode::All`], any other text (another case included) is
/// refused.
///
/// # Errors
///
/// [`Error::WalletError`] for a mode other than `any` or `all`, naming the
/// refused text's length in characters, never the text.
pub fn validate_query_mode(mode: Option<&str>, name: &str) -> Result<QueryMode> {
    match mode {
        None | Some("any") => Ok(QueryMode::Any),
        Some("all") => Ok(QueryMode::All),
        Some(other) => Err(Error::WalletError(format!(
            "Invalid {name}: must be 'any' or 'all', got a text of {} characters",
            other.chars().count()
        ))),
    }
}

/// Validated list outputs arguments.
#[derive(Debug, Clone)]
pub struct ValidListOutputsArgs {
    /// The basket to list outputs from.
    pub basket: String,
    /// Tags to filter by.
    pub tags: Vec<String>,
    /// Tag query mode (any/all).
    pub tag_query_mode: QueryMode,
    /// Whether to include locking scripts.
    pub include_locking_scripts: bool,
    /// Whether to include full transactions.
    pub include_transactions: bool,
    /// Whether to include custom instructions.
    pub include_custom_instructions: bool,
    /// Whether to include tags.
    pub include_tags: bool,
    /// Whether to include labels.
    pub include_labels: bool,
    /// Maximum results to return.
    pub limit: u32,
    /// Offset for pagination.
    pub offset: i32,
    /// Whether to seek permission.
    pub seek_permission: bool,
    /// Known transaction IDs (each a `Txid` since #843, text until then).
    pub known_txids: Vec<Txid>,
}

/// Validated list actions arguments.
#[derive(Debug, Clone)]
pub struct ValidListActionsArgs {
    /// Labels to filter by.
    pub labels: Vec<String>,
    /// Label query mode (any/all).
    pub label_query_mode: QueryMode,
    /// Whether to include labels.
    pub include_labels: bool,
    /// Whether to include inputs.
    pub include_inputs: bool,
    /// Whether to include input source locking scripts.
    pub include_input_source_locking_scripts: bool,
    /// Whether to include input unlocking scripts.
    pub include_input_unlocking_scripts: bool,
    /// Whether to include outputs.
    pub include_outputs: bool,
    /// Whether to include output locking scripts.
    pub include_output_locking_scripts: bool,
    /// Maximum results to return.
    pub limit: u32,
    /// Offset for pagination.
    pub offset: u32,
    /// Whether to seek permission.
    pub seek_permission: bool,
}

// =============================================================================
// Certificate Validation
// =============================================================================

/// Validates certificate field names (1-50 bytes each) in the order given (`Object.keys`, #385).
///
/// # Errors
///
/// [`Error::WalletError`] for the earliest field name, in the map's order,
/// that is empty or longer than 50 bytes.
#[allow(clippy::disallowed_types, reason = "a door taking its caller's map")]
pub fn validate_certificate_fields(
    fields: &indexmap::IndexMap<String, String>,
) -> Result<SeededIndexMap<String, String>> {
    let mut result = SeededIndexMap::with_capacity_and_hasher(fields.len(), SeededState::default());
    for (field_name, value) in fields {
        validate_string_length(field_name, "field name", Some(1), Some(50))?;
        result.insert(field_name.clone(), value.clone());
    }
    Ok(result)
}

/// Validates a keyring revealer (either "certifier" or a public key hex).
///
/// # Errors
///
/// [`Error::WalletError`] for a text other than `certifier` that is not 66 hex
/// digits, trimmed and lower-cased, as [`validate_hex_string`] refuses it.
pub fn validate_keyring_revealer(kr: &str, name: &str) -> Result<String> {
    if kr == "certifier" {
        return Ok(kr.to_string());
    }
    validate_hex_string(kr, name, Some(66), Some(66))
}

// =============================================================================
// Protocol Validation
// =============================================================================

/// Validates and creates a Protocol from a tuple (`security_level`, `protocol_name`).
///
/// # Errors
///
/// [`Error::WalletError`] for a security level other than 0, 1 or 2;
/// [`Error::ProtocolValidationError`] for a name
/// [`validate_protocol_name`](crate::wallet::types::validate_protocol_name)
/// refuses.
pub fn validate_protocol_tuple(tuple: (u8, &str)) -> Result<Protocol> {
    let security_level = SecurityLevel::from_u8(tuple.0).ok_or_else(|| {
        Error::WalletError(format!(
            "Invalid security level: {} (must be 0, 1, or 2)",
            tuple.0
        ))
    })?;
    let protocol_name = crate::wallet::types::validate_protocol_name(tuple.1)?;

    Ok(Protocol::new(security_level, protocol_name))
}
