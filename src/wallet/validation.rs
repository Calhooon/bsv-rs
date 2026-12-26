//! Validation Helpers for Wallet Operations.
//!
//! This module provides comprehensive validation functions for wallet API inputs.
//! Errors name the parameter and its requirement.
//!
//! # Overview
//!
//! The validation functions ensure:
//! - Satoshi values are within valid bounds
//! - Strings meet length requirements (in bytes)
//! - Hex and Base64 strings are properly formatted
//! - Outpoints follow the "txid.vout" format
//! - Identifiers (baskets, labels, tags) are normalized
//!
//! # Example
//!
//! ```rust
//! use bsv_rs::wallet::validation::{validate_satoshis, validate_hex_string, validate_basket};
//!
//! // Validate satoshi amount
//! let sats = validate_satoshis(50000, "outputValue", Some(546)).unwrap();
//!
//! // Validate hex string
//! let hex = validate_hex_string("deadbeef", "txid", Some(8), Some(64)).unwrap();
//!
//! // Validate basket identifier
//! let basket = validate_basket("my-basket").unwrap();
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::error::{Error, Result};
use crate::transaction::Txid;
use crate::wallet::types::{Outpoint, MAX_SATOSHIS};
mod action_args;
pub(crate) mod client;
mod create_action_input;
pub(crate) mod crypto;
mod internalize;
mod originator;
mod raw;
pub(crate) use internalize::remittance_error;
pub use internalize::validate_internalize_action_args;
// The union of its users' gates: `wallet::substrates::origin` and
// `overlay::facilitators::answer_body` (`http`), `storage::storage_host` (`storage`).
#[cfg(any(feature = "http", feature = "storage"))]
pub(crate) use originator::trim_js;
pub use originator::validate_originator;
pub use raw::{
    CreateActionArgsRaw, CreateActionInputRaw, CreateActionOptionsRaw, CreateActionOutputRaw,
    SignActionSpendRaw,
};
pub use {create_action_input::validate_create_action_input, crypto::validate_public_key};

// Basic validation functions.

/// Validates a satoshi amount.
///
/// # Arguments
///
/// * `value` - The satoshi value to validate
/// * `name` - The parameter name for error messages
/// * `min` - Optional minimum value
///
/// # Returns
///
/// The validated value, or an error if invalid.
///
/// # Errors
///
/// [`Error::WalletError`] for a value above [`MAX_SATOSHIS`], or below `min`
/// when one is given.
pub fn validate_satoshis(value: u64, name: &str, min: Option<u64>) -> Result<u64> {
    if value > MAX_SATOSHIS {
        return Err(Error::WalletError(format!(
            "Invalid {name}: {value} exceeds maximum of {MAX_SATOSHIS} satoshis"
        )));
    }
    if let Some(min_val) = min {
        if value < min_val {
            return Err(Error::WalletError(format!(
                "Invalid {name}: must be at least {min_val} satoshis"
            )));
        }
    }
    Ok(value)
}

/// Validates an optional integer, returning a default if not provided.
///
/// # Arguments
///
/// * `value` - The optional value to validate
/// * `name` - The parameter name for error messages
/// * `default` - Default value if None
/// * `min` - Optional minimum value
/// * `max` - Optional maximum value
///
/// # Errors
///
/// [`Error::WalletError`] when `value` is `None` and no `default` is given, and
/// for a value below `min` or above `max` when either is given.
pub fn validate_integer(
    value: Option<i64>,
    name: &str,
    default: Option<i64>,
    min: Option<i64>,
    max: Option<i64>,
) -> Result<i64> {
    let value = match value {
        Some(v) => v,
        None => default.ok_or_else(|| {
            Error::WalletError(format!("Invalid {name}: a valid integer is required"))
        })?,
    };

    if let Some(min_val) = min {
        if value < min_val {
            return Err(Error::WalletError(format!(
                "Invalid {name}: must be at least {min_val}"
            )));
        }
    }
    if let Some(max_val) = max {
        if value > max_val {
            return Err(Error::WalletError(format!(
                "Invalid {name}: must be no more than {max_val}"
            )));
        }
    }
    Ok(value)
}

/// Validates an optional integer (u32 version).
///
/// # Errors
///
/// [`Error::WalletError`] when `value` is `None` and no `default` is given, and
/// for a value below `min` or above `max` when either is given.
pub fn validate_integer_u32(
    value: Option<u32>,
    name: &str,
    default: Option<u32>,
    min: Option<u32>,
    max: Option<u32>,
) -> Result<u32> {
    // The i64 check, whose words print a u32 bound as the u32 prints, and
    // whose answer is the value or the default, both u32s.
    let value = validate_integer(
        value.map(i64::from),
        name,
        default.map(i64::from),
        min.map(i64::from),
        max.map(i64::from),
    )?;
    u32::try_from(value).map_err(|_| {
        Error::WalletError(format!("Invalid {name}: must be no more than {}", u32::MAX))
    })
}

/// Validates a non-negative integer (zero allowed).
///
/// # Errors
///
/// None: every `u64` is zero or more, so every value is returned as given.
pub fn validate_positive_integer_or_zero(value: u64, _name: &str) -> Result<u64> {
    // u64 is always >= 0, so this is a no-op but matches the TS API
    Ok(value)
}

/// Validates a string length in bytes.
///
/// # Arguments
///
/// * `s` - The string to validate
/// * `name` - The parameter name for error messages
/// * `min` - Optional minimum byte length
/// * `max` - Optional maximum byte length
///
/// # Errors
///
/// [`Error::WalletError`] for a string shorter than `min` or longer than `max`
/// bytes, when either is given.
pub fn validate_string_length<'a>(
    s: &'a str,
    name: &str,
    min: Option<usize>,
    max: Option<usize>,
) -> Result<&'a str> {
    // Note: str.len() returns byte length in Rust, which matches the TS SDK behavior
    let bytes = s.len();
    if let Some(min_len) = min {
        if bytes < min_len {
            return Err(Error::WalletError(format!(
                "Invalid {name}: must be at least {min_len} bytes, got {bytes}"
            )));
        }
    }
    if let Some(max_len) = max {
        if bytes > max_len {
            return Err(Error::WalletError(format!(
                "Invalid {name}: must be no more than {max_len} bytes, got {bytes}"
            )));
        }
    }
    Ok(s)
}

/// Validates an optional string length.
///
/// # Errors
///
/// As [`validate_string_length`] for a string that is given; `None` refuses
/// nothing.
pub fn validate_optional_string_length(
    s: Option<&str>,
    name: &str,
    min: Option<usize>,
    max: Option<usize>,
) -> Result<Option<String>> {
    match s {
        Some(s) => Ok(Some(validate_string_length(s, name, min, max)?.to_string())),
        None => Ok(None),
    }
}

// =============================================================================
// Hex and Base64 Validation
// =============================================================================

/// Validates a hex string.
///
/// Returns the normalized (trimmed, lowercase) hex string.
///
/// # Arguments
///
/// * `s` - The hex string to validate
/// * `name` - The parameter name for error messages
/// * `min_chars` - Optional minimum character length
/// * `max_chars` - Optional maximum character length
///
/// # Errors
///
/// [`Error::WalletError`] for a text that, trimmed and lower-cased, has an odd
/// length or a character that is not a hex digit, or is shorter than
/// `min_chars` or longer than `max_chars` characters when either is given.
#[allow(
    unknown_lints,
    clippy::manual_is_multiple_of,
    reason = "the `%` form as written; `unknown_lints` for a Clippy older than the lint"
)]
pub fn validate_hex_string(
    s: &str,
    name: &str,
    min_chars: Option<usize>,
    max_chars: Option<usize>,
) -> Result<String> {
    let s = s.trim().to_lowercase();

    if s.len() % 2 != 0 {
        return Err(Error::WalletError(format!(
            "Invalid {}: hex string must have even length, got {}",
            name,
            s.len()
        )));
    }

    if !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Error::WalletError(format!(
            "Invalid {name}: must be a valid hexadecimal string"
        )));
    }

    if let Some(min_len) = min_chars {
        if s.len() < min_len {
            return Err(Error::WalletError(format!(
                "Invalid {}: must be at least {} characters, got {}",
                name,
                min_len,
                s.len()
            )));
        }
    }
    if let Some(max_len) = max_chars {
        if s.len() > max_len {
            return Err(Error::WalletError(format!(
                "Invalid {}: must be no more than {} characters, got {}",
                name,
                max_len,
                s.len()
            )));
        }
    }

    Ok(s)
}

/// Validates an optional hex string.
///
/// # Errors
///
/// As [`validate_hex_string`] for a text that is given; `None` refuses nothing.
pub fn validate_optional_hex_string(
    s: Option<&str>,
    name: &str,
    min_chars: Option<usize>,
    max_chars: Option<usize>,
) -> Result<Option<String>> {
    match s {
        Some(s) => Ok(Some(validate_hex_string(s, name, min_chars, max_chars)?)),
        None => Ok(None),
    }
}

/// Checks if a string is a valid hex string.
#[allow(
    unknown_lints,
    clippy::manual_is_multiple_of,
    reason = "the `%` form as written; `unknown_lints` for a Clippy older than the lint"
)]
#[must_use]
pub fn is_hex_string(s: &str) -> bool {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return false;
    }
    s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Validates a Base64 string.
///
/// # Arguments
///
/// * `s` - The Base64 string to validate
/// * `name` - The parameter name for error messages
/// * `min_decoded_bytes` - Optional minimum decoded byte length
/// * `max_decoded_bytes` - Optional maximum decoded byte length
///
/// # Errors
///
/// [`Error::WalletError`] for a text that, trimmed, is empty or holds a
/// character outside the standard base64 alphabet, that has `=` before its last
/// two characters or more than two of them, or whose decoded length, reckoned
/// from its length, is below `min_decoded_bytes` or above `max_decoded_bytes`
/// when either is given.
pub fn validate_base64_string(
    s: &str,
    name: &str,
    min_decoded_bytes: Option<usize>,
    max_decoded_bytes: Option<usize>,
) -> Result<String> {
    let s = s.trim();

    if s.is_empty() {
        return Err(Error::WalletError(format!(
            "Invalid {name}: must be a valid base64 string"
        )));
    }

    // Validate base64 characters
    let mut padding_count = 0;
    for (i, c) in s.chars().enumerate() {
        match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '+' | '/' => {}
            '=' => {
                // `countBase64Padding` (`validationHelpers.ts:451`): padding is
                // legal only in the last two positions; `saturating_sub` matches
                // the reference's signed `len - 2` at every length.
                if i < s.len().saturating_sub(2) {
                    return Err(Error::WalletError(format!(
                        "Invalid {name}: padding must be at the end"
                    )));
                }
                padding_count += 1;
            }
            _ => {
                return Err(Error::WalletError(format!(
                    "Invalid {name}: must be a valid base64 string"
                )));
            }
        }
    }

    // `validateBase64Padding` (`validationHelpers.ts:457-462`): the length and
    // the padding must form a whole base64 quantum, so a non-canonical length is
    // refused, as the reference refuses it.
    validate_base64_padding(s.len(), padding_count, name)?;

    // Calculate decoded length
    let encoded_len = s.len() - padding_count;
    let decoded_bytes = (encoded_len * 3) / 4;

    if let Some(min_len) = min_decoded_bytes {
        if decoded_bytes < min_len {
            return Err(Error::WalletError(format!(
                "Invalid {name}: decoded content must be at least {min_len} bytes"
            )));
        }
    }
    if let Some(max_len) = max_decoded_bytes {
        if decoded_bytes > max_len {
            return Err(Error::WalletError(format!(
                "Invalid {name}: decoded content must be no more than {max_len} bytes"
            )));
        }
    }

    Ok(s.to_string())
}

/// Validates an optional Base64 string.
///
/// # Errors
///
/// As [`validate_base64_string`] for a text that is given; `None` refuses
/// nothing.
pub fn validate_optional_base64_string(
    s: Option<&str>,
    name: &str,
    min_decoded_bytes: Option<usize>,
    max_decoded_bytes: Option<usize>,
) -> Result<Option<String>> {
    match s {
        Some(s) => Ok(Some(validate_base64_string(
            s,
            name,
            min_decoded_bytes,
            max_decoded_bytes,
        )?)),
        None => Ok(None),
    }
}

/// Judges a trimmed base64 string's length against its padding, as the
/// reference's `validateBase64Padding` does (`ts-stack@57c5f130`
/// `validationHelpers.ts:457-462`): at most two padding characters, and a
/// length that, with the padding, completes a whole four-character quantum.
fn validate_base64_padding(len: usize, padding_count: usize, name: &str) -> Result<()> {
    if padding_count > 2 {
        return Err(Error::WalletError(format!(
            "Invalid {name}: too much padding"
        )));
    }
    // `padding_count <= 2` here, so `4 - padding_count` does not underflow.
    let remainder = len % 4;
    if padding_count > 0 && remainder != 0 {
        return Err(Error::WalletError(format!(
            "Invalid {name}: must be a valid base64 string"
        )));
    }
    if remainder != 0 && remainder != 4 - padding_count {
        return Err(Error::WalletError(format!(
            "Invalid {name}: must be a valid base64 string"
        )));
    }
    Ok(())
}

// =============================================================================
// Outpoint Validation
// =============================================================================

/// Parses a wallet outpoint string "txid.vout" into an Outpoint.
///
/// # Arguments
///
/// * `outpoint` - The outpoint string in format "txid.vout"
///
/// # Returns
///
/// A parsed Outpoint struct.
///
/// # Errors
///
/// [`Error::WalletError`] for a text that is not two parts joined by one `.`,
/// for a txid that is not 64 hex digits (as [`validate_hex_string`] refuses
/// it), and for a vout that is not a decimal `u32`. A refusal names the
/// length of the text it refused in characters, never the text.
pub fn parse_wallet_outpoint(outpoint: &str) -> Result<Outpoint> {
    let parts = outpoint
        .split_once('.')
        .filter(|(_, vout)| !vout.contains('.'));
    let Some((txid, vout)) = parts else {
        return Err(Error::WalletError(format!(
            "Invalid outpoint: expected format 'txid.vout', got an outpoint text of {} characters",
            outpoint.chars().count()
        )));
    };

    let txid = validate_hex_string(txid, "outpoint txid", Some(64), Some(64))?;
    let vout: u32 = vout.parse().map_err(|_| {
        Error::WalletError(format!(
            "Invalid outpoint vout: a vout text of {} characters is not a valid integer",
            vout.chars().count()
        ))
    })?;

    // The validator's text, trimmed and lower-cased: 64 hex digits.
    let txid =
        Txid::from_hex(&txid).map_err(|_| Error::WalletError("Invalid txid hex".to_string()))?;

    Ok(Outpoint::new(txid, vout))
}

/// Validates an outpoint string.
///
/// Returns the normalized outpoint string.
///
/// # Errors
///
/// As [`parse_wallet_outpoint`].
pub fn validate_outpoint_string(outpoint: &str, _name: &str) -> Result<String> {
    let parsed = parse_wallet_outpoint(outpoint)?;
    Ok(parsed.to_string())
}

/// Validates an optional outpoint string.
///
/// # Errors
///
/// As [`parse_wallet_outpoint`] for a text that is given; `None` refuses
/// nothing.
pub fn validate_optional_outpoint_string(
    outpoint: Option<&str>,
    name: &str,
) -> Result<Option<String>> {
    match outpoint {
        Some(o) => Ok(Some(validate_outpoint_string(o, name)?)),
        None => Ok(None),
    }
}

// =============================================================================
// Identifier Validation (Basket, Label, Tag)
// =============================================================================

/// Validates an identifier (trim, lowercase, byte length).
fn validate_identifier(
    s: &str,
    name: &str,
    min: Option<usize>,
    max: Option<usize>,
) -> Result<String> {
    let s = s.trim().to_lowercase();
    // Note: str.len() returns byte length in Rust
    let bytes = s.len();

    if let Some(min_len) = min {
        if bytes < min_len {
            return Err(Error::WalletError(format!(
                "Invalid {name}: must be at least {min_len} bytes"
            )));
        }
    }
    if let Some(max_len) = max {
        if bytes > max_len {
            return Err(Error::WalletError(format!(
                "Invalid {name}: must be no more than {max_len} bytes"
            )));
        }
    }

    Ok(s)
}

/// Validates a basket identifier (1-300 bytes, lowercase, trimmed).
///
/// # Errors
///
/// [`Error::WalletError`] for a name that, trimmed and lower-cased, is empty or
/// longer than 300 bytes.
pub fn validate_basket(s: &str) -> Result<String> {
    validate_identifier(s, "basket", Some(1), Some(300))
}

/// Validates an optional basket identifier.
///
/// # Errors
///
/// As [`validate_basket`] for a name that is given; `None` refuses nothing.
pub fn validate_optional_basket(s: Option<&str>) -> Result<Option<String>> {
    match s {
        Some(s) => Ok(Some(validate_basket(s)?)),
        None => Ok(None),
    }
}

/// Validates a label identifier (1-300 bytes, lowercase, trimmed).
///
/// # Errors
///
/// [`Error::WalletError`] for a name that, trimmed and lower-cased, is empty or
/// longer than 300 bytes.
pub fn validate_label(s: &str) -> Result<String> {
    validate_identifier(s, "label", Some(1), Some(300))
}

/// Validates a tag identifier (1-300 bytes, lowercase, trimmed).
///
/// # Errors
///
/// [`Error::WalletError`] for a name that, trimmed and lower-cased, is empty or
/// longer than 300 bytes.
pub fn validate_tag(s: &str) -> Result<String> {
    validate_identifier(s, "tag", Some(1), Some(300))
}

// =============================================================================
// Description Validation
// =============================================================================

/// Validates a description string (5-2000 bytes).
///
/// # Errors
///
/// [`Error::WalletError`] for a text shorter than 5 or longer than 2000 bytes.
pub fn validate_description_5_2000(desc: &str, name: &str) -> Result<String> {
    validate_string_length(desc, name, Some(5), Some(2000))?;
    Ok(desc.to_string())
}

/// Validates a description string (5-50 bytes).
///
/// # Errors
///
/// [`Error::WalletError`] for a text shorter than 5 or longer than 50 bytes.
pub fn validate_description_5_50(desc: &str, name: &str) -> Result<String> {
    validate_string_length(desc, name, Some(5), Some(50))?;
    Ok(desc.to_string())
}

// =============================================================================
// List Actions/Outputs Validation
// =============================================================================

/// The wallet's query mode for tag or label queries: the one type of
/// [`crate::wallet::types`], re-exported here, so [`validate_query_mode`]'s
/// answer and the validated argument records below go into a wallet argument
/// as they are (#843; a second enum of the same two variants was declared
/// here until then).
pub use super::types::QueryMode;
pub use action_args::{
    validate_certificate_fields, validate_create_action_args, validate_create_action_options,
    validate_create_action_output, validate_keyring_revealer, validate_protocol_tuple,
    validate_query_mode, validate_sign_action_spend, ValidCreateActionArgs, ValidCreateActionInput,
    ValidCreateActionOptions, ValidCreateActionOutput, ValidListActionsArgs, ValidListOutputsArgs,
    ValidSignActionSpend,
};

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::types::SecurityLevel;

    #[test]
    fn test_validate_satoshis() {
        assert!(validate_satoshis(0, "test", None).is_ok());
        assert!(validate_satoshis(MAX_SATOSHIS, "test", None).is_ok());
        assert!(validate_satoshis(MAX_SATOSHIS + 1, "test", None).is_err());
        assert!(validate_satoshis(100, "test", Some(50)).is_ok());
        assert!(validate_satoshis(100, "test", Some(200)).is_err());
    }

    #[test]
    fn test_validate_integer() {
        assert_eq!(
            validate_integer(Some(5), "test", None, None, None).unwrap(),
            5
        );
        assert_eq!(
            validate_integer(None, "test", Some(10), None, None).unwrap(),
            10
        );
        assert!(validate_integer(None, "test", None, None, None).is_err());
        assert!(validate_integer(Some(5), "test", None, Some(10), None).is_err());
        assert!(validate_integer(Some(15), "test", None, None, Some(10)).is_err());
    }

    #[test]
    fn test_validate_string_length() {
        assert!(validate_string_length("hello", "test", None, None).is_ok());
        assert!(validate_string_length("hi", "test", Some(5), None).is_err());
        assert!(validate_string_length("hello world", "test", None, Some(5)).is_err());
    }

    #[test]
    fn test_validate_hex_string() {
        assert!(validate_hex_string("deadbeef", "test", None, None).is_ok());
        assert!(validate_hex_string("DEADBEEF", "test", None, None).is_ok()); // Case insensitive
        assert!(validate_hex_string("  deadbeef  ", "test", None, None).is_ok()); // Trimmed
        assert!(validate_hex_string("deadbee", "test", None, None).is_err()); // Odd length
        assert!(validate_hex_string("ghijkl", "test", None, None).is_err()); // Invalid chars
        assert!(validate_hex_string("dead", "test", Some(8), None).is_err()); // Too short
        assert!(validate_hex_string("deadbeef", "test", None, Some(4)).is_err());
        // Too long
    }

    #[test]
    fn test_validate_base64_string() {
        assert!(validate_base64_string("SGVsbG8=", "test", None, None).is_ok());
        // A non-canonical length (not a whole base64 quantum) is refused, as the
        // reference's `validateBase64String` refuses it.
        assert!(validate_base64_string("SGVsbG8", "test", None, None).is_err());
        assert!(validate_base64_string("", "test", None, None).is_err()); // Empty
        assert!(validate_base64_string("SGVsb@8=", "test", None, None).is_err());
        // Invalid char
    }

    #[test]
    fn test_parse_wallet_outpoint() {
        let txid = "0000000000000000000000000000000000000000000000000000000000000001";
        let outpoint_str = format!("{txid}.5");

        let outpoint = parse_wallet_outpoint(&outpoint_str).unwrap();
        assert_eq!(outpoint.vout, 5);
        assert_eq!(outpoint.txid.to_display_bytes()[31], 1);
    }

    #[test]
    fn test_parse_wallet_outpoint_invalid() {
        assert!(parse_wallet_outpoint("invalid").is_err());
        assert!(parse_wallet_outpoint("abc.1").is_err()); // txid too short
        assert!(parse_wallet_outpoint("00000000000000000000000000000000.abc").is_err());
        // vout not int
    }

    #[test]
    fn test_validate_basket() {
        assert!(validate_basket("my-basket").is_ok());
        assert!(validate_basket("  MY_BASKET  ").is_ok()); // Trimmed and lowercased
        assert!(validate_basket("").is_err()); // Empty
        assert!(validate_basket(&"a".repeat(301)).is_err()); // Too long
    }

    #[test]
    fn test_validate_label() {
        assert!(validate_label("my-label").is_ok());
        assert!(validate_label("").is_err());
    }

    #[test]
    fn test_validate_tag() {
        assert!(validate_tag("my-tag").is_ok());
        assert!(validate_tag("").is_err());
    }

    #[test]
    fn test_validate_originator() {
        assert!(validate_originator(None).unwrap().is_none());
        assert!(validate_originator(Some("example.com")).is_ok());
        assert!(validate_originator(Some("sub.example.com")).is_ok());
        assert!(validate_originator(Some("")).is_err()); // Empty
        assert!(validate_originator(Some(&"a".repeat(251))).is_err()); // Too long
    }

    #[test]
    fn test_validate_query_mode() {
        assert_eq!(validate_query_mode(None, "test").unwrap(), QueryMode::Any);
        assert_eq!(
            validate_query_mode(Some("any"), "test").unwrap(),
            QueryMode::Any
        );
        assert_eq!(
            validate_query_mode(Some("all"), "test").unwrap(),
            QueryMode::All
        );
        assert!(validate_query_mode(Some("invalid"), "test").is_err());
    }

    #[test]
    fn test_validate_protocol_tuple() {
        let proto = validate_protocol_tuple((1, "test application")).unwrap();
        assert_eq!(proto.security_level, SecurityLevel::App);
        assert_eq!(proto.protocol_name, "test application");

        // Invalid security level
        assert!(validate_protocol_tuple((5, "test")).is_err());

        // Invalid protocol name (too short)
        assert!(validate_protocol_tuple((1, "abc")).is_err());
    }

    #[test]
    fn test_is_hex_string() {
        assert!(is_hex_string("deadbeef"));
        assert!(is_hex_string("DEADBEEF"));
        assert!(!is_hex_string("deadbee")); // Odd length
        assert!(!is_hex_string("ghijkl")); // Invalid chars
    }
}

#[cfg(test)]
#[path = "validation/integer_1328_tests.rs"]
mod integer_1328_tests;
