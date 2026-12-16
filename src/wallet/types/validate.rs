//! The four `validate_*` helpers of the wallet types.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::validation;

// =============================================================================
// Validation Helpers
// =============================================================================

/// Validates a satoshi value: [`super::validation::validate_satoshis`] with
/// no minimum, the same verdicts and words.
///
/// # Errors
///
/// [`Error::WalletError`](crate::Error::WalletError) for a value above
/// [`MAX_SATOSHIS`](super::MAX_SATOSHIS).
pub fn validate_satoshis(value: u64, name: &str) -> crate::Result<u64> {
    validation::validate_satoshis(value, name, None)
}

/// Validates a description string (5-50 characters).
///
/// # Errors
///
/// [`Error::WalletError`](crate::Error::WalletError) for a text shorter than 5
/// or longer than 50 bytes.
pub fn validate_description(desc: &str, name: &str) -> crate::Result<()> {
    if desc.len() < 5 {
        return Err(crate::Error::WalletError(format!(
            "Invalid {}: must be at least 5 characters, got {}",
            name,
            desc.len()
        )));
    }
    if desc.len() > 50 {
        return Err(crate::Error::WalletError(format!(
            "Invalid {}: must be at most 50 characters, got {}",
            name,
            desc.len()
        )));
    }
    Ok(())
}

/// Validates a key ID (1-800 characters).
///
/// # Errors
///
/// [`Error::ProtocolValidationError`](crate::Error::ProtocolValidationError)
/// for a key ID that is empty or longer than 800 bytes.
pub fn validate_key_id(key_id: &str) -> crate::Result<()> {
    if key_id.is_empty() {
        return Err(crate::Error::ProtocolValidationError(
            "key ID must be at least 1 character".to_string(),
        ));
    }
    if key_id.len() > 800 {
        return Err(crate::Error::ProtocolValidationError(
            "key ID must be 800 characters or less".to_string(),
        ));
    }
    Ok(())
}

/// Validates a protocol name (5-400 characters, special handling for specific linkage revelation).
///
/// # Errors
///
/// [`Error::ProtocolValidationError`](crate::Error::ProtocolValidationError)
/// for a name that, trimmed and lower-cased, is longer than 400 bytes (430 for
/// one that opens with `specific linkage revelation `) or shorter than 5, holds
/// two spaces in a row or a character other than a lower-case ASCII letter, a
/// digit or a space, or ends with ` protocol`.
pub fn validate_protocol_name(name: &str) -> crate::Result<String> {
    let protocol_name = name.trim().to_lowercase();
    check_protocol_name(&protocol_name)?;
    Ok(protocol_name)
}

/// The checks of [`validate_protocol_name`] on a name already trimmed and
/// lower-cased, in its order and words: the cached deriver's cache key runs
/// them on a name it lower-cased on the stack (#92).
pub(crate) fn check_protocol_name(protocol_name: &str) -> crate::Result<()> {
    // Determine max length based on protocol type
    let max_len = if protocol_name.starts_with("specific linkage revelation ") {
        430
    } else {
        400
    };

    if protocol_name.len() > max_len {
        return Err(crate::Error::ProtocolValidationError(format!(
            "protocol name must be {max_len} characters or less"
        )));
    }
    if protocol_name.len() < 5 {
        return Err(crate::Error::ProtocolValidationError(
            "protocol name must be at least 5 characters".to_string(),
        ));
    }
    if protocol_name.contains("  ") {
        return Err(crate::Error::ProtocolValidationError(
            "protocol name cannot contain consecutive spaces".to_string(),
        ));
    }
    if !protocol_name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == ' ')
    {
        return Err(crate::Error::ProtocolValidationError(
            "protocol name can only contain lowercase letters, numbers, and spaces".to_string(),
        ));
    }
    if protocol_name.ends_with(" protocol") {
        return Err(crate::Error::ProtocolValidationError(
            "protocol name should not end with ' protocol'".to_string(),
        ));
    }

    Ok(())
}
