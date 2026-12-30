//! Encoding utilities for hex, base58, base64, and UTF-8.
//!
//! This module provides functions for encoding and decoding data in various formats
//! commonly used in Bitcoin and blockchain applications.
//!
//! # Examples
//!
//! ## Hex encoding
//!
//! ```rust
//! use bsv_rs::primitives::encoding::{to_hex, from_hex};
//!
//! let bytes = vec![0xde, 0xad, 0xbe, 0xef];
//! let hex_str = to_hex(&bytes);
//! assert_eq!(hex_str, "deadbeef");
//!
//! let decoded = from_hex("DEADBEEF").unwrap();
//! assert_eq!(decoded, bytes);
//! ```
//!
//! ## Base58 encoding
//!
//! ```rust
//! use bsv_rs::primitives::encoding::{to_base58, from_base58};
//!
//! // Leading zeros become '1' characters
//! let bytes = vec![0x00, 0x00, 0x00];
//! let encoded = to_base58(&bytes);
//! assert_eq!(encoded, "111");
//!
//! let decoded = from_base58("111").unwrap();
//! assert_eq!(decoded, bytes);
//! ```
//!
//! ## Reader and Writer
//!
//! ```rust
//! use bsv_rs::primitives::encoding::{Reader, Writer};
//!
//! // Writing binary data
//! let mut writer = Writer::new();
//! writer.write_u8(0x01);
//! writer.write_u32_le(0x12345678);
//! writer.write_var_int(1000);
//! writer.write_var_bytes(b"hello");
//!
//! let data = writer.into_bytes();
//!
//! // Reading it back
//! let mut reader = Reader::new(&data);
//! assert_eq!(reader.read_u8().unwrap(), 0x01);
//! assert_eq!(reader.read_u32_le().unwrap(), 0x12345678);
//! assert_eq!(reader.read_var_int().unwrap(), 1000);
//! assert_eq!(reader.read_var_bytes().unwrap(), b"hello");
//! assert!(reader.is_empty());
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

mod reader;
mod writer;

#[cfg(test)]
mod binary_tests;
#[cfg(test)]
mod narrow_door_guard_tests;
#[cfg(test)]
mod text_tests;

#[cfg(any(feature = "block", feature = "compat"))]
pub(crate) use reader::fixed_bytes;
pub use reader::{bounded_capacity, Reader};
pub(crate) use reader::{
    bounded_capacity_for, bounded_capacity_for_map, bounded_vec, grow_bounded,
};
pub use writer::{
    from_var_int, to_var_int, to_var_int_base128, var_int_base128_len, var_int_len, Writer,
    MAX_COMPACT_SIZE,
};

use crate::error::{Error, Result};
use crate::primitives::hash::sha256d;

// ============================================================================
// Hex Encoding
// ============================================================================

/// Converts a byte slice to a lowercase hexadecimal string.
///
/// # Arguments
///
/// * `data` - The bytes to encode
///
/// # Returns
///
/// A lowercase hexadecimal string representation
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::to_hex;
///
/// assert_eq!(to_hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
/// assert_eq!(to_hex(&[0x00, 0x01, 0x02]), "000102");
/// ```
#[must_use]
pub fn to_hex(data: &[u8]) -> String {
    let mut text = String::with_capacity(data.len().saturating_mul(2));
    for &byte in data {
        let [high, low] = hex_pair(byte);
        text.push(char::from(high));
        text.push(char::from(low));
    }
    text
}

/// A byte's two lowercase hex digits, high nibble first: the pair [`to_hex`]
/// writes for it, for a writer that holds no `String`.
pub(crate) fn hex_pair(byte: u8) -> [u8; 2] {
    // Every `u8` indexes a 256-row table, so the default is never taken.
    DIGIT_PAIRS
        .get(usize::from(byte))
        .copied()
        .unwrap_or_default()
}

/// Each byte's two lowercase hex digits, high nibble first, one row a byte:
/// `to_hex` reads a row a byte in place of two nibble lookups and an
/// iterator's state, the bytes it writes the ones `hex::encode` writes.
const DIGIT_PAIRS: [[u8; 2]; 256] = {
    let mut pairs = [[0u8; 2]; 256];
    let mut rest: &mut [[u8; 2]] = &mut pairs;
    let mut byte: u8 = 0;
    while let [row, tail @ ..] = rest {
        *row = [hex_digit(byte >> 4), hex_digit(byte & 0x0f)];
        rest = tail;
        byte = byte.wrapping_add(1);
    }
    pairs
};

/// The lowercase hex digit of a nibble (`0..=15`).
const fn hex_digit(nibble: u8) -> u8 {
    if nibble < 10 {
        b'0' + nibble
    } else {
        b'a' + (nibble - 10)
    }
}

/// Decodes a hexadecimal string to bytes.
///
/// The input is case-insensitive and must have an even number of characters.
///
/// # Arguments
///
/// * `s` - The hexadecimal string to decode
///
/// # Returns
///
/// The decoded bytes, or an error if the string is invalid
///
/// # Errors
///
/// `Error::InvalidHex` for an odd number of characters or a character that is
/// not hexadecimal.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::from_hex;
///
/// assert_eq!(from_hex("deadbeef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
/// assert_eq!(from_hex("DEADBEEF").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
/// assert!(from_hex("invalid").is_err());
/// assert!(from_hex("deadbee").is_err()); // Odd length
/// ```
pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|e| Error::InvalidHex(e.to_string()))
}

// ============================================================================
// Base58 Encoding (Bitcoin alphabet)
// ============================================================================

/// The Bitcoin Base58 alphabet.
/// Excludes 0, O, I, and l to avoid ambiguity.
pub const BASE58_ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Converts a byte slice to a Base58 string using the Bitcoin alphabet.
///
/// Leading zero bytes are encoded as '1' characters.
///
/// # Arguments
///
/// * `data` - The bytes to encode
///
/// # Returns
///
/// A Base58 encoded string
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::to_base58;
///
/// // Leading zeros become '1' characters
/// assert_eq!(to_base58(&[0x00]), "1");
/// assert_eq!(to_base58(&[0x00, 0x00, 0x00]), "111");
///
/// // Regular encoding
/// let bytes = hex::decode("0123456789ABCDEF").unwrap();
/// assert_eq!(to_base58(&bytes), "C3CPq7c8PY");
/// ```
#[must_use]
pub fn to_base58(data: &[u8]) -> String {
    bs58::encode(data)
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_string()
}

/// Decodes a Base58 string to bytes using the Bitcoin alphabet.
///
/// Leading '1' characters are decoded as zero bytes.
///
/// Unlike bitcoin-sv@6504a3af `src/base58.cpp:25-79` (`DecodeBase58`),
/// this rejects empty input and surrounding whitespace. This preserves the
/// TypeScript SDK behavior at ts-stack@edf6e03 `utils.ts:288-296`.
/// Base58Check uses the same strict alphabet reading.
///
/// # Arguments
///
/// * `s` - The Base58 string to decode
///
/// # Returns
///
/// The decoded bytes, or an error if the string contains invalid characters
///
/// # Errors
///
/// `Error::InvalidBase58` for an empty string, and for a character outside the
/// Bitcoin alphabet (whitespace included).
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::from_base58;
///
/// assert_eq!(from_base58("111").unwrap(), vec![0x00, 0x00, 0x00]);
/// assert!(from_base58("0OIl").is_err()); // Invalid characters
/// ```
pub fn from_base58(s: &str) -> Result<Vec<u8>> {
    if s.is_empty() {
        return Err(Error::InvalidBase58("empty string".to_string()));
    }
    bs58::decode(s)
        .with_alphabet(bs58::Alphabet::BITCOIN)
        .into_vec()
        .map_err(|e| Error::InvalidBase58(e.to_string()))
}

/// The greatest length a Base58 string may have and still decode to at most
/// `max_decoded_len` bytes.
///
/// A value of at most `max_decoded_len` bytes encodes to at most this many
/// Base58 characters (the all-`0xFF` value of that length is the longest), so a
/// reader that accepts at most `max_decoded_len` decoded bytes refuses no value
/// it would accept by first refusing any longer string. The multiplier is an
/// over-estimate of `log(256) / log(58)`, pinned by a test against
/// [`to_base58`] of the all-`0xFF` value for every length a reader uses.
#[must_use]
pub(crate) fn max_base58_len(max_decoded_len: usize) -> usize {
    max_decoded_len.saturating_mul(13657).div_ceil(10_000)
}

/// Refuses a Base58 string too long to decode to `max_decoded_len` bytes, in
/// the kind [`from_base58`] uses for a string it will not decode.
fn within_base58_len(s: &str, max_decoded_len: usize) -> Result<()> {
    if s.len() > max_base58_len(max_decoded_len) {
        return Err(Error::InvalidBase58(format!(
            "string too long for a {max_decoded_len}-byte value"
        )));
    }
    Ok(())
}

/// [`from_base58`] for a reader that accepts at most `max_decoded_len` decoded
/// bytes.
///
/// Decodes the same values as [`from_base58`] and refuses a string longer than
/// any that could decode to `max_decoded_len` bytes, so a reader with a fixed
/// decoded size need not decode a longer string to find it is the wrong size.
#[cfg(any(feature = "compat", feature = "storage"))]
pub(crate) fn from_base58_at_most(s: &str, max_decoded_len: usize) -> Result<Vec<u8>> {
    within_base58_len(s, max_decoded_len)?;
    from_base58(s)
}

// ============================================================================
// Base58Check Encoding (with version byte and checksum)
// ============================================================================

/// Encodes data with a version prefix using Base58Check encoding.
///
/// Checksum rule: bitcoin-sv@6504a3af `src/base58.cpp:132-138`, at the
/// bsv-script-lean@50d437b node pin. The version prefix is the caller's choice.
///
/// Base58Check = Base58(version || payload || checksum)
/// where checksum is the leading 4 bytes of SHA256(SHA256(version || payload))
///
/// This is used for Bitcoin addresses and WIF private keys.
///
/// # Arguments
///
/// * `payload` - The data to encode
/// * `version` - The version byte(s) to prepend
///
/// # Returns
///
/// A Base58Check encoded string
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::{to_base58_check, from_base58_check};
///
/// // Bitcoin mainnet address (version 0x00)
/// let pubkey_hash = hex::decode("f5f2d624cfb5c3f66d06123d0829d1c9cebf770e").unwrap();
/// let address = to_base58_check(&pubkey_hash, &[0x00]);
/// assert_eq!(address, "1PRTTaJesdNovgne6Ehcdu1fpEdX7913CK");
///
/// // WIF private key (version 0x80)
/// let private_key = hex::decode("1E99423A4ED27608A15A2616A2B0E9E52CED330AC530EDCC32C8FFC6A526AEDD").unwrap();
/// let wif = to_base58_check(&private_key, &[0x80]);
/// assert_eq!(wif, "5J3mBbAH58CpQ3Y5RNJpUKPE62SQ5tfcvU2JpbnkeyhfsYB1Jcn");
/// ```
#[must_use]
pub fn to_base58_check(payload: &[u8], version: &[u8]) -> String {
    // Build version || payload
    let mut data = Vec::with_capacity(version.len() + payload.len() + 4);
    data.extend_from_slice(version);
    data.extend_from_slice(payload);

    // Compute checksum = first 4 bytes of SHA256(SHA256(version || payload))
    let checksum = sha256d(&data);
    data.extend_from_slice(&checksum[..4]);

    to_base58(&data)
}

/// Decodes a Base58Check encoded string.
///
/// Validates the checksum and returns the version bytes and payload separately.
///
/// Source: bitcoin-sv@6504a3af `src/base58.cpp:143-156`: short bodies and
/// mismatched checksums are refused. Whitespace is refused by `from_base58`.
///
/// # Arguments
///
/// * `s` - The Base58Check encoded string
///
/// # Returns
///
/// A tuple of (version, payload), or an error if the checksum is invalid
///
/// # Errors
///
/// The refusals of [`from_base58_check_with_prefix_length`] with a one-byte
/// prefix.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::from_base58_check;
///
/// // Decode a Bitcoin address
/// let (version, pubkey_hash) = from_base58_check("1PRTTaJesdNovgne6Ehcdu1fpEdX7913CK").unwrap();
/// assert_eq!(version, vec![0x00]);
/// assert_eq!(pubkey_hash.len(), 20);
///
/// // Decode a WIF private key
/// let (version, payload) = from_base58_check("5J3mBbAH58CpQ3Y5RNJpUKPE62SQ5tfcvU2JpbnkeyhfsYB1Jcn").unwrap();
/// assert_eq!(version, vec![0x80]);
/// assert_eq!(payload.len(), 32);
/// ```
pub fn from_base58_check(s: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    from_base58_check_with_prefix_length(s, 1)
}

/// Decodes a Base58Check encoded string with a custom prefix length.
/// Checksum rule: bitcoin-sv@6504a3af `src/base58.cpp:143-156`.
///
/// ```
/// use bsv_rs::primitives::encoding::{to_base58_check, from_base58_check_with_prefix_length};
/// let encoded = to_base58_check(&[42], &[1, 2]);
/// assert_eq!(from_base58_check_with_prefix_length(&encoded, 2)?, (vec![1, 2], vec![42]));
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Arguments
///
/// * `s` - The Base58Check encoded string
/// * `prefix_length` - The length of the version prefix in bytes
///
/// # Returns
///
/// A tuple of (version, payload), or an error if the checksum is invalid
///
/// # Errors
///
/// `Error::InvalidBase58` when `s` is not Base58 text, as [`from_base58`]
/// refuses it, and when the decoded bytes are fewer than the prefix and the
/// 4-byte checksum; `Error::InvalidChecksum` when the checksum does not match.
pub fn from_base58_check_with_prefix_length(
    s: &str,
    prefix_length: usize,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let bytes = from_base58(s)?;

    // Need at least prefix + 4 bytes checksum
    let Some((version, (payload, checksum))) = bytes
        .split_at_checked(prefix_length)
        .and_then(|(version, rest)| Some((version, rest.split_last_chunk::<4>()?)))
    else {
        return Err(Error::InvalidBase58(
            "data too short for Base58Check".to_string(),
        ));
    };
    let (version, payload) = (version.to_vec(), payload.to_vec());

    // Verify checksum
    let mut data = Vec::with_capacity(version.len() + payload.len());
    data.extend_from_slice(&version);
    data.extend_from_slice(&payload);
    let expected_checksum = sha256d(&data);

    if checksum != &expected_checksum[..4] {
        return Err(Error::InvalidChecksum);
    }

    Ok((version, payload))
}

/// [`from_base58_check_with_prefix_length`] for a reader that accepts at most
/// `max_decoded_len` decoded bytes (the prefix, payload and 4-byte checksum).
///
/// Decodes the same values as [`from_base58_check_with_prefix_length`] and
/// refuses a string longer than any that could decode to `max_decoded_len`
/// bytes, so a reader with a fixed decoded size need not decode a longer string
/// to find it is the wrong size.
pub(crate) fn from_base58_check_at_most(
    s: &str,
    prefix_length: usize,
    max_decoded_len: usize,
) -> Result<(Vec<u8>, Vec<u8>)> {
    within_base58_len(s, max_decoded_len)?;
    from_base58_check_with_prefix_length(s, prefix_length)
}

// ============================================================================
// Base64 Encoding
// ============================================================================

/// Encodes bytes to a Base64 string.
///
/// # Arguments
///
/// * `data` - The bytes to encode
///
/// # Returns
///
/// A Base64 encoded string with standard padding
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::to_base64;
///
/// assert_eq!(to_base64(b"Hello"), "SGVsbG8=");
/// assert_eq!(to_base64(b"f"), "Zg==");
/// assert_eq!(to_base64(b"fo"), "Zm8=");
/// assert_eq!(to_base64(b"foo"), "Zm9v");
/// ```
#[must_use]
pub fn to_base64(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Decodes a Base64 string to bytes.
///
/// Supports both standard and URL-safe Base64 (+ vs - and / vs _).
/// Whitespace is stripped before decoding.
///
/// # Arguments
///
/// * `s` - The Base64 string to decode
///
/// # Returns
///
/// The decoded bytes, or an error if the string is invalid
///
/// # Errors
///
/// `Error::InvalidBase64` when the text, its whitespace removed and its
/// URL-safe characters read as standard ones, is not Base64 with or without
/// padding.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::from_base64;
///
/// assert_eq!(from_base64("SGVsbG8=").unwrap(), b"Hello");
/// assert_eq!(from_base64("Zg==").unwrap(), b"f");
/// assert_eq!(from_base64("Zm8=").unwrap(), b"fo");
/// assert_eq!(from_base64("Zm9v").unwrap(), b"foo");
///
/// // URL-safe variant
/// assert_eq!(from_base64("_w==").unwrap(), vec![255]);
/// ```
pub fn from_base64(s: &str) -> Result<Vec<u8>> {
    use base64::engine::general_purpose;
    use base64::Engine;

    // Strip whitespace and convert URL-safe characters
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            _ => c,
        })
        .collect();

    // Use STANDARD_NO_PAD for decoding to handle both padded and unpadded input
    // First try STANDARD (with padding), then try STANDARD_NO_PAD
    general_purpose::STANDARD
        .decode(&cleaned)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&cleaned))
        .map_err(|e| Error::InvalidBase64(e.to_string()))
}

// ============================================================================
// UTF-8 Encoding
// ============================================================================

/// Converts a string to its UTF-8 byte representation.
///
/// This is mostly for API consistency with the TypeScript SDK.
///
/// # Arguments
///
/// * `s` - The string to convert
///
/// # Returns
///
/// The UTF-8 encoded bytes
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::to_utf8_bytes;
///
/// assert_eq!(to_utf8_bytes("Hello"), vec![72, 101, 108, 108, 111]);
/// assert_eq!(to_utf8_bytes("€"), vec![0xE2, 0x82, 0xAC]); // 3-byte UTF-8
/// assert_eq!(to_utf8_bytes("😃"), vec![0xF0, 0x9F, 0x98, 0x83]); // 4-byte UTF-8
/// ```
#[must_use]
pub fn to_utf8_bytes(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

/// Converts UTF-8 bytes to a string.
///
/// # Arguments
///
/// * `data` - The UTF-8 encoded bytes
///
/// # Returns
///
/// The decoded string, or an error if the bytes are not valid UTF-8
///
/// # Errors
///
/// `Error::InvalidUtf8` when `data` is not UTF-8.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::encoding::from_utf8_bytes;
///
/// assert_eq!(from_utf8_bytes(&[72, 101, 108, 108, 111]).unwrap(), "Hello");
/// assert!(from_utf8_bytes(&[0xFF, 0xFE]).is_err()); // Invalid UTF-8
/// ```
pub fn from_utf8_bytes(data: &[u8]) -> Result<String> {
    String::from_utf8(data.to_vec()).map_err(|e| Error::InvalidUtf8(e.to_string()))
}
