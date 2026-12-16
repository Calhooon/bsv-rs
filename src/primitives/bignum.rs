//! # `BigNumber`
//!
//! A minimal `BigNumber` compatibility layer for BSV SDK operations.
//!
//! This module provides arbitrary-precision integer arithmetic compatible with
//! the TypeScript BSV SDK's `BigNumber` class. Instead of reimplementing the full
//! bn.js API, this follows the Go SDK approach of using standard big integer
//! operations with BSV-specific serialization methods.
//!
//! ## Key Features
//!
//! - Construction from hex, decimal strings, and byte arrays
//! - Big-endian and little-endian serialization
//! - Modular arithmetic (for EC operations)
//! - Support for 256-bit numbers (EC scalars)
//! - Compatible with BRC-42 key derivation
//!
//! ## Example
//!
//! ```rust
//! use bsv_rs::primitives::BigNumber;
//!
//! // Create from hex
//! let n = BigNumber::from_hex("deadbeef").unwrap();
//! assert_eq!(n.to_hex(), "deadbeef");
//!
//! // Key derivation math
//! let priv_key = BigNumber::from_hex("0123456789abcdef").unwrap();
//! let hmac_val = BigNumber::from_hex("fedcba9876543210").unwrap();
//! let order = BigNumber::secp256k1_order();
//! let new_key = priv_key.add(&hmac_val).modulo(&order);
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::bignum_engine as engine;
use crate::error::Error;
use std::cmp::Ordering;
use std::fmt;

/// `BigNumber` wrapper for BSV SDK compatibility.
///
/// Its representation is its own (#843d23): no public door takes or returns
/// another crate's number type. To and from a `num_bigint::BigInt`, by text:
///
/// ```rust
/// # use bsv_rs::primitives::BigNumber;
/// # use num_bigint::BigInt;
/// let n = BigNumber::from_hex("-deadbeef").unwrap();
/// let b = BigInt::parse_bytes(n.to_hex().as_bytes(), 16).unwrap();
/// assert_eq!(BigNumber::from_hex(&b.to_str_radix(16)).unwrap(), n);
/// ```
///
/// The internal value is not reachable from outside the crate, nor is a
/// `BigNumber` built from a `BigInt`:
///
/// ```compile_fail
/// # use bsv_rs::primitives::BigNumber;
/// let n = BigNumber::from_i64(1);
/// let _ = n.as_bigint();
/// ```
/// ```compile_fail,E0277
/// # use bsv_rs::primitives::BigNumber;
/// let _ = BigNumber::from(num_bigint::BigInt::from(1));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct BigNumber {
    inner: engine::E,
}

impl BigNumber {
    // ========================================================================
    // Construction
    // ========================================================================

    /// Creates a `BigNumber` with value zero.
    #[must_use]
    pub fn zero() -> Self {
        Self {
            inner: engine::zero(),
        }
    }

    /// Creates a `BigNumber` with value one.
    #[must_use]
    pub fn one() -> Self {
        Self {
            inner: engine::one(),
        }
    }

    /// Creates a `BigNumber` from an i64 value.
    #[must_use]
    pub fn from_i64(val: i64) -> Self {
        Self {
            inner: engine::from_i64(val),
        }
    }

    /// Creates a `BigNumber` from a u64 value.
    #[must_use]
    pub fn from_u64(val: u64) -> Self {
        Self {
            inner: engine::from_u64(val),
        }
    }

    /// Parses a `BigNumber` from a hexadecimal string.
    ///
    /// Accepts optional "0x" prefix. Case-insensitive.
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` (`Invalid hex string of N characters`) when the
    /// text that remains, after the trim and an optional leading `-`, cannot be
    /// read as a number; the text itself is not written, as it may be a secret
    /// scalar. An empty text, or one with nothing left, is zero, not an error.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let n1 = BigNumber::from_hex("deadbeef").unwrap();
    /// let n2 = BigNumber::from_hex("0xDEADBEEF").unwrap();
    /// assert_eq!(n1, n2);
    /// ```
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let s = s.trim();

        // Handle empty string
        if s.is_empty() {
            return Ok(Self::zero());
        }

        // Handle negative sign
        let (is_negative, s) = if let Some(stripped) = s.strip_prefix('-') {
            (true, stripped)
        } else {
            (false, s)
        };

        // Strip 0x prefix if present
        let s = s.strip_prefix("0x").unwrap_or(s);
        let s = s.strip_prefix("0X").unwrap_or(s);

        // Handle empty after stripping
        if s.is_empty() {
            return Ok(Self::zero());
        }

        // Parse as unsigned hex
        let mut bigint = engine::parse_hex_unsigned(s).ok_or_else(|| {
            Error::InvalidHex(format!(
                "Invalid hex string of {} characters",
                s.chars().count()
            ))
        })?;

        if is_negative {
            bigint = engine::neg_owned(bigint);
        }

        Ok(Self { inner: bigint })
    }

    /// Parses a `BigNumber` from a decimal string.
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` (`Invalid decimal string: ...`) when the trimmed
    /// text cannot be read as a decimal number. An empty text is zero, not an error.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let n = BigNumber::from_dec_str("12345").unwrap();
    /// assert_eq!(n.to_dec_string(), "12345");
    /// ```
    pub fn from_dec_str(s: &str) -> Result<Self, Error> {
        let s = s.trim();

        if s.is_empty() {
            return Ok(Self::zero());
        }

        let bigint = engine::parse_dec(s)
            .map_err(|e| Error::InvalidHex(format!("Invalid decimal string: {e}")))?;

        Ok(Self { inner: bigint })
    }

    /// Creates a `BigNumber` from big-endian bytes (unsigned).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let n = BigNumber::from_bytes_be(&[0x12, 0x34]);
    /// assert_eq!(n.to_hex(), "1234");
    /// ```
    #[must_use]
    pub fn from_bytes_be(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::zero();
        }
        Self {
            inner: engine::from_bytes_be(bytes),
        }
    }

    /// Creates a `BigNumber` from little-endian bytes (unsigned).
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let n = BigNumber::from_bytes_le(&[0x34, 0x12]);
    /// assert_eq!(n.to_hex(), "1234");
    /// ```
    #[must_use]
    pub fn from_bytes_le(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::zero();
        }
        Self {
            inner: engine::from_bytes_le(bytes),
        }
    }

    /// Creates a `BigNumber` from big-endian bytes (signed, two's complement).
    ///
    /// The most significant bit indicates the sign.
    #[must_use]
    pub fn from_signed_bytes_be(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self::zero();
        }
        Self {
            inner: engine::from_signed_bytes_be(bytes),
        }
    }

    // ========================================================================
    // Serialization
    // ========================================================================

    /// Converts to a lowercase hex string without "0x" prefix.
    ///
    /// No leading zeros except for zero itself which returns "0".
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// assert_eq!(BigNumber::zero().to_hex(), "0");
    /// assert_eq!(BigNumber::from_hex("ff").unwrap().to_hex(), "ff");
    /// ```
    #[must_use]
    pub fn to_hex(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }

        let prefix = if self.is_negative() { "-" } else { "" };
        let hex = engine::magnitude_hex(&self.inner);

        format!("{prefix}{hex}")
    }

    /// Converts to big-endian bytes, padded to the specified length.
    ///
    /// # Panics
    ///
    /// Panics if the number requires more bytes than `len`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let n = BigNumber::from_hex("1234").unwrap();
    /// assert_eq!(n.to_bytes_be(4), vec![0x00, 0x00, 0x12, 0x34]);
    /// ```
    #[allow(
        clippy::panic,
        reason = "#134: the documented `# Panics` contract; a Result here is a breaking change"
    )]
    #[must_use]
    pub fn to_bytes_be(&self, len: usize) -> Vec<u8> {
        let bytes = engine::magnitude_bytes(&self.inner, true);
        let byte_len = bytes.len();

        // Handle zero case (returns [0] but we might want empty or padding)
        if self.is_zero() {
            return vec![0u8; len];
        }

        let mut result = vec![0u8; len];
        let Some(tail) = len
            .checked_sub(byte_len)
            .and_then(|start| result.get_mut(start..))
        else {
            panic!("BigNumber requires {byte_len} bytes, but only {len} requested");
        };
        tail.copy_from_slice(&bytes);
        result
    }

    /// Converts the magnitude to big-endian bytes, padded to `len`, as
    /// [`to_bytes_be`] does, or `None` where the value cannot be framed: a
    /// magnitude that needs more than `len` bytes, or a `len` the allocator
    /// cannot reserve. Zero frames to `len` zero bytes.
    ///
    /// A caller-controlled scalar is framed through this door so a value it
    /// cannot frame is a refusal the caller reads, never the panic
    /// [`to_bytes_be`] makes for a magnitude past `len` (#134). The frame and
    /// the magnitude's bytes are each taken by a fallible reservation, so a
    /// `len` the allocator cannot hold, a capacity overflow past `isize::MAX`
    /// included, is `None` rather than a panic or an abort, on every pointer
    /// width. The magnitude and the sign are read as [`to_bytes_be`] reads
    /// them.
    ///
    /// ```text
    /// from_hex("1234").to_bytes_be_checked(4) == Some([0x00, 0x00, 0x12, 0x34])
    /// from_hex("1234").to_bytes_be_checked(1) == None
    /// ```
    ///
    /// [`to_bytes_be`]: Self::to_bytes_be
    #[must_use]
    pub(crate) fn to_bytes_be_checked(&self, len: usize) -> Option<Vec<u8>> {
        // The magnitude's byte count, divided to bytes before it narrows to the
        // platform's index: narrowing the bit count first would read one byte
        // short on a narrow index and let a magnitude past `len` slip into
        // `to_bytes_be`'s panic (#1197, `src/primitives/narrow.rs`).
        let byte_len = crate::primitives::saturating_byte_count(engine::bits(&self.inner));
        if byte_len > len {
            return None;
        }
        // Frame into a buffer reserved fallibly, so a `len` past the allocator's
        // reach is a refusal, not the abort `to_bytes_be`'s `vec![0u8; len]`
        // makes (#134). The magnitude's bytes are taken fallibly too, so no
        // allocation on this path can abort.
        let mut out = Vec::new();
        out.try_reserve_exact(len).ok()?;
        out.resize(len, 0);
        // Zero's magnitude is no bytes under either engine, so zero frames to
        // `len` zero bytes with nothing copied.
        let magnitude = engine::try_magnitude_bytes_be(&self.inner)?;
        let start = len.checked_sub(magnitude.len())?;
        out.get_mut(start..)?.copy_from_slice(&magnitude);
        Some(out)
    }

    /// Converts to little-endian bytes, padded to the specified length.
    ///
    /// # Panics
    ///
    /// Panics if the number requires more bytes than `len`.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let n = BigNumber::from_hex("1234").unwrap();
    /// assert_eq!(n.to_bytes_le(4), vec![0x34, 0x12, 0x00, 0x00]);
    /// ```
    #[allow(
        clippy::panic,
        reason = "#134: the documented `# Panics` contract; a Result here is a breaking change"
    )]
    #[must_use]
    pub fn to_bytes_le(&self, len: usize) -> Vec<u8> {
        let bytes = engine::magnitude_bytes(&self.inner, false);
        let byte_len = bytes.len();

        // Handle zero case
        if self.is_zero() {
            return vec![0u8; len];
        }

        let mut result = vec![0u8; len];
        let Some(head) = result.get_mut(..byte_len) else {
            panic!("BigNumber requires {byte_len} bytes, but only {len} requested");
        };
        head.copy_from_slice(&bytes);
        result
    }

    /// Converts to big-endian bytes with minimum length (no padding).
    ///
    /// Returns an empty vec for zero.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let n = BigNumber::from_hex("1234").unwrap();
    /// assert_eq!(n.to_bytes_be_min(), vec![0x12, 0x34]);
    ///
    /// let z = BigNumber::zero();
    /// let empty: Vec<u8> = vec![];
    /// assert_eq!(z.to_bytes_be_min(), empty);
    /// ```
    #[must_use]
    pub fn to_bytes_be_min(&self) -> Vec<u8> {
        if self.is_zero() {
            return Vec::new();
        }
        engine::magnitude_bytes(&self.inner, true)
    }

    /// Converts to little-endian bytes with minimum length (no padding).
    ///
    /// Returns an empty vec for zero.
    #[must_use]
    pub fn to_bytes_le_min(&self) -> Vec<u8> {
        if self.is_zero() {
            return Vec::new();
        }
        engine::magnitude_bytes(&self.inner, false)
    }

    /// Converts to a decimal string.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use bsv_rs::primitives::BigNumber;
    ///
    /// let n = BigNumber::from_i64(12345);
    /// assert_eq!(n.to_dec_string(), "12345");
    /// ```
    #[must_use]
    pub fn to_dec_string(&self) -> String {
        engine::to_dec_string(&self.inner)
    }
}

/// The internal value's crate-private doors, for `script` alone (#843d23).
#[cfg(feature = "script")]
#[path = "bignum_inner.rs"]
mod inner;

// ============================================================================
// Trait Implementations
// ============================================================================

impl From<i64> for BigNumber {
    fn from(val: i64) -> Self {
        Self::from_i64(val)
    }
}

impl From<u64> for BigNumber {
    fn from(val: u64) -> Self {
        Self::from_u64(val)
    }
}

impl From<i32> for BigNumber {
    fn from(val: i32) -> Self {
        Self::from_i64(i64::from(val))
    }
}

impl From<u32> for BigNumber {
    fn from(val: u32) -> Self {
        Self::from_u64(u64::from(val))
    }
}

impl Default for BigNumber {
    fn default() -> Self {
        Self::zero()
    }
}

impl fmt::Debug for BigNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BigNumber({})", self.to_hex())
    }
}

impl fmt::Display for BigNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_dec_string())
    }
}

impl PartialOrd for BigNumber {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(std::cmp::Ord::cmp(self, other))
    }
}

impl Ord for BigNumber {
    fn cmp(&self, other: &Self) -> Ordering {
        engine::cmp(&self.inner, &other.inner)
    }
}

impl std::hash::Hash for BigNumber {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        engine::hash(&self.inner, state);
    }
}

#[path = "bignum_arith.rs"]
mod arith;

#[cfg(test)]
#[path = "bignum_tests.rs"]
mod base_tests;

#[cfg(test)]
#[path = "bignum_extended_tests.rs"]
mod extended_tests;

#[cfg(test)]
#[path = "bignum_modular_tests.rs"]
mod modular_tests;
