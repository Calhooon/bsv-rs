//! TOTP (Time-based One-Time Password) implementation.
//!
//! Implements RFC 6238 for generating time-based OTPs commonly used in 2FA.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::options::{TotpOptions, TotpValidateOptions};
use crate::error::{Error, Result};
use crate::primitives::hash::{sha1_hmac, sha256_hmac, sha512_hmac};
use subtle::ConstantTimeEq;

/// The accepted ranges for TOTP options, matching the reference's
/// `withDefaultOptions` and `withDefaultValidateOptions`
/// (`ts-stack@edf6e03` `packages/sdk/src/totp/totp.ts:7-10,140-191`, the
/// same lines at `4d0ea63c` and `57c5f130`).
const MAX_DIGITS: u32 = 10;
const MAX_PERIOD_SECONDS: u64 = 24 * 60 * 60;
const MAX_SKEW: u32 = 100;

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::totp::Algorithm;
/// HMAC algorithm for TOTP generation.
///
/// Per RFC 6238, SHA-1 is the default algorithm for backwards compatibility
/// with most authenticator apps, though SHA-256 and SHA-512 offer stronger
/// security margins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Algorithm {
    /// HMAC-SHA1 (default, 20-byte output)
    #[default]
    Sha1,
    /// HMAC-SHA256 (32-byte output)
    Sha256,
    /// HMAC-SHA512 (64-byte output)
    Sha512,
}
}

/// TOTP (Time-based One-Time Password) implementation.
///
/// Implements RFC 6238 for generating time-based OTPs commonly used in 2FA.
///
/// # Security Considerations
///
/// - The secret should be at least 16 bytes (128 bits) of high-entropy data
/// - Codes should be transmitted over secure channels only
/// - Validation uses constant-time comparison to prevent timing attacks
/// - Consider rate limiting validation attempts to prevent brute force attacks
///
/// # Example
///
/// ```rust
/// use bsv_rs::totp::{Totp, TotpOptions};
///
/// let secret = b"12345678901234567890";
///
/// // Generate with defaults (6 digits, SHA-1, 30-second period)
/// let code = Totp::generate(secret, None).unwrap();
///
/// // Validate the code
/// assert!(Totp::validate(secret, &code, None).unwrap());
/// ```
#[derive(Debug)]
pub struct Totp;

impl Totp {
    /// Generate a TOTP code from a shared secret.
    ///
    /// # Arguments
    ///
    /// * `secret` - The shared secret key (raw bytes, typically 20+ bytes)
    /// * `options` - Optional TOTP parameters; uses defaults if `None`
    ///
    /// # Returns
    ///
    /// A string containing the TOTP code, zero-padded to the configured
    /// number of digits, or `Err(Error::TotpError(..))` when the digit count
    /// or period is outside its accepted range (1 to 10 digits, 1 to 86400
    /// seconds), matching the reference's `withDefaultOptions`.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::totp::{Totp, TotpOptions, Algorithm};
    ///
    /// let secret = b"12345678901234567890";
    ///
    /// // Generate with defaults
    /// let code = Totp::generate(secret, None).unwrap();
    /// assert_eq!(code.len(), 6);
    ///
    /// // Generate with custom options
    /// let options = TotpOptions::default()
    ///     .with_digits(8)
    ///     .with_algorithm(Algorithm::Sha256)
    ///     .with_timestamp(Some(59)); // Fixed time for testing
    /// let code = Totp::generate(secret, Some(options)).unwrap();
    /// assert_eq!(code.len(), 8);
    /// ```
    ///
    /// # Errors
    ///
    /// `Error::TotpError` when the digit count is outside 1 to 10, or the period
    /// outside 1 to 86400 seconds, before any code is computed.
    pub fn generate(secret: &[u8], options: Option<TotpOptions>) -> Result<String> {
        let options = options.unwrap_or_default();
        check_options(&options)?;
        let timestamp = options.timestamp.unwrap_or_else(current_unix_seconds);
        let counter = timestamp / options.period;
        Ok(generate_hotp(secret, counter, &options))
    }

    /// Validate a TOTP code against a shared secret.
    ///
    /// Checks the provided passcode against codes generated for the current
    /// time window and adjacent windows (determined by the `skew` parameter).
    ///
    /// # Arguments
    ///
    /// * `secret` - The shared secret key (raw bytes)
    /// * `passcode` - The TOTP code to validate (will be trimmed of whitespace)
    /// * `options` - Optional validation parameters; uses defaults if `None`
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the passcode matches any valid code within the skew
    /// window, `Ok(false)` otherwise, or `Err(Error::TotpError(..))` when the
    /// digit count, period or skew window is outside its accepted range (1 to
    /// 10 digits, 1 to 86400 seconds, 0 to 100 periods of skew), matching the
    /// reference's `withDefaultValidateOptions`.
    ///
    /// An `Ok` is not a verdict that the passcode is valid: read the `bool`.
    /// An `Err` refuses the options alone and says nothing of the passcode.
    ///
    /// # Security
    ///
    /// This function uses constant-time comparison to prevent timing attacks.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::totp::{Totp, TotpValidateOptions, TotpOptions};
    ///
    /// let secret = b"12345678901234567890";
    /// let code = Totp::generate(secret, None).unwrap();
    ///
    /// // Validate with default skew (1 period before/after)
    /// assert!(Totp::validate(secret, &code, None).unwrap());
    ///
    /// // Validate with custom options
    /// let validate_options = TotpValidateOptions::default()
    ///     .with_options(TotpOptions::default())
    ///     .with_skew(2); // Accept codes from 2 periods before/after
    /// assert!(Totp::validate(secret, &code, Some(validate_options)).unwrap());
    ///
    /// // Invalid codes are rejected
    /// assert!(!Totp::validate(secret, "000000", None).unwrap());
    /// ```
    ///
    /// # Errors
    ///
    /// `Error::TotpError` when the skew is above 100 periods (judged first), the
    /// digit count is outside 1 to 10, or the period is outside 1 to 86400
    /// seconds. Such an error refuses the options alone and says nothing of the
    /// passcode.
    pub fn validate(
        secret: &[u8],
        passcode: &str,
        options: Option<TotpValidateOptions>,
    ) -> Result<bool> {
        let options = options.unwrap_or_default();
        check_skew(options.skew)?;
        check_options(&options.options)?;
        let passcode = passcode.trim();

        // Quick reject if length doesn't match expected digits
        if passcode.len() != options.options.digits as usize {
            return Ok(false);
        }

        let timestamp = options
            .options
            .timestamp
            .unwrap_or_else(current_unix_seconds);
        let counter = timestamp / options.options.period;

        // Check the current counter, then the adjacent counters within the skew
        // window, alternating after and before. The skew is within the
        // reference's accepted range (checked above), so the window matches it.
        // A step that would pass either end of the counter's range is skipped,
        // never wrapped. The reference skips the step below 0 alike
        // (`ts-stack@edf6e03` `packages/sdk/src/totp/totp.ts:91`) and never
        // reaches the top of its counter: it refuses a timestamp above
        // 2^53 - 1 milliseconds before the window (`:170-177`), where the top
        // of the range here is `u64::MAX`.
        let mut counters_to_check = Vec::with_capacity(1 + 2 * options.skew as usize);
        counters_to_check.push(counter);

        for i in 1..=u64::from(options.skew) {
            if let Some(next) = counter.checked_add(i) {
                counters_to_check.push(next);
            }
            if let Some(previous) = counter.checked_sub(i) {
                counters_to_check.push(previous);
            }
        }

        for check_counter in counters_to_check {
            let expected = generate_hotp(secret, check_counter, &options.options);
            if constant_time_eq(passcode, &expected) {
                return Ok(true);
            }
        }

        Ok(false)
    }
}

/// Refuses the digit count and period the reference's `withDefaultOptions`
/// refuses, in its words (`ts-stack@edf6e03` `packages/sdk/src/totp/totp.ts:140-179`).
/// Checked before the counter division and the modulus, so both read a digit
/// count and period within the reference's accepted range.
fn check_options(options: &TotpOptions) -> Result<()> {
    if options.digits < 1 || options.digits > MAX_DIGITS {
        return Err(Error::TotpError(format!(
            "TOTP digits must be an integer between 1 and {MAX_DIGITS}."
        )));
    }
    if options.period < 1 || options.period > MAX_PERIOD_SECONDS {
        return Err(Error::TotpError(format!(
            "TOTP period must be an integer between 1 and {MAX_PERIOD_SECONDS} seconds."
        )));
    }
    Ok(())
}

/// Refuses the skew window the reference's `withDefaultValidateOptions`
/// refuses, in its words (`ts-stack@edf6e03` `packages/sdk/src/totp/totp.ts:181-191`).
/// Checked before the skew window is built, so the window matches the
/// reference's accepted range.
fn check_skew(skew: u32) -> Result<()> {
    if skew > MAX_SKEW {
        return Err(Error::TotpError(format!(
            "TOTP skew must be an integer between 0 and {MAX_SKEW}."
        )));
    }
    Ok(())
}

/// Generate an HOTP code for a specific counter value.
///
/// Implements RFC 4226 (HOTP algorithm):
/// 1. Compute HMAC of counter (as 8-byte big-endian) using the secret
/// 2. Dynamic truncation to extract 4-byte code
/// 3. Reduce modulo 10^digits
/// 4. Zero-pad to required length
fn generate_hotp(secret: &[u8], counter: u64, options: &TotpOptions) -> String {
    // Counter as 8-byte big-endian (RFC 4226 Section 5.1)
    let counter_bytes = counter.to_be_bytes();

    // Compute HMAC based on algorithm
    let hmac_result: Vec<u8> = match options.algorithm {
        Algorithm::Sha1 => sha1_hmac(secret, &counter_bytes).to_vec(),
        Algorithm::Sha256 => sha256_hmac(secret, &counter_bytes).to_vec(),
        Algorithm::Sha512 => sha512_hmac(secret, &counter_bytes).to_vec(),
    };

    // Dynamic truncation (RFC 4226 Section 5.4): the low four bits of the
    // last byte name an offset of at most 15, and an HMAC is at least 20
    // bytes, so the four bytes from it are always there.
    let offset = hmac_result
        .last()
        .map_or(0, |last| usize::from(last & 0x0f));

    // The four bytes starting at offset, big-endian, the high bit masked so
    // the code is positive
    let mut code_bytes = [0u8; 4];
    for (slot, byte) in code_bytes.iter_mut().zip(hmac_result.iter().skip(offset)) {
        *slot = *byte;
    }
    let code = u32::from_be_bytes(code_bytes) & 0x7fff_ffff;

    // Reduce modulo 10^digits. `digits` is at most `MAX_DIGITS` (checked by the
    // callers); the divisor is computed in u64 so the reference's maximum of
    // ten digits is supported.
    let divisor = 10u64.pow(options.digits);
    let truncated = u64::from(code) % divisor;

    // Zero-pad to required length
    format!("{:0>width$}", truncated, width = options.digits as usize)
}

/// Get current Unix timestamp in seconds.
fn current_unix_seconds() -> u64 {
    crate::util::time::current_time_secs()
}

/// Constant-time string comparison to prevent timing attacks.
fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
#[path = "core_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "order_tests.rs"]
mod order_tests;

#[cfg(test)]
#[path = "window_tests.rs"]
mod window_tests;
