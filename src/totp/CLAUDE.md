# TOTP Module
> Time-based One-Time Password (RFC 6238) for two-factor authentication

## Overview

This module provides Time-based One-Time Password (TOTP) functionality following RFC 6238 and RFC 4226 (HOTP). It enables generating and validating time-based passcodes commonly used for two-factor authentication (2FA). The implementation supports multiple HMAC algorithms (SHA-1, SHA-256, SHA-512) and uses constant-time comparison to prevent timing attacks during validation.

**Status**: Complete - RFC 6238 compliant with cross-SDK compatibility verified.

## Files

| File | Lines | Purpose |
|------|-------|---------|
| `mod.rs` | ~42 | Module root with documentation and re-exports |
| `core.rs` | 298 | Core TOTP implementation and the option range checks; its unit tests in `core_tests.rs` since #843d9 |
| `order_tests.rs` | 43 | The two tests of the reference's check order (#1168), beside `core_tests.rs` for its line ceiling |
| `window_tests.rs` | 71 | The two tests of the skew window at the ends of the counter's range (#1168), beside `core_tests.rs` for its line ceiling |
| `options.rs` | ~158 | `TotpOptions` and `TotpValidateOptions`, moved from `core.rs` by #843d8c for its line ceiling: both `#[non_exhaustive]`, built from `default()` and a `with_<field>` setter per field (`with_digits`, `with_algorithm`, `with_period`, `with_timestamp`; `with_options`, `with_skew`), the fields `pub`; a struct literal outside the crate does not compile (each one's `compile_fail,E0639` doc block) |

## Key Exports

```rust
// HMAC algorithm selection
pub enum Algorithm {
    Sha1,    // Default, most compatible
    Sha256,  // Stronger security
    Sha512,  // Maximum security
}

// Generation options
pub struct TotpOptions {
    pub digits: u32,              // Number of digits (default: 6)
    pub algorithm: Algorithm,     // HMAC algorithm (default: Sha1)
    pub period: u64,              // Time period in seconds (default: 30)
    pub timestamp: Option<u64>,   // Override timestamp for testing
}

// Validation options (extends TotpOptions)
pub struct TotpValidateOptions {
    pub options: TotpOptions,     // Base options
    pub skew: u32,                // Periods to check before/after (default: 1)
}

// Main implementation
pub struct Totp;

impl Totp {
    // Generate a TOTP code (Err for an out-of-range digit count or period)
    pub fn generate(secret: &[u8], options: Option<TotpOptions>) -> Result<String>;

    // Validate a TOTP code with skew window (Err for an out-of-range option)
    pub fn validate(secret: &[u8], passcode: &str, options: Option<TotpValidateOptions>) -> Result<bool>;
}
```

### Accepted ranges

`generate` and `validate` answer `Err(Error::TotpError(..))` for an option outside the range the reference's `withDefaultOptions` and `withDefaultValidateOptions` accept:

| Option | Range | Reference words |
|--------|-------|-----------------|
| `digits` | 1 to 10 | `TOTP digits must be an integer between 1 and 10.` |
| `period` | 1 to 86400 seconds | `TOTP period must be an integer between 1 and 86400 seconds.` |
| `skew` | 0 to 100 | `TOTP skew must be an integer between 0 and 100.` |

The secret length and the timestamp upper bound the reference also checks are not enforced here: any byte length is a valid HMAC key and any `u64` timestamp is a valid second count (see the divergence list). Of two options out of range the reference's order names one: the skew before the digit count, the digit count before the period (`ts-stack@edf6e03` `packages/sdk/src/totp/totp.ts:140-191`).

## Usage Examples

### Basic Generation and Validation

```rust
use bsv_rs::totp::{Totp, TotpOptions, Algorithm};

// Shared secret (typically from base32-decoded QR code)
let secret = b"12345678901234567890";

// Generate a 6-digit code with defaults
let code = Totp::generate(secret, None).unwrap();
println!("Current TOTP: {}", code);

// Validate the code
assert!(Totp::validate(secret, &code, None).unwrap());

// Invalid codes are rejected
assert!(!Totp::validate(secret, "000000", None).unwrap());
```

### Using Different Algorithms

```rust
use bsv_rs::totp::{Totp, TotpOptions, Algorithm};

let secret = b"12345678901234567890123456789012"; // Longer secret for SHA-256

// SHA-256 with 8 digits
let options = TotpOptions::default()
    .with_digits(8)
    .with_algorithm(Algorithm::Sha256);
let code = Totp::generate(secret, Some(options)).unwrap();
assert_eq!(code.len(), 8);
```

### Testing with Fixed Timestamp

```rust
use bsv_rs::totp::{Totp, TotpOptions};

let secret = b"12345678901234567890";

// RFC 6238 test vector at time=59 seconds
let options = TotpOptions::default()
    .with_digits(8)
    .with_timestamp(Some(59));
let code = Totp::generate(secret, Some(options)).unwrap();
assert_eq!(code, "94287082");
```

### Custom Skew for Clock Drift

```rust
use bsv_rs::totp::{Totp, TotpOptions, TotpValidateOptions};

let secret = b"12345678901234567890";
let code = Totp::generate(secret, None).unwrap();

// Accept codes from 2 periods before/after (60 seconds of drift)
let validate_options = TotpValidateOptions::default()
    .with_options(TotpOptions::default())
    .with_skew(2);
assert!(Totp::validate(secret, &code, Some(validate_options)).unwrap());
```

## Algorithm Details

### RFC 4226 (HOTP) Base Algorithm

TOTP is built on HOTP with time-based counter:

1. **Counter calculation**: `counter = floor(unix_seconds / period)`
2. **HMAC computation**: `HMAC(secret, counter)` where counter is 8-byte big-endian
3. **Dynamic truncation**: `offset = hmac[len-1] & 0x0F`
4. **Code extraction**: 4 bytes at offset, masked with `0x7FFFFFFF`
5. **Digit reduction**: `code % 10^digits`, zero-padded

### Time Handling

- Timestamps are Unix time in **seconds** (not milliseconds)
- Default period is 30 seconds
- Counter = `timestamp / period` (integer division)

### Skew Window

The `skew` parameter allows validation to accept codes from adjacent time periods:

| Skew | Accepted Counters | Time Tolerance |
|------|-------------------|----------------|
| 0 | current | 0 |
| 1 | current +/- 1 | +/- 30 seconds |
| 2 | current +/- 2 | +/- 60 seconds |

A step that would pass either end of the counter's range (below 0, above `u64::MAX`) is skipped, never wrapped; the upward skip is reached only with a period of 1 second and a timestamp within the skew window of `u64::MAX`. The reference skips the step below 0 alike (`ts-stack@edf6e03` `packages/sdk/src/totp/totp.ts:91`) and never reaches the top of its counter, since it refuses a timestamp above 2^53 - 1 milliseconds before the window (`:170-177`; the root divergence list's row).

## RFC 6238 Test Vectors

The implementation passes all RFC 6238 Appendix B test vectors:

| Time (sec) | SHA-1 (8-digit) | SHA-256 (8-digit) | SHA-512 (8-digit) |
|------------|-----------------|-------------------|-------------------|
| 59 | 94287082 | 46119246 | 90693936 |
| 1111111109 | 07081804 | 68084774 | 25091201 |
| 1111111111 | 14050471 | 67062674 | 99943326 |
| 1234567890 | 89005924 | 91819424 | 93441116 |
| 2000000000 | 69279037 | 90698825 | 38618901 |
| 20000000000 | 65353130 | 77737706 | 47863826 |

**Note**: Different secrets are used for each algorithm per RFC 6238:
- SHA-1: `"12345678901234567890"` (20 bytes)
- SHA-256: `"12345678901234567890123456789012"` (32 bytes)
- SHA-512: `"1234567890...1234"` (64 bytes)

## Cross-SDK Compatibility

Compatible with TypeScript SDK (`@bsv/sdk`):

| TypeScript | Rust |
|------------|------|
| `TOTP.generate(secret, options)` | `Totp::generate(secret, options)` |
| `TOTP.validate(secret, passcode, options)` | `Totp::validate(secret, passcode, options)` |
| `'SHA-1'` / `'SHA-256'` / `'SHA-512'` | `Algorithm::Sha1` / `Algorithm::Sha256` / `Algorithm::Sha512` |

**Important differences**:
- TypeScript uses milliseconds for timestamp, Rust uses seconds
- TypeScript trims trailing digits with `.slice(-digits)`, Rust uses modulo
- TypeScript's `generate` and `validate` do not zero-pad (its `generateSecure` and `validateSecure` do, `totp.ts:252` at `edf6e03`); Rust always zero-pads to `digits`

Cross-SDK test vectors from TypeScript SDK pass:
- `secret = 0x48656c6c6f21deadbeef`, `time = 0` => `"282760"`
- `secret = 0x48656c6c6f21deadbeef`, `time = 1465324707` => `"341128"`
- `secret = 0x48656c6c6f21deadbeef`, `time = 1365324707` => `"089029"` (leading zero)

## Security Considerations

1. **Secret Length**: Use at least 16 bytes (128 bits) of high-entropy secret
2. **Constant-Time Comparison**: Validation uses `subtle::ConstantTimeEq` to prevent timing attacks
3. **Rate Limiting**: Consider implementing rate limiting on validation attempts
4. **Secure Transmission**: Codes should only be transmitted over secure channels
5. **SHA-1 Warning**: While SHA-1 is the default for compatibility, SHA-256/512 provide better security margins

## Feature Flag

Enable the TOTP module:

```toml
[dependencies]
bsv-rs = { version = "0.3", features = ["totp"] }
```

The `totp` feature is included in `full`:

```toml
[dependencies]
bsv-rs = { version = "0.3", features = ["full"] }
```

## Dependencies

- `subtle` - Constant-time comparison
- `sha1`, `sha2` - Hash algorithms (via primitives)
- `hmac` - HMAC implementation (via primitives)

## Testing

```bash
# Run TOTP tests
cargo test --features totp totp

# Run with all features
cargo test --features full totp
```

`fuzz_totp_validate` (`fuzz/fuzz_targets/`) runs both doors on any options, passcode and secret: an `Err` exactly for an option outside its range, never a panic, a generated code validated.

## Internal Functions

The module includes private helper functions used internally:

| Function | Purpose |
|----------|---------|
| `generate_hotp` | RFC 4226 HOTP algorithm implementation |
| `current_unix_seconds` | Gets current Unix timestamp |
| `constant_time_eq` | Timing-attack-resistant string comparison |
| `check_options` | Refuses a digit count or period outside its range (#1168) |
| `check_skew` | Refuses a skew window outside its range (#1168) |

## Related Documentation

- [Primitives Module](../primitives/CLAUDE.md) - HMAC functions used by TOTP (`sha1_hmac`, `sha256_hmac`, `sha512_hmac`)
- [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238) - TOTP specification
- [RFC 4226](https://datatracker.ietf.org/doc/html/rfc4226) - HOTP specification

## Open enums (#843d9)

`Algorithm`: `#[non_exhaustive]` since #843d9 (#843's row 9), each defined inside `crate::util::non_exhaustive::non_exhaustive_enum!` under its public path, which writes into its doc the every-variant `compile_fail` match and its wildcard twin from the definition (`tests/arch_non_exhaustive_pins_819.rs` holds the pin, `tests/arch_non_exhaustive_843d.rs` that every `pub enum` is open or a row of `CLOSED_ENUMS`). A later variant is additive: a `match` outside the crate ends in a wildcard arm, and at a door that arm refuses, it never skips. Inside the crate the attribute binds nothing: every match under `src/` stays exhaustive, and no wildcard arm is added for it. Building a variant and serde are unchanged. `core.rs`'s unit tests live in `core_tests.rs` since #843d9 (the module is still `tests`), the room under the file's ratchet line.
