//! # BSV Primitives
//!
//! Low-level cryptographic building blocks for BSV applications.
//!
//! This module provides:
//! - Hash functions (SHA-1, SHA-256, SHA-512, RIPEMD-160, hash256, hash160)
//! - HMAC, PBKDF2 and HKDF (RFC 5869)
//! - Symmetric encryption (AES-256-GCM)
//! - Encoding (hex, base58, base64)
//! - `BigNumber` for arbitrary-precision arithmetic
//! - secp256k1 elliptic curve operations
//! - P-256 elliptic curve operations
//! - BSV-specific: transaction signatures, BRC-42 key derivation, Shamir sharing
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

pub mod bignum;
// `BigNumber`'s engine (#514): `num-bigint`'s `BigInt`, or with the UNSTABLE
// `a8-numbers` the crate-private `Int`, whose large form is this crate's own
// engine.
#[cfg(not(feature = "a8-numbers"))]
#[path = "bignum_engine.rs"]
mod bignum_engine;
#[cfg(feature = "a8-numbers")]
#[path = "bignum_engine_int.rs"]
mod bignum_engine;
// The first engine's functions under `a8-numbers`: the unit tests' oracle
// alone, no operation of the flag's engine reaching them (#514, step L7).
#[cfg(all(feature = "a8-numbers", test))]
#[allow(dead_code)]
#[path = "bignum_engine.rs"]
mod bignum_engine_big;
// `BigNumber`'s own files built over the first engine, the oracle of the
// differential tests under `a8-numbers` (#514).
#[cfg(test)]
#[cfg(feature = "a8-numbers")]
#[path = "bignum_oracle.rs"]
mod bignum_oracle;
pub mod bsv;
pub mod drbg;
pub mod ec;
pub mod encoding;
pub mod hash;
pub mod hash_state;
pub(crate) mod narrow;
#[cfg(feature = "a8-numbers")]
pub(crate) mod number;
pub mod p256;
pub(crate) mod random;
pub mod symmetric;
pub mod u256;

/// A 32-byte digest in internal wire order. Display hex reverses these bytes.
/// ```
/// let hash: bsv_rs::primitives::Hash32 = [0; 32];
/// assert_eq!(hash.len(), 32);
/// ```
pub type Hash32 = [u8; 32];

pub use u256::U256;

// Re-exports for convenience
pub use bignum::BigNumber;
pub use drbg::HmacDrbg;
pub use ec::{PrivateKey, PublicKey, SharedSecret, Signature};
pub use encoding::{
    bounded_capacity, from_base58, from_base58_check, from_base64, from_hex, from_utf8_bytes,
    from_var_int, to_base58, to_base58_check, to_base64, to_hex, to_utf8_bytes, to_var_int,
    var_int_len, Reader, Writer, MAX_COMPACT_SIZE,
};
pub use hash::{
    hash160, hkdf_sha256, hkdf_sha256_expand, hkdf_sha256_extract, hkdf_sha512, hkdf_sha512_expand,
    hkdf_sha512_extract, pbkdf2_sha512, ripemd160, sha1, sha1_hmac, sha256, sha256_hmac, sha256d,
    sha512, sha512_hmac, HKDF_SHA256_MAX_OKM, HKDF_SHA512_MAX_OKM,
};
#[cfg(feature = "wallet")]
pub use hash_state::SeededIndexMap;
pub use hash_state::{SeededHashMap, SeededHashSet, SeededHasher, SeededState};
#[cfg(all(test, feature = "transaction"))]
pub(crate) use narrow::{at_both_widths, at_index_width};
pub(crate) use narrow::{saturating_byte_count, saturating_usize, to_index};
// The number engine's differential door (#514, `fuzz_number_engine`): NO
// PART OF THE API, built only with `internal-test-doors` beside the unstable
// `a8-numbers`, for this repository's tests and fuzz crate alone.
#[cfg(all(feature = "a8-numbers", feature = "internal-test-doors"))]
#[doc(hidden)]
pub use number::number_engine_mul_agree_for_test;
pub use symmetric::SymmetricKey;
