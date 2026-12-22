//! Cryptographic hash functions and related utilities.
//!
//! This module provides:
//! - Single hash functions: SHA-1, SHA-256, SHA-512, RIPEMD-160
//! - Bitcoin-specific composite hashes: hash256 (double SHA-256), hash160 (RIPEMD-160(SHA-256(x)))
//! - Incremental hashers: [`Sha256`] and [`Sha256d`], fed in chunks of any size
//! - HMAC: HMAC-SHA256, HMAC-SHA512
//! - Key derivation functions: PBKDF2 over HMAC-SHA512, and HKDF over HMAC-SHA256 or HMAC-SHA512 (RFC 5869)
//!
//! # Examples
//!
//! ## Basic hashing
//!
//! ```rust
//! use bsv_rs::primitives::hash;
//!
//! // SHA-256
//! let digest = hash::sha256(b"abc");
//! assert_eq!(
//!     hex::encode(digest),
//!     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
//! );
//!
//! // Bitcoin double-SHA256 (hash256/sha256d)
//! let double_hash = hash::sha256d(b"hello");
//!
//! // Bitcoin hash160 for addresses
//! let h160 = hash::hash160(b"public_key_bytes");
//! assert_eq!(h160.len(), 20);
//! ```
//!
//! ## Incremental hashing
//!
//! ```rust
//! use bsv_rs::primitives::hash::{self, Sha256, Sha256d};
//!
//! let mut hasher = Sha256::new();
//! hasher.update(b"a").update(b"bc");
//! assert_eq!(hasher.finalize(), hash::sha256(b"abc"));
//!
//! let mut hasher = Sha256d::new();
//! hasher.update(b"hel").update(b"lo");
//! assert_eq!(hasher.finalize(), hash::sha256d(b"hello"));
//! ```
//!
//! ## HMAC
//!
//! ```rust
//! use bsv_rs::primitives::hash;
//!
//! let key = b"secret_key";
//! let message = b"message to authenticate";
//! let mac = hash::sha256_hmac(key, message);
//! assert_eq!(mac.len(), 32);
//! ```
//!
//! ## PBKDF2
//!
//! ```rust
//! use bsv_rs::primitives::hash;
//!
//! let password = b"password";
//! let salt = b"salt";
//! let iterations = 2048;
//! let key_len = 64;
//! let derived_key = hash::pbkdf2_sha512(password, salt, iterations, key_len);
//! assert_eq!(derived_key.len(), 64);
//! ```
//!
//! ## HKDF
//!
//! ```rust
//! use bsv_rs::primitives::hash;
//!
//! // RFC 5869 A.1
//! let ikm = [0x0b; 22];
//! let salt = hex::decode("000102030405060708090a0b0c").unwrap();
//! let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
//! let mut okm = [0u8; 42];
//! hash::hkdf_sha256(&salt, &ikm, &info, &mut okm).unwrap();
//! assert_eq!(
//!     hex::encode(okm),
//!     "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
//! );
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::error::{Error, Result};
use hmac::{Hmac, KeyInit, Mac};
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Digest, Sha512};

/// Computes the SHA-1 hash of the input data.
///
/// # Warning
///
/// SHA-1 is cryptographically broken and should not be used for security-critical
/// applications. It is provided for compatibility with legacy systems.
///
/// # Arguments
///
/// * `data` - The input data to hash
///
/// # Returns
///
/// A 20-byte array containing the SHA-1 hash
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::sha1;
///
/// let hash = sha1(b"abc");
/// assert_eq!(
///     hex::encode(hash),
///     "a9993e364706816aba3e25717850c26c9cd0d89d"
/// );
/// ```
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the SHA-256 hash of the input data.
///
/// # Arguments
///
/// * `data` - The input data to hash
///
/// # Returns
///
/// A 32-byte array containing the SHA-256 hash
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::sha256;
///
/// let hash = sha256(b"abc");
/// assert_eq!(
///     hex::encode(hash),
///     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
/// );
/// ```
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// An incremental SHA-256 hasher.
///
/// Feeding the input in any number of [`update`](Sha256::update) calls, of any
/// sizes, gives the same digest as [`sha256`] over the concatenation: the
/// one-shot function is defined through this hasher. `update` returns the
/// hasher, so calls chain; [`finalize`](Sha256::finalize) consumes it, and a
/// clone finalizes a prefix while the original keeps reading.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::{sha256, Sha256};
///
/// let data = vec![7u8; 200_000];
/// let mut hasher = Sha256::new();
/// for chunk in data.chunks(64 * 1024) {
///     hasher.update(chunk);
/// }
/// assert_eq!(hasher.finalize(), sha256(&data));
/// ```
#[derive(Clone, Default)]
pub struct Sha256 {
    inner: sha2::Sha256,
}

impl Sha256 {
    /// Creates a hasher over the empty input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `data` to the input; returns the hasher so calls chain.
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.inner.update(data);
        self
    }

    /// Returns the SHA-256 digest of everything updated.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        self.inner.finalize().into()
    }
}

impl std::fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sha256").finish_non_exhaustive()
    }
}

/// An incremental double SHA-256 hasher: SHA256(SHA256(input)).
///
/// [`finalize`](Sha256d::finalize) returns the double hash of everything
/// updated, equal to [`sha256d`] over the concatenation for any chunking:
/// the one-shot function is defined through this hasher. `update` chains as
/// on [`Sha256`].
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::{sha256d, Sha256d};
///
/// let mut hasher = Sha256d::new();
/// hasher.update(b"hel").update(b"lo");
/// assert_eq!(hasher.finalize(), sha256d(b"hello"));
/// ```
#[derive(Clone, Default)]
pub struct Sha256d {
    inner: Sha256,
}

impl Sha256d {
    /// Creates a hasher over the empty input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `data` to the input; returns the hasher so calls chain.
    pub fn update(&mut self, data: &[u8]) -> &mut Self {
        self.inner.update(data);
        self
    }

    /// Returns SHA256(SHA256(everything updated)).
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        let once = self.inner.finalize();
        let mut second = Sha256::new();
        second.update(&once);
        second.finalize()
    }
}

impl std::fmt::Debug for Sha256d {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sha256d").finish_non_exhaustive()
    }
}

/// Computes the SHA-512 hash of the input data.
///
/// # Arguments
///
/// * `data` - The input data to hash
///
/// # Returns
///
/// A 64-byte array containing the SHA-512 hash
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::sha512;
///
/// let hash = sha512(b"abc");
/// assert_eq!(
///     hex::encode(hash),
///     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
/// );
/// ```
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the RIPEMD-160 hash of the input data.
///
/// # Arguments
///
/// * `data` - The input data to hash
///
/// # Returns
///
/// A 20-byte array containing the RIPEMD-160 hash
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::ripemd160;
///
/// let hash = ripemd160(b"abc");
/// assert_eq!(
///     hex::encode(hash),
///     "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"
/// );
/// ```
#[must_use]
pub fn ripemd160(data: &[u8]) -> [u8; 20] {
    let mut hasher = Ripemd160::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the double SHA-256 hash: SHA256(SHA256(data)).
///
/// This is commonly used in Bitcoin for transaction IDs and block hashes.
/// Also known as `hash256` in the TypeScript SDK.
///
/// # Arguments
///
/// * `data` - The input data to hash
///
/// # Returns
///
/// A 32-byte array containing the double SHA-256 hash
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::sha256d;
///
/// let hash = sha256d(b"hello");
/// // The result is SHA256(SHA256("hello"))
/// ```
#[must_use]
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256d::new();
    hasher.update(data);
    hasher.finalize()
}

/// Computes the hash160: RIPEMD160(SHA256(data)).
///
/// This is commonly used in Bitcoin for generating addresses from public keys.
///
/// # Arguments
///
/// * `data` - The input data to hash
///
/// # Returns
///
/// A 20-byte array containing the hash160 result
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::hash160;
///
/// let hash = hash160(b"public_key_bytes");
/// assert_eq!(hash.len(), 20);
/// ```
#[must_use]
pub fn hash160(data: &[u8]) -> [u8; 20] {
    let sha_hash = sha256(data);
    ripemd160(&sha_hash)
}

/// Computes HMAC-SHA1.
///
/// # Warning
///
/// SHA-1 is cryptographically broken and should not be used for security-critical
/// applications. It is provided for compatibility with legacy systems (e.g., TOTP
/// which defaults to HMAC-SHA1 per RFC 6238).
///
/// # Arguments
///
/// * `key` - The secret key for HMAC
/// * `data` - The message to authenticate
///
/// # Returns
///
/// A 20-byte array containing the HMAC-SHA1 result
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::sha1_hmac;
///
/// let key = b"secret";
/// let message = b"message";
/// let mac = sha1_hmac(key, message);
/// assert_eq!(mac.len(), 20);
/// ```
#[must_use]
pub fn sha1_hmac(key: &[u8], data: &[u8]) -> [u8; 20] {
    type HmacSha1 = Hmac<Sha1>;

    let mut mac = keyed_mac::<HmacSha1>(key);
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Computes HMAC-SHA256.
///
/// # Arguments
///
/// * `key` - The secret key for HMAC
/// * `data` - The message to authenticate
///
/// # Returns
///
/// A 32-byte array containing the HMAC-SHA256 result
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::sha256_hmac;
///
/// let key = b"secret";
/// let message = b"message";
/// let mac = sha256_hmac(key, message);
/// assert_eq!(mac.len(), 32);
/// ```
#[must_use]
pub fn sha256_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    type HmacSha256 = Hmac<sha2::Sha256>;

    let mut mac = keyed_mac::<HmacSha256>(key);
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Computes HMAC-SHA512.
///
/// # Arguments
///
/// * `key` - The secret key for HMAC
/// * `data` - The message to authenticate
///
/// # Returns
///
/// A 64-byte array containing the HMAC-SHA512 result
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::sha512_hmac;
///
/// let key = b"secret";
/// let message = b"message";
/// let mac = sha512_hmac(key, message);
/// assert_eq!(mac.len(), 64);
/// ```
#[must_use]
pub fn sha512_hmac(key: &[u8], data: &[u8]) -> [u8; 64] {
    type HmacSha512 = Hmac<Sha512>;

    let mut mac = keyed_mac::<HmacSha512>(key);
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Derives a key using PBKDF2 with HMAC-SHA512.
///
/// # Arguments
///
/// * `password` - The password to derive the key from
/// * `salt` - The salt value
/// * `iterations` - The number of iterations (higher = more secure but slower)
/// * `key_len` - The desired length of the derived key in bytes
///
/// # Returns
///
/// A vector containing the derived key of the specified length
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::pbkdf2_sha512;
///
/// let password = b"password";
/// let salt = b"salt";
/// let iterations = 1;
/// let key_len = 32;
///
/// let key = pbkdf2_sha512(password, salt, iterations, key_len);
/// assert_eq!(key.len(), 32);
/// assert_eq!(
///     hex::encode(&key),
///     "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252"
/// );
/// ```
///
/// # Panics
///
/// Panics if the output buffer cannot be created (should not happen in practice).
#[must_use]
pub fn pbkdf2_sha512(password: &[u8], salt: &[u8], iterations: u32, key_len: usize) -> Vec<u8> {
    let mut output = vec![0u8; key_len];
    pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut output);
    output
}

/// The longest HKDF-SHA256 output, `255 * 32` bytes (RFC 5869 §2.3).
pub const HKDF_SHA256_MAX_OKM: usize = 255 * 32;

/// The longest HKDF-SHA512 output, `255 * 64` bytes (RFC 5869 §2.3).
pub const HKDF_SHA512_MAX_OKM: usize = 255 * 64;

/// An HMAC keyed with `key`, the one construction every HMAC and HKDF of this
/// module goes through.
///
/// `M` is always `Hmac<D>` here, whose `KeyInit::new_from_slice` takes a key of
/// any length: a key longer than the block size is hashed, a shorter one padded
/// with zeros (RFC 2104 §2), so the call never fails. hmac 0.13 offers no
/// infallible constructor from a slice, so the invariant is written here once.
///
/// # Panics
///
/// Never for the `Hmac<D>` this module passes, whose constructor refuses no
/// key length. An `M` whose `KeyInit::new_from_slice` refuses the length of
/// `key` would panic here.
fn keyed_mac<M: Mac + KeyInit>(key: &[u8]) -> M {
    #[allow(
        clippy::expect_used,
        reason = "#134: HMAC takes a key of any length; hmac 0.13 has no infallible slice constructor"
    )]
    <M as KeyInit>::new_from_slice(key).expect("HMAC can take key of any size")
}

/// HKDF-Extract over any HMAC (RFC 5869 §2.2): `PRK = HMAC-Hash(salt, IKM)`.
///
/// An empty `salt` is the RFC's "not provided": HMAC pads its key with zeros to
/// the block size, so the empty key and `HashLen` zero bytes are the same key.
fn hkdf_extract_with<M: Mac + KeyInit>(salt: &[u8], ikm: &[u8]) -> hmac::digest::Output<M> {
    let mut mac = keyed_mac::<M>(salt);
    Mac::update(&mut mac, ikm);
    mac.finalize().into_bytes()
}

/// HKDF-Expand over any HMAC (RFC 5869 §2.3):
/// `T(i) = HMAC-Hash(PRK, T(i - 1) || info || i)`, `OKM` the first `L` bytes of `T(1) || T(2) || ...`.
///
/// Refuses a `PRK` shorter than `HashLen` and an `okm` longer than `255 * HashLen`
/// (both the RFC's preconditions) without writing `okm`.
fn hkdf_expand_with<M: Mac + KeyInit + Clone>(
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<()> {
    let hash_len = <M as hmac::digest::OutputSizeUser>::output_size();
    if prk.len() < hash_len {
        return Err(Error::InvalidKeyLength {
            expected: hash_len,
            actual: prk.len(),
        });
    }
    if okm.len() > 255 * hash_len {
        return Err(Error::InvalidDataLength {
            expected: 255 * hash_len,
            actual: okm.len(),
        });
    }
    let base = keyed_mac::<M>(prk);
    let mut previous: Option<hmac::digest::Output<M>> = None;
    for (i, chunk) in okm.chunks_mut(hash_len).enumerate() {
        let mut mac = base.clone();
        if let Some(t) = &previous {
            Mac::update(&mut mac, t);
        }
        Mac::update(&mut mac, info);
        // i < 255 by the length check, so the counter i + 1 fits one byte
        Mac::update(&mut mac, &[u8::try_from(i + 1).unwrap_or(u8::MAX)]);
        let t = mac.finalize().into_bytes();
        // A chunk is at most `hash_len`, the length of `t`.
        for (out, byte) in chunk.iter_mut().zip(&t) {
            *out = *byte;
        }
        previous = Some(t);
    }
    Ok(())
}

/// HKDF-SHA256 extract (RFC 5869 §2.2): the 32-byte pseudorandom key of `ikm` under `salt`.
///
/// An empty `salt` is the RFC's "not provided" (equal to 32 zero bytes).
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::{hkdf_sha256_expand, hkdf_sha256_extract};
///
/// // RFC 5869 A.3: no salt, no info
/// let prk = hkdf_sha256_extract(&[], &[0x0b; 22]);
/// assert_eq!(
///     hex::encode(prk),
///     "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
/// );
/// let mut okm = [0u8; 42];
/// hkdf_sha256_expand(&prk, &[], &mut okm).unwrap();
/// assert_eq!(
///     hex::encode(okm),
///     "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
/// );
/// ```
#[must_use]
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hkdf_extract_with::<Hmac<sha2::Sha256>>(salt, ikm).into()
}

/// HKDF-SHA256 expand (RFC 5869 §2.3): fills `okm` from `prk` and `info`.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a `prk` shorter than 32 bytes;
/// [`Error::InvalidDataLength`] for an `okm` longer than [`HKDF_SHA256_MAX_OKM`].
/// `okm` is not written on an error.
pub fn hkdf_sha256_expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
    hkdf_expand_with::<Hmac<sha2::Sha256>>(prk, info, okm)
}

/// HKDF-SHA256 (RFC 5869): extract with `salt` over `ikm`, then expand `info` into `okm`.
///
/// An empty `salt` is the RFC's "not provided". Intermediate values are not
/// zeroized; a caller holding secrets wipes its own buffers.
///
/// # Errors
///
/// [`Error::InvalidDataLength`] for an `okm` longer than [`HKDF_SHA256_MAX_OKM`];
/// `okm` is not written on an error.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::hkdf_sha256;
///
/// let mut okm = [0u8; 32];
/// hkdf_sha256(b"salt", b"input key material", b"context", &mut okm).unwrap();
/// let mut too_long = vec![0u8; 255 * 32 + 1];
/// assert!(hkdf_sha256(b"salt", b"input key material", b"context", &mut too_long).is_err());
/// ```
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
    let prk = hkdf_sha256_extract(salt, ikm);
    hkdf_sha256_expand(&prk, info, okm)
}

/// HKDF-SHA512 extract (RFC 5869 §2.2): the 64-byte pseudorandom key of `ikm` under `salt`.
///
/// An empty `salt` is the RFC's "not provided" (equal to 64 zero bytes).
#[must_use]
pub fn hkdf_sha512_extract(salt: &[u8], ikm: &[u8]) -> [u8; 64] {
    hkdf_extract_with::<Hmac<Sha512>>(salt, ikm).into()
}

/// HKDF-SHA512 expand (RFC 5869 §2.3): fills `okm` from `prk` and `info`.
///
/// # Errors
///
/// [`Error::InvalidKeyLength`] for a `prk` shorter than 64 bytes;
/// [`Error::InvalidDataLength`] for an `okm` longer than [`HKDF_SHA512_MAX_OKM`].
/// `okm` is not written on an error.
pub fn hkdf_sha512_expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
    hkdf_expand_with::<Hmac<Sha512>>(prk, info, okm)
}

/// HKDF-SHA512 (RFC 5869): extract with `salt` over `ikm`, then expand `info` into `okm`.
///
/// An empty `salt` is the RFC's "not provided". Intermediate values are not
/// zeroized; a caller holding secrets wipes its own buffers.
///
/// # Errors
///
/// [`Error::InvalidDataLength`] for an `okm` longer than [`HKDF_SHA512_MAX_OKM`];
/// `okm` is not written on an error.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::hash::hkdf_sha512;
///
/// // Wycheproof hkdf_sha512_test.json tcId 1: empty salt, empty info
/// let ikm = hex::decode("24aeff2645e3e0f5494a9a102778c43a").unwrap();
/// let mut okm = [0u8; 20];
/// hkdf_sha512(&[], &ikm, &[], &mut okm).unwrap();
/// assert_eq!(hex::encode(okm), "dd2599840b09699c6200b5cba79002b3aa75c61b");
/// ```
pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()> {
    let prk = hkdf_sha512_extract(salt, ikm);
    hkdf_sha512_expand(&prk, info, okm)
}

#[cfg(test)]
#[path = "hash_tests.rs"]
mod unit_tests;

#[cfg(test)]
#[path = "hash_hmac_kdf_tests.rs"]
mod hmac_kdf_unit_tests;
