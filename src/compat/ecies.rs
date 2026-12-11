//! ECIES (Elliptic Curve Integrated Encryption Scheme) implementations.
//!
//! This module provides two ECIES variants commonly used in the Bitcoin ecosystem:
//!
//! - **Electrum ECIES**: Used by Electrum wallet, produces output prefixed with "BIE1"
//! - **Bitcore ECIES**: Used by Bitcore library
//!
//! Both use AES-128/256-CBC with PKCS7 padding for symmetric encryption and
//! HMAC-SHA256 for message authentication.
//!
//! # Electrum ECIES
//!
//! ```text
//! Output: "BIE1" || [ephemeral_pubkey (33)] || ciphertext || mac (32)
//! Key derivation: SHA512(compressed_shared_secret) → iv[0:16], aes_key[16:32], hmac_key[32:64]
//! Encryption: AES-128-CBC(message, aes_key, iv)
//! MAC: HMAC-SHA256(hmac_key, "BIE1" || [pubkey] || ciphertext)
//! ```
//!
//! # Bitcore ECIES
//!
//! ```text
//! Output: pubkey (33) || iv (16) || ciphertext || mac (32)
//! Key derivation: SHA512(shared_secret.x) → key_e[0:32], key_m[32:64]
//! Encryption: AES-256-CBC(message, SHA256(key_e), iv)
//! MAC: HMAC-SHA256(key_m, iv || pubkey || ciphertext)
//! ```
//!
//! # Examples
//!
//! ```rust
//! use bsv_rs::compat::ecies;
//! use bsv_rs::primitives::ec::PrivateKey;
//!
//! let alice = PrivateKey::random();
//! let bob = PrivateKey::random();
//! let message = b"Hello, BSV!";
//!
//! // Electrum ECIES
//! let encrypted = ecies::electrum_encrypt(message, &bob.public_key(), &alice, false).unwrap();
//! let decrypted = ecies::electrum_decrypt(&encrypted, &bob, Some(&alice.public_key())).unwrap();
//! assert_eq!(decrypted, message);
//!
//! // Bitcore ECIES
//! let encrypted = ecies::bitcore_encrypt(message, &bob.public_key(), &alice, None).unwrap();
//! let decrypted = ecies::bitcore_decrypt(&encrypted, &bob).unwrap();
//! assert_eq!(decrypted, message);
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

use super::{ecies_bounds as bounds, ecies_envelope::read_frame};
use crate::error::{Error, Result};
use crate::primitives::ec::{PrivateKey, PublicKey};
use crate::primitives::encoding::fixed_bytes;
use crate::primitives::hash::{sha256_hmac, sha512};
use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};

/// AES-128-CBC encryptor type
type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
/// AES-128-CBC decryptor type
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
/// AES-256-CBC encryptor type
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
/// AES-256-CBC decryptor type
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// Electrum ECIES magic bytes
const ELECTRUM_MAGIC: &[u8] = b"BIE1";

/// Encrypts a message using Electrum ECIES.
///
/// # Arguments
///
/// * `message` - The plaintext message to encrypt
/// * `to` - The recipient's public key
/// * `from` - The sender's private key (ephemeral key used if None would be passed)
/// * `no_key` - If true, omit the ephemeral public key from the output
///
/// # Returns
///
/// The encrypted message: "BIE1" || \[pubkey\] || ciphertext || mac
///
/// # Algorithm
///
/// 1. Compute ECDH shared secret
/// 2. Derive keys: `SHA512(compressed_shared)` → `iv[0:16]`, `aes_key[16:32]`, `hmac_key[32:64]`
/// 3. Encrypt: `AES-128-CBC(message, aes_key, iv)` with PKCS7 padding
/// 4. MAC: HMAC-SHA256(hmac_key, "BIE1" || \[pubkey\] || ciphertext)
/// 5. Output: "BIE1" || \[pubkey\] || ciphertext || mac
///
/// # Errors
///
/// `Error::EciesInvalidPlaintext` for a message over 16 MiB (`Electrum ECIES
/// plaintext must be a bounded dense byte array`), refused before any key is
/// used.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::ecies;
/// use bsv_rs::primitives::ec::PrivateKey;
///
/// let sender = PrivateKey::random();
/// let recipient = PrivateKey::random();
///
/// let encrypted = ecies::electrum_encrypt(
///     b"Hello!",
///     &recipient.public_key(),
///     &sender,
///     false
/// ).unwrap();
/// ```
pub fn electrum_encrypt(
    message: &[u8],
    to: &PublicKey,
    from: &PrivateKey,
    no_key: bool,
) -> Result<Vec<u8>> {
    bounds::electrum_plaintext(message)?;
    let shared_secret = from.derive_shared_secret(to)?;
    let shared_compressed = shared_secret.to_compressed();

    // Derive keys: SHA512(compressed_shared)
    let key_material = sha512(&shared_compressed);
    let iv: [u8; 16] = fixed_bytes(&key_material[0..16])?;
    let aes_key: [u8; 16] = fixed_bytes(&key_material[16..32])?;
    let hmac_key = &key_material[32..64];

    // Encrypt with AES-128-CBC
    let ciphertext = aes_128_cbc_encrypt(message, &aes_key, &iv)?;

    // Build output
    let ephemeral_pubkey = from.public_key();
    let mut encrypted = Vec::with_capacity(4 + 33 + ciphertext.len() + 32);
    encrypted.extend_from_slice(ELECTRUM_MAGIC);
    if !no_key {
        encrypted.extend_from_slice(&ephemeral_pubkey.to_compressed());
    }
    encrypted.extend_from_slice(&ciphertext);

    // Compute MAC over everything except MAC itself
    let mac = sha256_hmac(hmac_key, &encrypted);
    encrypted.extend_from_slice(&mac);

    Ok(encrypted)
}

/// Decrypts a message encrypted with Electrum ECIES.
///
/// # Arguments
///
/// * `data` - The encrypted data: "BIE1" || \[pubkey\] || ciphertext || mac
/// * `to` - The recipient's private key
/// * `from` - The sender's public key (if known/expected)
///
/// # Returns
///
/// The decrypted plaintext
///
/// # Errors
///
/// `Error::EciesDecryptionFailed` for an envelope shorter than 52 bytes or
/// longer than 16 MiB and 160 bytes, one not starting with `BIE1`, one with no
/// embedded key when `from` is `None` (`Sender public key is required`), an
/// embedded key other than `from` (`Embedded sender public key does not match
/// the expected sender`), a ciphertext that is empty or not whole AES blocks,
/// and a padding that does not read (`AES decryption failed`);
/// `Error::InvalidPublicKey` for an embedded key that is not a point of the
/// curve; `Error::EciesHmacMismatch` when the MAC does not match, judged before
/// any decryption.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::ecies;
/// use bsv_rs::primitives::ec::PrivateKey;
///
/// let sender = PrivateKey::random();
/// let recipient = PrivateKey::random();
///
/// let encrypted = ecies::electrum_encrypt(
///     b"Hello!",
///     &recipient.public_key(),
///     &sender,
///     false
/// ).unwrap();
///
/// let decrypted = ecies::electrum_decrypt(
///     &encrypted,
///     &recipient,
///     Some(&sender.public_key())
/// ).unwrap();
/// assert_eq!(decrypted, b"Hello!");
/// ```
pub fn electrum_decrypt(data: &[u8], to: &PrivateKey, from: Option<&PublicKey>) -> Result<Vec<u8>> {
    bounds::electrum_envelope(data)?;

    // Verify magic bytes
    if !data.starts_with(ELECTRUM_MAGIC) {
        return Err(Error::EciesDecryptionFailed(
            "Invalid magic bytes".to_string(),
        ));
    }

    // The key, the sender and the ciphertext's framing, the reference's way
    // (bsv-rs#109, `ecies_envelope`)
    let frame = read_frame(data, from)?;
    let shared_secret = to.derive_shared_secret(&frame.sender)?;

    // Derive keys
    let shared_compressed = shared_secret.to_compressed();
    let key_material = sha512(&shared_compressed);
    let iv: [u8; 16] = fixed_bytes(&key_material[0..16])?;
    let aes_key: [u8; 16] = fixed_bytes(&key_material[16..32])?;
    let hmac_key = &key_material[32..64];

    // Verify MAC
    // The bounds hold at least 52 bytes, so the split is never past the end.
    let (data_without_mac, mac) = data.split_at(data.len().saturating_sub(32));
    let expected_mac = sha256_hmac(hmac_key, data_without_mac);

    if !constant_time_eq(mac, &expected_mac) {
        return Err(Error::EciesHmacMismatch);
    }

    // Decrypt
    aes_128_cbc_decrypt(frame.ciphertext, &aes_key, &iv)
}

/// Encrypts a message using Bitcore ECIES.
///
/// # Arguments
///
/// * `message` - The plaintext message to encrypt
/// * `to` - The recipient's public key
/// * `from` - The sender's private key
/// * `iv` - Optional 16-byte IV (zeros if not provided)
///
/// # Returns
///
/// The encrypted message: pubkey (33) || iv (16) || ciphertext || mac (32)
///
/// # Algorithm
///
/// 1. Compute ECDH shared secret
/// 2. Derive keys: `SHA512(shared_secret.x)` → `key_e[0:32]`, `key_m[32:64]`
/// 3. Encrypt: `AES-256-CBC(message, key_e, iv)` with PKCS7 padding
/// 4. MAC: HMAC-SHA256(key_m, iv || ciphertext)
/// 5. Output: pubkey || iv || ciphertext || mac
///
/// # Errors
///
/// `Error::EciesInvalidPlaintext` for a message over 16 MiB (`Bitcore ECIES
/// plaintext must be a bounded dense byte array`), refused before any key is
/// used.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::ecies;
/// use bsv_rs::primitives::ec::PrivateKey;
///
/// let sender = PrivateKey::random();
/// let recipient = PrivateKey::random();
///
/// let encrypted = ecies::bitcore_encrypt(
///     b"Hello!",
///     &recipient.public_key(),
///     &sender,
///     None
/// ).unwrap();
/// ```
pub fn bitcore_encrypt(
    message: &[u8],
    to: &PublicKey,
    from: &PrivateKey,
    iv: Option<&[u8; 16]>,
) -> Result<Vec<u8>> {
    bounds::bitcore_plaintext(message)?;
    let iv = iv.copied().unwrap_or([0u8; 16]);

    // Compute ECDH shared secret
    let shared_secret = from.derive_shared_secret(to)?;

    // Key derivation from X coordinate only
    let x_coord = shared_secret.x();
    let key_material = sha512(&x_coord);
    let key_e: [u8; 32] = fixed_bytes(&key_material[0..32])?;
    let key_m = &key_material[32..64];

    // Encrypt with AES-256-CBC (key_e used directly, not hashed)
    let ciphertext = aes_256_cbc_encrypt(message, &key_e, &iv)?;

    // Get sender's public key (compressed DER format for Bitcore)
    let sender_pubkey = from.public_key().to_compressed();

    // Build iv || ciphertext for MAC computation
    let mut iv_cipher = Vec::with_capacity(16 + ciphertext.len());
    iv_cipher.extend_from_slice(&iv);
    iv_cipher.extend_from_slice(&ciphertext);

    // MAC: HMAC-SHA256(key_m, iv || ciphertext)
    let mac = sha256_hmac(key_m, &iv_cipher);

    // Build output: pubkey || iv || ciphertext || mac
    let mut encrypted = Vec::with_capacity(33 + 16 + ciphertext.len() + 32);
    encrypted.extend_from_slice(&sender_pubkey);
    encrypted.extend_from_slice(&iv);
    encrypted.extend_from_slice(&ciphertext);
    encrypted.extend_from_slice(&mac);

    Ok(encrypted)
}

/// Decrypts a message encrypted with Bitcore ECIES.
///
/// # Arguments
///
/// * `data` - The encrypted data: pubkey (33) || iv (16) || ciphertext || mac (32)
/// * `to` - The recipient's private key
///
/// # Returns
///
/// The decrypted plaintext
///
/// # Errors
///
/// `Error::EciesDecryptionFailed` for data shorter than 97 bytes or longer than
/// 16 MiB and 160 bytes, and for a padding that does not read (`AES decryption
/// failed`); `Error::InvalidPublicKey` when the leading 33 bytes are not a
/// public key; `Error::EciesHmacMismatch` when the MAC does not match, judged
/// before any decryption.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::ecies;
/// use bsv_rs::primitives::ec::PrivateKey;
///
/// let sender = PrivateKey::random();
/// let recipient = PrivateKey::random();
///
/// let encrypted = ecies::bitcore_encrypt(
///     b"Hello!",
///     &recipient.public_key(),
///     &sender,
///     None
/// ).unwrap();
///
/// let decrypted = ecies::bitcore_decrypt(&encrypted, &recipient).unwrap();
/// assert_eq!(decrypted, b"Hello!");
/// ```
pub fn bitcore_decrypt(data: &[u8], to: &PrivateKey) -> Result<Vec<u8>> {
    bounds::bitcore_envelope(data)?;

    // Parse components: pubkey (33) || iv || ciphertext || mac (32)
    // The bounds hold at least 97 bytes, so neither split is past the end.
    let (body, mac) = data.split_at(data.len().saturating_sub(32));
    let (from_bytes, iv_and_ciphertext) = body.split_at(body.len().min(33));
    let from_pubkey = PublicKey::from_bytes(from_bytes)?;

    // Extract IV from the start
    let Some((iv, ciphertext)) = iv_and_ciphertext.split_first_chunk::<16>() else {
        return Err(Error::EciesDecryptionFailed(
            "Data too short for IV".to_string(),
        ));
    };
    let iv: [u8; 16] = *iv;

    // Compute ECDH shared secret
    let shared_secret = to.derive_shared_secret(&from_pubkey)?;

    // Key derivation from X coordinate only
    let x_coord = shared_secret.x();
    let key_material = sha512(&x_coord);
    let key_e: [u8; 32] = fixed_bytes(&key_material[0..32])?;
    let key_m = &key_material[32..64];

    // Verify MAC (over iv || ciphertext)
    let expected_mac = sha256_hmac(key_m, iv_and_ciphertext);
    if !constant_time_eq(mac, &expected_mac) {
        return Err(Error::EciesHmacMismatch);
    }

    // Decrypt (key_e used directly, not hashed)
    aes_256_cbc_decrypt(ciphertext, &key_e, &iv)
}

/// Convenience function to encrypt a message using one's own public key.
///
/// This is equivalent to `electrum_encrypt(message, key.public_key(), key, false)`.
///
/// # Arguments
///
/// * `message` - The plaintext message
/// * `key` - The private key (used as both sender and recipient)
///
/// # Returns
///
/// The encrypted message (Electrum ECIES format)
///
/// # Errors
///
/// The refusals of [`electrum_encrypt`].
pub fn encrypt_single(message: &[u8], key: &PrivateKey) -> Result<Vec<u8>> {
    electrum_encrypt(message, &key.public_key(), key, false)
}

/// Convenience function to decrypt a message encrypted with `encrypt_single`.
///
/// # Arguments
///
/// * `data` - The encrypted data
/// * `key` - The private key used during encryption
///
/// # Returns
///
/// The decrypted plaintext
///
/// # Errors
///
/// The refusals of [`electrum_decrypt`] with no expected sender: an envelope
/// must embed its sender's key.
pub fn decrypt_single(data: &[u8], key: &PrivateKey) -> Result<Vec<u8>> {
    electrum_decrypt(data, key, None)
}

/// Self-encrypt a message and return base64-encoded result.
///
/// This is a convenience wrapper around `encrypt_single` that returns the
/// encrypted data as a base64 string, matching the Go SDK's `EncryptSingle` API.
///
/// # Arguments
///
/// * `message` - The plaintext message
/// * `key` - The private key (used as both sender and recipient)
///
/// # Returns
///
/// Base64-encoded encrypted data (Electrum ECIES format)
///
/// # Errors
///
/// The refusals of [`electrum_encrypt`].
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::ecies;
/// use bsv_rs::primitives::ec::PrivateKey;
///
/// let key = PrivateKey::random();
/// let encrypted = ecies::encrypt_single_base64(b"Hello!", &key).unwrap();
/// let decrypted = ecies::decrypt_single_base64(&encrypted, &key).unwrap();
/// assert_eq!(decrypted, b"Hello!");
/// ```
pub fn encrypt_single_base64(message: &[u8], key: &PrivateKey) -> Result<String> {
    let encrypted = encrypt_single(message, key)?;
    Ok(BASE64.encode(&encrypted))
}

/// Decrypt base64-encoded self-encrypted data.
///
/// This is a convenience wrapper around `decrypt_single` that accepts
/// base64-encoded input, matching the Go SDK's `DecryptSingle` API.
///
/// # Arguments
///
/// * `data` - Base64-encoded encrypted data
/// * `key` - The private key used during encryption
///
/// # Returns
///
/// The decrypted plaintext
///
/// # Errors
///
/// `Error::EciesDecryptionFailed` when `data` is not padded standard Base64
/// (`invalid base64: ...`); then the refusals of [`decrypt_single`].
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::ecies;
/// use bsv_rs::primitives::ec::PrivateKey;
///
/// let key = PrivateKey::random();
/// let encrypted = ecies::encrypt_single_base64(b"Hello!", &key).unwrap();
/// let decrypted = ecies::decrypt_single_base64(&encrypted, &key).unwrap();
/// assert_eq!(decrypted, b"Hello!");
/// ```
pub fn decrypt_single_base64(data: &str, key: &PrivateKey) -> Result<Vec<u8>> {
    let encrypted = BASE64
        .decode(data)
        .map_err(|e| Error::EciesDecryptionFailed(format!("invalid base64: {e}")))?;
    decrypt_single(&encrypted, key)
}

/// Two-party encrypt a message and return base64-encoded result.
///
/// This is a convenience wrapper around `electrum_encrypt` that returns the
/// encrypted data as a base64 string, matching the Go SDK's `EncryptShared` API.
///
/// # Arguments
///
/// * `message` - The plaintext message
/// * `to_public_key` - The recipient's public key
/// * `from_private_key` - The sender's private key
///
/// # Returns
///
/// Base64-encoded encrypted data (Electrum ECIES format)
///
/// # Errors
///
/// The refusals of [`electrum_encrypt`].
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::ecies;
/// use bsv_rs::primitives::ec::PrivateKey;
///
/// let alice = PrivateKey::random();
/// let bob = PrivateKey::random();
///
/// let encrypted = ecies::encrypt_shared_base64(
///     b"Hello Bob!",
///     &bob.public_key(),
///     &alice
/// ).unwrap();
///
/// let decrypted = ecies::decrypt_shared_base64(
///     &encrypted,
///     &bob,
///     &alice.public_key()
/// ).unwrap();
/// assert_eq!(decrypted, b"Hello Bob!");
/// ```
pub fn encrypt_shared_base64(
    message: &[u8],
    to_public_key: &PublicKey,
    from_private_key: &PrivateKey,
) -> Result<String> {
    let encrypted = electrum_encrypt(message, to_public_key, from_private_key, false)?;
    Ok(BASE64.encode(&encrypted))
}

/// Decrypt base64-encoded two-party encrypted data.
///
/// This is a convenience wrapper around `electrum_decrypt` that accepts
/// base64-encoded input, matching the Go SDK's `DecryptShared` API.
///
/// # Arguments
///
/// * `data` - Base64-encoded encrypted data
/// * `to_private_key` - The recipient's private key
/// * `from_public_key` - The sender's public key
///
/// # Returns
///
/// The decrypted plaintext
///
/// # Errors
///
/// `Error::EciesDecryptionFailed` when `data` is not padded standard Base64
/// (`invalid base64: ...`); then the refusals of [`electrum_decrypt`] with
/// `from_public_key` as the expected sender.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::ecies;
/// use bsv_rs::primitives::ec::PrivateKey;
///
/// let alice = PrivateKey::random();
/// let bob = PrivateKey::random();
///
/// let encrypted = ecies::encrypt_shared_base64(
///     b"Hello Bob!",
///     &bob.public_key(),
///     &alice
/// ).unwrap();
///
/// let decrypted = ecies::decrypt_shared_base64(
///     &encrypted,
///     &bob,
///     &alice.public_key()
/// ).unwrap();
/// assert_eq!(decrypted, b"Hello Bob!");
/// ```
pub fn decrypt_shared_base64(
    data: &str,
    to_private_key: &PrivateKey,
    from_public_key: &PublicKey,
) -> Result<Vec<u8>> {
    let encrypted = BASE64
        .decode(data)
        .map_err(|e| Error::EciesDecryptionFailed(format!("invalid base64: {e}")))?;
    electrum_decrypt(&encrypted, to_private_key, Some(from_public_key))
}

// =============================================================================
// AES-CBC Helper Functions
// =============================================================================

/// Encrypts data using AES-128-CBC with PKCS7 padding.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the return type is kept: this lint's rewrite changes the function's mutants (#1363)"
)]
fn aes_128_cbc_encrypt(data: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Result<Vec<u8>> {
    let cipher = Aes128CbcEnc::new(key.into(), iv.into());
    Ok(cipher.encrypt_padded_vec::<Pkcs7>(data))
}

/// Decrypts data using AES-128-CBC with PKCS7 padding.
fn aes_128_cbc_decrypt(data: &[u8], key: &[u8; 16], iv: &[u8; 16]) -> Result<Vec<u8>> {
    let cipher = Aes128CbcDec::new(key.into(), iv.into());
    cipher
        .decrypt_padded_vec::<Pkcs7>(data)
        .map_err(|_| Error::EciesDecryptionFailed("AES decryption failed".to_string()))
}

/// Encrypts data using AES-256-CBC with PKCS7 padding.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the return type is kept: this lint's rewrite changes the function's mutants (#1363)"
)]
fn aes_256_cbc_encrypt(data: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> Result<Vec<u8>> {
    let cipher = Aes256CbcEnc::new(key.into(), iv.into());
    Ok(cipher.encrypt_padded_vec::<Pkcs7>(data))
}

/// Decrypts data using AES-256-CBC with PKCS7 padding.
fn aes_256_cbc_decrypt(data: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> Result<Vec<u8>> {
    let cipher = Aes256CbcDec::new(key.into(), iv.into());
    cipher
        .decrypt_padded_vec::<Pkcs7>(data)
        .map_err(|_| Error::EciesDecryptionFailed("AES decryption failed".to_string()))
}

/// Constant-time comparison of two byte slices.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

#[cfg(test)]
#[path = "ecies_tests.rs"]
mod unit_tests;
