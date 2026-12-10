//! P-256 (NIST secp256r1) elliptic curve operations.
//!
//! This module provides ECDSA signing and verification for the P-256 curve,
//! which is used in certain authentication scenarios.
//!
//! # Overview
//!
//! - [`P256PrivateKey`] - A P-256 private key for signing
//! - [`P256PublicKey`] - A P-256 public key for verification
//! - [`P256Signature`] - An ECDSA signature with DER and compact encoding
//!
//! # Example
//!
//! ```rust
//! use bsv_rs::primitives::p256::{P256PrivateKey, P256PublicKey};
//!
//! // Generate a random key pair
//! let private_key = P256PrivateKey::random();
//! let public_key = private_key.public_key();
//!
//! // Sign a message (will be hashed with SHA-256)
//! let message = b"Hello, P-256!";
//! let signature = private_key.sign(message);
//!
//! // Verify the signature
//! assert!(public_key.verify(message, &signature));
//! ```

use crate::error::{Error, Result};
use crate::primitives::hash::sha256;
use p256::ecdsa::signature::hazmat::PrehashSigner;
use p256::ecdsa::{Signature as P256EcdsaSignature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::FromSec1Point;
use p256::{PublicKey as P256InternalPublicKey, SecretKey};

/// The P-256 curve order divided by 2, used for low-S normalization.
/// n/2 = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8
fn half_order() -> [u8; 32] {
    [
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31,
        0x92, 0xa8,
    ]
}

/// A P-256 (secp256r1) private key.
///
/// This key can be used for ECDSA signing on the P-256 curve.
#[derive(Clone)]
pub struct P256PrivateKey {
    inner: SigningKey,
}

impl P256PrivateKey {
    /// Generates a random P-256 private key.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::p256::P256PrivateKey;
    ///
    /// let key = P256PrivateKey::random();
    /// ```
    ///
    /// # Panics
    ///
    /// Where the platform's random source refuses the draw, with the message
    /// `Error: <reason>`: the signature cannot fail, and the key is never drawn
    /// from another source.
    #[must_use]
    pub fn random() -> Self {
        // Rejection sampling over the OS CSPRNG, as p256 0.13's `SecretKey::random`
        // sampled: 32 uniform bytes are a key unless they are zero or at least n.
        crate::primitives::random::key_by_rejection(|bytes| {
            SecretKey::from_slice(bytes).ok().map(|secret_key| Self {
                inner: SigningKey::from(secret_key),
            })
        })
    }

    /// Creates a private key from raw 32-byte secret.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The 32-byte secret key material
    ///
    /// # Returns
    ///
    /// The private key, or an error if the bytes are invalid
    ///
    /// # Errors
    ///
    /// `Error::InvalidKeyLength` for other than 32 bytes; `Error::InvalidPrivateKey`
    /// for a value of zero or not below the P-256 order.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::p256::P256PrivateKey;
    ///
    /// let bytes = [1u8; 32];
    /// let key = P256PrivateKey::from_bytes(&bytes).unwrap();
    /// ```
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::InvalidKeyLength {
                expected: 32,
                actual: bytes.len(),
            });
        }

        let secret_key = SecretKey::from_slice(bytes)
            .map_err(|e| Error::InvalidPrivateKey(format!("invalid P-256 private key: {e}")))?;

        Ok(Self {
            inner: SigningKey::from(secret_key),
        })
    }

    /// Creates a private key from a hex string.
    ///
    /// # Arguments
    ///
    /// * `hex` - The hex-encoded private key (64 characters)
    ///
    /// # Returns
    ///
    /// The private key, or an error if the hex is invalid
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` when `hex` is not an even number of hexadecimal digits;
    /// then the refusals of [`from_bytes`](Self::from_bytes).
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::p256::P256PrivateKey;
    ///
    /// let key = P256PrivateKey::from_hex(
    ///     "0000000000000000000000000000000000000000000000000000000000000001"
    /// ).unwrap();
    /// ```
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = crate::primitives::encoding::from_hex(hex)?;
        Self::from_bytes(&bytes)
    }

    /// Returns the corresponding public key.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::p256::P256PrivateKey;
    ///
    /// let key = P256PrivateKey::random();
    /// let pubkey = key.public_key();
    /// ```
    #[must_use]
    pub fn public_key(&self) -> P256PublicKey {
        P256PublicKey {
            inner: *self.inner.verifying_key(),
        }
    }

    /// Signs a message (will be hashed with SHA-256).
    ///
    /// The signature is normalized to low-S form for consistency.
    ///
    /// # Arguments
    ///
    /// * `message` - The message to sign
    ///
    /// # Returns
    ///
    /// The signature
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::p256::P256PrivateKey;
    ///
    /// let key = P256PrivateKey::random();
    /// let sig = key.sign(b"Hello, P-256!");
    /// ```
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> P256Signature {
        let hash = sha256(message);
        self.sign_hash(&hash)
    }

    /// Signs a message hash directly (32 bytes).
    ///
    /// Use this when you have already computed the SHA-256 hash.
    /// The signature is normalized to low-S form.
    ///
    /// # Arguments
    ///
    /// * `hash` - The 32-byte message hash
    ///
    /// # Returns
    ///
    /// The signature
    ///
    /// # Panics
    ///
    /// Never for a valid key: the deterministic (RFC 6979) prehash signer
    /// answers `Ok` for every 32-byte hash. The trait's signature is fallible,
    /// and a `Result` here would change this public signature within 0.9.
    #[allow(clippy::expect_used)] // #134: an infallible public signature; a Result here is a breaking change
    #[must_use]
    pub fn sign_hash(&self, hash: &[u8; 32]) -> P256Signature {
        // Use prehash signing (sign a hash directly). The RFC 6979 prehash
        // signer of the `ecdsa` crate returns `Ok` whatever the hash, so the
        // `expect` below is unreachable.
        let signature: P256EcdsaSignature = self.inner.sign_prehash(hash).expect("signing failed");

        let sig = P256Signature { inner: signature };

        // Normalize to low-S
        sig.to_low_s()
    }

    /// Exports the private key as raw 32 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        let bytes = self.inner.to_bytes();
        let mut result = [0u8; 32];
        result.copy_from_slice(&bytes);
        result
    }

    /// Exports the private key as a hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }
}

impl std::fmt::Debug for P256PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Don't expose the secret key in debug output
        f.debug_struct("P256PrivateKey")
            .field("public_key", &self.public_key().to_hex())
            .finish()
    }
}

impl PartialEq for P256PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        // Constant-time comparison
        use subtle::ConstantTimeEq;
        self.to_bytes().ct_eq(&other.to_bytes()).into()
    }
}

impl Eq for P256PrivateKey {}

/// A P-256 (secp256r1) public key.
///
/// This key can be used for ECDSA signature verification on the P-256 curve.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct P256PublicKey {
    inner: VerifyingKey,
}

impl P256PublicKey {
    /// Parses a public key from compressed (33 bytes) or uncompressed (65 bytes) format.
    ///
    /// # Returns
    ///
    /// The public key, or an error if the encoding is invalid
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` for a length or prefix that is not a compressed or
    /// uncompressed key (the compact `05` included), and for a point that is not on
    /// the curve or is the point at infinity.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::p256::{P256PrivateKey, P256PublicKey};
    ///
    /// let key = P256PrivateKey::random();
    /// let pubkey = key.public_key();
    /// let compressed = pubkey.to_compressed();
    /// let recovered = P256PublicKey::from_bytes(&compressed).unwrap();
    /// assert_eq!(pubkey, recovered);
    /// ```
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        // Refuse a SEC 1 tag 05 (the compact form the p256 reader would read as 02 || X) before
        // the reader, as Secp256r1.pointFromHex refuses every prefix but 02/03/04 (#550's P-256 sibling).
        if bytes.first() == Some(&0x05) {
            return Err(Error::InvalidPublicKey(
                "Invalid public key encoding: unknown point format".to_string(),
            ));
        }
        let encoded = p256::Sec1Point::from_bytes(bytes)
            .map_err(|e| Error::InvalidPublicKey(format!("invalid encoded point: {e}")))?;
        let public_key = P256InternalPublicKey::from_sec1_point(&encoded)
            .into_option()
            .ok_or_else(|| {
                Error::InvalidPublicKey("point not on curve or at infinity".to_string())
            })?;
        Ok(Self {
            inner: VerifyingKey::from(public_key),
        })
    }

    /// Parses a public key from a hex string.
    ///
    /// # Arguments
    ///
    /// * `hex` - The hex-encoded public key (compressed or uncompressed)
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` when `hex` is not an even number of hexadecimal digits;
    /// then the refusals of [`from_bytes`](Self::from_bytes).
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = crate::primitives::encoding::from_hex(hex)?;
        Self::from_bytes(&bytes)
    }

    /// Verifies a signature on a message (will be hashed with SHA-256).
    ///
    /// # Arguments
    ///
    /// * `message` - The message that was signed
    /// * `signature` - The signature to verify
    ///
    /// # Returns
    ///
    /// `true` if the signature is valid, `false` otherwise
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::p256::P256PrivateKey;
    ///
    /// let key = P256PrivateKey::random();
    /// let pubkey = key.public_key();
    /// let message = b"Hello, P-256!";
    /// let sig = key.sign(message);
    ///
    /// assert!(pubkey.verify(message, &sig));
    /// assert!(!pubkey.verify(b"wrong message", &sig));
    /// ```
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &P256Signature) -> bool {
        let hash = sha256(message);
        self.verify_hash(&hash, signature)
    }

    /// Verifies a signature on a message hash directly.
    ///
    /// # Arguments
    ///
    /// * `hash` - The 32-byte message hash
    /// * `signature` - The signature to verify
    ///
    /// # Returns
    ///
    /// `true` if the signature is valid, `false` otherwise
    #[must_use]
    pub fn verify_hash(&self, hash: &[u8; 32], signature: &P256Signature) -> bool {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        self.inner.verify_prehash(hash, &signature.inner).is_ok()
    }

    /// Exports the public key as compressed format (33 bytes).
    ///
    /// Format: `02/03 || X` where the prefix indicates Y parity.
    #[must_use]
    pub fn to_compressed(&self) -> [u8; 33] {
        let point = self.inner.to_sec1_point(true);
        let bytes = point.as_bytes();
        let mut result = [0u8; 33];
        result.copy_from_slice(bytes);
        result
    }

    /// Exports the public key as uncompressed format (65 bytes).
    ///
    /// Format: `04 || X || Y`
    #[must_use]
    pub fn to_uncompressed(&self) -> [u8; 65] {
        let point = self.inner.to_sec1_point(false);
        let bytes = point.as_bytes();
        let mut result = [0u8; 65];
        result.copy_from_slice(bytes);
        result
    }

    /// Exports the public key as compressed hex.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_compressed())
    }

    /// Exports the public key as uncompressed hex.
    #[must_use]
    pub fn to_hex_uncompressed(&self) -> String {
        hex::encode(self.to_uncompressed())
    }

    /// Returns the X coordinate (32 bytes, big-endian).
    #[must_use]
    pub fn x(&self) -> [u8; 32] {
        let point = self.inner.to_sec1_point(false);
        let mut result = [0u8; 32];
        // a public key is never the identity, so its uncompressed encoding carries x
        if let Some(x_bytes) = point.x() {
            result.copy_from_slice(x_bytes);
        }
        result
    }

    /// Returns the Y coordinate (32 bytes, big-endian).
    #[must_use]
    pub fn y(&self) -> [u8; 32] {
        let point = self.inner.to_sec1_point(false);
        let mut result = [0u8; 32];
        // a public key is never the identity, so its uncompressed encoding carries y
        if let Some(y_bytes) = point.y() {
            result.copy_from_slice(y_bytes);
        }
        result
    }
}

impl std::fmt::Debug for P256PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P256PublicKey")
            .field("hex", &self.to_hex())
            .finish()
    }
}

impl std::fmt::Display for P256PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

/// A P-256 ECDSA signature.
///
/// Signatures can be serialized in DER format (variable length) or compact
/// format (fixed 64 bytes: R || S).
#[derive(Clone, PartialEq, Eq)]
pub struct P256Signature {
    inner: P256EcdsaSignature,
}

impl P256Signature {
    /// Creates a signature from R and S components (32 bytes each).
    ///
    /// # Arguments
    ///
    /// * `r` - The R component (32 bytes, big-endian)
    /// * `s` - The S component (32 bytes, big-endian)
    ///
    /// # Returns
    ///
    /// The signature, or an error if the components are invalid
    ///
    /// # Errors
    ///
    /// `Error::InvalidSignature` when r or s is zero or not below the P-256 order.
    pub fn new(r: [u8; 32], s: [u8; 32]) -> Result<Self> {
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(&r);
        bytes[32..].copy_from_slice(&s);

        let sig = P256EcdsaSignature::from_slice(&bytes)
            .map_err(|e| Error::InvalidSignature(format!("invalid P-256 signature: {e}")))?;

        Ok(Self { inner: sig })
    }

    /// Parses a signature from DER format.
    ///
    /// DER format: `0x30 <len> 0x02 <rlen> <r> 0x02 <slen> <s>`
    ///
    /// # Arguments
    ///
    /// * `der` - The DER-encoded signature bytes
    ///
    /// # Errors
    ///
    /// `Error::InvalidSignature` when `der` is not a DER signature as the `p256`
    /// crate reads it, or its r or s is zero or not below the P-256 order.
    pub fn from_der(der: &[u8]) -> Result<Self> {
        let sig = P256EcdsaSignature::from_der(der)
            .map_err(|e| Error::InvalidSignature(format!("invalid DER signature: {e}")))?;

        Ok(Self { inner: sig })
    }

    /// Parses a signature from compact format (64 bytes: R || S).
    ///
    /// # Arguments
    ///
    /// * `data` - The 64-byte compact signature
    ///
    /// # Errors
    ///
    /// `Error::InvalidSignature` when r or s is zero or not below the P-256 order.
    pub fn from_compact(data: &[u8; 64]) -> Result<Self> {
        let sig = P256EcdsaSignature::from_slice(data)
            .map_err(|e| Error::InvalidSignature(format!("invalid compact signature: {e}")))?;

        Ok(Self { inner: sig })
    }

    /// Parses a signature from compact format (slice version).
    ///
    /// # Arguments
    ///
    /// * `data` - The compact signature bytes (must be exactly 64 bytes)
    ///
    /// # Errors
    ///
    /// `Error::InvalidSignature` for other than 64 bytes; then the refusals of
    /// [`from_compact`](Self::from_compact).
    pub fn from_compact_slice(data: &[u8]) -> Result<Self> {
        if data.len() != 64 {
            return Err(Error::InvalidSignature(format!(
                "compact signature must be 64 bytes, got {}",
                data.len()
            )));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(data);
        Self::from_compact(&arr)
    }

    /// Returns the R component (32 bytes, big-endian).
    #[must_use]
    pub fn r(&self) -> [u8; 32] {
        let bytes = self.inner.to_bytes();
        let mut result = [0u8; 32];
        result.copy_from_slice(&bytes[..32]);
        result
    }

    /// Returns the S component (32 bytes, big-endian).
    #[must_use]
    pub fn s(&self) -> [u8; 32] {
        let bytes = self.inner.to_bytes();
        let mut result = [0u8; 32];
        result.copy_from_slice(&bytes[32..]);
        result
    }

    /// Encodes the signature in DER format.
    ///
    /// The signature is normalized to low-S form before encoding.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        let normalized = self.to_low_s();
        normalized.inner.to_der().as_bytes().to_vec()
    }

    /// Encodes the signature in compact format (64 bytes: R || S).
    #[must_use]
    pub fn to_compact(&self) -> [u8; 64] {
        let bytes = self.inner.to_bytes();
        let mut result = [0u8; 64];
        result.copy_from_slice(&bytes);
        result
    }

    /// Checks if S is in low form (S <= n/2).
    #[must_use]
    pub fn is_low_s(&self) -> bool {
        let s = self.s();
        let half = half_order();

        // Compare as big-endian integers
        for i in 0..32 {
            if s[i] < half[i] {
                return true;
            }
            if s[i] > half[i] {
                return false;
            }
        }
        true // s == half_order, which is still low-S
    }

    /// Converts the signature to low-S form if needed.
    ///
    /// If S > n/2, returns a new signature with S' = n - S.
    /// Otherwise returns a clone of this signature.
    #[must_use]
    pub fn to_low_s(&self) -> P256Signature {
        // The signature type's own normalization: S' = n - S where S is high,
        // the signature as it is otherwise; both are valid signatures.
        P256Signature {
            inner: self.inner.normalize_s(),
        }
    }
}

impl std::fmt::Debug for P256Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P256Signature")
            .field("r", &hex::encode(self.r()))
            .field("s", &hex::encode(self.s()))
            .finish()
    }
}

impl std::fmt::Display for P256Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(self.to_der()))
    }
}

// ============================================================================
// Convenience functions matching TypeScript API
// ============================================================================

/// Generates a random P-256 private key as hex.
///
/// # Example
///
/// ```rust
/// use bsv_rs::primitives::p256::generate_private_key_hex;
///
/// let hex = generate_private_key_hex();
/// assert_eq!(hex.len(), 64);
/// ```
#[must_use]
pub fn generate_private_key_hex() -> String {
    P256PrivateKey::random().to_hex()
}

/// Gets the public key from a private key hex string.
///
/// # Arguments
///
/// * `private_key_hex` - The hex-encoded private key
///
/// # Returns
///
/// The corresponding public key, or an error if the private key is invalid
///
/// # Errors
///
/// The refusals of `P256PrivateKey::from_hex`.
pub fn public_key_from_private(private_key_hex: &str) -> Result<P256PublicKey> {
    let key = P256PrivateKey::from_hex(private_key_hex)?;
    Ok(key.public_key())
}

/// Signs a message with a private key.
///
/// The message will be hashed with SHA-256 before signing.
///
/// # Arguments
///
/// * `message` - The message to sign
/// * `private_key_hex` - The hex-encoded private key
///
/// # Returns
///
/// The signature, or an error if the private key is invalid
///
/// # Errors
///
/// The refusals of `P256PrivateKey::from_hex`.
pub fn sign(message: &[u8], private_key_hex: &str) -> Result<P256Signature> {
    let key = P256PrivateKey::from_hex(private_key_hex)?;
    Ok(key.sign(message))
}

/// Verifies a signature on a message.
///
/// The message will be hashed with SHA-256 before verification.
///
/// # Arguments
///
/// * `message` - The message that was signed
/// * `signature` - The signature to verify
/// * `public_key` - The public key to verify against
///
/// # Returns
///
/// `true` if the signature is valid, `false` otherwise
#[must_use]
pub fn verify(message: &[u8], signature: &P256Signature, public_key: &P256PublicKey) -> bool {
    public_key.verify(message, signature)
}

#[cfg(test)]
#[path = "p256_tests.rs"]
mod unit_tests;
