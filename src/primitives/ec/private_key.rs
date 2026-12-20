//! Private key operations for secp256k1.
//!
//! This module provides the [`PrivateKey`] struct for working with secp256k1 private keys,
//! including signing, WIF encoding/decoding, and BRC-42 key derivation.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::error::{Error, Result};
use crate::primitives::encoding::{from_base58_check_at_most, from_hex, to_base58_check, to_hex};
use crate::primitives::hash::sha256_hmac;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::zeroize::Zeroizing;
use k256::{FieldBytes, NonZeroScalar, Scalar, SecretKey};

use super::{PublicKey, Signature};

/// A secp256k1 private key.
///
/// Private keys are 32-byte scalars in the range [1, n-1] where n is the curve order.
/// They are used for signing messages and deriving child keys using BRC-42.
///
/// # Security
///
/// Private keys are sensitive data. This implementation:
/// - Zeros the key bytes on drop
/// - Does not expose the key in Debug output
#[derive(Clone)]
pub struct PrivateKey {
    inner: SecretKey,
}

impl PrivateKey {
    /// Generates a random private key using the operating system's CSPRNG.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::ec::PrivateKey;
    ///
    /// let key = PrivateKey::random();
    /// assert_eq!(key.to_bytes().len(), 32);
    /// ```
    ///
    /// # Panics
    ///
    /// Where the platform's random source refuses the draw, with the message
    /// `Error: <reason>`: the signature cannot fail, and the key is never drawn
    /// from another source.
    #[must_use]
    pub fn random() -> Self {
        // Rejection sampling over the OS CSPRNG, as k256 0.13's `SecretKey::random`
        // sampled: 32 uniform bytes are a key unless they are zero or at least n.
        crate::primitives::random::key_by_rejection(|bytes| {
            SecretKey::from_slice(bytes)
                .ok()
                .map(|inner| Self { inner })
        })
    }

    /// Creates a private key from raw 32-byte secret.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The 32-byte secret value
    ///
    /// # Returns
    ///
    /// The private key, or an error if the value is invalid (zero or >= curve order)
    ///
    /// # Errors
    ///
    /// `Error::InvalidKeyLength` for other than 32 bytes; `Error::InvalidPrivateKey`
    /// for a value of zero or not below the curve order.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::ec::PrivateKey;
    ///
    /// let bytes = [1u8; 32];
    /// let key = PrivateKey::from_bytes(&bytes).unwrap();
    /// ```
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        require_key_length(bytes)?;

        let inner = SecretKey::from_slice(bytes)
            .map_err(|e| Error::InvalidPrivateKey(format!("Invalid key bytes: {e}")))?;

        Ok(Self { inner })
    }

    /// The scalar 1, the "anyone" key (the reference's `new PrivateKey(1)`),
    /// built with no fallible reading: the curve library's reduction into
    /// `[1, n)`, `x mod (n - 1) + 1`, maps zero to one. The wallet's alone.
    #[cfg(feature = "wallet")]
    pub(crate) fn one() -> Self {
        let one = <NonZeroScalar as Reduce<k256::U256>>::reduce(&k256::U256::ZERO);
        Self {
            inner: SecretKey::from(one),
        }
    }

    /// Creates a private key from a hex string.
    ///
    /// # Arguments
    ///
    /// * `hex` - The hex-encoded 32-byte secret
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` when `hex` is not an even number of hexadecimal digits;
    /// then the refusals of [`from_bytes`](Self::from_bytes).
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::ec::PrivateKey;
    ///
    /// let key = PrivateKey::from_hex("0000000000000000000000000000000000000000000000000000000000000001").unwrap();
    /// ```
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = from_hex(hex)?;
        Self::from_bytes(&bytes)
    }

    /// Creates a private key from WIF (Wallet Import Format).
    ///
    /// WIF is Base58Check encoded with:
    /// - Version byte: 0x80 (mainnet) or 0xef (testnet)
    /// - 32 bytes private key
    /// - Optional compression flag: 0x01
    /// - 4 byte checksum
    ///
    /// # Arguments
    ///
    /// * `wif` - The WIF-encoded private key
    ///
    /// # Errors
    ///
    /// `Error::InvalidBase58` when `wif` is not Base58 text or is too short for its
    /// checksum; `Error::InvalidChecksum` when the checksum does not match;
    /// `Error::InvalidPrivateKey` for a version byte other than `0x80` or `0xef`
    /// and for a payload other than 32 bytes or 33 ending in `0x01`; then the
    /// refusals of [`from_bytes`](Self::from_bytes).
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::ec::PrivateKey;
    ///
    /// let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    /// let key = PrivateKey::from_wif(wif).unwrap();
    /// ```
    pub fn from_wif(wif: &str) -> Result<Self> {
        // A WIF decodes to a one-byte version, the 32-byte key with an optional
        // one-byte compression flag, and a four-byte checksum; a longer Base58
        // string cannot be one.
        let (version, payload) = from_base58_check_at_most(wif, 1, 1 + 33 + 4)?;

        // Version should be 0x80 (mainnet) or 0xef (testnet)
        if !matches!(version.as_slice(), [0x80 | 0xef]) {
            return Err(Error::InvalidPrivateKey(format!(
                "Invalid WIF version byte: expected 0x80 or 0xef, got {:02x}",
                version.first().unwrap_or(&0)
            )));
        }

        // Payload is either 32 bytes (uncompressed) or 33 bytes (compressed with 0x01 suffix)
        let key_bytes = match payload.split_first_chunk::<32>() {
            Some((key, [] | [0x01])) => key.as_slice(),
            _ => {
                return Err(Error::InvalidPrivateKey(format!(
                    "Invalid WIF payload length: expected 32 or 33 bytes, got {}",
                    payload.len()
                )));
            }
        };

        Self::from_bytes(key_bytes)
    }

    /// Returns the corresponding public key.
    ///
    /// This performs scalar multiplication: `G * private_key`
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        let verifying_key = self.inner.public_key();
        PublicKey::from_k256(verifying_key)
    }

    /// [`sign`](Self::sign) with no `Result`: the type says what that
    /// method's `# Errors` says, that a valid key signs every 32-byte digest.
    /// For the crate's own writers that cannot return an error (#1332).
    pub(crate) fn sign_digest(&self, msg_hash: &[u8; 32]) -> Signature {
        // RFC 6979 over the secret scalar: the one call `SigningKey::sign_prehash`
        // makes, without the public key a `SigningKey` computes when it is built.
        // The signer returns the low-S form already (`Secp256k1::NORMALIZE_S`).
        let (sig, _recovery_id) = ecdsa::hazmat::sign_prehashed_rfc6979::<
            k256::Secp256k1,
            sha2::Sha256,
        >(&self.secret_scalar(), msg_hash, &[]);

        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&sig.r().to_bytes());
        s.copy_from_slice(&sig.s().to_bytes());

        // Ensure low-S (BIP 62)
        Signature::new(r, s).to_low_s()
    }

    /// Signs a message hash (32 bytes) and returns a low-S signature.
    ///
    /// Uses RFC 6979 deterministic nonce generation for security.
    /// The resulting signature is always in low-S form (BIP 62 compliant).
    ///
    /// Digest-domain note: for a `msg_hash` >= n (the secp256k1 group order;
    /// P ≈ 2⁻¹²⁸ for any real hash output), k256 seeds the RFC 6979 nonce
    /// DRBG so that the signature is the one the TypeScript `@bsv/sdk` and the
    /// Go SDK produce (derived with both, #125); every digest signs
    /// byte-identically across the stacks.
    /// Pinned by the `rfc6979_*_der_is_pinned` tests in `tests/ec_tests.rs`;
    /// see also the digest-handling note in
    /// [`crate::primitives::bsv::sighash`].
    ///
    /// # Arguments
    ///
    /// * `msg_hash` - The 32-byte message hash (e.g., SHA-256 of the message)
    ///
    /// # Returns
    ///
    /// A low-S signature.
    ///
    /// # Errors
    ///
    /// None: a valid key signs every 32-byte digest, the digest at or above the
    /// order among them. It returns no `Err`; the `Result` stays for semver.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::ec::PrivateKey;
    /// use bsv_rs::primitives::hash::sha256;
    ///
    /// let key = PrivateKey::random();
    /// let msg_hash = sha256(b"Hello, BSV!");
    /// let signature = key.sign(&msg_hash).unwrap();
    ///
    /// assert!(signature.is_low_s());
    /// assert!(key.public_key().verify(&msg_hash, &signature));
    /// ```
    pub fn sign(&self, msg_hash: &[u8; 32]) -> Result<Signature> {
        Ok(self.sign_digest(msg_hash))
    }

    /// Exports the private key as raw 32 bytes.
    ///
    /// Reveals the secret scalar: `Debug` prints only the public key, and this
    /// is the explicit conversion to the secret.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes().into()
    }

    /// Exports the private key as a hex string.
    ///
    /// Reveals the secret scalar, as [`to_bytes`](Self::to_bytes) does.
    #[must_use]
    pub fn to_hex(&self) -> String {
        to_hex(&self.to_bytes())
    }

    /// Exports the private key as WIF (mainnet, compressed).
    ///
    /// Uses version byte 0x80 and includes the compression flag 0x01.
    /// Reveals the secret scalar, as [`to_bytes`](Self::to_bytes) does.
    #[must_use]
    pub fn to_wif(&self) -> String {
        self.to_wif_with_prefix(0x80)
    }

    /// Exports the private key as WIF with a custom version prefix.
    /// Reveals the secret scalar, as [`to_bytes`](Self::to_bytes) does.
    ///
    /// Common prefixes:
    /// - `0x80` - Mainnet
    /// - `0xef` - Testnet
    ///
    /// # Arguments
    ///
    /// * `prefix` - The version byte to use
    #[must_use]
    pub fn to_wif_with_prefix(&self, prefix: u8) -> String {
        let mut payload = Vec::with_capacity(33);
        payload.extend_from_slice(&self.to_bytes());
        payload.push(0x01); // Compression flag

        to_base58_check(&payload, &[prefix])
    }

    /// Derives a shared secret using ECDH.
    ///
    /// Computes: `other_pubkey * self`
    ///
    /// # Arguments
    ///
    /// * `other_pubkey` - The other party's public key
    ///
    /// # Returns
    ///
    /// The shared secret, a [`SharedSecret`](super::SharedSecret): its
    /// `Debug` prints no secret, and it is revealed only through
    /// `to_compressed`, `x` and `to_point`.
    ///
    /// # Errors
    ///
    /// `Error::PointAtInfinity` when the product is the point at infinity, which a
    /// valid key and a point of the curve do not give.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::ec::PrivateKey;
    ///
    /// let alice = PrivateKey::random();
    /// let bob = PrivateKey::random();
    ///
    /// // Both arrive at the same shared secret
    /// let alice_shared = alice.derive_shared_secret(&bob.public_key()).unwrap();
    /// let bob_shared = bob.derive_shared_secret(&alice.public_key()).unwrap();
    ///
    /// assert_eq!(alice_shared.to_compressed(), bob_shared.to_compressed());
    /// ```
    pub fn derive_shared_secret(&self, other_pubkey: &PublicKey) -> Result<super::SharedSecret> {
        other_pubkey
            .mul_secret(self)
            .map(super::SharedSecret::from_point)
    }

    /// The secret scalar for the crate's own point arithmetic, in a wrapper
    /// that wipes it when dropped (#912): a multiplication by this key reads
    /// the scalar here and exports no byte copy of it through
    /// [`to_bytes`](Self::to_bytes).
    pub(crate) fn secret_scalar(&self) -> Zeroizing<NonZeroScalar> {
        Zeroizing::new(self.inner.to_nonzero_scalar())
    }

    /// Derives a child private key using BRC-42 key derivation.
    ///
    /// Algorithm:
    /// 1. Compute shared secret: `other_pubkey * self` (ECDH)
    /// 2. Compute HMAC: `HMAC-SHA256(invoice_number, compressed_shared_secret)`
    /// 3. New key: `(self + HMAC) mod n`
    ///
    /// # Arguments
    ///
    /// * `other_pubkey` - The other party's public key
    /// * `invoice_number` - A unique string identifier for this derivation
    ///
    /// # Returns
    ///
    /// The derived child private key
    ///
    /// # Errors
    ///
    /// `Error::CryptoError` (`Derived key would be zero`) when the key and the
    /// HMAC sum to the curve order; the refusals of
    /// [`derive_shared_secret`](Self::derive_shared_secret). Neither is reached but
    /// by chance.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::ec::PrivateKey;
    ///
    /// let alice_priv = PrivateKey::random();
    /// let bob_priv = PrivateKey::random();
    ///
    /// // Bob derives a child private key using Alice's public key
    /// let bob_child = bob_priv.derive_child(&alice_priv.public_key(), "invoice-123").unwrap();
    ///
    /// // Alice derives the corresponding child public key
    /// let alice_derived_pub = bob_priv.public_key().derive_child(&alice_priv, "invoice-123").unwrap();
    ///
    /// // They get the same public key
    /// assert_eq!(bob_child.public_key().to_compressed(), alice_derived_pub.to_compressed());
    /// ```
    pub fn derive_child(&self, other_pubkey: &PublicKey, invoice_number: &str) -> Result<Self> {
        // 1. the shared secret's bytes, written where they are held (wiped on
        // drop), then the arithmetic
        let mut shared_secret = Zeroizing::new([0u8; 33]);
        other_pubkey.write_shared_secret(self, &mut shared_secret)?;
        self.derive_child_from_secret(&shared_secret, invoice_number)
    }

    /// Steps 2 and 3 of [`derive_child`](Self::derive_child), over the 33
    /// compressed bytes of a shared secret already derived with this key:
    /// the one place of the derivation's arithmetic, so a deriver that keeps
    /// a counterparty's secret derives a new key ID with no second ECDH
    /// (#92). The HMAC, its scalar, the sum and its bytes are each held in a
    /// wrapper that wipes it when dropped.
    ///
    /// # Errors
    ///
    /// `Error::CryptoError` (`Derived key would be zero`), as
    /// [`derive_child`](Self::derive_child).
    pub(crate) fn derive_child_from_secret(
        &self,
        shared_secret: &[u8; 33],
        invoice_number: &str,
    ) -> Result<Self> {
        // 2. HMAC-SHA256 with key=compressed_shared_secret, data=invoice_number,
        // reduced modulo n (`brc42_offset`)
        let hmac_scalar = brc42_offset(shared_secret, invoice_number);

        // 3. new_key = (self + hmac) mod n, on the curve library's scalar
        // field (constant-time modular reduction). `self`'s scalar is lent
        // through `secret_scalar` (wiped on drop).
        let self_scalar = self.secret_scalar();

        let new_scalar = Zeroizing::new(**self_scalar + *hmac_scalar);

        // Refuse a zero result (`self + hmac == n`): a valid caller reaches it
        // only by chance and never through a chosen input at the public door, so
        // this guards the scalar arithmetic itself, not a caller-reachable edge.
        if bool::from(new_scalar.is_zero()) {
            return Err(Error::CryptoError("Derived key would be zero".to_string()));
        }

        let new_bytes = Zeroizing::new(new_scalar.to_bytes());
        Self::from_bytes(new_bytes.as_slice())
    }
}

/// The length rule of a 32-byte secret key, the secp256k1 and the P-256 readers' one:
/// `Error::InvalidKeyLength` for any other length.
pub(crate) fn require_key_length(bytes: &[u8]) -> Result<()> {
    if bytes.len() != 32 {
        return Err(Error::InvalidKeyLength {
            expected: 32,
            actual: bytes.len(),
        });
    }
    Ok(())
}

/// A BRC-42 child's offset: HMAC-SHA256 keyed by the shared secret's 33
/// compressed bytes over the invoice number, reduced modulo n into the curve
/// library's scalar field (constant time), as `hmac mod n` reduces it. This
/// matches the Go SDK: `crypto.Sha256HMAC(invoiceNumberBin,
/// sharedSecret.Compressed())`, where Go's `Sha256HMAC(data, key)` has data
/// first. The HMAC's answer, its bytes and the scalar are each wiped when
/// dropped; the HMAC's own state inside `sha256_hmac` is the hash crate's,
/// which this function does not reach.
pub(crate) fn brc42_offset(shared_secret: &[u8; 33], invoice_number: &str) -> Zeroizing<Scalar> {
    let hmac = Zeroizing::new(sha256_hmac(shared_secret, invoice_number.as_bytes()));
    let hmac_bytes = Zeroizing::new(FieldBytes::from(*hmac));
    Zeroizing::new(<Scalar as Reduce<FieldBytes>>::reduce(&hmac_bytes))
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // Note: k256::SecretKey already implements Zeroize, so the internal
        // secret is automatically zeroed when dropped.
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("public_key", &self.public_key().to_hex())
            .finish_non_exhaustive()
    }
}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        // Constant-time comparison
        use subtle::ConstantTimeEq;
        self.to_bytes().ct_eq(&other.to_bytes()).into()
    }
}

impl Eq for PrivateKey {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::hash::sha256;

    #[test]
    fn test_private_key_random() {
        let key1 = PrivateKey::random();
        let key2 = PrivateKey::random();

        // Two random keys should be different
        assert_ne!(key1.to_hex(), key2.to_hex());

        // Should be 32 bytes
        assert_eq!(key1.to_bytes().len(), 32);
    }

    #[test]
    fn test_private_key_from_bytes() {
        let mut bytes = [0u8; 32];
        bytes[31] = 1; // Key value = 1

        let key = PrivateKey::from_bytes(&bytes).unwrap();
        assert_eq!(key.to_bytes(), bytes);
    }

    #[test]
    fn test_private_key_from_hex() {
        let hex = "0000000000000000000000000000000000000000000000000000000000000001";
        let key = PrivateKey::from_hex(hex).unwrap();

        let mut expected = [0u8; 32];
        expected[31] = 1;
        assert_eq!(key.to_bytes(), expected);
    }

    /// The two readers' shared length rule (`require_key_length`), on bytes that
    /// are not zero, so the refusal is the length's: without the rule the curve
    /// library takes a short key.
    #[test]
    fn a_secret_key_of_other_than_32_bytes_is_refused_for_its_length_by_both_readers_1328() {
        use crate::primitives::p256::P256PrivateKey;
        for (expected, actual) in [(32, 31usize), (32, 33), (32, 0)] {
            let bytes = vec![1u8; actual];
            let refusal = Error::InvalidKeyLength { expected, actual };
            let text = format!("invalid key length: expected 32, got {actual}");
            assert_eq!(refusal.to_string(), text);
            assert_eq!(PrivateKey::from_bytes(&bytes).err(), Some(refusal.clone()));
            assert_eq!(P256PrivateKey::from_bytes(&bytes).err(), Some(refusal));
        }
        let taken = PrivateKey::from_bytes(&[1u8; 32]).map(|key| key.to_bytes());
        assert_eq!(taken, Ok([1u8; 32]));
        let taken = P256PrivateKey::from_bytes(&[1u8; 32]).map(|key| key.to_bytes());
        assert_eq!(taken, Ok([1u8; 32]));
    }

    #[test]
    fn test_private_key_zero_is_invalid() {
        let zero = [0u8; 32];
        assert!(PrivateKey::from_bytes(&zero).is_err());
    }

    #[test]
    fn test_private_key_wif_roundtrip() {
        // Known WIF test vector
        let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
        let key = PrivateKey::from_wif(wif).unwrap();
        assert_eq!(key.to_wif(), wif);
    }

    #[test]
    fn test_private_key_wif_uncompressed() {
        // Uncompressed WIF (no 0x01 suffix in payload)
        let wif = "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ";
        let key = PrivateKey::from_wif(wif).unwrap();

        // Should still work
        assert_eq!(key.to_bytes().len(), 32);
    }

    #[test]
    fn test_private_key_to_public_key() {
        // Known test vector: private key 1 -> generator point G
        let hex = "0000000000000000000000000000000000000000000000000000000000000001";
        let key = PrivateKey::from_hex(hex).unwrap();
        let pubkey = key.public_key();

        // Generator point compressed
        assert_eq!(
            pubkey.to_hex(),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
    }

    #[test]
    fn test_sign_and_verify() {
        let key = PrivateKey::random();
        let pubkey = key.public_key();

        let msg_hash = sha256(b"Hello, BSV!");
        let signature = key.sign(&msg_hash).unwrap();

        // Signature should be low-S
        assert!(signature.is_low_s());

        // Should verify with correct public key
        assert!(pubkey.verify(&msg_hash, &signature));
    }

    #[test]
    fn test_sign_deterministic() {
        // RFC 6979 should produce deterministic signatures
        let key = PrivateKey::from_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let msg_hash = sha256(b"test");
        let sig1 = key.sign(&msg_hash).unwrap();
        let sig2 = key.sign(&msg_hash).unwrap();

        assert_eq!(sig1.r(), sig2.r());
        assert_eq!(sig1.s(), sig2.s());
    }

    #[test]
    fn test_ecdh_shared_secret() {
        let alice = PrivateKey::random();
        let bob = PrivateKey::random();

        let alice_shared = alice.derive_shared_secret(&bob.public_key()).unwrap();
        let bob_shared = bob.derive_shared_secret(&alice.public_key()).unwrap();

        assert_eq!(alice_shared.to_compressed(), bob_shared.to_compressed());
    }

    #[test]
    fn test_derive_child_consistency() {
        // Test that private key derivation and public key derivation are consistent
        let alice_priv = PrivateKey::random();
        let bob_priv = PrivateKey::random();
        let invoice = "test-invoice-12345";

        // Bob derives child private key
        let bob_child_priv = bob_priv
            .derive_child(&alice_priv.public_key(), invoice)
            .unwrap();

        // Alice derives child public key (for Bob)
        let bob_child_pub_from_alice = bob_priv
            .public_key()
            .derive_child(&alice_priv, invoice)
            .unwrap();

        // They should match
        assert_eq!(
            bob_child_priv.public_key().to_compressed(),
            bob_child_pub_from_alice.to_compressed()
        );
    }

    // The BRC-42 reduction `(self + hmac) mod n` moved from `BigNumber` to the
    // curve library's scalar field. This differential pins that the move
    // preserves every answer: the reduced sum's 32 big-endian bytes and the
    // zero verdict (the "Derived key would be zero" refusal) are the same on
    // both paths, for a valid `self` in [1, n) and any 32-byte `hmac`,
    // including the edges a real HMAC would reach only by chance: an HMAC at
    // or past the order, and a sum that is exactly the order (zero after
    // reduction).
    #[test]
    fn the_derive_child_reduction_matches_the_bignumber_path_1457() {
        use crate::primitives::BigNumber;
        use k256::elliptic_curve::ops::Reduce;
        use k256::elliptic_curve::PrimeField;
        use k256::{FieldBytes, Scalar};

        fn to_32(value: &BigNumber) -> [u8; 32] {
            value.to_bytes_be(32).try_into().expect("32 bytes")
        }

        let n = BigNumber::secp256k1_order();
        let n_minus_1 = to_32(&n.sub(&BigNumber::one()));

        let mut selves = vec![to_32(&BigNumber::one()), n_minus_1];
        for i in 0..64u32 {
            let bytes = sha256(&[b"pv-9999-self".as_ref(), &i.to_be_bytes()].concat());
            if let Ok(key) = PrivateKey::from_bytes(&bytes) {
                selves.push(key.to_bytes());
            }
        }

        for self_bytes in &selves {
            let self_value = BigNumber::from_bytes_be(self_bytes);
            let mut hmacs = vec![
                [0u8; 32],
                n_minus_1,
                to_32(&n),                        // n: reduces to zero
                to_32(&n.add(&BigNumber::one())), // n + 1
                [0xffu8; 32],                     // 2^256 - 1
                to_32(&n.sub(&self_value)),       // self + hmac == n (zero)
            ];
            for i in 0..8u32 {
                hmacs.push(sha256(
                    &[b"pv-9999-hmac".as_ref(), self_bytes, &i.to_be_bytes()].concat(),
                ));
            }

            for hmac in hmacs {
                // Oracle: the pre-move `BigNumber` computation.
                let oracle = self_value.add(&BigNumber::from_bytes_be(&hmac)).modulo(&n);

                // Candidate: the production path's scalar arithmetic.
                let self_scalar =
                    Scalar::from_repr(FieldBytes::from(*self_bytes)).expect("self < n");
                let hmac_scalar = <Scalar as Reduce<FieldBytes>>::reduce(&FieldBytes::from(hmac));
                let sum = self_scalar + hmac_scalar;

                assert_eq!(
                    bool::from(sum.is_zero()),
                    oracle.is_zero(),
                    "zero verdict for self {self_bytes:?} hmac {hmac:?}"
                );
                assert_eq!(
                    sum.to_bytes().as_slice(),
                    oracle.to_bytes_be(32).as_slice(),
                    "reduced bytes for self {self_bytes:?} hmac {hmac:?}"
                );
            }
        }
    }

    #[test]
    fn test_private_key_equality() {
        let bytes = [1u8; 32];
        let key1 = PrivateKey::from_bytes(&bytes).unwrap();
        let key2 = PrivateKey::from_bytes(&bytes).unwrap();

        assert_eq!(key1, key2);
    }

    #[test]
    fn test_from_wif_empty_string() {
        // Empty string should fail
        assert!(PrivateKey::from_wif("").is_err());
    }

    #[test]
    fn test_from_wif_not_a_wif() {
        // Random non-WIF string should fail
        assert!(PrivateKey::from_wif("not_a_wif").is_err());
    }

    #[test]
    fn test_from_wif_bad_checksum() {
        // Go SDK vector: one char changed from valid WIF -> checksum mismatch
        // Valid: "L4o1GXuUSHauk19f9Cfpm1qfSXZuGLBUAC2VZM6vdmfMxRxAYkWq"
        assert!(
            PrivateKey::from_wif("L401GXuUSHauk19f9Cfpm1qfSXZuGLBUAC2VZM6vdmfMxRxAYkWq").is_err()
        );
    }

    #[test]
    fn test_from_wif_truncated() {
        // Go SDK vector: valid WIF with last char removed -> wrong length
        assert!(
            PrivateKey::from_wif("L4o1GXuUSHauk19f9Cfpm1qfSXZuGLBUAC2VZM6vdmfMxRxAYkW").is_err()
        );
    }

    #[test]
    fn test_from_wif_too_long() {
        // Go SDK vector: WIF repeated twice -> too long
        assert!(PrivateKey::from_wif("L4o1GXuUSHauk19f9Cfpm1qfSXZuGLBUAC2VZM6vdmfMxRxAYkWqL4o1GXuUSHauk19f9Cfpm1qfSXZuGLBUAC2VZM6vdmfMxRxAYkWq").is_err());
    }

    #[test]
    fn test_wif_testnet() {
        // Test testnet WIF (version 0xef)
        let key = PrivateKey::random();
        let wif = key.to_wif_with_prefix(0xef);

        // Testnet compressed WIF starts with 'c'
        assert!(wif.starts_with('c'));

        // Should round-trip
        let recovered = PrivateKey::from_wif(&wif).unwrap();
        assert_eq!(key.to_bytes(), recovered.to_bytes());
    }

    /// #1332: `sign_digest` returns the signature itself, no `Result`, for
    /// every digest a caller can hand it, the zero digest and digests at and
    /// past the order among them; each is low-S, verifies, and equals what
    /// `sign` answers.
    #[test]
    fn sign_digest_signs_every_digest_without_a_result_1332() {
        let order: [u8; 32] =
            from_hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
                .unwrap()
                .try_into()
                .unwrap();
        let mut digests = vec![[0u8; 32], [0xff; 32], order, sha256(b"#1332")];
        let mut past_order = order;
        past_order[31] += 1;
        digests.push(past_order);
        for seed in 1u8..=8 {
            let key = PrivateKey::from_bytes(&[seed; 32]).unwrap();
            for digest in &digests {
                let signature: Signature = key.sign_digest(digest);
                assert!(signature.is_low_s());
                assert!(key.public_key().verify(digest, &signature));
                assert_eq!(signature, key.sign(digest).unwrap());
            }
        }
    }
}
