//! Public key operations for secp256k1.
//!
//! This module provides the [`PublicKey`] struct for working with secp256k1 public keys,
//! including serialization, address generation, signature verification, and BRC-42 key derivation.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::error::{Error, Result};
use crate::primitives::encoding::{to_base58_check, to_hex};
use crate::primitives::hash::hash160;
use k256::elliptic_curve::group::CurveAffine;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use k256::elliptic_curve::zeroize::Zeroizing;
use k256::{AffinePoint, ProjectivePoint, PublicKey as K256PublicKey, Scalar, U256};

use super::Signature;

/// A secp256k1 public key.
///
/// Public keys can be serialized in compressed (33 bytes) or uncompressed (65 bytes) format.
/// They are used for signature verification, address generation, and BRC-42 key derivation.
#[derive(Clone)]
pub struct PublicKey {
    inner: K256PublicKey,
}

impl PublicKey {
    /// Parses a public key from compressed (33 bytes) or uncompressed (65 bytes) format.
    ///
    /// Compressed format: `02/03 || X` (33 bytes)
    /// Uncompressed format: `04 || X || Y` (65 bytes)
    ///
    /// # Arguments
    ///
    /// * `bytes` - The encoded public key bytes
    ///
    /// # Returns
    ///
    /// The parsed public key, or an error if the format is invalid. A SEC 1
    /// tag `05` (the compact form k256 reads) is refused, as the reference's
    /// `Point.fromDER` refuses every prefix but `02`, `03`, `04`, `06` and
    /// `07` (`ts-stack@edf6e03` `Point.ts:303-325`; #550).
    ///
    /// # Errors
    ///
    /// `Error::InvalidPublicKey` for a length or prefix that is not a compressed or
    /// uncompressed key (the compact `05` included), for the encoding of the point
    /// at infinity, and for a point that is not on the curve.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.first() == Some(&0x05) {
            return Err(Error::InvalidPublicKey(
                "Invalid public key encoding: unknown point format".to_string(),
            ));
        }
        let encoded = k256::Sec1Point::from_bytes(bytes)
            .map_err(|e| Error::InvalidPublicKey(format!("Invalid public key encoding: {e}")))?;

        let point = AffinePoint::from_sec1_point(&encoded)
            .into_option()
            .ok_or_else(|| Error::InvalidPublicKey("Point not on curve".to_string()))?;

        let inner = K256PublicKey::from_affine(point)
            .map_err(|_| Error::InvalidPublicKey("Invalid point".to_string()))?;

        Ok(Self { inner })
    }

    /// Parses a public key from a hex string, as the reference's
    /// `PublicKey.fromString` reads it (#498).
    ///
    /// Beyond the compressed and uncompressed forms `from_bytes` reads, it
    /// accepts an odd-length string read with a leading `0`, a hybrid key
    /// (`06`/`07` + x + y) whose prefix names y's parity, and coordinates at or
    /// above the field prime reduced modulo it. The key held is the reduced
    /// point, so `to_hex` writes the strict compressed form back.
    ///
    /// # Arguments
    ///
    /// * `hex` - The hex-encoded public key
    ///
    /// # Returns
    ///
    /// The parsed public key, or an error if the format is invalid
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` for a character that is not hexadecimal, named at its
    /// place in `hex`; `Error::InvalidPublicKey` for decoded bytes that are not a
    /// compressed, uncompressed or hybrid key (a hybrid prefix that does not name
    /// y's parity included) or whose reduced coordinates are not a point of the
    /// curve.
    pub fn from_hex(hex: &str) -> Result<Self> {
        super::public_key_forms::from_reference_hex(hex)
    }

    /// Parses a public key from hex strictly, as `from_hex` read it before
    /// #498: even-length hex, then `from_bytes`. Since #585 one site reads
    /// through it: the serde reading of a `PublicKey` field (the reference's
    /// JSON holds a `PubKeyHex` text and judges it, if at all, at the site
    /// that uses it; strict by #498's fold), where none of the #579 helpers'
    /// rules (`wallet::validate_public_key`, `auth::assert_auth_identity_key`,
    /// `wallet::validate_result_public_key`) nor `Certificate.toBinary`'s
    /// (`auth::certificates::read_to_binary_key`, the identity parsers'
    /// subject and certifier since #585) is the reference's reading of that
    /// text.
    pub(crate) fn from_strict_hex(hex: &str) -> Result<Self> {
        Self::from_bytes(&crate::primitives::encoding::from_hex(hex)?)
    }

    /// Reads key bytes as the reference's `Point.fromDER` does: `from_hex`'s
    /// reading after the hex is decoded (#498).
    #[cfg(any(feature = "overlay", feature = "script"))]
    pub(crate) fn from_reference_der(bytes: &[u8]) -> Result<Self> {
        super::public_key_forms::from_reference_der(bytes)
    }

    /// Creates a public key from a private key.
    ///
    /// This performs scalar multiplication: `G * private_key`
    #[must_use]
    pub fn from_private_key(private_key: &super::PrivateKey) -> Self {
        private_key.public_key()
    }

    /// Verifies a signature against a message hash.
    ///
    /// # Arguments
    ///
    /// * `msg_hash` - The 32-byte message hash
    /// * `signature` - The signature to verify
    ///
    /// # Returns
    ///
    /// `true` if the signature is valid, `false` otherwise
    #[must_use]
    pub fn verify(&self, msg_hash: &[u8; 32], signature: &Signature) -> bool {
        super::verify(msg_hash, signature, self)
    }

    /// Exports the public key in compressed format (33 bytes).
    ///
    /// Format: `02/03 || X` where the prefix indicates Y coordinate parity.
    #[must_use]
    pub fn to_compressed(&self) -> [u8; 33] {
        let encoded = self.inner.to_sec1_point(true);
        let bytes = encoded.as_bytes();
        let mut result = [0u8; 33];
        result.copy_from_slice(bytes);
        result
    }

    /// Exports the public key in uncompressed format (65 bytes).
    ///
    /// Format: `04 || X || Y`
    #[must_use]
    pub fn to_uncompressed(&self) -> [u8; 65] {
        let encoded = self.inner.to_sec1_point(false);
        let bytes = encoded.as_bytes();
        let mut result = [0u8; 65];
        result.copy_from_slice(bytes);
        result
    }

    /// Exports the public key as a compressed hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        to_hex(&self.to_compressed())
    }

    /// Exports the public key as an uncompressed hex string.
    #[must_use]
    pub fn to_hex_uncompressed(&self) -> String {
        to_hex(&self.to_uncompressed())
    }

    /// Returns the X coordinate as bytes (32 bytes, big-endian).
    #[must_use]
    pub fn x(&self) -> [u8; 32] {
        let encoded = self.inner.to_sec1_point(false);
        let mut result = [0u8; 32];
        // a public key is never the identity, so its uncompressed encoding carries x
        if let Some(x_bytes) = encoded.x() {
            result.copy_from_slice(x_bytes);
        }
        result
    }

    /// Returns the Y coordinate as bytes (32 bytes, big-endian).
    #[must_use]
    pub fn y(&self) -> [u8; 32] {
        let encoded = self.inner.to_sec1_point(false);
        let mut result = [0u8; 32];
        // a public key is never the identity, so its uncompressed encoding carries y
        if let Some(y_bytes) = encoded.y() {
            result.copy_from_slice(y_bytes);
        }
        result
    }

    /// Checks if the Y coordinate is even.
    ///
    /// This determines the compression prefix: `02` for even Y, `03` for odd Y.
    #[must_use]
    pub fn y_is_even(&self) -> bool {
        let y = self.y();
        // Check the least significant bit
        y[31] & 1 == 0
    }

    /// Computes the hash160 of the compressed public key.
    ///
    /// This is `RIPEMD160(SHA256(compressed_pubkey))`, used for Bitcoin addresses.
    #[must_use]
    pub fn hash160(&self) -> [u8; 20] {
        hash160(&self.to_compressed())
    }

    /// Converts to a Bitcoin address (P2PKH, mainnet).
    ///
    /// This uses version byte `0x00` for mainnet P2PKH addresses.
    #[must_use]
    pub fn to_address(&self) -> String {
        self.to_address_with_prefix(0x00)
    }

    /// Converts to a Bitcoin address with a custom version prefix.
    ///
    /// Common prefixes:
    /// - `0x00` - Mainnet P2PKH
    /// - `0x6f` - Testnet P2PKH
    ///
    /// # Arguments
    ///
    /// * `version` - The version byte to use
    #[must_use]
    pub fn to_address_with_prefix(&self, version: u8) -> String {
        let hash = self.hash160();
        to_base58_check(&hash, &[version])
    }

    /// Derives a child public key using BRC-42 key derivation.
    ///
    /// Algorithm:
    /// 1. Compute shared secret: `this * other_privkey` (ECDH)
    /// 2. Compute HMAC: `HMAC-SHA256(invoice_number, compressed_shared_secret)`
    /// 3. Compute offset point: `G * HMAC`
    /// 4. New public key: `this + offset_point`
    ///
    /// # Arguments
    ///
    /// * `other_privkey` - The other party's private key
    /// * `invoice_number` - A unique string identifier for this derivation
    ///
    /// # Returns
    ///
    /// The derived child public key
    ///
    /// # Errors
    ///
    /// `Error::PointAtInfinity` when the shared secret or the child is the point at
    /// infinity, which is not reached but by chance.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::primitives::ec::PrivateKey;
    ///
    /// let alice_priv = PrivateKey::random();
    /// let bob_priv = PrivateKey::random();
    ///
    /// // Alice can derive Bob's child public key
    /// let bob_child_pub = bob_priv.public_key().derive_child(&alice_priv, "invoice-123").unwrap();
    ///
    /// // Bob can derive his own child private key and get the same public key
    /// let bob_child_priv = bob_priv.derive_child(&alice_priv.public_key(), "invoice-123").unwrap();
    /// assert_eq!(bob_child_pub.to_compressed(), bob_child_priv.public_key().to_compressed());
    /// ```
    pub fn derive_child(
        &self,
        other_privkey: &super::PrivateKey,
        invoice_number: &str,
    ) -> Result<Self> {
        // 1. Compute shared secret using ECDH, written where it is held
        let mut shared_secret = Zeroizing::new([0u8; 33]);
        self.write_shared_secret(other_privkey, &mut shared_secret)?;
        self.derive_child_from_secret(&shared_secret, invoice_number)
    }

    /// Steps 2 to 4 of [`derive_child`](Self::derive_child), over the 33
    /// compressed bytes of the shared secret of this key and the other
    /// party's private key, already derived: the one place of the
    /// derivation's arithmetic, so a deriver that keeps a counterparty's
    /// secret derives a new key ID with no second ECDH (#92).
    ///
    /// # Errors
    ///
    /// `Error::PointAtInfinity` when the child is the point at infinity, and
    /// `Error::InvalidPublicKey` when the curve library refuses the point,
    /// neither reached but by chance.
    pub(crate) fn derive_child_from_secret(
        &self,
        secret: &[u8; 33],
        invoice: &str,
    ) -> Result<Self> {
        // 2. HMAC-SHA256 with key=compressed_shared_secret, data=invoice_number,
        // reduced modulo n (`brc42_offset`)
        let scalar = super::private_key::brc42_offset(secret, invoice);

        // 3. Compute G * (hmac mod n) (scalar base multiplication). When the
        // HMAC reduces to zero the offset is the identity and the child is
        // the parent's public key.

        let generator = ProjectivePoint::GENERATOR;
        let offset_point = Zeroizing::new(generator * *scalar);

        // 4. Add offset point to this public key
        let self_point = ProjectivePoint::from(*self.inner.as_affine());
        let new_point = self_point + *offset_point;

        let new_affine = new_point.to_affine();
        if new_affine.is_identity().into() {
            return Err(Error::PointAtInfinity);
        }

        let new_pubkey = K256PublicKey::from_affine(new_affine)
            .map_err(|_| Error::InvalidPublicKey("Result is invalid".to_string()))?;

        Ok(Self { inner: new_pubkey })
    }

    /// Performs scalar multiplication on this public key.
    ///
    /// Returns: `this * scalar`, a scalar multiple of a point. Given a private
    /// key's scalar (named by its caller through `PrivateKey::to_bytes`), the
    /// result is the ECDH shared secret as a `PublicKey`, which prints the
    /// point; the derivation doors (`derive_shared_secret`) return a
    /// [`SharedSecret`](super::SharedSecret) instead.
    ///
    /// The 32 bytes are read big-endian and reduced modulo the group order
    /// `n` to the canonical representative in `[0, n)` before the
    /// multiplication, so a value at or above `n` is reduced, not refused.
    ///
    /// # Errors
    ///
    /// `Error::PointAtInfinity` when the product is the point at infinity, as for a
    /// scalar of zero.
    pub fn mul_scalar(&self, scalar_bytes: &[u8; 32]) -> Result<Self> {
        let scalar = bytes_to_scalar(scalar_bytes)?;
        Self::from_product(ProjectivePoint::from(*self.inner.as_affine()) * scalar)
    }

    /// `this * key`, the scalar read from the private key in a wrapper that
    /// wipes it when dropped (#912): the same point as
    /// `mul_scalar(&key.to_bytes())`, with no byte copy of the scalar
    /// exported and left behind. The product is the ECDH shared secret when
    /// `self` is the other party's key.
    pub(crate) fn mul_secret(&self, key: &super::PrivateKey) -> Result<Self> {
        let scalar = key.secret_scalar();
        Self::from_product(*self.product_with_secret(&scalar))
    }

    /// `this * secret`, the one multiplication of every ECDH of the crate,
    /// the secret lent by `PrivateKey::secret_scalar` and the product held
    /// in a wrapper that wipes it when dropped.
    fn product_with_secret(&self, secret: &Scalar) -> Zeroizing<ProjectivePoint> {
        #[cfg(all(test, feature = "wallet"))]
        ecdh_count::add_one();
        Zeroizing::new(ProjectivePoint::from(*self.inner.as_affine()) * secret)
    }

    /// Writes the ECDH shared secret `this * key` as its 33 compressed SEC1
    /// bytes (BRC-42's HMAC key) into `out`, where the caller holds it: the
    /// same bytes as `key.derive_shared_secret(self)?.to_compressed()`, made
    /// with no [`SharedSecret`](super::SharedSecret) and never moved once
    /// written (#92). The product, its affine form and its x coordinate are
    /// each held in a wrapper that wipes it when dropped; the curve library's
    /// own temporaries inside the multiplication are not reached.
    ///
    /// # Errors
    ///
    /// `Error::PointAtInfinity` when the product is the point at infinity,
    /// which a valid key and a point of the curve do not give; `out` is then
    /// left as it was.
    pub(crate) fn write_shared_secret(
        &self,
        key: &super::PrivateKey,
        out: &mut [u8; 33],
    ) -> Result<()> {
        let scalar = key.secret_scalar();
        let affine = Zeroizing::new(self.product_with_secret(&scalar).to_affine());
        if affine.is_identity().into() {
            return Err(Error::PointAtInfinity);
        }
        let x = Zeroizing::new(affine.x());
        let (prefix, rest) = out.split_at_mut(1);
        // 0x02 for an even y, 0x03 for an odd one
        prefix.fill(0x02 + affine.y_is_odd().unwrap_u8());
        rest.copy_from_slice(&x);
        Ok(())
    }

    /// The public key a scalar multiplication's product is, the identity
    /// refused.
    fn from_product(result: ProjectivePoint) -> Result<Self> {
        let affine = result.to_affine();
        if affine.is_identity().into() {
            return Err(Error::PointAtInfinity);
        }

        let pubkey = K256PublicKey::from_affine(affine)
            .map_err(|_| Error::InvalidPublicKey("Result is invalid".to_string()))?;

        Ok(Self { inner: pubkey })
    }

    /// Derives a shared secret using ECDH.
    ///
    /// Computes: `this * other_privkey`
    ///
    /// # Arguments
    ///
    /// * `other_privkey` - The other party's private key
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
    pub fn derive_shared_secret(
        &self,
        other_privkey: &super::PrivateKey,
    ) -> Result<super::SharedSecret> {
        self.mul_secret(other_privkey)
            .map(super::SharedSecret::from_point)
    }

    /// Creates a public key by multiplying the generator point G by a scalar.
    ///
    /// Returns: `G * scalar`
    ///
    /// The 32 bytes are read big-endian and reduced modulo the group order
    /// `n` to the canonical representative in `[0, n)` before the
    /// multiplication, so a value at or above `n` is reduced, not refused.
    ///
    /// # Arguments
    ///
    /// * `scalar_bytes` - The 32-byte scalar value (big-endian)
    ///
    /// # Returns
    ///
    /// The resulting public key, or an error if the result would be the point at infinity
    ///
    /// # Errors
    ///
    /// `Error::PointAtInfinity` when the product is the point at infinity, as for a
    /// scalar of zero.
    pub fn from_scalar_mul_generator(scalar_bytes: &[u8; 32]) -> Result<Self> {
        let scalar = bytes_to_scalar(scalar_bytes)?;

        let generator = ProjectivePoint::GENERATOR;
        let result = generator * scalar;

        let affine = result.to_affine();
        if affine.is_identity().into() {
            return Err(Error::PointAtInfinity);
        }

        let pubkey = K256PublicKey::from_affine(affine)
            .map_err(|_| Error::InvalidPublicKey("Result is invalid".to_string()))?;

        Ok(Self { inner: pubkey })
    }

    /// Adds another public key to this one (elliptic curve point addition).
    ///
    /// Returns: `this + other`
    ///
    /// # Arguments
    ///
    /// * `other` - The public key to add
    ///
    /// # Returns
    ///
    /// The resulting public key, or an error if the result would be the point at infinity
    ///
    /// # Errors
    ///
    /// `Error::PointAtInfinity` when the sum is the point at infinity, as for a key
    /// and its negation.
    pub fn add(&self, other: &Self) -> Result<Self> {
        let self_point = ProjectivePoint::from(*self.inner.as_affine());
        let other_point = ProjectivePoint::from(*other.inner.as_affine());

        let result = self_point + other_point;

        let affine = result.to_affine();
        if affine.is_identity().into() {
            return Err(Error::PointAtInfinity);
        }

        let pubkey = K256PublicKey::from_affine(affine)
            .map_err(|_| Error::InvalidPublicKey("Result is invalid".to_string()))?;

        Ok(Self { inner: pubkey })
    }

    /// Validates that this public key represents a valid point on the secp256k1 curve.
    ///
    /// Since public keys are validated at parse time (`from_bytes` / `from_hex`),
    /// this method always returns `true` for any successfully constructed `PublicKey`.
    /// It is provided for API compatibility with the Go SDK's `Validate()` and
    /// TS SDK's `Point.validate()`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        let point = AffinePoint::from(self.inner);
        !bool::from(point.is_identity())
    }

    /// Creates a public key from an internal k256 public key.
    pub(crate) fn from_k256(inner: K256PublicKey) -> Self {
        Self { inner }
    }
}

/// Helper function to convert 32 bytes to a Scalar.
fn bytes_to_scalar(bytes: &[u8]) -> Result<Scalar> {
    if bytes.len() != 32 {
        return Err(Error::CryptoError(format!(
            "Expected 32 bytes for scalar, got {}",
            bytes.len()
        )));
    }

    // Read the 32 bytes as a big-endian integer and reduce it modulo the
    // group order n, so the scalar is canonical (in `[0, n)`) for the curve
    // arithmetic. A value already below n is left unchanged.
    let uint = U256::from_be_slice(bytes);
    let scalar = <Scalar as Reduce<U256>>::reduce(&uint);
    Ok(scalar)
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        // No early exit where two bytes differ (#912): a `PublicKey`
        // can hold a secret point (`SharedSecret::to_point`, `mul_scalar`).
        use subtle::ConstantTimeEq;
        self.to_compressed().ct_eq(&other.to_compressed()).into()
    }
}

impl Eq for PublicKey {}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicKey")
            .field("compressed", &self.to_hex())
            .finish()
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl std::hash::Hash for PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.to_compressed().hash(state);
    }
}

// Serde implementation for PublicKey - serializes as hex string
impl serde::Serialize for PublicKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> serde::Deserialize<'de> for PublicKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PublicKeyVisitor;

        impl serde::de::Visitor<'_> for PublicKeyVisitor {
            type Value = PublicKey;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a hex-encoded public key string")
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                PublicKey::from_strict_hex(v).map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_str(PublicKeyVisitor)
    }
}

/// The count of the ECDH multiplications this thread has made, for the
/// tests that hold a derivation to one key exchange a counterparty (#92):
/// the wallet's tests alone read it, so it is built where they are.
#[cfg(all(test, feature = "wallet"))]
pub(crate) mod ecdh_count {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<u64> = const { Cell::new(0) };
    }

    /// One ECDH more.
    pub(crate) fn add_one() {
        COUNT.with(|count| count.set(count.get() + 1));
    }

    /// The ECDH multiplications this thread has made so far.
    pub(crate) fn read() -> u64 {
        COUNT.with(Cell::get)
    }
}

#[cfg(test)]
#[path = "public_key_tests.rs"]
mod unit_tests;
