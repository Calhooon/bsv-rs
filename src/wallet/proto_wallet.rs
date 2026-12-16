//! `ProtoWallet` - Foundational Cryptographic Wallet Operations.
//!
//! This module provides the [`ProtoWallet`] struct, a precursor to a full wallet
//! that is capable of performing all foundational cryptographic operations.
//!
//! # Overview
//!
//! `ProtoWallet` can:
//! - Derive keys using BRC-42
//! - Create and verify ECDSA signatures
//! - Encrypt and decrypt data (AES-GCM via derived symmetric keys)
//! - Create and verify HMACs
//! - Reveal key linkages for verification
//!
//! `ProtoWallet` does NOT:
//! - Create transactions
//! - Manage UTXOs
//! - Interact with the blockchain
//! - Manage certificates
//! - Store any persistent data
//!
//! # Example
//!
//! ```rust
//! use bsv_rs::wallet::{ProtoWallet, Protocol, SecurityLevel, Counterparty};
//! use bsv_rs::primitives::PrivateKey;
//!
//! // Create a ProtoWallet from a root key
//! let wallet = ProtoWallet::new(Some(PrivateKey::random()));
//!
//! // Or create an "anyone" wallet for publicly derivable operations
//! let anyone_wallet = ProtoWallet::anyone();
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::Arc;

use crate::error::{Error, Result};
use crate::primitives::bsv::schnorr::Schnorr;
use crate::primitives::hash::sha256_hmac;
use crate::primitives::{sha256, PrivateKey, PublicKey, Signature, SymmetricKey};

use super::hmac_tag::HmacVerifier;
use super::interface::{RevealCounterpartyKeyLinkageArgs, RevealSpecificKeyLinkageArgs};
use super::key_args::{
    CreateHmacArgs, CreateHmacResult, CreateSignatureArgs, CreateSignatureResult, DecryptArgs,
    DecryptResult, EncryptArgs, EncryptResult, GetPublicKeyArgs, GetPublicKeyResult,
    VerifyHmacArgs, VerifyHmacResult, VerifySignatureArgs, VerifySignatureResult,
};
use super::key_deriver::{KeyDeriver, KeyDeriverApi};
use super::types::{
    Counterparty, KeyLinkageResult, Protocol, RevealCounterpartyKeyLinkageResult,
    RevealSpecificKeyLinkageResult, SecurityLevel,
};
use super::validation::crypto;
use super::CachedKeyDeriver;

// =============================================================================
// ProtoWallet
// =============================================================================

/// A foundational wallet capable of cryptographic operations.
///
/// `ProtoWallet` provides cryptographic operations without blockchain interaction.
/// It uses [`CachedKeyDeriver`] internally for efficient key derivation.
///
/// It has one keyring and asks no one. All nine cryptographic calls validate
/// `privileged` and `privileged_reason`, as the reference's argument validators
/// do (#415, #420); `seek_permission` is already a boolean. These fields do
/// not change key derivation. The two linkage calls take the wallet interface's
/// argument records and answer its result records (#843: each of the four is
/// declared once, `wallet::interface`'s arguments and `wallet::types`'
/// results), so the inherent methods validate privilege themselves and the
/// trait adapters hand their arguments on.
///
/// # Example
///
/// ```rust
/// use bsv_rs::wallet::{ProtoWallet, Protocol, SecurityLevel, CreateSignatureArgs};
/// use bsv_rs::primitives::PrivateKey;
///
/// let wallet = ProtoWallet::new(Some(PrivateKey::random()));
///
/// // Create a signature
/// let result = wallet.create_signature(CreateSignatureArgs {
///     data: Some(b"Hello, BSV!".to_vec()),
///     hash_to_directly_sign: None,
///     protocol_id: Protocol::new(SecurityLevel::App, "my application"),
///     key_id: "signature-1".to_string(),
///     counterparty: None,
///     ..Default::default()
/// }).unwrap();
/// ```
#[derive(Clone)]
pub struct ProtoWallet {
    /// The internal key deriver (wrapped in Arc for clonability).
    key_deriver: Arc<CachedKeyDeriver>,
    /// The HMAC verification policy and its count (`hmac_tag.rs`, #379).
    pub(super) hmac: HmacVerifier,
}

impl ProtoWallet {
    /// Creates a new `ProtoWallet` from a root private key.
    ///
    /// # Arguments
    ///
    /// * `root_key` - The root private key, or None to use the "anyone" key.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::wallet::ProtoWallet;
    /// use bsv_rs::primitives::PrivateKey;
    ///
    /// let wallet = ProtoWallet::new(Some(PrivateKey::random()));
    /// let anyone_wallet = ProtoWallet::new(None);
    /// ```
    #[must_use]
    pub fn new(root_key: Option<PrivateKey>) -> Self {
        Self {
            key_deriver: Arc::new(CachedKeyDeriver::new(root_key, None)),
            hmac: HmacVerifier::default(),
        }
    }

    /// Creates a `ProtoWallet` with the special "anyone" key.
    ///
    /// The "anyone" key allows publicly derivable operations.
    #[must_use]
    pub fn anyone() -> Self {
        Self::new(None)
    }

    /// Returns a reference to the internal key deriver.
    #[must_use]
    pub fn key_deriver(&self) -> &CachedKeyDeriver {
        &self.key_deriver
    }

    /// Returns the identity public key.
    ///
    /// This is the root public key that identifies this wallet.
    #[must_use]
    pub fn identity_key(&self) -> PublicKey {
        self.key_deriver.identity_key()
    }

    /// Returns the identity public key as a hex string.
    #[must_use]
    pub fn identity_key_hex(&self) -> String {
        self.key_deriver.identity_key_hex()
    }

    /// Gets a public key based on the provided arguments.
    ///
    /// If `identity_key` is true, returns the root identity public key.
    /// Otherwise, derives a public key using the protocol, key ID, and counterparty.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class `InvalidParameter`, in the reference's
    /// words, for an argument its validator refuses (a protocol name outside 5
    /// to 400 bytes, a key ID outside 1 to 800, a privileged reason outside 5
    /// to 50 or missing when `privileged` is true, a protocol or key ID missing
    /// when `identity_key` is false); then the key deriver's refusals, as
    /// [`KeyDeriver::derive_public_key`] gives them,
    /// [`Error::ProtocolValidationError`] for a protocol name outside BRC-43's
    /// form among them.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "a public signature, which a borrow would retype (#1368)"
    )]
    pub fn get_public_key(&self, args: GetPublicKeyArgs) -> Result<GetPublicKeyResult> {
        let Some((protocol_id, key_id)) = crypto::get_public_key_args(&args)? else {
            return Ok(GetPublicKeyResult {
                public_key: self.identity_key_hex(),
            });
        };

        let counterparty = args.counterparty.as_ref().unwrap_or(&Counterparty::Self_);
        let for_self = args.for_self.unwrap_or(false);

        let public_key =
            self.key_deriver
                .derive_public_key(protocol_id, key_id, counterparty, for_self)?;

        Ok(GetPublicKeyResult {
            public_key: public_key.to_hex(),
        })
    }

    /// Encrypts plaintext using a derived symmetric key.
    ///
    /// The symmetric key is derived using the protocol, key ID, and counterparty.
    /// Uses AES-256-GCM encryption.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class `InvalidParameter`, in the reference's
    /// words, for an argument its validator refuses (a protocol name outside 5
    /// to 400 bytes, a key ID outside 1 to 800, a privileged reason outside 5
    /// to 50 or missing when `privileged` is true, a plaintext over 256 MiB);
    /// then the key deriver's refusals, as [`KeyDeriver::derive_symmetric_key`]
    /// gives them, [`Error::ProtocolValidationError`] for a protocol name
    /// outside BRC-43's form among them; and, at a chance no caller can choose,
    /// [`Error::CryptoError`] from the cipher.
    pub fn encrypt(&self, args: EncryptArgs) -> Result<EncryptResult> {
        crypto::validate_wallet_encrypt_args(&args)?;
        let symmetric_key =
            self.request_symmetric_key(&args.protocol_id, &args.key_id, args.counterparty)?;

        let ciphertext = symmetric_key.encrypt(&args.plaintext)?;

        Ok(EncryptResult { ciphertext })
    }

    /// Decrypts ciphertext using a derived symmetric key.
    ///
    /// The symmetric key is derived using the protocol, key ID, and counterparty.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class `InvalidParameter`, in the reference's
    /// words, for an argument its validator refuses (a protocol name outside 5
    /// to 400 bytes, a key ID outside 1 to 800, a privileged reason outside 5
    /// to 50 or missing when `privileged` is true, a ciphertext over 256 MiB);
    /// then the key deriver's refusals, as [`KeyDeriver::derive_symmetric_key`]
    /// gives them, [`Error::ProtocolValidationError`] for a protocol name
    /// outside BRC-43's form among them; then [`Error::InvalidDataLength`] for
    /// a ciphertext shorter than 48 bytes and [`Error::DecryptionFailed`] for
    /// one this key did not make or that was altered.
    pub fn decrypt(&self, args: DecryptArgs) -> Result<DecryptResult> {
        crypto::validate_wallet_decrypt_args(&args)?;
        let symmetric_key =
            self.request_symmetric_key(&args.protocol_id, &args.key_id, args.counterparty)?;

        let plaintext = symmetric_key.decrypt(&args.ciphertext)?;

        Ok(DecryptResult { plaintext })
    }

    /// Creates an HMAC of the data using a derived symmetric key.
    ///
    /// Uses HMAC-SHA256 with the derived child-key ECDH X coordinate in
    /// minimal-length unsigned big-endian form (amended BRC-56, #379).
    /// Encryption and keyring keys retain BRC-2's fixed 32-byte form.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class `InvalidParameter`, in the reference's
    /// words, for an argument its validator refuses (a protocol name outside 5
    /// to 400 bytes, a key ID outside 1 to 800, a privileged reason outside 5
    /// to 50 or missing when `privileged` is true, data over 256 MiB); then the
    /// key deriver's refusals, as [`KeyDeriver::derive_symmetric_key`] gives
    /// them, [`Error::ProtocolValidationError`] for a protocol name outside
    /// BRC-43's form among them.
    pub fn create_hmac(&self, args: CreateHmacArgs) -> Result<CreateHmacResult> {
        crypto::validate_create_hmac_args(&args)?;
        let symmetric_key =
            self.request_symmetric_key(&args.protocol_id, &args.key_id, args.counterparty)?;

        let hmac = sha256_hmac(
            super::hmac_tag::minimal_length_key(&symmetric_key),
            &args.data,
        );

        Ok(CreateHmacResult { hmac })
    }

    /// Verifies an HMAC using a derived symmetric key, in constant time.
    ///
    /// The amended BRC-56 minimal-length key's tag is accepted first. Under
    /// the default policy, the legacy 32-byte key's tag is accepted on a miss,
    /// named by [`ProtoWallet::verify_hmac_encoding`] and counted by
    /// [`ProtoWallet::legacy_hmac_acceptances`]. The strict
    /// [`HmacVerifyPolicy::MinimalLengthOnly`](super::HmacVerifyPolicy::MinimalLengthOnly)
    /// refuses legacy tags as [`Error::HmacLegacyKey`]. Other tags are
    /// `WalletError("HMAC is not valid")`.
    ///
    /// # Errors
    ///
    /// As [`ProtoWallet::verify_hmac_encoding`]: the argument and key
    /// derivation refusals, [`Error::HmacLegacyKey`] for a legacy tag under the
    /// strict policy, and [`Error::WalletError`] `HMAC is not valid` for a tag
    /// that matches neither key. A tag that does not match is this error, never
    /// `valid: false`.
    pub fn verify_hmac(&self, args: VerifyHmacArgs) -> Result<VerifyHmacResult> {
        self.verify_hmac_encoding(args)?;
        Ok(VerifyHmacResult { valid: true })
    }

    /// The symmetric key of an encrypt, decrypt or HMAC request: its protocol
    /// and key ID with its counterparty, `self` where it names none.
    ///
    /// # Errors
    ///
    /// The key deriver's refusals, as [`KeyDeriver::derive_symmetric_key`]
    /// gives them.
    fn request_symmetric_key(
        &self,
        protocol: &Protocol,
        key_id: &str,
        counterparty: Option<Counterparty>,
    ) -> Result<SymmetricKey> {
        let counterparty = counterparty.unwrap_or(Counterparty::Self_);
        self.key_deriver
            .derive_symmetric_key(protocol, key_id, &counterparty)
    }

    /// Creates a signature using a derived private key.
    ///
    /// If `data` is provided, it will be SHA-256 hashed before signing.
    /// If `hash_to_directly_sign` is provided, it will be signed directly.
    /// Exactly one must be provided. Arguments are validated before hashing.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class `InvalidParameter`, in the reference's
    /// words, for an argument its validator refuses (a protocol name outside 5
    /// to 400 bytes, a key ID outside 1 to 800, a privileged reason outside 5
    /// to 50 or missing when `privileged` is true, both or neither of `data`
    /// and `hash_to_directly_sign`, data over 256 MiB); then the key deriver's
    /// refusals, as [`KeyDeriver::derive_private_key`] gives them,
    /// [`Error::ProtocolValidationError`] for a protocol name outside BRC-43's
    /// form among them; and, at a chance no caller can choose,
    /// [`Error::CryptoError`] from the signer.
    pub fn create_signature(&self, args: CreateSignatureArgs) -> Result<CreateSignatureResult> {
        crypto::validate_create_signature_args(&args)?;
        let hash = args
            .hash_to_directly_sign
            .unwrap_or_else(|| sha256(args.data.as_deref().unwrap_or_default()));

        // Default counterparty is 'anyone' for signatures
        let counterparty = args.counterparty.unwrap_or(Counterparty::Anyone);
        let private_key =
            self.key_deriver
                .derive_private_key(&args.protocol_id, &args.key_id, &counterparty)?;

        let signature = private_key.sign(&hash)?;

        Ok(CreateSignatureResult {
            signature: signature.to_der(),
        })
    }

    /// Verifies a signature using a derived public key.
    ///
    /// If `data` is provided, it will be SHA-256 hashed before verification.
    /// If `hash_to_directly_verify` is provided, it will be verified directly.
    /// Exactly one must be provided. Arguments are validated before hashing,
    /// key derivation or DER parsing, as the reference's `ProtoWallet` does.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class `InvalidParameter`, in the reference's
    /// words, for an argument its validator refuses (a protocol name outside 5
    /// to 400 bytes, a key ID outside 1 to 800, a privileged reason outside 5
    /// to 50 or missing when `privileged` is true, both or neither of `data`
    /// and `hash_to_directly_verify`, a signature that is not canonical DER);
    /// then the key deriver's refusals, as [`KeyDeriver::derive_public_key`]
    /// gives them, [`Error::ProtocolValidationError`] for a protocol name
    /// outside BRC-43's form among them; then [`Error::WalletError`] `Signature
    /// is not valid` for a signature that does not verify. Such a signature is
    /// this error, never `valid: false`.
    pub fn verify_signature(&self, args: VerifySignatureArgs) -> Result<VerifySignatureResult> {
        crypto::validate_verify_signature_args(&args)?;
        let hash = args
            .hash_to_directly_verify
            .unwrap_or_else(|| sha256(args.data.as_deref().unwrap_or_default()));

        let counterparty = args.counterparty.unwrap_or(Counterparty::Self_);
        let for_self = args.for_self.unwrap_or(false);
        let public_key = self.key_deriver.derive_public_key(
            &args.protocol_id,
            &args.key_id,
            &counterparty,
            for_self,
        )?;

        let signature = Signature::from_der(&args.signature)?;
        let valid = public_key.verify(&hash, &signature);

        if !valid {
            return Err(Error::WalletError("Signature is not valid".to_string()));
        }

        Ok(VerifySignatureResult { valid: true })
    }

    /// Reveals counterparty key linkage with encrypted proof.
    ///
    /// This reveals the ECDH shared secret between this wallet and the counterparty,
    /// encrypted for the verifier. This allows the verifier to confirm the relationship
    /// exists without exposing the secret to anyone else.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class
    /// `InvalidParameter` for a key or argument the reference's validator
    /// refuses, `privileged: Some(true)` without `privileged_reason` and a
    /// reason outside 5 to 50 bytes among them; a privileged request is
    /// answered from this wallet's one keyring, as the trait call answers it.
    pub fn reveal_counterparty_key_linkage(
        &self,
        args: RevealCounterpartyKeyLinkageArgs,
    ) -> Result<RevealCounterpartyKeyLinkageResult> {
        crypto::reveal_counterparty_args(
            &args.counterparty.to_compressed(),
            &args.verifier.to_compressed(),
            args.privileged,
            args.privileged_reason.as_deref(),
        )?;
        let identity_key = self.identity_key();

        // Get the shared secret point with the counterparty
        let linkage = self
            .key_deriver
            .reveal_counterparty_secret(&Counterparty::Other(args.counterparty.clone()))?;

        // Get current timestamp
        let revelation_time = get_iso_timestamp();

        // Encrypt linkage for verifier
        let encrypted_linkage = self.encrypt_for_verifier(
            linkage.to_compressed().to_vec(),
            &revelation_time,
            &args.verifier,
        )?;

        // Generate Schnorr ZK proof demonstrating knowledge of private key
        // and correct computation of the ECDH shared secret (linkage)
        let proof = Schnorr::generate_proof(
            self.key_deriver.root_key(),
            &identity_key,
            &args.counterparty,
            &linkage.to_point(),
        )?;

        // Encode proof as R (33 bytes) || S' (33 bytes) || z (32 bytes) = 98 bytes
        let mut proof_bin = Vec::with_capacity(98);
        proof_bin.extend_from_slice(&proof.r.to_compressed());
        proof_bin.extend_from_slice(&proof.s_prime.to_compressed());
        proof_bin.extend_from_slice(&proof.z.to_bytes_be(32));

        let encrypted_linkage_proof =
            self.encrypt_for_verifier(proof_bin, &revelation_time, &args.verifier)?;

        Ok(RevealCounterpartyKeyLinkageResult {
            linkage: KeyLinkageResult {
                encrypted_linkage,
                encrypted_linkage_proof,
                prover: identity_key,
                verifier: args.verifier,
                counterparty: args.counterparty,
            },
            revelation_time,
        })
    }

    /// Encrypts a linkage revelation for the verifier under the counterparty
    /// linkage revelation protocol, keyed by the revelation time.
    fn encrypt_for_verifier(
        &self,
        plaintext: Vec<u8>,
        revelation_time: &str,
        verifier: &PublicKey,
    ) -> Result<Vec<u8>> {
        Ok(self
            .encrypt(EncryptArgs {
                plaintext,
                protocol_id: Protocol::new(
                    SecurityLevel::Counterparty,
                    "counterparty linkage revelation",
                ),
                key_id: revelation_time.to_string(),
                counterparty: Some(Counterparty::Other(verifier.clone())),
                ..Default::default()
            })?
            .ciphertext)
    }

    /// Reveals specific key linkage for a protocol and key ID.
    ///
    /// This reveals the specific HMAC linkage for a protocol/key combination,
    /// encrypted for the verifier. The result names the counterparty by its
    /// key, `result.linkage.counterparty` (the prover's key for `Self_`, the
    /// key of the scalar 1 for `Anyone`), written as compressed hex in JSON.
    ///
    /// # Errors
    ///
    /// [`Error::WalletRefusal`] of class
    /// `InvalidParameter` for a key or argument the reference's validator
    /// refuses, `privileged: Some(true)` without `privileged_reason` and a
    /// reason outside 5 to 50 bytes among them; a privileged request is
    /// answered from this wallet's one keyring, as the trait call answers it.
    pub fn reveal_specific_key_linkage(
        &self,
        args: RevealSpecificKeyLinkageArgs,
    ) -> Result<RevealSpecificKeyLinkageResult> {
        crypto::reveal_specific_args(
            Some(&args.counterparty),
            &args.verifier.to_compressed(),
            &args.protocol_id,
            &args.key_id,
            args.privileged,
            args.privileged_reason.as_deref(),
        )?;
        let identity_key = self.identity_key();

        // Get the specific secret
        let linkage = self.key_deriver.reveal_specific_secret(
            &args.counterparty,
            &args.protocol_id,
            &args.key_id,
        )?;

        // Build protocol name for encryption
        let protocol_name = format!(
            "specific linkage revelation {} {}",
            args.protocol_id.security_level.as_u8(),
            args.protocol_id.protocol_name
        );

        // Encrypt linkage for verifier
        let protocol = Protocol::new(SecurityLevel::Counterparty, &protocol_name);
        let key = self.key_deriver.derive_symmetric_key(
            &protocol,
            &args.key_id,
            &Counterparty::Other(args.verifier.clone()),
        )?;
        // Internal derivation permits the 430-byte revelation protocol. The
        // reference calls deriveSymmetricKey directly, not public encrypt.
        let encrypted_linkage = key.encrypt(&linkage)?;

        // Proof type 0: no proof provided
        let encrypted_linkage_proof = key.encrypt(&[0])?;

        // The counterparty's key for the result
        let counterparty = match &args.counterparty {
            Counterparty::Self_ => identity_key.clone(),
            Counterparty::Anyone => KeyDeriver::anyone_key().1,
            Counterparty::Other(pk) => pk.clone(),
        };

        Ok(RevealSpecificKeyLinkageResult {
            linkage: KeyLinkageResult {
                encrypted_linkage,
                encrypted_linkage_proof,
                prover: identity_key,
                verifier: args.verifier,
                counterparty,
            },
            protocol: args.protocol_id,
            key_id: args.key_id,
            proof_type: 0,
        })
    }
}

impl std::fmt::Debug for ProtoWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtoWallet")
            .field("identity_key", &self.identity_key_hex())
            .finish_non_exhaustive()
    }
}

// =============================================================================
// Helper Functions
// =============================================================================

/// Gets the current time as an ISO 8601 timestamp.
fn get_iso_timestamp() -> String {
    const SECS_PER_DAY: u64 = 86400;
    const SECS_PER_HOUR: u64 = 3600;
    const SECS_PER_MIN: u64 = 60;

    // Simple timestamp without chrono dependency
    // Format: "2024-01-01T00:00:00.000Z"
    let now = crate::util::time::duration_since_unix_epoch();
    let secs = now.as_secs();
    let millis = now.subsec_millis();

    // Calculate date/time components
    let days = secs / SECS_PER_DAY;
    let time_secs = secs % SECS_PER_DAY;
    let hours = time_secs / SECS_PER_HOUR;
    let mins = (time_secs % SECS_PER_HOUR) / SECS_PER_MIN;
    let secs = time_secs % SECS_PER_MIN;

    // Simple date calculation (approximate, but good enough for timestamps)
    let (year, month, day) = days_to_ymd(days);

    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{mins:02}:{secs:02}.{millis:03}Z")
}

/// Converts days since Unix epoch to year, month, day.
fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    // Simplified calculation - not perfectly accurate for all edge cases
    // but good enough for timestamp purposes
    let mut year = 1970;
    let mut remaining_days = days;

    loop {
        let days_in_year = if is_leap_year(year) { 366 } else { 365 };
        if remaining_days < days_in_year {
            break;
        }
        remaining_days -= days_in_year;
        year += 1;
    }

    let leap = is_leap_year(year);
    let month_days = if leap {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };

    let mut month = 1;
    for days_in_month in &month_days {
        if remaining_days < *days_in_month {
            break;
        }
        remaining_days -= days_in_month;
        month += 1;
    }

    (year, month, remaining_days + 1)
}

/// Checks if a year is a leap year.
#[allow(
    unknown_lints,
    clippy::manual_is_multiple_of,
    reason = "the `%` form as written; `unknown_lints` for a Clippy older than the lint"
)]
fn is_leap_year(year: u64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

mod interface;

#[cfg(test)]
mod tests;
