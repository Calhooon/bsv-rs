//! BIP-32 Hierarchical Deterministic (HD) Key Derivation.
//!
//! This module implements [BIP-32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki)
//! for generating hierarchical deterministic wallets.
//!
//! # Features
//!
//! - Generate master keys from seeds
//! - Derive child keys (both normal and hardened)
//! - Parse and serialize extended keys (xprv/xpub, tprv/tpub)
//! - Convert between private and public extended keys ("neutering")
//!
//! # Examples
//!
//! ```rust
//! use bsv_rs::compat::bip32::{ExtendedKey, Network, HARDENED_KEY_START};
//!
//! // Generate master key from seed
//! let seed = [0u8; 32];
//! let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
//!
//! // Derive child keys
//! let child = master.derive_child(0).unwrap();
//! let hardened = master.derive_child(0 + HARDENED_KEY_START).unwrap();
//!
//! // Derive using path notation
//! let derived = master.derive_path("m/44'/0'/0'/0/0").unwrap();
//!
//! // Serialize to xprv/xpub format
//! let xprv = master.to_string();
//! assert!(xprv.starts_with("xprv"));
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

#[cfg(test)]
use super::bip39;
use crate::error::{Error, Result};
use crate::primitives::ec::{PrivateKey, PublicKey};
use crate::primitives::encoding::{fixed_bytes, from_base58_at_most, to_base58};
use crate::primitives::hash::{hash160, sha256d, sha512_hmac};
use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, Scalar};

/// A 32-byte big-endian value as a curve-order scalar when it is a valid
/// private key: canonical (below the order `n`) and non-zero. Read on the
/// curve library's scalar field (constant-time), as a BIP-32 key is checked
/// against the order (`BIP32: ki = parse256(IL) + kpar (mod n)`, with
/// `parse256(IL) >= n` or `ki == 0` invalid).
fn canonical_nonzero_scalar(bytes: &[u8; 32]) -> Option<Scalar> {
    let scalar = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*bytes)))?;
    (!bool::from(scalar.is_zero())).then_some(scalar)
}

/// Start index for hardened key derivation (2^31).
pub const HARDENED_KEY_START: u32 = 0x8000_0000;

/// Minimum seed length in bytes.
pub const MIN_SEED_BYTES: usize = 16;

/// Maximum seed length in bytes.
pub const MAX_SEED_BYTES: usize = 64;

/// Recommended seed length in bytes.
pub const RECOMMENDED_SEED_LEN: usize = 32;

/// Serialized extended key length (without checksum).
const SERIALIZED_KEY_LEN: usize = 78;

/// Master key derivation constant.
const MASTER_KEY: &[u8] = b"Bitcoin seed";

// Version bytes for extended keys
const MAINNET_PRIVATE: [u8; 4] = [0x04, 0x88, 0xAD, 0xE4]; // xprv
const MAINNET_PUBLIC: [u8; 4] = [0x04, 0x88, 0xB2, 0x1E]; // xpub
const TESTNET_PRIVATE: [u8; 4] = [0x04, 0x35, 0x83, 0x94]; // tprv
const TESTNET_PUBLIC: [u8; 4] = [0x04, 0x35, 0x87, 0xCF]; // tpub

/// Network type for extended key version bytes. Declared beside
/// `wallet::Network` (a wallet's `getNetwork` answer) on purpose (#843):
/// `compat` does not depend on `wallet`, and go-sdk keeps the two apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    /// Bitcoin mainnet (xprv/xpub)
    Mainnet,
    /// Bitcoin testnet (tprv/tpub)
    Testnet,
}

/// BIP-32 Extended Key.
///
/// An extended key combines a key (private or public) with a chain code
/// to enable deterministic key derivation.
#[derive(Clone)]
pub struct ExtendedKey {
    version: [u8; 4],
    depth: u8,
    parent_fingerprint: [u8; 4],
    child_number: u32,
    chain_code: [u8; 32],
    key: [u8; 33], // 0x00 || privkey (33 bytes) or compressed pubkey (33 bytes)
    is_private: bool,
}

/// Refuses the 33 key bytes of a serialized extended key that are no key: a
/// private key outside `[1, n)`, a public key without a compressed prefix or off
/// the curve.
fn validate_key_data(key_data: [u8; 33], is_private: bool) -> Result<()> {
    if is_private {
        // Private key: first byte is 0x00, remaining 32 bytes are the key
        let key_bytes: [u8; 32] = fixed_bytes(&key_data[1..33])?;
        if canonical_nonzero_scalar(&key_bytes).is_none() {
            return Err(Error::InvalidExtendedKey(
                "Invalid private key value".to_string(),
            ));
        }
    } else {
        // Public key: 33 bytes compressed public key (02 or 03 prefix)
        if key_data[0] != 0x02 && key_data[0] != 0x03 {
            return Err(Error::InvalidExtendedKey(
                "Invalid public key prefix".to_string(),
            ));
        }
        // Validate the public key is on the curve
        PublicKey::from_bytes(&key_data)?;
    }
    Ok(())
}

/// Reads IL, the left half of the child's HMAC, as its 32 bytes and its
/// scalar, refusing an IL at or above the curve order.
fn split_il(il: &[u8]) -> Result<([u8; 32], Scalar)> {
    let il_bytes: [u8; 32] = fixed_bytes(il)?;

    // Validate IL is valid (< curve order), on the curve library's scalar
    // field (constant-time). IL may be zero here; only IL >= n is refused.
    let Some(il_scalar) = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(il_bytes)))
    else {
        return Err(Error::InvalidExtendedKey(
            "Derived key is invalid".to_string(),
        ));
    };
    Ok((il_bytes, il_scalar))
}

/// The child private key `(IL + parent_key) mod n` as the 33 key bytes,
/// refusing a child scalar of zero.
fn private_child_key(il_scalar: Scalar, parent_scalar: Scalar) -> Result<[u8; 33]> {
    let child_scalar = il_scalar + parent_scalar;

    if bool::from(child_scalar.is_zero()) {
        return Err(Error::InvalidExtendedKey(
            "Derived key is invalid".to_string(),
        ));
    }

    let mut key = [0u8; 33];
    key[0] = 0x00;
    key[1..33].copy_from_slice(&child_scalar.to_bytes());
    Ok(key)
}

impl ExtendedKey {
    /// Creates a new master extended private key from a seed.
    ///
    /// # Arguments
    ///
    /// * `seed` - The seed bytes (16-64 bytes, 32 recommended)
    /// * `network` - The network to use for version bytes
    ///
    /// # Returns
    ///
    /// A new master extended private key
    ///
    /// # Errors
    ///
    /// Returns an error if the seed length is invalid or the derived key is invalid.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip32::{ExtendedKey, Network};
    ///
    /// let seed = [0u8; 32];
    /// let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
    /// assert!(master.is_private());
    /// ```
    pub fn new_master(seed: &[u8], network: Network) -> Result<Self> {
        // Validate seed length
        if seed.len() < MIN_SEED_BYTES || seed.len() > MAX_SEED_BYTES {
            return Err(Error::InvalidExtendedKey(format!(
                "Seed length must be between {} and {} bytes, got {}",
                MIN_SEED_BYTES,
                MAX_SEED_BYTES,
                seed.len()
            )));
        }

        // I = HMAC-SHA512(Key = "Bitcoin seed", Data = seed)
        let hmac = sha512_hmac(MASTER_KEY, seed);

        // Split I into IL and IR
        let (il, ir) = hmac.split_at(32);

        // IL is the master secret key, IR is the master chain code
        let secret_key: [u8; 32] = fixed_bytes(il)?;
        let chain_code: [u8; 32] = fixed_bytes(ir)?;

        // Verify the key is valid (not zero and less than curve order).
        if canonical_nonzero_scalar(&secret_key).is_none() {
            return Err(Error::InvalidExtendedKey(
                "Derived master key is invalid".to_string(),
            ));
        }

        // Build the key data: 0x00 || secret_key
        let mut key = [0u8; 33];
        key[0] = 0x00;
        key[1..33].copy_from_slice(&secret_key);

        let version = match network {
            Network::Mainnet => MAINNET_PRIVATE,
            Network::Testnet => TESTNET_PRIVATE,
        };

        Ok(Self {
            version,
            depth: 0,
            parent_fingerprint: [0u8; 4],
            child_number: 0,
            chain_code,
            key,
            is_private: true,
        })
    }

    /// Parses an extended key from its Base58Check string representation.
    ///
    /// # Arguments
    ///
    /// * `s` - The Base58Check encoded extended key (xprv/xpub/tprv/tpub)
    ///
    /// # Returns
    ///
    /// The parsed extended key
    ///
    /// # Errors
    ///
    /// `Error::InvalidBase58` when `s` is not Base58 text; `Error::InvalidExtendedKey`
    /// when the decoded bytes are not 82 (78 and a 4-byte checksum), for a private
    /// key out of the curve order's range and for a public key whose prefix is not
    /// `02` or `03`; `Error::InvalidChecksum` when the checksum does not match;
    /// `Error::InvalidPublicKey` for a public key that is not a point of the curve.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip32::ExtendedKey;
    ///
    /// let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
    /// let key = ExtendedKey::from_string(xprv).unwrap();
    /// assert!(key.is_private());
    /// ```
    pub fn from_string(s: &str) -> Result<Self> {
        // An extended key decodes to 78 serialized bytes and a four-byte
        // checksum; a longer Base58 string cannot be one.
        let decoded = from_base58_at_most(s, SERIALIZED_KEY_LEN + 4)?;

        // Should be 78 bytes (serialized) + 4 bytes (checksum), split below
        let Ok(decoded) = <[u8; SERIALIZED_KEY_LEN + 4]>::try_from(decoded.as_slice()) else {
            return Err(Error::InvalidExtendedKey(format!(
                "Invalid length: expected {}, got {}",
                SERIALIZED_KEY_LEN + 4,
                decoded.len()
            )));
        };

        let payload = &decoded[..SERIALIZED_KEY_LEN];
        let checksum = &decoded[SERIALIZED_KEY_LEN..];

        // Verify checksum
        let expected_checksum = sha256d(payload);
        if checksum != &expected_checksum[..4] {
            return Err(Error::InvalidChecksum);
        }

        // Parse fields
        let version: [u8; 4] = fixed_bytes(&decoded[0..4])?;
        let depth = decoded[4];
        let parent_fingerprint: [u8; 4] = fixed_bytes(&decoded[5..9])?;
        let child_number = u32::from_be_bytes(fixed_bytes(&decoded[9..13])?);
        let chain_code: [u8; 32] = fixed_bytes(&decoded[13..45])?;
        let key_data: [u8; 33] = fixed_bytes(&decoded[45..78])?;

        // Determine if private or public key
        let is_private = key_data[0] == 0x00;

        // Validate key
        validate_key_data(key_data, is_private)?;

        Ok(Self {
            version,
            depth,
            parent_fingerprint,
            child_number,
            chain_code,
            key: key_data,
            is_private,
        })
    }

    /// Serializes the extended key to Base58Check format.
    ///
    /// # Returns
    ///
    /// The Base58Check encoded string (xprv/xpub/tprv/tpub)
    fn serialize(&self) -> String {
        let mut data = Vec::with_capacity(SERIALIZED_KEY_LEN + 4);

        // version (4) || depth (1) || parent fingerprint (4) ||
        // child number (4) || chain code (32) || key data (33)
        data.extend_from_slice(&self.version);
        data.push(self.depth);
        data.extend_from_slice(&self.parent_fingerprint);
        data.extend_from_slice(&self.child_number.to_be_bytes());
        data.extend_from_slice(&self.chain_code);

        // The key data as held: 0x00 || key for a private key, the compressed
        // public key otherwise
        data.extend_from_slice(&self.key);

        // Add checksum
        let checksum = sha256d(&data);
        data.extend_from_slice(&checksum[..4]);

        to_base58(&data)
    }

    /// Derives a child extended key.
    ///
    /// # Arguments
    ///
    /// * `index` - The child index. Use `index + HARDENED_KEY_START` for hardened derivation.
    ///
    /// # Returns
    ///
    /// The derived child extended key
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Attempting hardened derivation from a public key
    /// - The derived key is invalid
    /// - Maximum depth (255) exceeded
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip32::{ExtendedKey, Network, HARDENED_KEY_START};
    ///
    /// let seed = [0u8; 32];
    /// let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
    ///
    /// // Normal derivation
    /// let child = master.derive_child(0).unwrap();
    ///
    /// // Hardened derivation
    /// let hardened = master.derive_child(0 + HARDENED_KEY_START).unwrap();
    /// ```
    pub fn derive_child(&self, index: u32) -> Result<Self> {
        // Check depth limit
        self.check_depth()?;

        let is_hardened = index >= HARDENED_KEY_START;

        // Hardened derivation requires private key
        if is_hardened && !self.is_private {
            return Err(Error::HardenedFromPublic);
        }

        // Build HMAC data
        let data = self.child_hmac_data(index, is_hardened)?;

        // I = HMAC-SHA512(chain_code, data)
        let hmac = sha512_hmac(&self.chain_code, &data);
        let (il, ir) = hmac.split_at(32);

        let (il_bytes, il_scalar) = split_il(il)?;

        // Child chain code is IR
        let child_chain_code: [u8; 32] = fixed_bytes(ir)?;

        // Derive child key
        let (child_key, child_is_private) = if self.is_private {
            // Private key derivation: child_key = (IL + parent_key) mod n.
            // The parent key is already a canonical non-zero scalar: every
            // `ExtendedKey` constructor validates its key into `[1, n)`, so this
            // re-read never fails for a constructed key; it keeps the scalar
            // addition total and answer-preserving.
            let parent_bytes: [u8; 32] = fixed_bytes(&self.key[1..33])?;
            let parent_scalar = canonical_nonzero_scalar(&parent_bytes).ok_or_else(|| {
                Error::InvalidExtendedKey("Invalid private key value".to_string())
            })?;
            let key = private_child_key(il_scalar, parent_scalar)?;
            (key, true)
        } else {
            // Public key derivation: child_key = point(IL) + parent_key
            let child_pubkey = self.public_child_key(il_bytes)?;

            (child_pubkey.to_compressed(), false)
        };

        // Parent fingerprint is first 4 bytes of HASH160(parent_pubkey)
        let parent_fp = self.child_parent_fp()?;

        Ok(Self {
            version: self.version,
            depth: self.depth + 1,
            parent_fingerprint: parent_fp,
            child_number: index,
            chain_code: child_chain_code,
            key: child_key,
            is_private: child_is_private,
        })
    }

    /// Refuses a key at depth 255, which has no child.
    fn check_depth(&self) -> Result<()> {
        if self.depth == 255 {
            return Err(Error::InvalidExtendedKey(
                "Cannot derive beyond depth 255".to_string(),
            ));
        }
        Ok(())
    }

    /// The parent fingerprint a child records: the first 4 bytes of
    /// HASH160 of this key's compressed public key.
    fn child_parent_fp(&self) -> Result<[u8; 4]> {
        let parent_pubkey = self.public_key_bytes()?;
        let parent_hash = hash160(&parent_pubkey);
        let parent_fp: [u8; 4] = fixed_bytes(&parent_hash[..4])?;
        Ok(parent_fp)
    }

    /// The data HMAC-SHA512 reads for the child at `index`: `0x00 || key ||
    /// index` for a hardened child, `public_key || index` for a normal one.
    fn child_hmac_data(&self, index: u32, is_hardened: bool) -> Result<Vec<u8>> {
        let mut data = Vec::with_capacity(37);

        if is_hardened {
            // Hardened: 0x00 || private_key || index
            data.push(0x00);
            data.extend_from_slice(&self.key[1..33]); // Skip leading 0x00
        } else {
            // Normal: public_key || index
            let pubkey_bytes = self.public_key_bytes()?;
            data.extend_from_slice(&pubkey_bytes);
        }
        data.extend_from_slice(&index.to_be_bytes());
        Ok(data)
    }

    /// The child public key `point(IL) + parent_key`.
    fn public_child_key(&self, il_bytes: [u8; 32]) -> Result<PublicKey> {
        let parent_pubkey = PublicKey::from_bytes(&self.key)?;

        // Compute G * IL
        let offset_point = PublicKey::from_scalar_mul_generator(&il_bytes)?;

        // Add to parent public key
        let child_pubkey = parent_pubkey.add(&offset_point)?;
        Ok(child_pubkey)
    }

    /// Derives an extended key using a BIP-32 path.
    ///
    /// # Arguments
    ///
    /// * `path` - The derivation path (e.g., "m/44'/0'/0'/0/0")
    ///
    /// # Path Format
    ///
    /// - `m` - Master key (optional for relative paths)
    /// - `/` - Separator
    /// - `N` - Normal child at index N
    /// - `N'` or `Nh` or `NH` - Hardened child at index N
    ///
    /// # Errors
    ///
    /// `Error::InvalidDerivationPath` for a component that is not a `u32` index
    /// (`Invalid index: an index text of N characters`) and for a hardened index at or above 2^31 (`Index
    /// overflow`); and each step's refusal of [`derive_child`](Self::derive_child),
    /// `Error::HardenedFromPublic` among them for a hardened step from a public key.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip32::{ExtendedKey, Network};
    ///
    /// let seed = [0u8; 32];
    /// let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
    ///
    /// // BIP-44 Bitcoin path
    /// let derived = master.derive_path("m/44'/0'/0'/0/0").unwrap();
    /// ```
    pub fn derive_path(&self, path: &str) -> Result<Self> {
        let path = path.trim();

        // Handle empty path
        if path.is_empty() || path == "m" || path == "M" {
            return Ok(self.clone());
        }

        // Parse path components
        let path = path
            .strip_prefix("m/")
            .or_else(|| path.strip_prefix("M/"))
            .or_else(|| path.strip_prefix('/'))
            .unwrap_or(path);

        let mut current = self.clone();

        for component in path.split('/') {
            let component = component.trim();
            if component.is_empty() {
                continue;
            }

            // Check for hardened notation
            let (index_str, hardened) = if component.ends_with('\'')
                || component.ends_with('h')
                || component.ends_with('H')
            {
                (&component[..component.len() - 1], true)
            } else {
                (component, false)
            };

            let refused = |n| format!("Invalid index: an index text of {n} characters");
            let index: u32 = index_str
                .parse()
                .map_err(|_| Error::InvalidDerivationPath(refused(index_str.chars().count())))?;

            let child_index = if hardened {
                index
                    .checked_add(HARDENED_KEY_START)
                    .ok_or_else(|| Error::InvalidDerivationPath("Index overflow".to_string()))?
            } else {
                index
            };

            current = current.derive_child(child_index)?;
        }

        Ok(current)
    }

    /// Returns the private key if this is a private extended key.
    ///
    /// # Returns
    ///
    /// The private key, or an error if this is a public extended key
    ///
    /// # Errors
    ///
    /// `Error::InvalidExtendedKey` for a public extended key (`Cannot extract
    /// private key from public extended key`). The key bytes held are read again
    /// by `PrivateKey::from_bytes`, whose refusals every constructor of this type
    /// has already made, so a key it built is not refused there.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip32::{ExtendedKey, Network};
    ///
    /// let seed = [0u8; 32];
    /// let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
    /// let private_key = master.private_key().unwrap();
    /// ```
    pub fn private_key(&self) -> Result<PrivateKey> {
        if !self.is_private {
            return Err(Error::InvalidExtendedKey(
                "Cannot extract private key from public extended key".to_string(),
            ));
        }

        PrivateKey::from_bytes(&self.key[1..33])
    }

    /// Returns the public key.
    ///
    /// For private extended keys, this computes the public key.
    /// For public extended keys, this returns the stored public key.
    ///
    /// # Errors
    ///
    /// None for a key this type built: the key bytes held are read again, by
    /// `PrivateKey::from_bytes` for a private key and `PublicKey::from_bytes` for
    /// a public one, and every constructor has already refused what they refuse
    /// (`Error::InvalidPrivateKey`, `Error::InvalidPublicKey`).
    pub fn public_key(&self) -> Result<PublicKey> {
        if self.is_private {
            let private_key = self.private_key()?;
            Ok(private_key.public_key())
        } else {
            PublicKey::from_bytes(&self.key)
        }
    }

    /// Converts a private extended key to a public extended key ("neutering").
    ///
    /// # Returns
    ///
    /// A public extended key derived from this private key.
    /// If this is already a public key, returns a clone.
    ///
    /// # Errors
    ///
    /// `Error::InvalidExtendedKey` (`Unknown version bytes`) for a private key
    /// whose version is neither the mainnet nor the testnet private version, as
    /// [`from_string`](Self::from_string) reads any version. A public key is
    /// returned as it is.
    ///
    /// # Example
    ///
    /// ```rust
    /// use bsv_rs::compat::bip32::{ExtendedKey, Network};
    ///
    /// let seed = [0u8; 32];
    /// let xprv = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
    /// let xpub = xprv.neuter().unwrap();
    ///
    /// assert!(!xpub.is_private());
    /// assert!(xpub.to_string().starts_with("xpub"));
    /// ```
    pub fn neuter(&self) -> Result<Self> {
        if !self.is_private {
            return Ok(self.clone());
        }

        let public_key = self.public_key()?;
        let pubkey_bytes = public_key.to_compressed();

        // Convert version bytes from private to public
        let version = match self.version {
            MAINNET_PRIVATE => MAINNET_PUBLIC,
            TESTNET_PRIVATE => TESTNET_PUBLIC,
            _ => {
                return Err(Error::InvalidExtendedKey(
                    "Unknown version bytes".to_string(),
                ))
            }
        };

        Ok(Self {
            version,
            depth: self.depth,
            parent_fingerprint: self.parent_fingerprint,
            child_number: self.child_number,
            chain_code: self.chain_code,
            key: pubkey_bytes,
            is_private: false,
        })
    }

    /// Returns whether this is a private extended key.
    #[must_use]
    pub fn is_private(&self) -> bool {
        self.is_private
    }

    /// Returns the depth in the derivation hierarchy.
    #[must_use]
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Returns the child number (index) of this key.
    #[must_use]
    pub fn child_number(&self) -> u32 {
        self.child_number
    }

    /// Returns the parent's fingerprint.
    #[must_use]
    pub fn parent_fingerprint(&self) -> [u8; 4] {
        self.parent_fingerprint
    }

    /// Returns the chain code.
    #[must_use]
    pub fn chain_code(&self) -> &[u8; 32] {
        &self.chain_code
    }

    /// Returns the fingerprint of this key (first 4 bytes of HASH160(pubkey)).
    ///
    /// # Errors
    ///
    /// None for a key this type built: the public key is computed from the key
    /// bytes held, which every constructor has already checked.
    pub fn fingerprint(&self) -> Result<[u8; 4]> {
        let pubkey_bytes = self.public_key_bytes()?;
        let hash = hash160(&pubkey_bytes);
        fixed_bytes(&hash[..4])
    }

    /// Returns the network this key is for.
    #[must_use]
    pub fn network(&self) -> Option<Network> {
        match self.version {
            MAINNET_PRIVATE | MAINNET_PUBLIC => Some(Network::Mainnet),
            TESTNET_PRIVATE | TESTNET_PUBLIC => Some(Network::Testnet),
            _ => None,
        }
    }

    /// Returns the Bitcoin address for this key.
    ///
    /// # Errors
    ///
    /// None for a key this type built: the public key is computed from the key
    /// bytes held, which every constructor has already checked.
    pub fn address(&self, mainnet: bool) -> Result<String> {
        let pubkey_bytes = self.public_key_bytes()?;
        let hash = hash160(&pubkey_bytes);
        let version = if mainnet { 0x00 } else { 0x6f };
        Ok(crate::primitives::encoding::to_base58_check(
            &hash,
            &[version],
        ))
    }

    /// Helper to get public key bytes.
    fn public_key_bytes(&self) -> Result<[u8; 33]> {
        if self.is_private {
            let private_key = self.private_key()?;
            Ok(private_key.public_key().to_compressed())
        } else {
            Ok(self.key)
        }
    }
}

#[path = "bip32_format.rs"]
mod format;

#[path = "bip32_helpers.rs"]
mod helpers;
pub use helpers::{
    derive_addresses_for_path, derive_public_keys_for_path, generate_hd_key,
    generate_key_pair_strings,
};

/// Generates a master extended key from a BIP-39 mnemonic.
///
/// # Arguments
///
/// * `mnemonic` - The BIP-39 mnemonic
/// * `passphrase` - Optional passphrase for seed derivation
/// * `network` - The network for version bytes
///
/// # Returns
///
/// A master extended key derived from the mnemonic's seed
///
/// # Errors
///
/// The refusals of [`ExtendedKey::new_master`] for the mnemonic's 64-byte seed:
/// `Error::InvalidExtendedKey` when the master key derived from it is not a
/// valid private key.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::bip32::{generate_hd_key_from_mnemonic, Network};
/// use bsv_rs::compat::bip39::Mnemonic;
///
/// let mnemonic = Mnemonic::from_phrase(
///     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
/// ).unwrap();
/// let master = generate_hd_key_from_mnemonic(&mnemonic, "", Network::Mainnet).unwrap();
/// ```
pub fn generate_hd_key_from_mnemonic(
    mnemonic: &super::bip39::Mnemonic,
    passphrase: &str,
    network: Network,
) -> Result<ExtendedKey> {
    let seed = mnemonic.to_seed(passphrase);
    ExtendedKey::new_master(&seed, network)
}

#[cfg(test)]
#[path = "bip32_vector4_tests.rs"]
mod vector4_tests;

#[cfg(test)]
#[path = "bip32_tests.rs"]
mod unit_tests;
