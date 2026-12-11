//! BIP-32's helpers: a master key from a random seed, the two texts of a key pair, keys on a path.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{ExtendedKey, Network, MAX_SEED_BYTES, MIN_SEED_BYTES};
use crate::error::{Error, Result};
use crate::primitives::ec::PublicKey;

/// Generates a random seed and creates a master extended key.
///
/// # Arguments
///
/// * `seed_length` - The seed length in bytes (16-64, 32 recommended)
/// * `network` - The network for version bytes
///
/// # Returns
///
/// A new master extended key generated from random entropy
///
/// # Errors
///
/// `InvalidExtendedKey` for a seed length outside 16 to 64 bytes; `CryptoError`
/// where the platform's random source refuses the draw
/// (`Failed to generate random seed: ...`).
pub fn generate_hd_key(seed_length: usize, network: Network) -> Result<ExtendedKey> {
    if !(MIN_SEED_BYTES..=MAX_SEED_BYTES).contains(&seed_length) {
        return Err(Error::InvalidExtendedKey(format!(
            "Seed length must be between {MIN_SEED_BYTES} and {MAX_SEED_BYTES} bytes, got {seed_length}"
        )));
    }

    let mut seed = vec![0u8; seed_length];
    crate::primitives::random::try_fill_worded(&mut seed, "Failed to generate random seed")?;

    ExtendedKey::new_master(&seed, network)
}

/// Generates a new HD keypair and returns the serialized (xpriv, xpub) strings.
///
/// This is a convenience function that generates a new random master key
/// and returns both the extended private key and extended public key as strings.
///
/// # Arguments
///
/// * `seed_length` - The seed length in bytes (16-64, 32 recommended)
/// * `network` - The network for version bytes (Mainnet or Testnet)
///
/// # Returns
///
/// A tuple of (`xpriv_string`, `xpub_string`)
///
/// # Errors
///
/// Returns an error if the seed length is invalid or key generation fails.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::bip32::{generate_key_pair_strings, Network};
///
/// let (xpriv, xpub) = generate_key_pair_strings(32, Network::Mainnet).unwrap();
/// assert!(xpriv.starts_with("xprv"));
/// assert!(xpub.starts_with("xpub"));
/// ```
pub fn generate_key_pair_strings(seed_length: usize, network: Network) -> Result<(String, String)> {
    let master = generate_hd_key(seed_length, network)?;
    let xpriv = master.to_string();
    let xpub = master.neuter()?.to_string();
    Ok((xpriv, xpub))
}

/// Derives multiple addresses from a base path, incrementing the last index.
///
/// Given a base path like "m/44'/0'/0'/0", this function derives addresses
/// for indices [start, start+count) appended to the base path.
///
/// # Arguments
///
/// * `key` - The extended key to derive from
/// * `base_path` - The base derivation path (e.g., "m/44'/0'/0'/0")
/// * `start` - The starting index
/// * `count` - The number of addresses to derive
/// * `mainnet` - Whether to generate mainnet (true) or testnet (false) addresses
///
/// # Returns
///
/// A vector of Bitcoin addresses
///
/// # Errors
///
/// Returns an error if derivation fails or the path is invalid.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::bip32::{derive_addresses_for_path, ExtendedKey, Network};
///
/// let seed = [0u8; 32];
/// let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
///
/// // Derive 10 addresses starting from index 0
/// let addresses = derive_addresses_for_path(&master, "m/44'/0'/0'/0", 0, 10, true).unwrap();
/// assert_eq!(addresses.len(), 10);
/// ```
pub fn derive_addresses_for_path(
    key: &ExtendedKey,
    base_path: &str,
    start: u32,
    count: u32,
    mainnet: bool,
) -> Result<Vec<String>> {
    // First derive to the base path
    let base_key = key.derive_path(base_path)?;

    let mut addresses = Vec::with_capacity(count as usize);
    for i in 0..count {
        let index = start.checked_add(i).ok_or_else(|| {
            Error::InvalidDerivationPath("Index overflow during address derivation".to_string())
        })?;
        let child = base_key.derive_child(index)?;
        addresses.push(child.address(mainnet)?);
    }

    Ok(addresses)
}

/// Derives multiple public keys from a base path, incrementing the last index.
///
/// Given a base path like "m/44'/0'/0'/0", this function derives public keys
/// for indices [start, start+count) appended to the base path.
///
/// # Arguments
///
/// * `key` - The extended key to derive from
/// * `base_path` - The base derivation path (e.g., "m/44'/0'/0'/0")
/// * `start` - The starting index
/// * `count` - The number of public keys to derive
///
/// # Returns
///
/// A vector of public keys
///
/// # Errors
///
/// Returns an error if derivation fails or the path is invalid.
///
/// # Example
///
/// ```rust
/// use bsv_rs::compat::bip32::{derive_public_keys_for_path, ExtendedKey, Network};
///
/// let seed = [0u8; 32];
/// let master = ExtendedKey::new_master(&seed, Network::Mainnet).unwrap();
///
/// // Derive 5 public keys starting from index 0
/// let pubkeys = derive_public_keys_for_path(&master, "m/44'/0'/0'/0", 0, 5).unwrap();
/// assert_eq!(pubkeys.len(), 5);
/// ```
pub fn derive_public_keys_for_path(
    key: &ExtendedKey,
    base_path: &str,
    start: u32,
    count: u32,
) -> Result<Vec<PublicKey>> {
    // First derive to the base path
    let base_key = key.derive_path(base_path)?;

    let mut pubkeys = Vec::with_capacity(count as usize);
    for i in 0..count {
        let index = start.checked_add(i).ok_or_else(|| {
            Error::InvalidDerivationPath("Index overflow during public key derivation".to_string())
        })?;
        let child = base_key.derive_child(index)?;
        pubkeys.push(child.public_key()?);
    }

    Ok(pubkeys)
}
