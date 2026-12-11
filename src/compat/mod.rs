//! # BSV SDK Compatibility Module
//!
//! This module provides compatibility implementations for various Bitcoin standards
//! that are commonly used but not part of the core BSV protocol.
//!
//! ## Submodules
//!
//! - **base58**: Base58 encoding/decoding (Bitcoin alphabet)
//! - **bip32**: BIP-32 Hierarchical Deterministic (HD) key derivation
//! - **bip39**: BIP-39 mnemonic phrase generation and seed derivation
//! - **bsm**: Bitcoin Signed Message signing and verification
//! - **ecies**: ECIES encryption (Electrum and Bitcore variants)
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

// The private modules first: `public_surface.py` reads an inner attribute into
// the line of the item after it when that item is public.
mod ecies_bounds;
mod ecies_envelope;

pub mod base58;
pub mod bip32;
pub mod bip39;
pub mod bsm;
pub mod ecies;

// Re-exports for convenience
pub use bip32::{
    derive_addresses_for_path, derive_public_keys_for_path, generate_hd_key,
    generate_hd_key_from_mnemonic, generate_key_pair_strings, ExtendedKey, Network,
    HARDENED_KEY_START,
};
pub use bip39::{Language, Mnemonic, WordCount};
