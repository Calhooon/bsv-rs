//! Script templates for common transaction types.
//!
//! This module provides high-level APIs for creating and spending common
//! Bitcoin script patterns. Templates handle the details of script construction
//! and signing, making it easy to work with standard transaction types.
//!
//! # Available Templates
//!
//! - [`P2PKH`] - Pay-to-Public-Key-Hash (most common)
//! - [`RPuzzle`] - R-Puzzle (knowledge-based locking using ECDSA K-value)
//! - [`PushDrop`] - Data envelope with embedded fields and P2PK lock
//!
//! # Example: P2PKH
//!
//! ```rust,ignore
//! use bsv_rs::script::templates::P2PKH;
//! use bsv_rs::script::template::{ScriptTemplate, SignOutputs, SigningContext};
//! use bsv_rs::primitives::ec::PrivateKey;
//!
//! let private_key = PrivateKey::random();
//! let pubkey_hash = private_key.public_key().hash160();
//!
//! // Create locking script
//! let template = P2PKH::new();
//! let locking = template.lock(&pubkey_hash)?;
//!
//! // Or from an address
//! let locking = P2PKH::lock_from_address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")?;
//!
//! // Create unlock and sign
//! let unlock = P2PKH::unlock(&private_key, SignOutputs::All, false);
//! let unlocking = unlock.sign(&context)?;
//! ```
//!
//! # Example: R-Puzzle
//!
//! ```rust,ignore
//! use bsv_rs::script::templates::{RPuzzle, RPuzzleType};
//! use bsv_rs::script::template::{ScriptTemplate, SignOutputs};
//! use bsv_rs::primitives::ec::PrivateKey;
//! use bsv_rs::primitives::BigNumber;
//!
//! // Generate a random K value
//! let k = BigNumber::from_bytes_be(&random_bytes);
//! let r_value = RPuzzle::compute_r_from_k(&k)?;
//!
//! // Create locking script (raw R value)
//! let template = RPuzzle::new(RPuzzleType::Raw);
//! let locking = template.lock(&r_value)?;
//!
//! // Or use hashed R value (smaller script)
//! let template = RPuzzle::new(RPuzzleType::Hash160);
//! let r_hash = bsv_rs::primitives::hash160(&r_value);
//! let locking = template.lock(&r_hash)?;
//!
//! // Unlock using the K value
//! let private_key = PrivateKey::random();
//! let unlock = RPuzzle::unlock(&k, &private_key, SignOutputs::All, false);
//! let unlocking = unlock.sign(&context)?;
//! ```
//!
//! # Example: PushDrop
//!
//! ```rust,ignore
//! use bsv_rs::script::templates::{PushDrop, LockPosition};
//! use bsv_rs::primitives::ec::PrivateKey;
//!
//! let private_key = PrivateKey::random();
//! let public_key = private_key.public_key();
//!
//! // Create with embedded token data
//! let fields = vec![
//!     b"BSV20".to_vec(),
//!     b"transfer".to_vec(),
//!     b"1000".to_vec(),
//! ];
//!
//! // Lock-before pattern (default)
//! let pushdrop = PushDrop::new(public_key.clone(), fields.clone());
//! let locking = pushdrop.lock();
//!
//! // Lock-after pattern
//! let pushdrop = PushDrop::new(public_key, fields)
//!     .with_position(LockPosition::After);
//! let locking = pushdrop.lock();
//!
//! // Decode a PushDrop script
//! let decoded = PushDrop::decode(&locking)?;
//! ```

pub mod multisig;
pub mod p2pk;
pub mod p2pkh;
pub mod pushdrop;
pub(crate) mod pushdrop_key_bytes;
mod pushdrop_reference_read;
// The reference's wallet-aware `PushDrop.lock` (#782): it asks a
// `WalletInterface`, so it stands on `wallet`.
#[cfg(feature = "wallet")]
mod pushdrop_wallet;
// The reference's wallet-aware `PushDrop.unlock` (#803), on `wallet` as the
// lock's door is.
#[cfg(feature = "wallet")]
mod pushdrop_wallet_unlock;
// Its six callers (#537) all stand on `overlay`; a slice without it would
// carry dead code (`ci.yml`'s clippy on each slice alone).
#[cfg(feature = "overlay")]
pub(crate) mod pushdrop_position;
pub mod rpuzzle;

// Re-export main types
pub use multisig::Multisig;
pub use p2pk::P2PK;
pub use p2pkh::P2PKH;
pub use pushdrop::{LockPosition, PushDrop};
#[cfg(feature = "wallet")]
pub use pushdrop_wallet_unlock::PushDropWalletUnlock;
pub use rpuzzle::{RPuzzle, RPuzzleType};

use crate::primitives::bsv::TransactionSignature;
use crate::primitives::ec::PrivateKey;
use crate::script::template::{
    compute_sighash_scope, create_transaction_signature, ScriptTemplateUnlock, SignOutputs,
    SigningContext,
};
use crate::script::{Script, UnlockingScript};

/// The unlocking script of a lock that holds its key: the signature in
/// checksig form, pushed alone.
fn signature_alone(tx_sig: &TransactionSignature, _key: &PrivateKey) -> UnlockingScript {
    let mut script = Script::new();
    script.write_bin(&tx_sig.to_checksig_format());
    UnlockingScript::from_script(script)
}

/// Signs `sighash` with `key` under `scope` and writes the unlocking script
/// by `write`: the one signing step of the key templates' two doors.
///
/// `write` is how a key template's unlocking script is written from its
/// signature: [`signature_alone`] where the lock holds the key (P2PK,
/// PushDrop), or the signature and the compressed public key (P2PKH). A
/// template names it as a function item, which has no size: a closure that
/// holds it is no larger for it, where a function pointer is a word more.
fn sign_sighash(
    key: &PrivateKey,
    sighash: &[u8; 32],
    scope: u32,
    write: impl Fn(&TransactionSignature, &PrivateKey) -> UnlockingScript,
) -> crate::Result<UnlockingScript> {
    let tx_sig = create_transaction_signature(key, sighash, scope)?;
    Ok(write(&tx_sig, key))
}

/// A key template's `unlock`: the input's sighash computed from the context
/// under the scope `sign_outputs` and `anyone_can_pay` give, signed with
/// `key` and written by `write`, with `estimate` as the length estimate.
///
/// A template names its writer as a function item and its estimate as a
/// closure that captures nothing, neither of which has a size: the estimate
/// boxed is no block, and the signing closure holds the key and the scope
/// alone. So the template built is one block on the heap, as each template's
/// own closures were (`tests/script_template_unlock_heap_1328.rs`).
fn key_unlock(
    private_key: &PrivateKey,
    sign_outputs: SignOutputs,
    anyone_can_pay: bool,
    write: impl Fn(&TransactionSignature, &PrivateKey) -> UnlockingScript + Send + Sync + 'static,
    estimate: impl Fn() -> usize + Send + Sync + 'static,
) -> ScriptTemplateUnlock {
    let key = private_key.clone();
    let scope = compute_sighash_scope(sign_outputs, anyone_can_pay);

    ScriptTemplateUnlock::new(
        move |context: &SigningContext<'_>| {
            let sighash = context.compute_sighash(scope)?;
            sign_sighash(&key, &sighash, scope, &write)
        },
        estimate,
    )
}

/// A key template's `sign_with_sighash`: `sighash` signed with `private_key`
/// under the scope `sign_outputs` and `anyone_can_pay` give, written by
/// `write`.
fn key_sign_with_sighash(
    private_key: &PrivateKey,
    sighash: &[u8; 32],
    sign_outputs: SignOutputs,
    anyone_can_pay: bool,
    write: impl Fn(&TransactionSignature, &PrivateKey) -> UnlockingScript,
) -> crate::Result<UnlockingScript> {
    let scope = compute_sighash_scope(sign_outputs, anyone_can_pay);
    sign_sighash(private_key, sighash, scope, write)
}
