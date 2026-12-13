//! The PushDrop lock with the key's bytes as given (#545).
//!
//! The reference's `lock` pushes the wallet's `getPublicKey` answer as the
//! wallet returned it, `toArray(publicKey, 'hex')` under the opcode
//! `publicKey.length / 2` (`ts-stack@edf6e03`
//! `packages/sdk/src/script/templates/PushDrop.ts:158-175`): a compressed key
//! as 33 bytes, an uncompressed (`04`) or hybrid (`06`/`07`) key as 65, never
//! re-encoded. The five wallet sites lock through `PushDrop::lock_with_wallet`
//! (#816), the one caller of [`read_wallet_key`]. One residue, stated: for an
//! odd-length key text the reference's opcode is
//! `length / 2` truncated by its writer (`0x20` before 33 bytes, a script
//! whose first push is cut), where this crate writes the 33 bytes' own push.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::pushdrop::{LockPosition, PushDrop};
use crate::script::op::OP_CHECKSIG;
use crate::script::{LockingScript, ScriptChunk};

impl PushDrop {
    /// Creates the locking script with `key_bytes` pushed as the key, as
    /// given, where [`lock`](Self::lock) pushes `locking_public_key`
    /// compressed: the reference's `lock` pushes the wallet's key as the
    /// wallet returned it (`PushDrop.ts:168-169`, #545). The fields, the drops
    /// and the lock position are [`lock`](Self::lock)'s. Crate-visible: the
    /// reference has one `lock`, taking the key as text, so this is a port
    /// helper for the wallet sites, not a second public constructor.
    pub(crate) fn lock_with_key_bytes(&self, key_bytes: &[u8]) -> LockingScript {
        // One list sized once: the key's push and CHECKSIG, a chunk per field
        // and a DROP or 2DROP per two fields, in the script's own order.
        let count = self.fields.len();
        let mut chunks = Vec::with_capacity(2 + count + count.div_ceil(2));
        let push_lock = |chunks: &mut Vec<ScriptChunk>| {
            chunks.push(ScriptChunk::new_push(key_bytes.to_vec()));
            chunks.push(ScriptChunk::new_opcode(OP_CHECKSIG));
        };
        let before = match self.lock_position {
            LockPosition::Before => true,
            LockPosition::After => false,
        };
        if before {
            push_lock(&mut chunks);
        }
        chunks.extend(
            self.fields
                .iter()
                .map(|field| Self::create_minimally_encoded_chunk(field)),
        );
        Self::add_drop_operations(&mut chunks, count);
        if !before {
            push_lock(&mut chunks);
        }
        LockingScript::from_chunks(chunks)
    }
}

/// A wallet's `getPublicKey` answer read: the key and the bytes its text
/// decodes to.
#[cfg(feature = "wallet")]
pub(crate) struct WalletKey {
    key: crate::primitives::PublicKey,
    bytes: Vec<u8>,
}

/// Reads a wallet's key text: `PublicKey::from_hex` (its refusal unchanged),
/// then the bytes by the reference's `toArray(_, 'hex')` (#545). The
/// reference decodes the text at `PushDrop.ts:166-172`, before it asks any
/// signature, so `lock_with_wallet` reads it here, before `createSignature`
/// (#782's fold).
#[cfg(feature = "wallet")]
pub(crate) fn read_wallet_key(key_hex: &str) -> crate::Result<WalletKey> {
    let key = crate::primitives::PublicKey::from_hex(key_hex)?;
    let bytes = crate::primitives::ec::public_key_forms::reference_hex(key_hex)?;
    Ok(WalletKey { key, bytes })
}

#[cfg(feature = "wallet")]
impl WalletKey {
    /// The PushDrop of `fields` at `position`, the key pushed as the bytes
    /// read.
    pub(crate) fn lock(self, fields: Vec<Vec<u8>>, position: LockPosition) -> LockingScript {
        PushDrop::new(self.key, fields)
            .with_position(position)
            .lock_with_key_bytes(&self.bytes)
    }
}

#[cfg(test)]
#[path = "pushdrop_key_bytes_545_tests.rs"]
mod key_bytes_545_tests;
