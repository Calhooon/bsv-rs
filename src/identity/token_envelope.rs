//! The canonical signed two-field PushDrop the reference's identity token
//! and contact token are (#327, #544): `assertCanonicalIdentityTokenScript`
//! (`ts-stack@edf6e03` `IdentityClient.ts:123-147`) and
//! `assertCanonicalSignedPushDrop` (`ContactsManager.ts:218-241`), the same
//! five chunks.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::LockingScript;

/// The opcode a canonical push of `len` bytes opens with
/// (`identityPushOpcode`, `IdentityClient.ts:123-128`; `pushOpcode`,
/// `ContactsManager.ts:218-223`).
#[allow(
    clippy::cast_possible_truncation,
    reason = "push length below opcode bound"
)]
fn push_opcode(len: usize) -> u8 {
    match len {
        0..=75 => len as u8,
        76..=0xff => 0x4c,
        0x100..=0xffff => 0x4d,
        _ => 0x4e,
    }
}

/// The key pushed, `OP_CHECKSIG`, the two fields each pushed by its
/// canonical opcode, `OP_2DROP`, and nothing else; `fields` are the two the
/// decode read.
pub(super) fn is_canonical_signed_pushdrop(script: &LockingScript, fields: &[Vec<u8>]) -> bool {
    let ([data, signature], [key, checksig, data_push, signature_push, drop]) =
        (fields, script.chunks())
    else {
        return false;
    };
    key.op == 33
        && key.data.as_ref().is_some_and(|d| d.len() == 33)
        && checksig.op == 0xac
        && data_push.op == push_opcode(data.len())
        && signature_push.op == push_opcode(signature.len())
        && drop.op == 0x6d
}
