//! The push-only predicate is computed over every chunk of the WHOLE script,
//! whatever its length: past the decoders' default chunk ceiling an all-push
//! prefix before a later non-push opcode is not push-only, and a script of
//! pushes alone is push-only, as `beta` answers both. Within the ceiling every
//! ordinary script's answer is unchanged.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::{LockingScript, UnlockingScript};

// The default chunk-header ceiling (DEFAULT_CHUNK_HEADER_LIMIT) is 32 MB; on the
// native test host that is ~1,000,000 chunks. A prefix of opcode-only pushes past
// it, followed by one non-push opcode a truncating parse would drop.
const OP_0: u8 = 0x00; // an opcode-only push (<= OP_16), one chunk per byte
const OP_NOP: u8 = 0x61; // not a push (> OP_16)
const PAST_DEFAULT_PUSHES: usize = 1_100_000;

fn all_push_prefix_then_non_push() -> Vec<u8> {
    let mut bytes = vec![OP_0; PAST_DEFAULT_PUSHES];
    bytes.push(OP_NOP);
    bytes
}

/// Green on `beta`, which parsed whole; RED with a parse that truncates past
/// the default ceiling and no count check: the prefix alone is all pushes,
/// the whole script is NOT push-only (it ends in a non-push opcode).
#[test]
fn an_all_push_prefix_past_the_chunk_ceiling_is_not_push_only_on_a_locking_script() {
    let script = LockingScript::from_binary(&all_push_prefix_then_non_push()).unwrap();
    assert!(
        !script.is_push_only(),
        "a script ending in a non-push opcode is not push-only, however long"
    );
}

/// A script of pushes alone past the default ceiling IS push-only, computed
/// over every chunk, as `beta` answers it. RED on a predicate that infers a
/// truncation from the chunk count and answers false.
#[test]
fn an_all_push_script_past_the_chunk_ceiling_is_push_only() {
    let bytes = vec![OP_0; PAST_DEFAULT_PUSHES];
    assert!(LockingScript::from_binary(&bytes).unwrap().is_push_only());
    assert!(UnlockingScript::from_binary(&bytes).unwrap().is_push_only());
}

/// The same for the unlocking-script door (the public wrapper on the unlocking
/// script), which delegates to the same predicate.
#[test]
fn an_all_push_prefix_past_the_chunk_ceiling_is_not_push_only_on_an_unlocking_script() {
    let script = UnlockingScript::from_binary(&all_push_prefix_then_non_push()).unwrap();
    assert!(
        !script.is_push_only(),
        "a script ending in a non-push opcode is not push-only, however long"
    );
}

/// An ordinary push-only script within the ceiling is unchanged.
#[test]
fn an_ordinary_push_only_script_stays_push_only() {
    // OP_1 OP_2 OP_3, all <= OP_16.
    let script = LockingScript::from_binary(&[0x51, 0x52, 0x53]).unwrap();
    assert!(script.is_push_only());
}

/// An ordinary script carrying a non-push opcode within the ceiling is unchanged.
#[test]
fn an_ordinary_script_with_a_non_push_opcode_is_not_push_only() {
    // OP_1 OP_NOP.
    let script = LockingScript::from_binary(&[0x51, OP_NOP]).unwrap();
    assert!(!script.is_push_only());
}
