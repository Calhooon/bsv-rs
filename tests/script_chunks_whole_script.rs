//! The infallible accessors and every mutating door of `Script` answer for the
//! WHOLE script, whatever its length, exactly what `beta` answers: no default
//! ceiling shortens a script's chunks, its bytes after an edit, or its
//! push-only answer. A bound is a caller's (`Script::chunks_bounded`,
//! `PushDrop::decode_within`, a `Spend` budget) or the decoders' default, and
//! it declines; it never shortens a list and never leaves a partial cache.
//! And a bounded read of a script built by hand answers its chunks as built,
//! never re-read from its bytes.
//!
//! Every script here is built by this crate's writer or from one-byte opcodes,
//! so a script of more chunks than any default ceiling of the chunk budget
//! (about 1,000,000 chunks native, 2,000,000 on wasm32) stays small in bytes.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::script::op::{OP_0, OP_1, OP_CODESEPARATOR, OP_FALSE, OP_NOP, OP_RETURN};
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::{LockingScript, Script, ScriptChunk, ScriptResource};
use bsv_rs::Error;

/// More chunks than any default ceiling of the chunk budget, native or wasm32.
const PAST_EVERY_CEILING: usize = 2_100_000;

fn nops() -> Vec<u8> {
    vec![OP_NOP; PAST_EVERY_CEILING]
}

/// The accessors read every chunk: the length, the chunks, the ASM and the
/// bytes after a read are the whole script's. RED on a parse that truncates
/// past a default ceiling.
#[test]
fn the_accessors_answer_every_chunk_of_a_script_past_every_ceiling() {
    let bytes = nops();
    let script = Script::from_binary(&bytes).unwrap();
    assert_eq!(script.len(), PAST_EVERY_CEILING);
    assert!(!script.is_empty());
    assert_eq!(script.chunks().len(), PAST_EVERY_CEILING);
    assert_eq!(script.to_asm().split(' ').count(), PAST_EVERY_CEILING);
    assert_eq!(script.to_binary(), bytes);
    // A copy built from the chunks the accessor answers writes the same bytes.
    assert_eq!(
        Script::from_chunks(script.chunks().to_vec()).to_binary(),
        bytes
    );
}

/// The ASM of an `OP_RETURN` whose rest is more one-byte opcodes than any
/// default ceiling reads every opcode of the rest, through the rest's own
/// parse, never the hex fallback. RED on a rest parse under a default
/// ceiling.
#[test]
fn the_asm_of_an_op_return_rest_past_every_ceiling_reads_every_opcode() {
    let mut bytes = vec![OP_RETURN];
    bytes.extend(nops());
    let asm = Script::from_binary(&bytes).unwrap().to_asm();
    assert!(asm.starts_with("OP_RETURN OP_NOP"), "not the hex fallback");
    assert_eq!(asm.split(' ').count(), PAST_EVERY_CEILING + 1);
}

/// `is_push_only` is computed over every chunk: pushes alone are push-only,
/// one non-push opcode at the end is not. RED on a predicate that answers
/// false from the chunk count.
#[test]
fn is_push_only_is_computed_over_the_whole_script() {
    let pushes = vec![OP_0; PAST_EVERY_CEILING];
    assert!(Script::from_binary(&pushes).unwrap().is_push_only());
    let mut tail = pushes;
    tail.push(OP_NOP);
    assert!(!Script::from_binary(&tail).unwrap().is_push_only());
}

/// Every mutating door works on the whole script: none drops its tail. RED
/// on a parse that truncates past a default ceiling (each answer short by
/// about a million bytes there).
#[test]
fn every_mutating_door_keeps_the_whole_script() {
    let bytes = nops();

    let mut s = Script::from_binary(&bytes).unwrap();
    s.write_opcode(OP_1);
    let mut want = bytes.clone();
    want.push(OP_1);
    assert_eq!(s.to_binary(), want, "write_opcode");

    let mut s = Script::from_binary(&bytes).unwrap();
    s.write_bin(&[0xaa, 0xbb]);
    let mut want = bytes.clone();
    want.extend_from_slice(&[0x02, 0xaa, 0xbb]);
    assert_eq!(s.to_binary(), want, "write_bin");

    let mut s = Script::from_binary(&bytes).unwrap();
    s.write_number(16);
    let mut want = bytes.clone();
    want.push(0x60); // OP_16
    assert_eq!(s.to_binary(), want, "write_number");

    let mut s = Script::new();
    s.write_script(&Script::from_binary(&bytes).unwrap());
    assert_eq!(s.to_binary(), bytes, "write_script, the copied script");

    let mut s = Script::from_binary(&bytes).unwrap();
    s.write_script(&Script::from_binary(&[OP_1]).unwrap());
    let mut want = bytes.clone();
    want.push(OP_1);
    assert_eq!(s.to_binary(), want, "write_script, the receiving script");

    let mut with_sep = bytes.clone();
    with_sep.push(OP_CODESEPARATOR);
    let mut s = Script::from_binary(&with_sep).unwrap();
    s.remove_codeseparators();
    assert_eq!(s.to_binary(), bytes, "remove_codeseparators");

    let mut with_one = bytes.clone();
    with_one.push(OP_1);
    let mut s = Script::from_binary(&with_one).unwrap();
    s.find_and_delete(&Script::from_binary(&[OP_1]).unwrap());
    assert_eq!(s.to_binary(), bytes, "find_and_delete");

    let mut s = Script::from_binary(&bytes).unwrap();
    s.set_chunk_opcode(PAST_EVERY_CEILING - 1, OP_1);
    let mut want = bytes.clone();
    *want.last_mut().unwrap() = OP_1;
    assert_eq!(s.to_binary(), want, "set_chunk_opcode at the last chunk");

    let mut s = Script::from_binary(&bytes).unwrap();
    s.set_chunk_opcode(PAST_EVERY_CEILING, OP_1);
    let mut want = bytes;
    want.push(OP_1);
    assert_eq!(s.to_binary(), want, "set_chunk_opcode at the chunk count");
}

/// A bounded read of a script built by hand answers its chunks as built: it
/// never re-reads them from the bytes, which here fold the push into the
/// `OP_RETURN`. RED on a bounded door that re-parses a complete cache.
#[test]
fn a_bounded_read_keeps_a_hand_built_scripts_chunks() {
    let mut s = Script::new();
    s.write_opcode(OP_FALSE)
        .write_opcode(OP_RETURN)
        .write_bin(b"hi");
    let built = s.chunks().to_vec();
    let _ = s.to_binary();
    assert_eq!(s.len(), 3);
    assert_eq!(s.chunks_bounded(None).unwrap(), built);
    assert_eq!(s.chunks_bounded(Some(1_000)).unwrap(), built);
    assert_eq!(s.len(), 3, "the read leaves the chunks as built");
    assert_eq!(s.chunks(), built);

    let lock = LockingScript::from_script(s.clone());
    let _ = PushDrop::decode_within(&lock, None);
    assert_eq!(
        lock.as_script().chunks(),
        built,
        "a decoder leaves them too"
    );
}

/// A bounded read that declines leaves no partial cache: the accessors after
/// it read the whole script; and the decline is a resource limit, not a
/// shorter list.
#[test]
fn a_bounded_decline_leaves_no_partial_cache() {
    let bytes = nops();
    let s = Script::from_binary(&bytes).unwrap();
    match s.chunks_bounded(Some(1_000)) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
            assert_eq!(limit.limit, 1_000);
            assert!(limit.attempted > 1_000);
        }
        other => panic!(
            "a bounded read must decline, got {:?}",
            other.map(|c| c.len())
        ),
    }
    assert_eq!(s.len(), PAST_EVERY_CEILING);
    assert_eq!(s.to_binary(), bytes);
    // Declined again on the whole cache, by its count.
    assert!(matches!(
        s.chunks_bounded(Some(1_000)),
        Err(Error::ScriptResourceLimit(_))
    ));
}

/// A bounded read that is a script's first read fills the cache with the
/// chunks the accessor parses (the fold of a top-level `OP_RETURN`, a stray
/// `OP_ENDIF`, a cut push), and an edit after it starts from them.
#[test]
fn a_bounded_first_read_fills_what_the_accessor_parses_843d1() {
    let unit = core::mem::size_of::<ScriptChunk>();
    for bytes in [
        vec![0x00, 0x6a, 0x02, 0x68, 0x69],
        vec![0x68, 0x6a, 0x51],
        vec![0x63, 0x6a, 0x51, 0x68],
        vec![0x4c],
        vec![0x4e, 0xff, 0xff, 0xff, 0xff],
    ] {
        let want = Script::from_binary(&bytes).unwrap().chunks().to_vec();
        for limit in [None, Some(usize::MAX), Some(want.len() * unit)] {
            let s = Script::from_binary(&bytes).unwrap();
            assert_eq!(
                s.chunks_bounded(limit).unwrap(),
                want,
                "{bytes:02x?} {limit:?}"
            );
            assert_eq!(s.chunks(), &want[..], "the cache it filled");
            assert_eq!(s.to_binary(), bytes, "the bytes given");
            let (mut edited, mut twin) = (s.clone(), Script::from_binary(&bytes).unwrap());
            edited.write_opcode(OP_1);
            twin.write_opcode(OP_1);
            assert_eq!(edited.to_binary(), twin.to_binary(), "an edit after it");
        }
    }
}
