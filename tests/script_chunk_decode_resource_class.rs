//! The token decoders' refusal of a many-opcode script is the
//! chunk-materialisation RESOURCE class ([`Error::ScriptResourceLimit`]), not a
//! "malformed token" verdict: a caller must tell "declined on a budget" from
//! "this is not a valid token". Remove the budget (a `usize::MAX` chunk ceiling)
//! and the decoder materialises the whole vector and returns the ordinary parse
//! error instead; this pins the class.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::{LockingScript, ScriptResource};
use bsv_rs::Error;

#[test]
fn a_pushdrop_decode_of_a_many_opcode_script_declines_in_the_resource_class() {
    // Twice the chunks the decoders' 32 MB default holds on this target, the budget
    // charging `size_of::<ScriptChunk>()` a chunk: 2,000,000 OP_NOPs where pointers
    // are 64 bits wide, 4,000,000 where they are 32.
    let past = 32_000_000 / core::mem::size_of::<bsv_rs::script::ScriptChunk>() * 2;
    let script = LockingScript::from_binary(&vec![0x61u8; past]).unwrap();
    match PushDrop::decode(&script) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("expected a chunk-materialisation resource decline, got {other:?}"),
    }
}

/// More one-byte opcodes than the decoders' default chunk ceiling, native
/// (about 1,000,000) and on wasm32 (about 2,000,000).
#[cfg(any(feature = "overlay", feature = "registry"))]
const PAST_EVERY_CEILING: usize = 2_100_000;

/// A locking script of [`PAST_EVERY_CEILING`] `OP_NOP`s, written by this
/// crate's writer and read back from its bytes, so it holds no chunks yet.
#[cfg(any(feature = "overlay", feature = "registry"))]
fn many_opcodes() -> LockingScript {
    let mut written = bsv_rs::script::Script::new();
    for _ in 0..PAST_EVERY_CEILING {
        written.write_opcode(bsv_rs::script::op::OP_NOP);
    }
    LockingScript::from_binary(&written.to_binary()).unwrap()
}

/// Three `OP_NOP`s: the same refusal's ground, under every ceiling.
#[cfg(any(feature = "overlay", feature = "registry"))]
fn few_opcodes() -> LockingScript {
    LockingScript::from_binary(&[bsv_rs::script::op::OP_NOP; 3]).unwrap()
}

/// After the door's decline the script holds no chunks: a bounded read walks
/// the bytes again and declines at the crossing chunk, never answering the
/// whole count from a cache the door left behind.
#[cfg(any(feature = "overlay", feature = "registry"))]
fn assert_not_read_whole(script: &LockingScript) {
    let unit = core::mem::size_of::<bsv_rs::script::ScriptChunk>() as u64;
    let Err(Error::ScriptResourceLimit(limit)) =
        script.as_script().chunks_bounded(Some(32_000_000))
    else {
        panic!("expected a decline");
    };
    assert!(
        limit.attempted <= 32_000_000 + unit,
        "read whole: {}",
        limit.attempted
    );
}

/// A caller's larger limit (here none) reads every chunk, the first with no
/// data: the ground of the refusal the door answers under the ceiling.
#[cfg(any(feature = "overlay", feature = "registry"))]
fn assert_whole_under_a_larger_limit(script: &LockingScript) {
    let chunks = script.as_script().chunks_bounded(None).unwrap();
    assert_eq!(chunks.len(), PAST_EVERY_CEILING);
    assert!(chunks[0].data.is_none());
}

/// The overlay admin-token door returns the decoder's resource decline in
/// its own class, never as an invalid advertisement; a caller's larger limit
/// (here none) reads every chunk, and under the ceiling the door answers the
/// refusal it answered before the chunk budget. RED while the door mapped
/// every decode error to an advertisement refusal.
#[cfg(feature = "overlay")]
#[test]
fn the_overlay_admin_token_door_declines_a_many_opcode_script_in_the_resource_class() {
    use bsv_rs::overlay::decode_and_verify_overlay_admin_token;
    let script = many_opcodes();
    match decode_and_verify_overlay_admin_token(&script, None) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("expected a resource decline, got {other:?}"),
    }
    assert_not_read_whole(&script);
    assert_whole_under_a_larger_limit(&script);
    assert_eq!(
        decode_and_verify_overlay_admin_token(&few_opcodes(), None).unwrap_err(),
        Error::OverlayError("script.chunks[0].data must have value".into())
    );
}

/// The registry door returns the decoder's resource decline in its own
/// class, and reads the declined script under the same ceiling to build no
/// refusal; a caller's larger limit (here none) reads every chunk, and under
/// the ceiling the door answers the refusal it answered before. RED while the
/// refusal's words were built from a whole, unbounded read of the script.
#[cfg(feature = "registry")]
#[test]
fn the_registry_token_door_declines_a_many_opcode_script_in_the_resource_class() {
    use bsv_rs::registry::{decode_and_verify_registry_token, DefinitionType};
    let script = many_opcodes();
    match decode_and_verify_registry_token(DefinitionType::Basket, &script) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("expected a resource decline, got {other:?}"),
    }
    assert_not_read_whole(&script);
    assert_whole_under_a_larger_limit(&script);
    assert_eq!(
        decode_and_verify_registry_token(DefinitionType::Basket, &few_opcodes()).unwrap_err(),
        Error::RegistryError("script.chunks[0].data must have value".into())
    );
}
