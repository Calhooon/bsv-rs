//! The decoder's default chunk-header ceiling is a DIFFER-on-purpose bound on
//! the decoded form's MEMORY, orders of magnitude above every canonical token, and
//! a public per-call form raises, lowers or removes it (so a caller with memory
//! reads a token's chunks with no ceiling); and the infallible
//! accessors read the whole script (no default ceiling, no shorter view): a
//! bound is the caller's (`chunks_bounded`, `decode_within`) or the decoders'
//! default, and it declines, never truncates.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::script::chunk::ScriptChunk;
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::{LockingScript, ScriptResource};
use bsv_rs::Error;

fn key() -> bsv_rs::primitives::ec::PublicKey {
    PrivateKey::from_bytes(&[7u8; 32]).unwrap().public_key()
}

/// The default decoder's chunk-header ceiling (`DEFAULT_CHUNK_HEADER_LIMIT)`: 32 MB.
const DEFAULT_CEILING: usize = 32_000_000;

/// The chunks the default ceiling holds on this target: the budget charges
/// `size_of::<ScriptChunk>()` a chunk (32 bytes where pointers are 64 bits wide,
/// so 1,000,000; 16 where they are 32, so 2,000,000).
fn chunks_at_the_default() -> usize {
    DEFAULT_CEILING / core::mem::size_of::<ScriptChunk>()
}

/// A token's field count past the default ceiling: 1.1 times the chunks it holds
/// (1,100,000 on a 64-bit target), each empty field one chunk beside the drops.
fn past_default_fields() -> usize {
    chunks_at_the_default() / 10 * 11
}

/// a token of 200 fields is ADMITTED at the default (its piece
/// count is orders of magnitude below the ceiling).
#[test]
fn a_token_of_two_hundred_fields_decodes_at_the_default() {
    let fields: Vec<Vec<u8>> = (0..200u32).map(|i| i.to_le_bytes().to_vec()).collect();
    let script = PushDrop::new(key(), fields).lock();
    let decoded = PushDrop::decode(&script).expect("200-field token admitted at the default");
    assert_eq!(decoded.fields.len(), 200);
}

/// a token with a single 2 MiB field is ADMITTED at the default
/// (the push DATA is uncharged, only the piece count is bounded, so a token
/// whose one field is large by rule parses whatever its length).
#[test]
fn a_token_with_a_single_two_mib_field_decodes_at_the_default() {
    let field = vec![0xABu8; 2 * 1024 * 1024];
    let script = PushDrop::new(key(), vec![field]).lock();
    let decoded = PushDrop::decode(&script).expect("2 MiB-field token admitted at the default");
    assert_eq!(decoded.fields.len(), 1);
    assert_eq!(decoded.fields[0].len(), 2 * 1024 * 1024);
}

/// a token PAST the default ceiling is DECLINED in the
/// resource class (never "not a token", never truncated) at the default decode.
#[test]
fn a_token_past_the_default_declines_in_the_resource_class() {
    let fields: Vec<Vec<u8>> = vec![Vec::new(); past_default_fields()];
    let script = PushDrop::new(key(), fields).lock();
    match PushDrop::decode(&script) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("expected a resource decline past the default, got {other:?}"),
    }
}

/// the public per-call form ADMITS the same token past the
/// default (reading the token's chunks with no ceiling); the chunk
/// materialisation is no longer the thing that refuses it.
#[test]
fn a_token_past_the_default_is_admitted_through_the_per_call_form() {
    let fields: Vec<Vec<u8>> = vec![Vec::new(); past_default_fields()];
    let script = PushDrop::new(key(), fields).lock();
    // `None` removes the bound; the decode is no longer a resource decline
    // (Ok, or an ordinary token-structure verdict, never a resource decline).
    assert!(
        !matches!(
            PushDrop::decode_within(&script, None),
            Err(Error::ScriptResourceLimit(_))
        ),
        "the per-call form must not decline on the chunk budget"
    );
    // A caller may also RAISE it to a figure above the token and get the same.
    assert!(
        !matches!(
            PushDrop::decode_within(&script, Some(256_000_000)),
            Err(Error::ScriptResourceLimit(_))
        ),
        "a raised ceiling must admit this token"
    );
    // And a caller may LOWER it below the token and get a clean resource decline.
    match PushDrop::decode_within(&script, Some(1_000_000)) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("a lowered ceiling must decline in the resource class, got {other:?}"),
    }
}

/// The public bounded sibling `Script::chunks_bounded` declines at a `Some`
/// ceiling and reads the whole vector at `None` (an uncapped read).
#[test]
fn chunks_bounded_declines_at_some_and_reads_whole_at_none() {
    // OP_NOP x 1.5 times the default ceiling's chunks (1.5M on a 64-bit target).
    let bytes = vec![0x61u8; chunks_at_the_default() / 2 * 3];
    let script = LockingScript::from_binary(&bytes).unwrap();
    // Some(default): a clean resource decline, not a truncation.
    match script.as_script().chunks_bounded(Some(DEFAULT_CEILING)) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("a bounded read must decline past its ceiling, got {other:?}"),
    }
    // None: reads every chunk (an uncapped read).
    let whole = script
        .as_script()
        .chunks_bounded(None)
        .expect("an unbounded read reads the whole script");
    assert_eq!(whole.len(), bytes.len());
}

/// The infallible `chunks()` reads the WHOLE script, as it did before the
/// chunk budget: a script past the decoders' default ceiling answers every
/// chunk, no shorter list, and no template check matches it.
#[test]
fn the_accessor_reads_the_whole_script_past_the_default_ceiling() {
    let bytes = vec![0x61u8; chunks_at_the_default() / 2 * 3]; // OP_NOP x 1.5 times the ceiling
    let script = LockingScript::from_binary(&bytes).unwrap();
    assert_eq!(script.as_script().chunks().len(), bytes.len());
    assert!(
        !script.as_script().is_p2pkh()
            && !script.as_script().is_push_only()
            && script.as_script().is_multisig().is_none()
    );
    assert_eq!(script.as_script().to_binary(), bytes);
}

/// A whole read by the accessor does not let a later bounded door answer:
/// the token decoder still declines in the resource class at its default
/// ceiling, and the unbounded read answers the same whole script.
#[test]
fn a_read_by_the_accessor_does_not_lift_the_decoders_ceiling() {
    // OP_NOP x twice the default ceiling's chunks (2M on a 64-bit target).
    let bytes = vec![0x61u8; chunks_at_the_default() * 2];
    let script = LockingScript::from_binary(&bytes).unwrap();
    assert_eq!(script.as_script().chunks().len(), bytes.len());
    assert!(
        matches!(
            PushDrop::decode(&script),
            Err(Error::ScriptResourceLimit(_))
        ),
        "the decoder must decline past its default ceiling whatever was read before"
    );
    assert_eq!(
        script.as_script().chunks_bounded(None).unwrap().len(),
        bytes.len()
    );
}

/// The exact ceiling edge: a chunk count whose header memory is EXACTLY the
/// budget is admitted; one more declines. Guards the `header_mem > header_budget`
/// comparison in `Script::chunks_within` (src/script/script.rs): a `>=` there
/// would decline the exact-boundary script.
#[test]
fn the_chunk_budget_admits_at_the_ceiling_and_declines_one_over() {
    let unit = core::mem::size_of::<ScriptChunk>();
    let at = 1_000usize; // a small exact count: at * unit bytes of headers
    let budget = at * unit;
    // Exactly `at` OP_NOP chunks: header_mem == budget, admitted (not > budget).
    let at_script = LockingScript::from_binary(&vec![0x61u8; at]).unwrap();
    assert_eq!(
        at_script
            .as_script()
            .chunks_bounded(Some(budget))
            .unwrap()
            .len(),
        at,
        "a script whose header memory equals the budget is admitted"
    );
    // One more opcode: header_mem > budget, declined in the resource class.
    let over_script = LockingScript::from_binary(&vec![0x61u8; at + 1]).unwrap();
    match over_script.as_script().chunks_bounded(Some(budget)) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("one chunk over the budget must decline, got {other:?}"),
    }
}

/// A caller's limit of zero: `Some(0)` declines any non-empty script in the
/// resource class and admits the empty script. Guards the
/// `limit.unwrap_or(usize::MAX)` passthrough in `Script::chunks_bounded` and
/// `PushDrop::decode_within` (src/script/script.rs, src/script/templates/pushdrop.rs):
/// a `Some(0)` that fell through to the default ceiling would admit a non-empty
/// script here.
#[test]
fn a_caller_limit_of_zero_declines_a_non_empty_script_and_admits_the_empty_one() {
    // One opcode: a single chunk's header exceeds a zero budget, declined.
    let one = LockingScript::from_binary(&[0x61u8]).unwrap();
    match one.as_script().chunks_bounded(Some(0)) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("a zero budget must decline a non-empty script, got {other:?}"),
    }
    // The same at the token decoder's per-call form.
    match PushDrop::decode_within(&one, Some(0)) {
        Err(Error::ScriptResourceLimit(limit)) => {
            assert_eq!(limit.resource, ScriptResource::ElementSize);
        }
        other => panic!("a zero budget must decline at the decoder, got {other:?}"),
    }
    // The empty script holds no chunk headers: a zero budget admits it.
    let empty = LockingScript::from_binary(&[]).unwrap();
    assert_eq!(
        empty.as_script().chunks_bounded(Some(0)).unwrap().len(),
        0,
        "a zero budget admits the empty script"
    );
}
