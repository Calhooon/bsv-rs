//! A `Script` materialises one `ScriptChunk` (32 B native / 16 B wasm) per
//! opcode, several times an opcode's own byte. The chunk-HEADER memory a
//! materialisation holds is charged against the budget in force and refused
//! BEFORE the allocation, a resource decline a caller never reads as invalid.
//!
//! These pins measure the live heap with a dhat profiler (the crate forbids
//! `unsafe`, so it cannot arm an allocator of its own): with a budget set they
//! hold the peak under a small multiple of that budget and hold the refusal to
//! the resource class; an ordinary script's heap and verdict are unchanged. The
//! push data is a <=1x copy of the input the caller already bounds and is not
//! charged. The no-budget and shared-budget verdict pins (which do not measure
//! heap) live in `script_chunk_spend_budget.rs`.
#![cfg(feature = "script")]
#![allow(clippy::result_large_err)]
// ScriptEvaluationError is 192 B; boxing the public type would break the API (a test-only closure)
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::script::templates::PushDrop;
use bsv_rs::script::{
    LockingScript, ScriptEvaluationError, ScriptResource, Spend, SpendParams, UnlockingScript,
};
use std::sync::{Mutex, MutexGuard};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The heap figures dhat reads are the whole process's, and it allows one
/// profiler a process: EVERY test of this binary takes this guard as its
/// opening statement and holds it for its whole body, its setup included, so no
/// neighbour allocates or frees while another measures (under `cargo test` the
/// tests are threads of one process). A guard taken only around the measured
/// call left the neighbours' setup outside it: a 4,000,000-byte script built
/// by one test was counted into another's live figure.
/// `tests/arch_heap_measuring_tests_take_the_guard.rs` holds the rule.
static PROFILER: Mutex<()> = Mutex::new(());

/// Waits for the guard; a poisoned lock still serializes the next test.
fn serial() -> MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The guard as its holder lends it: a measuring helper asks for it, so it
/// cannot be called by a test that does not hold it.
type Held<'a> = &'a MutexGuard<'static, ()>;

/// Live heap a within-budget materialisation may hold: well under this (the
/// bounded peak is ~the budget plus the input and a clone), and smaller than an
/// uncapped materialisation of the same script.
const PEAK_BOUND: usize = 64 << 20; // 64 MiB

/// A set chunk-header budget for the decline pins: a script past it declines at
/// construction before the allocation.
const BUDGET: usize = 32_000_000;

/// Runs `f` under a dhat profiler and returns its value and the live-heap peak.
fn measure<T>(_held: Held<'_>, f: impl FnOnce() -> T) -> (T, usize) {
    let file = std::env::temp_dir().join(format!("bsv-rs-chunkbudget-{}.json", std::process::id()));
    let profiler = dhat::Profiler::builder().file_name(&file).build();
    let value = f();
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    let _ = std::fs::remove_file(&file);
    (value, peak)
}

/// A locking script of `n` single-byte non-push opcodes (`OP_NOP`): `n` chunks,
/// no push data.
fn many_opcode_script(n: usize) -> Vec<u8> {
    vec![0x61; n] // OP_NOP
}

/// Builds a default-mode spend of `locking` by a trivial push-only unlocking,
/// under the chunk-header budget `memory_limit`.
fn spend_of(locking: &[u8], memory_limit: Option<usize>) -> Spend {
    spend_of_script(LockingScript::from_binary(locking).unwrap(), memory_limit)
}

/// Builds a default-mode spend of `locking` as `spend_of` does, the script as
/// given (a script parsed before the spend keeps its chunks).
fn spend_of_script(locking: LockingScript, memory_limit: Option<usize>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0x11; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: locking,
        transaction_version: 2,
        other_inputs: Vec::new(),
        outputs: vec![TxOutput {
            satoshis: 900,
            script: vec![0x51],
        }],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(&[0x51]).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit: Some(50_000_000),
    })
}

#[test]
fn a_budgeted_spend_of_a_many_opcode_locking_script_declines_before_materialising_its_chunks() {
    let serial = serial();
    // 2 M opcodes exceed the set 32 MB budget (which admits ~1 M chunks
    // native), so this declines before the vector is built.
    let locking = many_opcode_script(2_000_000);
    let (verdict, peak): (Result<bool, ScriptEvaluationError>, usize) =
        measure(&serial, || spend_of(&locking, Some(BUDGET)).validate());
    // The materialisation is refused before the allocation: the live heap stays
    // a small multiple of the budget.
    assert!(
        peak < PEAK_BOUND,
        "{peak} bytes live materialising a {}-opcode script under a {BUDGET}-byte budget",
        locking.len()
    );
    // And the refusal is the chunk-element resource, before the allocation,
    // never a stack or validity verdict.
    let err = verdict.unwrap_err();
    assert_eq!(
        err.resource_limit.map(|limit| limit.resource),
        Some(ScriptResource::ElementSize),
        "declines on the chunk-element resource before materialising: {}",
        err.message
    );
}

#[test]
fn a_budgeted_spend_of_a_parsed_many_opcode_locking_script_declines_before_copying_its_chunks() {
    let serial = serial();
    // A parsed script runs the chunk program whatever the interpreter reads by
    // default. Its 3,000,000 chunks are held before the measure, so what the
    // spend could allocate is its copy of them (96,000,000 bytes of headers on
    // a 64-bit host, past `PEAK_BOUND`): the set budget refuses that copy
    // before it allocates. The test above reaches whichever program reads a
    // never-parsed script; this one reaches the chunk program in every build.
    const N: usize = 3_000_000;
    let locking = LockingScript::from_binary(&many_opcode_script(N)).unwrap();
    let parsed = locking.as_script().chunks().len();
    assert_eq!(parsed, N, "the locking script is parsed before the spend");
    let (verdict, peak): (Result<bool, ScriptEvaluationError>, usize) = measure(&serial, || {
        spend_of_script(locking, Some(BUDGET)).validate()
    });
    assert!(
        peak < PEAK_BOUND,
        "{peak} bytes live copying a {N}-chunk script under a {BUDGET}-byte budget"
    );
    let err = verdict.unwrap_err();
    assert_eq!(
        err.resource_limit.map(|limit| limit.resource),
        Some(ScriptResource::ElementSize),
        "declines on the chunk-element resource before copying: {}",
        err.message
    );
}

#[test]
fn a_pushdrop_decode_of_a_many_opcode_script_declines_before_materialising_its_chunks() {
    let serial = serial();
    // The token decoders carry a 32 MB default ceiling; a script past it declines
    // before the vector is built.
    let script = LockingScript::from_binary(&many_opcode_script(4_000_000)).unwrap();
    let (decoded, peak) = measure(&serial, || PushDrop::decode(&script));
    assert!(
        decoded.is_err(),
        "a 4,000,000-opcode script is not a PushDrop token"
    );
    assert!(
        peak < PEAK_BOUND,
        "{peak} bytes live decoding a 4,000,000-opcode token script"
    );
}

#[test]
fn an_ordinary_script_parses_and_validates_unchanged_within_the_budget() {
    let serial = serial();
    // A standard P2PKH locking script: a handful of chunks, far below any
    // budget, so it parses whole and its verdict is unchanged (S2).
    let locking =
        bsv_rs::primitives::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();
    let (verdict, peak): (Result<bool, ScriptEvaluationError>, usize) =
        measure(&serial, || spend_of(&locking, None).validate());
    // Not a resource decline: a real script verdict (the trivial unlocking
    // does not satisfy P2PKH), unchanged by this fix.
    assert_eq!(verdict.unwrap_err().resource_limit, None);
    assert!(peak < PEAK_BOUND, "{peak} bytes live for a ~25-byte script");
}

/// The live heap `f` leaves behind while its value is held, measured under a
/// dhat profiler: the bytes live after `f` returns, less those live before.
fn live_after<T>(_held: Held<'_>, f: impl FnOnce() -> T) -> (T, usize) {
    let file = std::env::temp_dir().join(format!("bsv-rs-chunklive-{}.json", std::process::id()));
    let profiler = dhat::Profiler::builder().file_name(&file).build();
    let base = dhat::HeapStats::get().curr_bytes;
    let value = f();
    let live = dhat::HeapStats::get().curr_bytes.saturating_sub(base);
    drop(profiler);
    let _ = std::fs::remove_file(&file);
    (value, live)
}

#[test]
fn a_locking_decline_holds_no_chunk_list_of_the_unlocking_script() {
    let serial = serial();
    // An unlocking script of 100,000 opcodes parses within the shared budget;
    // the 2,000,000-opcode locking script then crosses what it left and
    // declines. The spend must keep no chunk list of the unlocking script it
    // will never run: what it holds live is what the two scripts hold after the
    // same walks (the parsed unlocking cache, the bytes), and no copy of the
    // unlocking chunks beside them (3,200,000 bytes of headers on a 64-bit
    // host). RED when the unlocking chunks are stored before the locking
    // script is charged. The unlocking script is parsed before the spend is
    // built: a parsed script runs the chunk program whatever the interpreter
    // reads by default (a never-parsed one may be read in place from its
    // bytes, which builds no chunk list and leaves this pin nothing to hold),
    // so the pin reaches the chunk program with `a8-read-in-place` on or off.
    const N: usize = 100_000;
    let unlocking = many_opcode_script(N);
    let locking = many_opcode_script(2_000_000);
    let unit = core::mem::size_of::<bsv_rs::script::ScriptChunk>();
    let (spend, spend_live) = live_after(&serial, || {
        let unlocking_script = UnlockingScript::from_binary(&unlocking).unwrap();
        let parsed = unlocking_script.as_script().chunks().len();
        assert_eq!(parsed, N, "the unlocking script is parsed before the spend");
        Spend::new(SpendParams {
            source_txid: [0x11; 32],
            source_output_index: 0,
            source_satoshis: 1_000,
            locking_script: LockingScript::from_binary(&locking).unwrap(),
            transaction_version: 2,
            other_inputs: Vec::new(),
            outputs: vec![TxOutput {
                satoshis: 900,
                script: vec![0x51],
            }],
            input_index: 0,
            unlocking_script,
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: Some(BUDGET),
            work_limit: Some(50_000_000),
        })
    });
    let ((u, l), scripts_live) = live_after(&serial, || {
        let u = UnlockingScript::from_binary(&unlocking).unwrap();
        let l = LockingScript::from_binary(&locking).unwrap();
        let _ = u.as_script().chunks_bounded(Some(BUDGET));
        let _ = l.as_script().chunks_bounded(Some(BUDGET - N * unit));
        (u, l)
    });
    let mut spend = spend;
    let err = spend.validate().unwrap_err();
    assert_eq!(
        err.resource_limit.map(|limit| limit.resource),
        Some(ScriptResource::ElementSize),
        "the locking script declines: {}",
        err.message
    );
    drop((u, l));
    // The spend holds the unlocking script's parsed chunks as the two scripts
    // do: a spend that read the unlocking script in place, or dropped its
    // chunks, would hold a chunk list fewer, and this pin would hold nothing.
    assert!(
        spend_live + N * unit / 2 > scripts_live,
        "a declined spend holds {spend_live} bytes live where its two scripts hold {scripts_live}: the unlocking script's chunk list is gone, so the spend did not run the chunk program"
    );
    assert!(
        spend_live < scripts_live + N * unit / 2,
        "a declined spend holds {spend_live} bytes live where its two scripts hold {scripts_live}: a chunk list of the unlocking script ({} bytes) is kept",
        N * unit
    );
}
