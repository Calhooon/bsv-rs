//! What one `unlock(..)` signing asks of the heap, for the five templates
//! whose signing steps are written once (#1328): as many blocks as the code
//! before that change asked for.
//!
//! `unlock(..)` gives a `ScriptTemplateUnlock`, which holds its two closures
//! boxed: the signing step and the length estimate. A boxed closure that
//! captures nothing is no block, and one that captures a value is a block of
//! that value's size. So what the shared step of `P2PK`, `P2PKH` and
//! `PushDrop` takes from its template decides the count: the estimate as a
//! value the closure captures is one block more for every input signed, and
//! the writer as a function pointer is eight bytes more in the signing
//! closure's block. The step takes both by their types instead (the writer a
//! function item, the estimate a closure that captures nothing), and neither
//! has a size.
//!
//! The cells, for each template: the blocks of `unlock(..)` alone, the bytes
//! of those blocks, and the blocks of one whole signing (the template built,
//! the context made, the input signed). Every figure is the one measured on
//! the code before the change.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
#![cfg_attr(not(target_pointer_width = "64"), allow(dead_code, unused_imports))] // the test's helpers have no caller where it is not built

use bsv_rs::primitives::ec::PrivateKey;
use bsv_rs::primitives::BigNumber;
use bsv_rs::script::templates::{Multisig, PushDrop, RPuzzle, P2PK, P2PKH};
use bsv_rs::script::{Script, ScriptTemplateUnlock, SignOutputs, SigningContext};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;

/// The one dhat profiler of this process, whose heap figures are the whole
/// process's: EVERY test of this binary takes this guard as its opening
/// statement and holds it for its whole body, so no neighbour allocates while
/// another counts its blocks (under `cargo test` the tests are threads of one
/// process). `tests/arch_heap_measuring_tests_take_the_guard.rs` holds the rule.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Waits for the guard; a poisoned lock still serializes the next test.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn key(seed: u8) -> PrivateKey {
    let mut b = [0u8; 32];
    b[31] = seed;
    b[0] = 0x21;
    PrivateKey::from_bytes(&b).unwrap()
}

/// A transaction of one input and one output, written byte by byte.
fn raw_tx() -> Vec<u8> {
    let mut tx = 1u32.to_le_bytes().to_vec();
    tx.push(1);
    tx.extend_from_slice(&[0xa1; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx.push(0);
    tx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    tx.push(1);
    tx.extend_from_slice(&1_000u64.to_le_bytes());
    tx.push(1);
    tx.push(0x51);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

/// A template's `unlock(..)` over the keys it holds.
type Unlock = Box<dyn Fn() -> ScriptTemplateUnlock>;

/// The five templates' `unlock(..)`, in the order of [`BEFORE`].
fn cells() -> Vec<(&'static str, Unlock)> {
    let k = BigNumber::from_hex("1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988")
        .unwrap();
    let signers = [key(2), key(3)];
    let (a, b, c, d) = (key(1), key(1), key(1), key(1));
    vec![
        (
            "P2PK",
            Box::new(move || P2PK::unlock(&a, SignOutputs::All, false)),
        ),
        (
            "P2PKH",
            Box::new(move || P2PKH::unlock(&b, SignOutputs::All, false)),
        ),
        (
            "PushDrop",
            Box::new(move || PushDrop::unlock(&c, SignOutputs::All, false)),
        ),
        (
            "RPuzzle",
            Box::new(move || RPuzzle::unlock(&k, &d, SignOutputs::All, false)),
        ),
        (
            "Multisig",
            Box::new(move || Multisig::unlock(&signers, SignOutputs::All, false)),
        ),
    ]
}

/// The figures of the code before the change, a template a row: its name, the
/// blocks of `unlock(..)` alone, the bytes of those blocks, and the blocks of
/// one whole signing. A signing's blocks are two fewer since the sighash's
/// midstate writers reserve once at their length (#514): 18, 19, 18, 21 and
/// 25 before that.
const BEFORE: [(&str, u64, u64, u64); 5] = [
    ("P2PK", 1, 40, 16),
    ("P2PKH", 1, 40, 17),
    ("PushDrop", 1, 40, 16),
    ("RPuzzle", 2, 104, 19),
    ("Multisig", 3, 104, 23),
];

/// `unlock(..)` and one signing through it ask the heap for what they asked
/// before the templates' signing steps were written once: the shared step's
/// estimate and writer are no block and no byte of a template built.
#[test]
#[cfg(target_pointer_width = "64")] // the figures are a measurement on 64-bit pointers
fn one_unlock_signing_asks_for_the_blocks_it_asked_for_before_the_steps_were_written_once_1328() {
    let _serial = serial();
    let raw = raw_tx();
    let locking = Script::from_binary(&[0x76, 0xa9, 0x88, 0xac]).unwrap();
    let mut measured = Vec::new();
    for (name, unlock) in cells() {
        // The least of several counts: the harness's own thread can add to
        // one (`support/heap_count.rs`).
        let (built, template) = heap_count::least_heap(|| (), |()| unlock());
        drop(template);
        let (signed, kept) = heap_count::least_heap(
            || (),
            |()| {
                let template = unlock();
                let context = SigningContext::new(&raw, 0, 5_000, &locking);
                let script = template.sign(&context).unwrap();
                (template, script)
            },
        );
        drop(kept);
        measured.push((name, built.blocks, built.bytes, signed.blocks));
    }
    assert_eq!(measured, BEFORE);
}
