//! #601 step 3: the `Bytes` program holds the script's bytes ONCE and builds no
//! per-instruction chunk list, so its peak heap on a many-opcode script is far
//! below the `Chunks` program's (which materialises one 32-byte `ScriptChunk`
//! header per opcode). Measured with `dhat` (a dev-dependency) as the global
//! allocator, forcing each program through the `internal-test-doors` door.
//!
//! The pin asserts the `Bytes` peak is at most the scripts' bytes plus a small
//! constant, and is RED on the `Chunks` path (its peak exceeds that bound). It
//! is the step-3 witness for the design's peak-heap goal; the flip's exact dhat
//! bounds (proof item 8) are a later step's.
//!
//! Built only beside the unstable feature and the test doors; empty otherwise.
#![cfg(all(feature = "a8-read-in-place", feature = "internal-test-doors"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::read_in_place_run_for_test;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The heap the one forced run adds, measured relative to the live baseline at
/// the profiler's start (the idiom of `beef_link_form_heap.rs`).
fn peak(unlocking: &[u8], locking: &[u8], force_bytes: bool) -> u64 {
    let profiler = dhat::Profiler::builder().testing().build();
    let base = dhat::HeapStats::get().curr_bytes as u64;
    let ran = read_in_place_run_for_test(unlocking, locking, force_bytes);
    let added = (dhat::HeapStats::get().max_bytes as u64).saturating_sub(base);
    drop(profiler);
    ran.expect("the program ends");
    added
}

#[test]
fn the_bytes_program_holds_no_chunk_list() {
    // A locking script of OP_NOPs: one 32-byte chunk per opcode on the Chunks
    // path, one byte per opcode on the Bytes path. Unlocking pushes OP_1 so the
    // run is valid at version 2 (the door's version).
    const N: usize = 100_000;
    let locking = vec![0x61u8; N]; // OP_NOP x N
    let unlocking = vec![0x51u8]; // OP_1

    // Warm one-time initializers (the `LazyLock` push tables, etc.) before any
    // profiler so the measured peak is the Spend's own heap.
    read_in_place_run_for_test(&unlocking, &locking, true).expect("the program ends");
    read_in_place_run_for_test(&unlocking, &locking, false).expect("the program ends");

    let bytes_peak = peak(&unlocking, &locking, true);
    let chunks_peak = peak(&unlocking, &locking, false);
    println!("peak heap added: bytes {bytes_peak}, chunks {chunks_peak}");

    // The Bytes program holds the script's bytes once (N bytes) and a small
    // constant; the Chunks program holds N chunk headers (32 bytes each, at
    // least once in the Spend's `Arc` and once in the script's own cache).
    let bound = (N as u64) + 1024 * 1024;
    assert!(
        bytes_peak <= bound,
        "the Bytes peak {bytes_peak} exceeds the bound {bound} (scripts' bytes + a small constant)"
    );
    // The same pin is RED on the Chunks path: its chunk list crosses the bound.
    assert!(
        chunks_peak > bound,
        "the Chunks peak {chunks_peak} did not exceed the bound {bound}; the pin would not be RED on the Chunks path"
    );
    // And the Bytes peak is a small fraction of the Chunks peak.
    assert!(
        bytes_peak < chunks_peak / 4,
        "the Bytes peak {bytes_peak} is not well below the Chunks peak {chunks_peak}"
    );
}
