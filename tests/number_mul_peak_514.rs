//! #514, the design's step L2 (`docs/a8/design-514-large-form.md`, sections
//! 2.3 and 5): the peak an `OP_MUL` step holds past its operands' own bytes,
//! measured by `dhat` at each length class of the multiply's rungs below the
//! transform (the basecase, the Karatsuba threshold and one limb either side,
//! the square's threshold and one limb either side, the unbalanced form, up
//! to 512 limbs, and past the floor the least step from one limb under
//! `MUL_NTT_THRESHOLD` that clears it: that one on 64-bit limbs, past the
//! threshold on 32-bit ones), and
//! read as a multiple of the operands' bytes beside `STEP_PEAK_MUL` (5, the
//! rungs' own figure; the transform above them is charged
//! `STEP_PEAK_MUL_TRANSFORM`, 7, and its tables). The step
//! runs this crate's own engine. Each step of the classes is under the interpreter's reservation
//! floor (64 KiB of peak), so the step's own reservation probe does not run
//! and the reading is the arithmetic's alone: the decode into limbs, the
//! product, the rungs' scratch and the result's encoding. Beside them the
//! multiply's worst operand shape, the longer operand one limb under twice
//! the shorter, at two sizes past the floor (one just past it, one an order
//! of magnitude above it), and past the transform's threshold the shapes a
//! caller's budget sends to the rungs below the transform (#1520). Every reading
//! is the bytes the step holds at its peak past what is live when the step
//! begins (the operands among them).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test assertions

use bsv_rs::script::{
    op::OP_MUL, LockingScript, Script, ScriptChunk, Spend, SpendParams, UnlockingScript,
};

#[path = "support/heap_peak.rs"]
mod heap_peak;
use heap_peak::{least_within, on_a_new_thread};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The build's `STEP_PEAK_MUL` as this file writes it: 5, the rungs below
/// the transform at every length (#514's step L2, #1520), at or under the 6
/// the first engine's product was charged. With `internal-test-doors` the
/// tests read the library's own figure and this one is held to it (a
/// `const` assertion below); without that feature, the figure as written.
const WRITTEN_STEP_PEAK_MUL: u64 = 5;

/// The build's `STEP_PEAK_MUL`, read from the library through
/// `internal-test-doors`, so the constant lowered below what a product holds
/// fails here.
#[cfg(feature = "internal-test-doors")]
const STEP_PEAK_MUL: f64 = bsv_rs::script::spend::STEP_PEAK_MUL_FOR_TEST as f64;
#[cfg(not(feature = "internal-test-doors"))]
const STEP_PEAK_MUL: f64 = WRITTEN_STEP_PEAK_MUL as f64;

#[cfg(feature = "internal-test-doors")]
const _: () = assert!(
    WRITTEN_STEP_PEAK_MUL == bsv_rs::script::spend::STEP_PEAK_MUL_FOR_TEST,
    "the figure this file writes is not the library's"
);

/// A limb's bytes on this target.
const LIMB: usize = size_of::<usize>();

/// A positive script number of exactly `len` bytes: its top byte `0x40`
/// (no sign bit, minimal), the rest from `seed`.
fn number(len: usize, seed: u64, all_ones: bool) -> Vec<u8> {
    let mut x = seed | 1;
    let mut v: Vec<u8> = (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if all_ones {
                0xff
            } else {
                x as u8
            }
        })
        .collect();
    if let Some(top) = v.last_mut() {
        *top = if all_ones { 0x7f } else { 0x40 };
    }
    v
}

/// The bytes the `OP_MUL` step on `a` and `b` holds at its peak past what
/// is live when it begins: the profile opened before the two pushes make the
/// operands' stack copies, so a block the step frees, an operand's among
/// them, leaves the count. Where the step's peak is under one reached before
/// it (a small step), the reading is that earlier peak's, never less than
/// the step's own.
fn peak(a: &[u8], b: &[u8]) -> u64 {
    peak_under(a, b, Some(usize::MAX))
}

/// [`peak`] under a caller's `memory_limit`.
fn peak_under(a: &[u8], b: &[u8], memory_limit: Option<usize>) -> u64 {
    let mut lock = Script::new();
    lock.write_bin(a).write_bin(b).write_opcode(OP_MUL);
    let mut spend = Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    });
    let _profiler = dhat::Profiler::builder().testing().build();
    spend.step().unwrap();
    spend.step().unwrap();
    // the live bytes immediately before the step, the operands among them
    let before = dhat::HeapStats::get().curr_bytes;
    spend.step().unwrap();
    (dhat::HeapStats::get().max_bytes - before) as u64
}

#[test]
fn an_op_mul_step_below_the_transform_holds_at_most_step_peak_mul_514() {
    // (shorter, longer) in limbs of this target; a square where equal and
    // `square` is set
    let karatsuba = 36 * 8 / LIMB;
    let square = 52 * 8 / LIMB;
    // the classes under the reservation floor run to 512 limbs
    let ntt = 512;
    // `MUL_NTT_THRESHOLD` of the build: 1,024 limbs on 64-bit pointers, 512
    // on 32-bit ones
    let threshold = if LIMB == 8 { 1024 } else { 512 };
    let mut classes: Vec<(usize, usize, bool)> = Vec::new();
    for s in [1, 2, 4, 8] {
        classes.push((s, s, false));
    }
    for t in [karatsuba, square] {
        for s in [t - 1, t, t + 1] {
            for l in [s, s + 1, 2 * s - 1, 2 * s + 1, 5 * s] {
                classes.push((s, l, false));
            }
            classes.push((s, s, true));
        }
    }
    for s in [ntt / 4, ntt / 2, ntt - 1] {
        classes.push((s, s, false));
        classes.push((s, s, true));
        classes.push((s, s + 1, false));
    }
    let mut worst = 0f64;
    let mut readings = Vec::new();
    for (i, &(s, l, sq)) in classes.iter().enumerate() {
        let a = number(l * LIMB, i as u64 + 1, false);
        let b = if sq {
            a.clone()
        } else {
            number(s * LIMB, i as u64 + 1000, i % 3 == 0)
        };
        let operands = (a.len() + b.len()) as u64;
        // under the reservation floor: no probe in the reading
        assert!(
            (STEP_PEAK_MUL as u64) * operands < 1 << 16,
            "{s} x {l} passes the floor"
        );
        let charge = (STEP_PEAK_MUL as u64) * operands;
        let held = least_within(charge, || on_a_new_thread(|| peak(&a, &b)));
        let multiple = held as f64 / operands as f64;
        readings.push(format!(
            "{s:4} x {l:4} limbs{}: {held} bytes, {multiple:.2}",
            if sq { " (square)" } else { "" }
        ));
        worst = worst.max(multiple);
    }
    eprintln!("{}", readings.join("\n"));
    eprintln!("the worst: {worst:.2} times the operands' bytes");
    assert!(
        worst <= STEP_PEAK_MUL,
        "an OP_MUL step held {worst:.2} times its operands, past STEP_PEAK_MUL"
    );

    // The worst shape past the floor, and past the transform's threshold
    // the shapes a caller's budget sends to the rungs below it (#1520): each
    // step run under a `memory_limit` that leaves it, past its operands and
    // the three chunks' headers, exactly its charge on those rungs,
    // `STEP_PEAK_MUL` times the operands' bytes, which the transform's own
    // charge (`STEP_PEAK_MUL_TRANSFORM` times them and the tables) passes, so
    // the step takes the rungs below the transform. Past the floor the step
    // asks the allocator for exactly its charge and gives it back before the
    // arithmetic, so a step whose arithmetic stays under the constant reads
    // the constant itself, and one whose arithmetic passes it reads past it.
    // Measured with that reservation lowered under the arithmetic, so the
    // reading is the arithmetic's own, on 64-bit limbs: 2.92 at 511 limbs;
    // past the threshold, on the rungs below the transform, at most 3.00
    // (the first engine, `num-bigint`, read 5.02 just past the floor and
    // 5.15 an order of magnitude above it). With no limit a product past the
    // threshold takes the transform, whose arithmetic
    // `number_mul_peak_ntt_514.rs` reads. The sizes: the least shorter
    // operand from one limb under the transform's threshold whose step
    // clears the floor (on 64-bit limbs that one, below the transform; on
    // 32-bit limbs a step below the threshold stays under the floor, so the
    // least past it), the least from ten times the threshold whose step
    // clears ten times the floor, and past the threshold a balanced product,
    // a square and two operands of 65,536 bytes.
    let engine = "this crate's engine";
    let clears =
        |s: usize, floor: u64| (STEP_PEAK_MUL as u64) * ((3 * s - 1) * LIMB) as u64 >= floor;
    let first = (threshold - 1..=usize::MAX)
        .find(|&s| clears(s, 1 << 16))
        .unwrap();
    let second = (10 * threshold..=usize::MAX)
        .find(|&s| clears(s, 10 << 16))
        .unwrap();
    if LIMB == 8 {
        assert_eq!(
            first,
            threshold - 1,
            "the step past the floor is below the transform"
        );
    }
    let past = threshold + 1;
    let shapes = [
        (first, 2 * first - 1, false),
        (second, 2 * second - 1, false),
        (past, 2 * past - 1, false),
        (past, past, false),
        (4 * threshold, 4 * threshold, true),
        (65_536 / LIMB, 65_536 / LIMB, false),
    ];
    for (i, (s, l, square)) in shapes.into_iter().enumerate() {
        let a = number(l * LIMB, 0x5eed + i as u64, false);
        let b = if square {
            a.clone()
        } else {
            number(s * LIMB, 0xbeef + i as u64, false)
        };
        let operands = (a.len() + b.len()) as u64;
        let charge = (STEP_PEAK_MUL as u64) * operands;
        let run = usize::try_from(charge + operands).unwrap() + 3 * size_of::<ScriptChunk>();
        // on a new thread, so a step that built the transform's tables would
        // hold them in every reading
        let held = least_within(charge, || on_a_new_thread(|| peak_under(&a, &b, Some(run))));
        let multiple = held as f64 / operands as f64;
        eprintln!("{engine}, {s:5} x {l:5} limbs: {held} bytes, {multiple:.2}");
        assert!(
            multiple <= STEP_PEAK_MUL,
            "{engine}: an OP_MUL step on {s} x {l} limbs held {multiple:.2} times its \
             operands, past STEP_PEAK_MUL"
        );
    }
}
