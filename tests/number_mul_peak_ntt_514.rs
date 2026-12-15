//! #514, the design's steps L3 and L4 (`docs/a8/design-514-large-form.md`,
//! sections 2.2, 2.3 and 5): the peak the transform's multiply holds past its
//! operands' own bytes, measured by `dhat` at each length class of the
//! transform (each power-of-two transform length from 2^10 to 2^18
//! coefficients and one limb either side, balanced, squared and with the
//! shorter a fifth of the product, at 1.3 times each length, where no
//! packing reaches the length below, and with the longer operand one limb
//! under twice the shorter, the multiply's worst shape below the transform,
//! at a quarter and a half of each length and at 1.3 times it), read as a
//! multiple of the operands'
//! bytes beside `STEP_PEAK_MUL`. Under the unstable `a8-numbers` feature,
//! the engine the interpreter reaches past `MUL_NTT_THRESHOLD`: the 64-bit
//! transform on 64-bit pointers (the features workflow's whole suite with the
//! flag reads it there) and the 32-bit one on 32-bit pointers (its 32-bit
//! job), the lengths counted in the target's limbs; without the flag, today's
//! engine (`num-bigint`, whose multiply copies nothing) at the shorter
//! lengths, beside its own `STEP_PEAK_MUL` of 6.
//!
//! Read through `BigNumber`'s multiply, which under the flag is that engine:
//! it copies both operands into the engine's form, as an `OP_MUL` step
//! decodes them, then multiplies; so the reading is the step's arithmetic
//! (the copies, the transform's buffers, the product). Through the
//! interpreter the step's own reservation probe would be the reading: past
//! 64 KiB it reserves the whole charge before the arithmetic. The step's
//! encoding of the result holds the product and its bytes, below the
//! transform's peak. The twiddle tables are built once a thread before the
//! readings, so the readings are the step's own; the tables are read on
//! their own and charged beside the multiple (`NTT_TABLE_BYTES`, 1.5 MiB on
//! 64-bit pointers and half that on 32-bit ones).
#![cfg(feature = "primitives")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test assertions

use bsv_rs::primitives::BigNumber;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// Whether the build runs this crate's transform.
const TRANSFORM: bool = cfg!(feature = "a8-numbers");

/// The bytes of a limb: a pointer's.
const LIMB_BYTES: usize = std::mem::size_of::<usize>();

/// `STEP_PEAK_MUL` of the build (`src/script/spend/arithmetic_room.rs`) as
/// this file writes it; with `internal-test-doors` and `script` the test
/// reads the library's own figure and this one is held to it
/// (a `const` assertion below).
const WRITTEN_STEP_PEAK_MUL: u64 = if TRANSFORM { 7 } else { 6 };

/// `STEP_PEAK_MUL` of the build, read from the library where the door is
/// built, so the constant lowered below what a product holds fails here.
#[cfg(all(feature = "internal-test-doors", feature = "script"))]
const STEP_PEAK_MUL: f64 = bsv_rs::script::spend::STEP_PEAK_MUL_FOR_TEST as f64;
#[cfg(not(all(feature = "internal-test-doors", feature = "script")))]
const STEP_PEAK_MUL: f64 = WRITTEN_STEP_PEAK_MUL as f64;

#[cfg(all(feature = "internal-test-doors", feature = "script"))]
const _: () = assert!(
    WRITTEN_STEP_PEAK_MUL == bsv_rs::script::spend::STEP_PEAK_MUL_FOR_TEST,
    "the figure this file writes is not the library's"
);

/// The tables' cap (`NTT_TABLE_BYTES`).
const TABLE_BYTES: u64 = if cfg!(target_pointer_width = "64") {
    1_572_864
} else {
    786_432
};

/// A positive number of exactly `limbs` limbs: every limb all ones, or
/// drawn from `seed`.
fn number(limbs: usize, seed: u64, all_ones: bool) -> BigNumber {
    let mut x = seed | 1;
    let mut v: Vec<u8> = (0..limbs * LIMB_BYTES)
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
        *top |= 0x40;
    }
    BigNumber::from_bytes_le(&v)
}

/// The length classes, `(shorter, longer, square)` in limbs.
fn classes() -> Vec<(usize, usize, bool)> {
    let mut out = Vec::new();
    // today's engine is read at the shorter lengths alone
    let longest = if TRANSFORM { 18 } else { 12 };
    for log in 10..=longest {
        let n = 1usize << log;
        for d in [-1i64, 0, 1] {
            let half = ((n / 2) as i64 + d) as usize;
            out.push((half, half, false));
            out.push((half, half, true));
            let short = ((n / 5) as i64 + d) as usize;
            out.push((short, n - short, false));
        }
        // 1.3 times the length: past what packing folds into it
        let over = n * 13 / 20;
        out.push((over, over, false));
        out.push((over, over, true));
        out.push((over / 3, 2 * over, false));
        // the multiply's worst operand shape below the transform (the shape
        // `number_mul_peak_514.rs` reads past the reservation floor): the
        // longer operand one limb under twice the shorter, at a quarter and
        // a half of the length and at 1.3 times it
        for short in [n / 4, n / 2, over] {
            out.push((short, 2 * short - 1, false));
        }
    }
    out
}

/// The one dhat profiler of this process: a test takes it before it creates
/// a profiler (`dhat` counts every thread's blocks).
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Waits for the profiler. A test that failed while holding it poisons the
/// lock; the next test still runs alone, so its own result stands.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The bytes `f` allocates past what was held before it, at their peak:
/// a profiler of its own, so a block allocated before it is not counted.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, u64) {
    let profiler = dhat::Profiler::builder().testing().build();
    let out = f();
    let max = dhat::HeapStats::get().max_bytes as u64;
    drop(profiler);
    (out, max)
}

#[test]
fn the_transforms_multiply_holds_at_most_step_peak_mul_at_every_length_class_514() {
    let _serial = serial();
    // the tables, built once for the thread (a product of 2^17
    // coefficients reaches their cap): read on their own
    let x = number(1 << 16, 1, false);
    let y = number(1 << 16, 2, false);
    let profiler = dhat::Profiler::builder().testing().build();
    drop(x.mul(&y));
    let tables = dhat::HeapStats::get().curr_bytes as u64;
    drop(profiler);
    eprintln!("the tables: {tables} bytes, the cap {TABLE_BYTES}");
    assert!(tables <= TABLE_BYTES, "the tables hold {tables} bytes");
    assert_eq!(
        tables > 0,
        TRANSFORM,
        "the tables are the transform's alone"
    );

    let mut worst = 0f64;
    let mut readings = Vec::new();
    for (i, (s, l, sq)) in classes().into_iter().enumerate() {
        let a = number(l, i as u64 + 1, i % 2 == 0);
        let b = if sq {
            a.clone()
        } else {
            number(s, i as u64 + 1000, i % 3 == 0)
        };
        let operands = ((s + l) * LIMB_BYTES) as u64;
        let (p, held) = peak_of(|| a.mul(&b));
        assert!(!p.is_zero());
        drop(p);
        let multiple = held as f64 / operands as f64;
        readings.push(format!(
            "{s:7} x {l:7} limbs{}: {multiple:.2}",
            if sq { " (square)" } else { "" }
        ));
        worst = worst.max(multiple);
    }
    eprintln!("{}", readings.join("\n"));
    eprintln!("the worst: {worst:.2} times the operands' bytes");
    assert!(
        worst <= STEP_PEAK_MUL,
        "a product held {worst:.2} times its operands, past STEP_PEAK_MUL"
    );
}

/// The tables growing: on a thread that has built none, a product whose
/// transform builds them to half their cap (2^12 by 2^12 limbs, a transform
/// of 2^13 coefficients), then one that builds them to the cap (2^13 by 2^13
/// limbs, 2^14 coefficients). The step that grows them is charged its
/// multiple and the tables' cap once (`STEP_PEAK_MUL` and `NTT_TABLE_BYTES`),
/// and the tables it found count within that cap: so the whole reading, the
/// tables kept from the product before included, is at most the larger
/// product's charge. A growth that held the old tables beside the new ones
/// would read past it by the old tables' bytes.
#[test]
fn the_tables_growing_to_their_cap_hold_at_most_their_charge_514() {
    let _serial = serial();
    let held = std::thread::spawn(|| {
        let (a, b) = (number(1 << 12, 3, false), number(1 << 12, 4, false));
        let (c, d) = (number(1 << 13, 5, false), number(1 << 13, 6, false));
        let ((), max) = peak_of(|| {
            drop(a.mul(&b));
            drop(c.mul(&d));
        });
        max
    })
    .join()
    .unwrap();
    let operands = (2 * (1 << 13) * LIMB_BYTES) as u64;
    let charge = (STEP_PEAK_MUL * operands as f64) as u64 + TABLE_BYTES;
    eprintln!(
        "the tables grown to their cap: {held} bytes at the peak, the charge {charge} ({:.2} times the operands and the cap)",
        held.saturating_sub(TABLE_BYTES) as f64 / operands as f64
    );
    assert!(
        held <= charge,
        "the growth held {held} bytes, past the charge of {charge}"
    );
}
