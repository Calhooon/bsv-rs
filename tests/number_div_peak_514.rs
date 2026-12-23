//! #514, the design's step L5 (`docs/a8/design-514-large-form.md`, sections
//! 2.3 and 5): the peak a divide holds past its operands' own bytes,
//! measured by `dhat` at each length class of the divide and read as a
//! multiple of the operands' bytes beside `STEP_PEAK_DIV` (6 on 64-bit
//! pointers, the design's step L6, and 12 on 32-bit ones).
//!
//! Two readings. An `OP_DIV` and an `OP_MOD` step of the interpreter, at the
//! classes whose step stays under the interpreter's reservation floor (64
//! KiB of peak), so the step's own reservation probe does not run and the
//! reading is the arithmetic's alone: the decode into limbs, the quotient,
//! the scratch and the result's encoding. And, at every class past it, the
//! same work through `BigNumber`'s public operations, whose copies of its
//! borrowed operands stand for the step's decode and whose `to_bytes_le_min`
//! stands for its encoding.
//!
//! Both run this crate's own engine at every length: the basecase, the recursive division
//! and, where the quotient and the divisor both reach 32 KiB, Newton's
//! reciprocal and Barrett's quotient over the transform, whose twiddle
//! tables outlive a step, are charged beside its multiple and are not in a
//! reading (the least of several: the tables are built in the earliest).
//! Each reading below Newton's threshold is also held to `ENGINE_PEAK_DIV`
//! (3), which `num-bigint`'s divide passes at these classes: the witness
//! that the divide there is the engine's.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test assertions

use bsv_rs::primitives::BigNumber;
use bsv_rs::script::op::{OP_DIV, OP_MOD};
use bsv_rs::script::{LockingScript, Script, ScriptChunk, Spend, SpendParams, UnlockingScript};

#[path = "support/heap_peak.rs"]
mod heap_peak;
use heap_peak::{least_within, on_a_new_thread, READINGS};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// One profiler a process: the tests of this file run one at a time.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The guard every test here holds for its whole body.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The build's `STEP_PEAK_DIV` (`src/script/spend/arithmetic_room.rs`): 6
/// on 64-bit pointers, where the engine's divide reads at most 5.001 times
/// its operands at every class here, 12 on 32-bit pointers (the figure kept
/// from `num-bigint`'s 10.0). Read from the
/// library through `internal-test-doors`, so the constant lowered below what
/// a divide holds fails here; without that feature, its figure as written.
#[cfg(feature = "internal-test-doors")]
const STEP_PEAK_DIV: u64 = bsv_rs::script::spend::STEP_PEAK_DIV_FOR_TEST;
#[cfg(not(feature = "internal-test-doors"))]
const STEP_PEAK_DIV: u64 = WRITTEN_STEP_PEAK_DIV;

/// The figure as this file writes it, held to the library's where the door
/// is built (a `const` assertion below).
const WRITTEN_STEP_PEAK_DIV: u64 = if cfg!(target_pointer_width = "64") {
    6
} else {
    12
};

#[cfg(feature = "internal-test-doors")]
const _: () = assert!(
    WRITTEN_STEP_PEAK_DIV == STEP_PEAK_DIV,
    "the figure this file writes is not the library's"
);

/// The transform's tables (`NTT_TABLE_BYTES`, the target's), charged beside
/// the multiple of a divide that takes the top rung.
const TABLE_BYTES: u64 = if cfg!(target_pointer_width = "64") {
    1_572_864
} else {
    786_432
};

/// The interpreter's reservation floor, in bytes of a step's peak.
const RESERVATION_FLOOR: u64 = 1 << 16;

/// A limb's bytes on this target.
const LIMB: usize = size_of::<usize>();

/// The recursive divide's threshold, in limbs of this target.
const RECURSIVE: usize = 72 * 8 / LIMB;

/// The bound a divide below Newton's threshold holds: the
/// engine's rungs read at most 2.31 times the operands (2.01 in a step under
/// the floor); routed to `num-bigint`, the same divide reads 4.71 under the
/// floor and 4.87 past it at the first class each test reaches past this
/// bound, so a reading held to it is the engine's.
const ENGINE_PEAK_DIV: f64 = 3.0;

/// The limbs where the quotient and the divisor both take the top rung: 32
/// KiB, the engine's `DIV_NEWTON_THRESHOLD`.
const NEWTON: usize = 32 * 1024 / LIMB;

/// A positive script number of exactly `len` bytes: its top byte `0x40` or,
/// of all ones, `0x7f` (no sign bit, minimal), the rest from `seed`.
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

/// The bytes the step of `opcode` on `a` and `b` holds past them at its peak.
fn step_peak(opcode: u8, a: &[u8], b: &[u8]) -> u64 {
    step_peak_under(opcode, a, b, Some(usize::MAX))
}

/// The budget that leaves a step of `operands` bytes, popped from a lock of
/// `chunks` chunks, exactly `charge`: the budget counts them all.
fn budget_for(charge: u64, operands: u64, chunks: usize) -> usize {
    let headers = chunks * size_of::<ScriptChunk>();
    usize::try_from(charge + operands).unwrap() + headers
}

/// [`step_peak`] under a caller's `memory_limit`.
fn step_peak_under(opcode: u8, a: &[u8], b: &[u8], memory_limit: Option<usize>) -> u64 {
    let mut lock = Script::new();
    lock.write_bin(a).write_bin(b).write_opcode(opcode);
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
    spend.step().unwrap();
    spend.step().unwrap();
    let _profiler = dhat::Profiler::builder().testing().build();
    spend.step().unwrap();
    dhat::HeapStats::get().max_bytes as u64
}

/// The bytes `BigNumber`'s quotient (or remainder) of `a` and `b` and its
/// encoding hold past the operands at their peak.
fn number_peak(remainder: bool, a: &[u8], b: &[u8]) -> u64 {
    let (a, b) = (BigNumber::from_bytes_le(a), BigNumber::from_bytes_le(b));
    let _profiler = dhat::Profiler::builder().testing().build();
    let answer = if remainder {
        a.mod_floor(&b)
    } else {
        a.div(&b)
    };
    let encoded = answer.to_bytes_le_min();
    let peak = dhat::HeapStats::get().max_bytes as u64;
    drop(encoded);
    peak
}

/// Every reading at most `STEP_PEAK_DIV` times the operands, each printed: the
/// least of [`READINGS`] of each step, since what the test harness's thread
/// allocates meanwhile is many times a short step's operands.
fn judge(
    classes: &[(usize, usize)],
    under_the_floor: bool,
    peak: impl Fn(bool, &[u8], &[u8]) -> u64,
) {
    let mut worst = (0f64, 0, 0);
    for (i, &(quotient, divisor)) in classes.iter().enumerate() {
        let a = number((quotient + divisor) * LIMB, i as u64 + 1, i % 4 == 0);
        let b = number(divisor * LIMB, i as u64 + 1000, i % 3 == 0);
        let operands = (a.len() + b.len()) as u64;
        assert_eq!(
            STEP_PEAK_DIV * operands < RESERVATION_FLOOR,
            under_the_floor,
            "a quotient of {quotient} limbs by {divisor} is of the other reading"
        );
        let held = [false, true].map(|remainder| {
            (0..READINGS)
                .map(|_| peak(remainder, &a, &b))
                .min()
                .unwrap()
        });
        let multiple = held.map(|held| held as f64 / operands as f64);
        eprintln!(
            "quotient {quotient:6}, divisor {divisor:6} limbs: div {} bytes, {:.2}; mod {} bytes, {:.2}",
            held[0], multiple[0], held[1], multiple[1]
        );
        let most = multiple[0].max(multiple[1]);
        // the dividend is `quotient + divisor` limbs: the engine's quotient
        // is one limb longer, and the top rung, which holds more, is taken
        // where it and the divisor both reach Newton's threshold
        assert!(
            (quotient + 1 >= NEWTON && divisor >= NEWTON) || most <= ENGINE_PEAK_DIV,
            "a quotient of {quotient} limbs by {divisor} held {most:.2} times its operands: not the engine's divide"
        );
        if most > worst.0 {
            worst = (most, quotient, divisor);
        }
    }
    eprintln!("the worst: {worst:.2?}");
    assert!(
        worst.0 <= STEP_PEAK_DIV as f64,
        "a divide held {worst:.2?} times its operands, past STEP_PEAK_DIV"
    );
}

#[test]
fn a_divide_step_under_the_floor_holds_at_most_step_peak_div_514() {
    let _serial = serial();
    let t = RECURSIVE;
    let mut classes = vec![(4, 1), (40, 1), (2, 3), (8, 8), (40, 2), (1, 60)];
    for n in [t - 1, t, t + 1] {
        for m in [1, t - 1, t, t + 1, 2 * t] {
            classes.push((m, n));
        }
    }
    // past the threshold: the recursion by the divisor's top alone, a block
    // of the divisor's length, one limb either side of it. The divisor's top
    // is read at four blocks, not six: at t = 72 limbs of 8 bytes (144 of
    // 4 on 32 bits), (t, 6t) is 13t limbs of operands, 7,488 bytes, which
    // `STEP_PEAK_DIV` of 12 (its figure on 32 bits) puts
    // at 89,856, past the floor's 65,536, so `judge` refuses it as "of the
    // other reading"; (t, 4t) is 9t limbs, 5,184 bytes, 62,208, under it.
    // The longer divisors are the next test's (`(RECURSIVE, 8 * kib)`).
    for (m, n) in [(t, 2 * t), (t, 4 * t), (2 * t - 1, 2 * t), (2 * t, 2 * t)] {
        classes.push((m, n));
    }
    classes.push((2 * t + 1, 2 * t));
    judge(&classes, true, |remainder, a, b| {
        step_peak(if remainder { OP_MOD } else { OP_DIV }, a, b)
    });
}

#[test]
fn a_divide_past_the_floor_holds_at_most_step_peak_div_514() {
    let _serial = serial();
    let kib = 1024 / LIMB;
    let newton = 32 * kib;
    judge(
        &[
            // the recursion's classes: a short quotient, balanced, blocks
            (RECURSIVE, 8 * kib),
            (8 * kib, 8 * kib),
            (8 * kib + 1, 8 * kib),
            (12 * kib, 8 * kib),
            (64 * kib, 8 * kib),
            (3 * kib, 64 * kib),
            // a short divisor: the basecase
            (64 * kib, 2),
            (32 * kib, RECURSIVE - 1),
            // #374's worst shape for `num-bigint`: a dividend just past a
            // power of two of digits over a divisor just past 64 of them
            ((256 * kib) + 108, 512 / LIMB + 1),
            // one limb below the top rung's threshold, at it and past it
            (newton - 2, newton),
            (newton + 1, newton - 1),
            (newton, newton),
            (newton + 2, newton + 1),
            // the top rung by the divisor's top, over several blocks, and
            // the same worst shape with its least divisor
            (newton, 3 * newton + 1),
            (3 * newton + 5, newton),
            (128 * kib - newton + 16, newton + 1),
            (256 * kib - newton + 16, newton + 1),
            // a product's length just past a power of two (the peel) and a
            // divisor of two blocks of the threshold
            (2 * newton + 3, 2 * newton),
        ],
        false,
        number_peak,
    );
}

/// The top rung's long classes, run by hand in a release build: from 256 KiB of divisor to 4 MiB under a dividend of 8, a
/// balanced divide, a quotient under the divisor and one of several blocks.
/// `cargo test --release --features full --test number_div_peak_514 -- --ignored --nocapture`.
#[test]
#[ignore = "long operands, run in a release build"]
fn a_long_divide_holds_at_most_step_peak_div_514() {
    let _serial = serial();
    let kib = 1024 / LIMB;
    judge(
        &[
            (256 * kib, 256 * kib),
            (256 * kib + 1, 256 * kib + 1),
            (512 * kib, 1024 * kib),
            (1024 * kib, 1024 * kib),
            (3 * 1024 * kib, 1024 * kib),
            (2 * 1024 * kib - 3, 2 * 1024 * kib + 5),
            (4 * 1024 * kib, 4 * 1024 * kib),
        ],
        false,
        number_peak,
    );
}

/// `opcode` on `a` and `b` under the budget that leaves its step `charge`
/// bytes, its verdict.
fn run_with_limit(
    opcode: u8,
    a: &[u8],
    b: &[u8],
    charge: u64,
) -> Result<bool, Box<bsv_rs::script::ScriptEvaluationError>> {
    let mut lock = Script::new();
    lock.write_bin(a).write_bin(b).write_opcode(opcode);
    lock.write_opcode(bsv_rs::script::op::OP_DROP)
        .write_opcode(bsv_rs::script::op::OP_1);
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
        memory_limit: Some(budget_for(charge, (a.len() + b.len()) as u64, 5)),
        work_limit: None,
    });
    spend.validate().map_err(Box::new)
}

/// The divide a caller's budget sends to the rungs below the transform
/// (#1520): past the top rung's threshold, a budget that
/// leaves the step exactly `STEP_PEAK_DIV` times the operands, which the top rung's own charge (the
/// same multiple and the tables) passes, takes the recursive division at
/// every length. The reading is the larger of the step's reservation of its
/// charge and what its arithmetic allocates, so a reading at the charge is
/// arithmetic within it. Measured with that reservation lowered under the
/// arithmetic, on 64-bit limbs, at most 2.42 times the operands' bytes over
/// these classes. These rungs build no table: a step that did would hold it in
/// every reading, each taken on a new thread.
#[test]
fn a_divide_on_the_rungs_below_the_transform_holds_at_most_step_peak_div_1520() {
    let _serial = serial();
    let kib = 1024 / LIMB;
    let newton = NEWTON;
    let classes = [
        (newton, newton),
        (newton + 2, newton + 1),
        (3 * newton + 5, newton),
        (newton, 3 * newton + 1),
        (2 * newton + 3, 2 * newton),
        (256 * kib - newton + 16, newton + 1),
    ];
    let mut worst = 0f64;
    for (i, &(quotient, divisor)) in classes.iter().enumerate() {
        let a = number((quotient + divisor) * LIMB, i as u64 + 1, i % 4 == 0);
        let b = number(divisor * LIMB, i as u64 + 1000, i % 3 == 0);
        let operands = (a.len() + b.len()) as u64;
        let charge = STEP_PEAK_DIV * operands;
        for opcode in [OP_DIV, OP_MOD] {
            let limit = Some(budget_for(charge, operands, 3));
            let held = least_within(charge, || {
                on_a_new_thread(|| step_peak_under(opcode, &a, &b, limit))
            });
            let multiple = held as f64 / operands as f64;
            eprintln!(
                "rungs below the transform, quotient {quotient}, divisor {divisor} limbs: \
                 {held} bytes, {multiple:.2}"
            );
            worst = worst.max(multiple);
        }
    }
    assert!(
        worst <= STEP_PEAK_DIV as f64,
        "a divide held {worst:.2} times its operands, past STEP_PEAK_DIV"
    );
}

/// The top rung's step on a divisor of 4,096 limbs under a dividend of
/// twice that, each minimal and zero padded to twice its length (the
/// divisor alone, the dividend alone, both), measured on a new thread
/// (the transform's tables are the thread's, so its first step builds them
/// and the reading holds them; the reading is the larger of the step's
/// reservation of its charge and what its arithmetic allocates, so a reading
/// at the charge is arithmetic within it): the reading is at most the top
/// rung's whole charge (`STEP_PEAK_DIV` times the operands and the tables,
/// #514); a caller's budget that leaves it that charge runs the step, one byte under it
/// runs it on the rungs below the transform (#1520), and one byte under
/// their own charge declines it, the decline naming that charge.
#[test]
fn a_padded_operands_top_rung_is_charged_what_it_allocates_514() {
    let _serial = serial();
    let minimal_dividend = number(2 * NEWTON * LIMB, 0x514_0012, true);
    let minimal = number(NEWTON * LIMB, 0x514_0013, true);
    let pad = |v: &Vec<u8>| {
        let mut padded = v.clone();
        padded.resize(2 * v.len(), 0);
        padded
    };
    let shapes = [
        (minimal_dividend.clone(), minimal.clone()),
        (minimal_dividend.clone(), pad(&minimal)),
        (pad(&minimal_dividend), minimal.clone()),
        (pad(&minimal_dividend), pad(&minimal)),
    ];
    for (dividend, divisor) in shapes {
        let operands = (dividend.len() + divisor.len()) as u64;
        let rungs = STEP_PEAK_DIV * operands;
        let whole = rungs + TABLE_BYTES;
        for opcode in [OP_DIV, OP_MOD] {
            let peak = least_within(whole, || {
                on_a_new_thread(|| step_peak(opcode, &dividend, &divisor))
            });
            eprintln!(
                "top rung, {} by {} bytes: {peak} bytes read, {whole} charged",
                dividend.len(),
                divisor.len()
            );
            assert!(peak <= whole, "{peak} read over {whole} charged");
            for budget in [whole, whole - 1, rungs] {
                assert_eq!(
                    run_with_limit(opcode, &dividend, &divisor, budget).map_err(|e| e.message),
                    Ok(true),
                    "under {budget}"
                );
            }
            let under = run_with_limit(opcode, &dividend, &divisor, rungs - 1).unwrap_err();
            assert!(under.resource_limit.is_some(), "{}", under.message);
            assert!(
                under.message.contains(&format!("would hold {rungs} bytes")),
                "{}",
                under.message
            );
        }
    }
}
