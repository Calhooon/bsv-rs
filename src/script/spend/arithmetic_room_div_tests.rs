#![cfg(test)]

//! The divide's charge at its two edges (#514, the design's step L6), moved
//! beside `arithmetic_room_tests.rs` to keep that file within the ratchet's
//! line bound. A child of its `tests` module, so it reads that module's
//! helpers (`run_mem`, `then_true`, `declined`, `widest`) through `super`.

use super::*;

/// The charge of an `OP_DIV` or `OP_MOD` step on `dividend` and `divisor`,
/// its multiple in figures written here by hand: 12 times their bytes
/// (num-bigint's Burnikel-Ziegler, its padded copies), and under the
/// unstable `a8-numbers` on 64-bit pointers 6 times them (#514, the design's
/// step L6), the transform's tables beside it where the engine's rule on the
/// magnitudes says the divide can take the top rung (`transform_tables`,
/// whose figure `a_divide_that_can_reach_the_transform_is_charged_its_tables_514`
/// pins).
pub(super) fn div_charge(dividend: &[u8], divisor: &[u8]) -> u64 {
    let operands = (dividend.len() + divisor.len()) as u64;
    let multiple = if cfg!(all(feature = "a8-numbers", target_pointer_width = "64")) {
        6
    } else {
        12
    };
    multiple * operands + tables(OP_DIV, dividend, divisor)
}

/// The transform's tables an `opcode` step on `a` and `b` is charged beside
/// its multiple: none without the unstable `a8-numbers`.
fn tables(opcode: u8, a: &[u8], b: &[u8]) -> u64 {
    #[cfg(feature = "a8-numbers")]
    let charged = crate::script::spend::num_int::transform_tables(opcode, &[a, b]);
    #[cfg(not(feature = "a8-numbers"))]
    let charged = {
        let _ = (opcode, a, b);
        0
    };
    charged
}

/// A divide's step through the interpreter at both edges of its charge, for
/// `OP_DIV` and `OP_MOD`: under a caller's budget of exactly its charge
/// (`div_charge`) it runs, and one byte under it it is declined, the decline
/// naming the budget and the charge beside the operands in hand. The shapes:
/// a short divisor (the basecase), a divisor of 600 bytes (the recursive
/// division), a divisor one limb short of 32 KiB under a dividend of twice
/// that (the recursive division at its longest, charged no tables), and 32
/// KiB of quotient and divisor (under the unstable `a8-numbers` the top
/// rung's least length, Newton's reciprocal and Barrett's quotient, charged
/// the transform's tables beside the multiple). Each step's peak past its
/// operands, measured at every length class of the divide by
/// `tests/number_div_peak_514.rs`, is inside the multiple, so the charge a
/// step is admitted at is one it keeps.
#[test]
fn a_divide_step_at_its_charge_runs_and_one_byte_under_declines_514() {
    let limb = std::mem::size_of::<usize>();
    let top = 32 * 1024;
    let shapes = [
        (60_000, 8),
        (20_000, 600),
        (2 * top, top - limb),
        (2 * top, top),
    ];
    for (dividend, divisor) in shapes {
        let operands = [widest(dividend), widest(divisor)];
        let charge = div_charge(&operands[0], &operands[1]);
        assert!(
            charge >= 1 << 16,
            "{dividend} by {divisor}: under the floor"
        );
        for opcode in [OP_DIV, OP_MOD] {
            let budget = |bytes: u64| Some(usize::try_from(bytes).unwrap());
            let at = run_mem(&operands, &then_true(opcode), budget(charge));
            assert_eq!(
                at.map_err(|e| e.message),
                Ok(true),
                "{opcode:#x}: {dividend} by {divisor} at its charge of {charge}"
            );
            let (_, over) = declined(run_mem(&operands, &then_true(opcode), budget(charge - 1)));
            let in_hand = (dividend + divisor) as u64;
            assert_eq!(
                (over.resource, over.limit, over.attempted),
                (ScriptResource::Stack, charge - 1, charge + in_hand),
                "{opcode:#x}: {dividend} by {divisor}"
            );
        }
    }
}

/// The figure the charge is written from: under the unstable `a8-numbers`
/// on 64-bit pointers six times the operands, the engine's divide measured
/// at most 5.001 times them at every length class to a dividend of 8 MiB
/// (`tests/number_div_peak_514.rs`), where without it, or on 32-bit
/// pointers, twelve (`num-bigint`'s 10.0, and the engine's divide not yet
/// measured on a 32-bit target). Read through `step_peak`, the function the
/// step charges by.
#[test]
fn the_divide_multiple_is_the_engines_measured_figure_514() {
    let multiple = if cfg!(all(feature = "a8-numbers", target_pointer_width = "64")) {
        6
    } else {
        12
    };
    for opcode in [OP_DIV, OP_MOD] {
        assert_eq!(
            crate::script::spend::arithmetic_room::step_peak(opcode, &[40_000, 600]),
            multiple * 40_600
        );
        assert_eq!(
            crate::script::spend::arithmetic_room::step_peak(opcode, &[1, 0]),
            multiple
        );
    }
}
