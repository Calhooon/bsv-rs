#![cfg(test)]

//! The top rung's charge on a zero-padded divisor (#514, the design's step
//! L5), under the unstable `a8-numbers`: at version 2 a number need not be
//! minimal, and a divisor's padding lengthens its encoding but not its
//! magnitude, so a quotient the encodings' lengths call short can take the
//! top rung all the same. The charge reads the magnitudes as the divide
//! does, before any operand is decoded.

use super::{declined, run_mem, then_true, widest};
use crate::script::op::{OP_DIV, OP_MOD, OP_MUL};

/// `magnitude` with `padding` zero bytes after it: the same number, a
/// non-minimal encoding.
fn padded(magnitude: &[u8], padding: usize) -> Vec<u8> {
    let mut bytes = magnitude.to_vec();
    bytes.resize(magnitude.len() + padding, 0);
    bytes
}

/// What the step of `opcode` on `operands` is charged: its multiple and the
/// tables, by the functions the charge itself calls.
fn charge(opcode: u8, operands: &[Vec<u8>]) -> u64 {
    let lens: Vec<usize> = operands.iter().map(Vec::len).collect();
    let views: Vec<&[u8]> = operands.iter().map(Vec::as_slice).collect();
    super::super::step_peak(opcode, &lens)
        + super::super::super::num_int::transform_tables(opcode, &views)
}

/// The two divides a padded divisor took to the top rung uncharged: under
/// a budget of twelve times the encodings' bytes (twice the multiple the
/// unstable `a8-numbers` charges on 64-bit pointers, #514's step L6) each is
/// now declined, before the divide, as a step over the caller's budget, its
/// tables charged beside the multiple.
#[test]
fn a_zero_padded_divisor_that_takes_the_top_rung_is_charged_its_tables_514() {
    let shapes = [
        (
            widest(65_536),
            padded(&vec![0xff; 32_768], 17),
            1_179_852_u64,
        ),
        (
            widest(131_072),
            padded(&vec![0xff; 65_536], 32_785),
            2_752_716,
        ),
    ];
    for (dividend, divisor, multiple) in shapes {
        let operands = [dividend, divisor];
        for opcode in [OP_DIV, OP_MOD] {
            let (_, limit) = declined(run_mem(
                &operands,
                &then_true(opcode),
                Some(usize::try_from(multiple).unwrap()),
            ));
            assert_eq!(limit.limit, multiple);
            assert!(charge(opcode, &operands) > multiple);
        }
    }
}

/// Both edges, with a padded and a minimal divisor, the quotient of 4,097
/// limbs: a divisor whose magnitude holds 4,096 limbs is charged the tables
/// (at its charge the step runs, one byte under it the step is declined),
/// one whose magnitude holds a limb fewer is charged its multiple alone, the
/// padding changing neither.
#[test]
fn a_divisor_is_charged_by_its_magnitude_at_both_edges_514() {
    let limb = std::mem::size_of::<usize>();
    let t = crate::primitives::number::DIV_NEWTON_THRESHOLD_BYTES;
    let tables = crate::primitives::number::NTT_TABLE_BYTES as u64;
    for (magnitude, reaches) in [(widest(t), true), (widest(t - limb), false)] {
        for divisor in [magnitude.clone(), padded(&magnitude, t)] {
            let operands = [widest(2 * t), divisor];
            let lens = [operands[0].len(), operands[1].len()];
            let multiple = super::super::step_peak(OP_DIV, &lens);
            for opcode in [OP_DIV, OP_MOD] {
                let at = charge(opcode, &operands);
                assert_eq!(at - multiple, if reaches { tables } else { 0 });
                let lock = then_true(opcode);
                let fits = run_mem(&operands, &lock, Some(usize::try_from(at).unwrap()));
                assert_eq!(fits.map_err(|e| e.message), Ok(true));
                let (_, over) = declined(run_mem(
                    &operands,
                    &lock,
                    Some(usize::try_from(at - 1).unwrap()),
                ));
                assert_eq!(over.limit, at - 1);
            }
        }
    }
}

/// A zero-padded operand at both edges of its step's charge, a divide at the
/// top rung's least shape (a dividend of twice the threshold's bytes over a
/// divisor of them) and a product at the transform's threshold, each with the
/// dividend, the divisor or both padded by 17 bytes and by their own length:
/// at its charge the step runs, one byte under it the step is declined,
/// naming the charge beside the operands' bytes. The charge reads the
/// encodings' lengths and the magnitudes as the step does (`step_peak` and
/// `transform_tables`); a step's own peak on such operands was read at most
/// 5.001 times their bytes for a divide and 6.615 for a product with the
/// reservation floor lifted, never above the minimal operands' (#514, the
/// design's step L6).
#[test]
fn a_padded_operands_step_runs_at_its_charge_and_declines_one_byte_under_514() {
    let t = crate::primitives::number::DIV_NEWTON_THRESHOLD_BYTES;
    let m = crate::primitives::number::MUL_NTT_THRESHOLD_BYTES;
    let shapes: [(&[u8], usize, usize); 3] = [
        (&[OP_DIV, OP_MOD], 2 * t, t),
        (&[OP_MUL], m, m),
        (&[OP_MUL], m + 8, 2 * m - 8),
    ];
    for (opcodes, a, b) in shapes {
        let (a, b) = (widest(a), widest(b));
        for (pad_a, pad_b) in [(17, 17), (a.len(), b.len())] {
            let variants = [
                [a.clone(), padded(&b, pad_b)],
                [padded(&a, pad_a), b.clone()],
                [padded(&a, pad_a), padded(&b, pad_b)],
            ];
            for operands in variants {
                let in_hand = (operands[0].len() + operands[1].len()) as u64;
                for &opcode in opcodes {
                    let at = charge(opcode, &operands);
                    let lock = then_true(opcode);
                    let fits = run_mem(&operands, &lock, Some(usize::try_from(at).unwrap()));
                    assert_eq!(fits.map_err(|e| e.message), Ok(true), "{opcode:#x} at {at}");
                    let (_, over) = declined(run_mem(
                        &operands,
                        &lock,
                        Some(usize::try_from(at - 1).unwrap()),
                    ));
                    assert_eq!(
                        (over.limit, over.attempted),
                        (at - 1, at + in_hand),
                        "{opcode:#x} on {in_hand} bytes"
                    );
                }
            }
        }
    }
}
