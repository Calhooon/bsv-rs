#![no_main]
//! The interpreter's number engine and its oracle on any operands (#514): one
//! operation on two script numbers through `ScriptNum`'s refusal and
//! `num-bigint`'s own arithmetic (the engine `BigNumber` held before the
//! crate's own) and through the small-form `Int`, every
//! answer compared (the value's bytes, the width, the sign, `to_i64`,
//! `to_u64`, the ordering, a refusal's words, the canonical form). Never
//! panics, save on a real difference.
//!
//! Input format: the first byte names the operation, the second's low bit the
//! minimal-encoding rule. Where the second byte's next bit is clear, the third
//! is the first operand's length (capped at the bytes available) and the rest
//! is the first operand then the second: operands of at most 255 bytes. Where
//! it is set (the long form, the design's section 3.1: operands that reach the
//! large rungs from a short input), two lengths of three bytes each follow
//! (little-endian, each taken modulo 80 KiB and one) and the rest is a
//! pattern, repeated to each length (the second operand's from the pattern's
//! middle): a divide's recursion and its top rung, and a product's transform,
//! are reached from a few bytes.
use libfuzzer_sys::fuzz_target;

// The oracle: the interpreter's door (`script::number_engine_run_for_test`)
// held to `num-bigint` here, in the caller.
#[path = "../../tests/support/number_oracle_514.rs"]
mod oracle;

/// The longest operand of the long form, in bytes: a dividend of this length
/// over a divisor of half of it has both the quotient and the divisor at the
/// divide's top rung (32 KiB each), and the door's decimal text of the longest
/// result, which is quadratic, stays a few seconds.
const LONG_MAX: usize = 80 * 1024;

/// The long form's two operands: a pattern repeated to each length.
fn long_operands(rest: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let [a0, a1, a2, b0, b1, b2, pattern @ ..] = rest else {
        return None;
    };
    if pattern.is_empty() {
        return None;
    }
    let length = |l: [u8; 3]| u32::from_le_bytes([l[0], l[1], l[2], 0]) as usize % (LONG_MAX + 1);
    let fill = |len: usize, from: usize| -> Vec<u8> {
        pattern
            .iter()
            .cycle()
            .skip(from)
            .take(len)
            .copied()
            .collect()
    };
    Some((
        fill(length([*a0, *a1, *a2]), 0),
        fill(length([*b0, *b1, *b2]), pattern.len() / 2),
    ))
}

fuzz_target!(|data: &[u8]| {
    let [op, rule, rest @ ..] = data else {
        return;
    };
    let long;
    let (a, b) = if rule & 2 == 0 {
        let [len, rest @ ..] = rest else {
            return;
        };
        rest.split_at((*len as usize).min(rest.len()))
    } else {
        let Some(built) = long_operands(rest) else {
            return;
        };
        long = built;
        (long.0.as_slice(), long.1.as_slice())
    };
    if let Err(detail) = oracle::number_engine_agree(*op, a, b, rule & 1 == 1) {
        panic!("the number engines differ: {detail}");
    }
});
