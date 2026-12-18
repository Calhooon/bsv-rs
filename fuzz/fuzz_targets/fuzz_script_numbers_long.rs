#![no_main]
//! The interpreter's number engine and its oracle on long operands (#514):
//! `fuzz_script_numbers`' comparison with the
//! first operand's length read from two bytes, so both operands pass the
//! multiply's thresholds above the basecase (`src/primitives/number/large/mul.rs`:
//! Karatsuba, the unbalanced form and the Karatsuba square), which a length of
//! one byte never reaches. Never panics, save on a real difference.
//!
//! Input format: the first byte names the operation, the second's low bit the
//! minimal-encoding rule, the third and fourth the first operand's length,
//! little-endian (capped at the bytes available); the rest is the first
//! operand then the second.
use libfuzzer_sys::fuzz_target;

// The oracle: the interpreter's door (`script::number_engine_run_for_test`)
// held to `num-bigint` here, in the caller.
#[path = "../../tests/support/number_oracle_514.rs"]
mod oracle;

fuzz_target!(|data: &[u8]| {
    let [op, rule, low, high, rest @ ..] = data else {
        return;
    };
    let cut = usize::from(u16::from_le_bytes([*low, *high])).min(rest.len());
    let (a, b) = rest.split_at(cut);
    if let Err(detail) = oracle::number_engine_agree(*op, a, b, rule & 1 == 1) {
        panic!("the number engines differ: {detail}");
    }
});
