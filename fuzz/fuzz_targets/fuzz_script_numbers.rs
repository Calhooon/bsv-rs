#![no_main]
//! The interpreter's two number engines on any operands (#514, behind the
//! unstable `a8-numbers` feature): one operation on two script numbers through
//! today's `ScriptNum` and `num-bigint`'s own arithmetic (the engine
//! `BigNumber` holds without the flag) and through the small-form `Int`, every
//! answer compared (the value's bytes, the width, the sign, `to_i64`,
//! `to_u64`, the ordering, a refusal's words, the canonical form). Built under
//! the fuzz crate's `numbers` feature alone. Never panics, save on a real
//! difference.
//!
//! Input format: the first byte names the operation, the second's low bit the
//! minimal-encoding rule, the third the first operand's length (capped at the
//! bytes available); the rest is the first operand then the second.
use bsv_rs::script::number_engine_agree_for_test;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [op, rule, len, rest @ ..] = data else {
        return;
    };
    let (a, b) = rest.split_at((*len as usize).min(rest.len()));
    if let Err(detail) = number_engine_agree_for_test(*op, a, b, rule & 1 == 1) {
        panic!("the number engines differ: {detail}");
    }
});
