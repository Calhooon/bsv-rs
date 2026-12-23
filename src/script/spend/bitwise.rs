//! The bitwise opcodes on byte strings: `OP_INVERT`, `OP_AND`, `OP_OR`,
//! `OP_XOR`, `OP_EQUAL`/`OP_EQUALVERIFY`, and the width-preserving `OP_LSHIFT`
//! and `OP_RSHIFT`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::{
    evaluation_error::ScriptEvaluationError,
    op::{opcode_to_name, OP_AND, OP_EQUALVERIFY, OP_LSHIFT, OP_OR},
};

use super::SpendRun;

impl SpendRun<'_> {
    pub(super) fn op_invert(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_INVERT requires at least one item to be on the stack."));
        }
        let mut buf = self.pop_stack()?;
        for b in &mut buf {
            *b = !*b;
        }
        self.push_stack(buf)?;
        Ok(())
    }

    pub(super) fn op_bitwise_logic(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error(&format!(
                "{} requires at least two items on the stack.",
                opcode_to_name(opcode).unwrap_or("OP")
            )));
        }
        let buf2 = self.pop_stack()?;
        let mut buf1 = self.pop_stack()?;
        if buf1.len() != buf2.len() {
            return Err(self.error(&format!(
                "{} requires the top two stack items to be the same size.",
                opcode_to_name(opcode).unwrap_or("OP")
            )));
        }
        for (a, &b) in buf1.iter_mut().zip(buf2.iter()) {
            *a = match opcode {
                OP_AND => *a & b,
                OP_OR => *a | b,
                _ => *a ^ b, // OP_XOR
            };
        }
        self.push_stack(buf1)?;
        Ok(())
    }

    pub(super) fn op_equal(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        self.require_two_items(opcode, "OP_EQUAL")?;
        let buf2 = self.pop_stack()?;
        let buf1 = self.pop_stack()?;
        let equal = buf1 == buf2;
        self.push_stack(if equal { vec![1] } else { vec![] })?;

        if opcode == OP_EQUALVERIFY {
            if !equal {
                return Err(
                    self.error("OP_EQUALVERIFY requires the top two stack items to be equal.")
                );
            }
            self.pop_stack()?;
        }
        Ok(())
    }

    pub(super) fn op_shift(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        self.require_two_items(opcode, "OP")?;
        let n_bytes = self.pop_stack()?;
        let buf = self.pop_stack()?;

        let n_bn = self.read_number_holding(&n_bytes, buf.len() as u64)?;

        if n_bn.is_negative() {
            return Err(self.error(&format!(
                "{} requires the top item on the stack not to be negative.",
                opcode_to_name(opcode).unwrap_or("OP")
            )));
        }

        // The sign is judged on the full number, before it is narrowed: a
        // non-negative count at or above the element's bit width discards every
        // bit, so the width-preserving result is all zeroes and the script
        // continues. The node holds the count whole (a `CScriptNum`, a `bint`
        // after Genesis), tests `n >= values.size() * bits_per_byte` on the
        // full value and fills the element with zeroes when it holds
        // (bitcoin-sv v1.2.3 `interpreter.cpp:1121-1152`). A count past
        // `u64::MAX` is held at `u64::MAX`, which exceeds any element's bit
        // width, so `shift_into` writes nothing below and the zeroed element
        // stands, as the node fills it.
        let n = n_bn.to_u64().unwrap_or(u64::MAX);
        drop(n_bn);

        if buf.is_empty() {
            self.push_stack(vec![])?;
        } else {
            // Node semantics (and ts-sdk post-#493): LSHIFT/RSHIFT are
            // WIDTH-PRESERVING bitwise shifts on the raw byte buffer —
            // bits shifted past the end are discarded, the result is
            // exactly buf.len() bytes. The previous BigNumber
            // mul/to_bytes_be(buf.len()) implementation PANICKED on
            // overflow ("BigNumber requires N bytes") and clamped the
            // shift count to 63 bits (conformance vectors
            // lshift-truncation.0001/.0003).
            let in_hand = (buf.len() + n_bytes.len()) as u64;
            let mut result = self.zeroed_element(in_hand, buf.len())?;
            shift_into(&buf, n, opcode, &mut result);
            self.push_stack(result)?;
        }
        Ok(())
    }
}

/// `OP_LSHIFT` / `OP_RSHIFT` on the raw bytes: a width-preserving shift of
/// `buf` by `n` bits into `out`, `buf.len()` zero bytes (allocated by the
/// caller, fallibly).
fn shift_into(buf: &[u8], n: u64, opcode: u8, out: &mut [u8]) {
    let len = buf.len();
    if u128::from(n) < (len as u128) * 8 {
        // `n` is below `len * 8` by the test above, so the byte shift is
        // derived from the full-width value and narrowed with the shared
        // saturating conversion: it is not folded to a shorter shift on a
        // 32-bit target. The bit shift is `0..8`.
        let byte_shift = crate::primitives::saturating_usize(n / 8);
        let bit_shift = crate::primitives::saturating_usize(n % 8);
        for (i, slot) in out.iter_mut().enumerate() {
            if opcode == OP_LSHIFT {
                let src = i + byte_shift;
                let hi = buf.get(src).copied().unwrap_or(0);
                let lo = if bit_shift > 0 {
                    buf.get(src + 1).copied().unwrap_or(0)
                } else {
                    0
                };
                *slot = if bit_shift == 0 {
                    hi
                } else {
                    (hi << bit_shift) | (lo >> (8 - bit_shift))
                };
            } else {
                // OP_RSHIFT: the bytes below `byte_shift` stay zero.
                if let Some(src) = i.checked_sub(byte_shift) {
                    let hi = buf.get(src).copied().unwrap_or(0);
                    let carry = if bit_shift > 0 {
                        src.checked_sub(1)
                            .and_then(|below| buf.get(below))
                            .copied()
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    *slot = if bit_shift == 0 {
                        hi
                    } else {
                        (hi >> bit_shift) | (carry << (8 - bit_shift))
                    };
                }
            }
        }
    }
}
