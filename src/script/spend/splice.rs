//! The splice opcodes: `OP_SIZE`, `OP_CAT`, `OP_SPLIT`, `OP_NUM2BIN`,
//! `OP_BIN2NUM`, and the Chronicle opcodes at `0xb3`-`0xb7` (`OP_SUBSTR`,
//! `OP_LEFT`, `OP_RIGHT`, `OP_LSHIFTNUM`, `OP_RSHIFTNUM`) with their operand
//! reads.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::evaluation_error::{ScriptEvaluationError, ScriptResource};
use crate::script::op::{OP_NOP4, OP_NOP5, OP_NOP6, OP_NOP7};
use crate::script::script_num::ScriptNum;

use super::limits::{element_bytes, reserve_element, MAX_SCRIPT_ELEMENT_SIZE};
use super::num::number_text;
use super::num::{Num, Number};
use super::reference_read;
use super::SpendRun;

/// `OP_NUM2BIN`'s refusal of a size too small for the value.
const NUM2BIN_TOO_SMALL: &str = "OP_NUM2BIN requires that the size expressed in the top stack item is large enough to hold the value expressed in the second-from-top stack item.";

/// The longest splice operand the checked `int64` read takes: eight magnitude
/// bytes and a sign byte (bitcoin-sv v1.2.3 `int_serialization.h:61-118`;
/// the reference head's `spliceOperandMaxBytes`, `ts-stack@57c5f130`
/// `Spend.ts:29-30`, in every mode since bsv-rs#1079).
const SPLICE_OPERAND_MAX_BYTES: usize = 9;

impl SpendRun<'_> {
    pub(super) fn op_size(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_SIZE requires at least one item to be on the stack."));
        }
        let size = self.stack_top()?.len();
        let bn = Num::from_u64(size as u64);
        self.push_stack(bn.encode())?;
        Ok(())
    }

    pub(super) fn op_cat(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_CAT requires at least two items to be on the stack."));
        }
        let buf2 = self.pop_stack()?;
        let mut result = self.pop_stack()?;
        self.pre_genesis_element(i64::try_from(result.len() + buf2.len()).unwrap_or(i64::MAX))?;
        // The first operand grows by the second's length: where it cannot grow
        // in place the allocator holds it beside the whole result, so the
        // budget is asked for both operands and the result.
        let in_hand = (result.len() + buf2.len()) as u64;
        if !buf2.is_empty() {
            self.memory_room(ScriptResource::Stack, in_hand.saturating_mul(2))?;
        }
        reserve_element(&mut result, buf2.len())
            .map_err(|_| self.allocation_declined_holding(in_hand, buf2.len()))?;
        result.extend(buf2);
        // The default mode's 1 GiB element bound; under a word an element
        // after Genesis is bounded by the stack memory budget alone
        // (`src/consensus/consensus.h:81-82`), which the push charges.
        if self.flags.is_none() && result.len() > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(self.error(&format!(
                "It's not currently possible to push data larger than {MAX_SCRIPT_ELEMENT_SIZE} bytes."
            )));
        }
        self.push_stack(result)?;
        Ok(())
    }

    pub(super) fn op_split(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_SPLIT requires at least two items to be on the stack."));
        }
        let pos_bytes = self.pop_stack()?;
        let data = self.pop_stack()?;

        let pos_bn = self.read_number_holding(&pos_bytes, data.len() as u64)?;
        let split_idx = self.split_position(&pos_bn, data.len())?;
        // `split_position` admits no position past the data's size, so the
        // split is there; a miss is its refusal.
        let Some((left, right)) = data.split_at_checked(split_idx) else {
            return Err(self.split_refusal());
        };
        let in_hand = (data.len() + pos_bytes.len()) as u64;
        let left = self.copy_element_holding(in_hand, left)?;
        let right = self.copy_element_holding(in_hand + split_idx as u64, right)?;
        self.push_stack(left)?;
        self.push_stack(right)?;
        Ok(())
    }

    pub(super) fn op_num2bin(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.len() < 2 {
            return Err(self.error("OP_NUM2BIN requires at least two items to be on the stack."));
        }
        let size_bytes = self.pop_stack()?;
        let size_bn = self.read_number(&size_bytes)?;
        drop(size_bytes);
        let size = self.num2bin_size(&size_bn)?;

        let rawnum = self.pop_stack()?;
        let minimal = self.minimally_encode_within(&rawnum)?;
        drop(rawnum);

        if minimal.len() > size {
            return Err(self.error(NUM2BIN_TOO_SMALL));
        }

        if minimal.len() == size {
            self.push_stack(minimal)?;
        } else {
            // Under a word the growth is charged before the element is
            // resized (`LimitedVector::padRight`, `limitedstack.cpp:60-71`:
            // the charge at `:66`, the resize at `:68`), so a size the budget
            // refuses is refused before it is allocated. The node's count
            // after the pad equals the count of the padded element pushed
            // here (the value's minimal encoding is never longer than it).
            let mut result = self.zeroed_element(minimal.len() as u64, size)?;
            if !pad_into(&minimal, &mut result) {
                return Err(self.error(NUM2BIN_TOO_SMALL));
            }
            self.push_stack(result)?;
        }
        Ok(())
    }

    /// `OP_NUM2BIN`'s size operand, bounded before anything is allocated:
    /// under a word by `INT32_MAX`, in the default mode by the element bound
    /// and the local memory budget.
    fn num2bin_size(&self, size_bn: &Num) -> Result<usize, ScriptEvaluationError> {
        let size = size_bn.to_i64().unwrap_or(-1);
        self.pre_genesis_element(size)?;
        // Exact on every target once a mode's range test below passes; each
        // mode's test and this conversion make one refusal.
        let in_usize = usize::try_from(size);

        if self.flags.is_some() {
            // Under a word the reference's bound: a size below 0 or above
            // INT32_MAX is SCRIPT_ERR_PUSH_SIZE before anything is
            // allocated, on every path (`interpreter.cpp:1747-1749`); an
            // element after Genesis is otherwise bounded by the stack
            // memory budget alone (`src/consensus/consensus.h:81-82`),
            // charged below.
            let (false, Ok(bounded)) = (size < 0 || size > i64::from(i32::MAX), in_usize) else {
                return Err(self.error(&format!(
                    "OP_NUM2BIN requires a size from 0 to 2147483647, found {}.",
                    number_text(size_bn)
                )));
            };
            Ok(bounded)
        } else {
            // The reference's refusals in its order and words
            // (`ts-stack@edf6e03` `Spend.ts:1930-1950`, bsv-rs#382): a negative
            // size in the words of its unbounded push size, then a size above
            // INT32_MAX (`size` is -1 past an `i64`, its sign decided above).
            if size_bn.is_negative() {
                return Err(self.error(
                    "It's not currently possible to push data larger than Infinity bytes or negative size.",
                ));
            }
            let (false, Ok(size)) = (size < 0 || size > i64::from(i32::MAX), in_usize) else {
                return Err(self.error("OP_NUM2BIN size exceeds the node int32 push limit."));
            };
            // Reference parity (0.3.23): the element the script asks for is
            // refused BEFORE it is allocated when it exceeds the local
            // memory budget beside what the stacks hold — the TypeScript SDK's `element-size`
            // resource check. Without this a 9-byte script could make the
            // evaluator allocate up to MAX_SCRIPT_ELEMENT_SIZE (1 GB) and
            // only then trip the stack budget on the push.
            self.memory_room(ScriptResource::ElementSize, size as u64)?;
            // the default mode's 1 GiB element bound, a refusal the
            // reference does not make (its `Array.from` of the size aborts)
            if size > MAX_SCRIPT_ELEMENT_SIZE {
                return Err(self.error(&format!(
                    "It's not currently possible to push data larger than {MAX_SCRIPT_ELEMENT_SIZE} bytes or negative size."
                )));
            }
            Ok(size)
        }
    }

    pub(super) fn op_bin2num(&mut self) -> Result<(), ScriptEvaluationError> {
        if self.stack.is_empty() {
            return Err(self.error("OP_BIN2NUM requires at least one item to be on the stack."));
        }
        let buf = self.pop_stack()?;
        let result = self.minimally_encode_within(&buf)?;
        // A result longer than the limit in force is refused as the
        // reference refuses it (`IsMinimallyEncoded(max)`,
        // `interpreter.cpp:1789-1790`: `SCRIPT_ERR_INVALID_NUMBER_RANGE`).
        let over = matches!(self.max_script_num_length(), Some(max) if result.len() > max);
        if over || !ScriptNum::is_minimally_encoded(&result) {
            return Err(self.error("OP_BIN2NUM requires that the resulting number is valid."));
        }
        self.push_stack(result)?;
        Ok(())
    }

    /// `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`, `OP_LSHIFTNUM`, `OP_RSHIFTNUM` at
    /// `0xb3`-`0xb7` for a UTXO created after Chronicle (`interpreter.cpp:609-764`).
    /// The splice operands are read by [`read_splice_operand`](Self::read_splice_operand)
    /// (the node's checked `int64` path in every mode since bsv-rs#1079, the
    /// default mode's words the reference head's). The two shifts act on
    /// script NUMBERS (not on bytes, unlike `OP_LSHIFT`). Under a word the
    /// reference's two bounds come first (Calhooon/bsv-rs#21): a left shift's
    /// result size against the era's maximum number length before the shift
    /// (`script_num.cpp:305-308`, `SCRIPTNUM_OVERFLOW`), then on both shifts a
    /// count above `INT_MAX` as the big-integer error (`big_int.cpp:359-369`,
    /// `383-393`; `SCRIPT_ERR_BIG_INT`, `interpreter.cpp:1819-1821`). After
    /// them, a left shift's result is sized exactly before it is computed: over
    /// the era's number length it is the reference's size test after the shift
    /// (`script_num.cpp:315-316`), and its charge to the node's stack memory
    /// count is tested as the push will charge it. The default mode refuses a
    /// count above `INT_MAX` before the value is read, as the TypeScript SDK
    /// does (`Spend.ts:1058-1060`, `1084-1086`; bsv-rs#383), and refuses a
    /// result that alone would exceed the local budget before computing it
    /// (a resource limit).
    pub(super) fn op_chronicle_splice(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        let name = match opcode {
            OP_NOP4 => "OP_SUBSTR",
            OP_NOP5 => "OP_LEFT",
            OP_NOP6 => "OP_RIGHT",
            OP_NOP7 => "OP_LSHIFTNUM",
            _ => "OP_RSHIFTNUM",
        };
        let need = if opcode == OP_NOP4 { 3 } else { 2 };
        if self.stack.len() < need {
            return Err(self.error(&format!(
                "{name} requires at least {} items to be on the stack.",
                if need == 3 { "three" } else { "two" }
            )));
        }
        let num =
            |s: &Self, bytes: &[u8]| -> Result<Num, ScriptEvaluationError> { s.read_number(bytes) };
        match opcode {
            OP_NOP4 => {
                self.op_substr()?;
            }
            OP_NOP5 | OP_NOP6 => {
                self.op_left_right(opcode, name)?;
            }
            _ => {
                self.op_shift_num(opcode, name, &num)?;
            }
        }
        Ok(())
    }

    /// `OP_SUBSTR`'s arm of [`op_chronicle_splice`](Self::op_chronicle_splice):
    /// the operands read, the range judged, then the slice pushed.
    #[inline]
    fn op_substr(&mut self) -> Result<(), ScriptEvaluationError> {
        // (data offset len -- data[offset..offset+len])
        let len_bytes = self.pop_stack()?;
        let off_bytes = self.pop_stack()?;
        let len = self.read_splice_operand_holding(&len_bytes, off_bytes.len() as u64)?;
        let offset = self.read_splice_operand_holding(&off_bytes, len_bytes.len() as u64)?;
        let data = self.pop_stack()?;
        let size = i64::try_from(data.len()).unwrap_or(i64::MAX);
        // The range test, then the conversion it makes exact on every target:
        // one refusal for both.
        let refusal = || {
            self.error(&format!(
                "OP_SUBSTR offset ({offset}) must be in range [0, {size}) and length ({len}) must be in range [0, {}]",
                size - offset
            ))
        };
        let (false, Ok(o), Ok(l)) = (
            offset < 0 || offset >= size || len < 0 || len > size - offset,
            usize::try_from(offset),
            usize::try_from(len),
        ) else {
            return Err(refusal());
        };
        // Inside the data by the range test; a miss is the same refusal.
        let Some(part) = o.checked_add(l).and_then(|end| data.get(o..end)) else {
            return Err(refusal());
        };
        let in_hand = (data.len() + len_bytes.len() + off_bytes.len()) as u64;
        let out = self.copy_element_holding(in_hand, part)?;
        self.push_stack(out)?;
        Ok(())
    }

    /// `OP_LEFT`'s and `OP_RIGHT`'s arm of
    /// [`op_chronicle_splice`](Self::op_chronicle_splice): the length read and
    /// judged, then the first or last bytes pushed.
    #[inline]
    fn op_left_right(&mut self, opcode: u8, name: &str) -> Result<(), ScriptEvaluationError> {
        // (data len -- the first / last len bytes)
        let len_bytes = self.pop_stack()?;
        let len = self.read_splice_operand(&len_bytes)?;
        let data = self.pop_stack()?;
        let size: i64 = data.len().try_into().unwrap_or(i64::MAX);
        // The range test, then the conversion it makes exact on every target:
        // one refusal for both.
        let refusal = || {
            self.error(&format!(
                "{name} length ({len}) must be in range [0, {size}]"
            ))
        };
        let (false, Ok(l)) = (len < 0 || len > size, usize::try_from(len)) else {
            return Err(refusal());
        };
        // Inside the data by the range test; a miss is the same refusal.
        let taken = if opcode == OP_NOP5 {
            data.get(..l)
        } else {
            data.get(data.len().saturating_sub(l)..)
        };
        let Some(taken) = taken else {
            return Err(refusal());
        };
        let in_hand = (data.len() + len_bytes.len()) as u64;
        let out = self.copy_element_holding(in_hand, taken)?;
        self.push_stack(out)?;
        Ok(())
    }

    /// The two shifts' arm of [`op_chronicle_splice`](Self::op_chronicle_splice):
    /// the count read and its bounds by the mode, the value read, then the
    /// result made by [`shift_num_result`](Self::shift_num_result) and pushed.
    #[inline]
    fn op_shift_num(
        &mut self,
        opcode: u8,
        name: &str,
        num: &NumberRead<Self>,
    ) -> Result<(), ScriptEvaluationError> {
        // (x n -- x << n) / (x n -- x >> n), on script numbers
        let n_bytes = self.pop_stack()?;
        let n_bn = num(self, &n_bytes)?;
        // the count as a number, in its bytes' place
        let n_len = n_bytes.len() as u64;
        drop(n_bytes);
        if n_bn.is_negative() {
            return Err(self.error(&format!("{name} bits to shift must not be negative.")));
        }
        // The default mode: a count above INT_MAX is the reference's
        // verdict before the value is read (`Spend.ts:1058-1060`,
        // `1084-1086`), never a decline (bsv-rs#383). Under a word the
        // node's check follows the value's read, below.
        if self.flags.is_none() && n_bn.to_i64().is_none_or(|n| n > i64::from(i32::MAX)) {
            return Err(self.error(&format!("{name} shift count exceeds INT_MAX.")));
        }
        let x_bytes = self.pop_stack()?;
        let x = self.read_number_holding(&x_bytes, n_len)?;
        // the value as a number, in its bytes' place, and the count,
        // held off the stack to the push
        let x_len = x_bytes.len() as u64;
        drop(x_bytes);
        let in_hand = x_len + n_len;
        if let Some(max) = self.max_script_num_length() {
            // Under a word, the reference's bounds (Calhooon/bsv-rs#21).
            // A left shift first tests the result's size, the value's
            // serialized size plus count / 8 bytes, against the era's
            // maximum number length, before any shift or allocation
            // (`CScriptNum::operator<<=`, `script_num.cpp:305-308`); a
            // right shift has no size test (`363-367`).
            if opcode == OP_NOP7 {
                let current = encoded_len_of(&x);
                match n_bn.to_u64().and_then(|n| current.checked_add(n / 8)) {
                    Some(size) if size <= max as u64 => {}
                    Some(size) => return Err(self.overflow_error(size, max)),
                    None => {
                        return Err(self.error(&format!(
                            "Script number overflow: a shift by {} bits, the limit is {max} bytes.",
                            number_text(&n_bn)
                        )))
                    }
                }
            }
            // Then, on both shifts, a count above INT_MAX is the
            // reference's `big_int_error` (`bint::operator<<=` and
            // `operator>>=` on a `bint` count, `big_int.cpp:359-369`,
            // `383-393`), caught as `SCRIPT_ERR_BIG_INT`
            // (`interpreter.cpp:1819-1821`).
            if n_bn.to_i64().is_none_or(|n| n > i64::from(i32::MAX)) {
                return Err(self.error(&format!(
                    "{name} count ({}) does not fit an int.",
                    number_text(&n_bn)
                )));
            }
        }
        let n = n_bn.to_u64().unwrap_or(u64::MAX);
        let out = self.shift_num_result(opcode, x, n, x_len, in_hand)?;
        self.push_number(out)?;
        Ok(())
    }

    /// A shift's result: a left shift's room asked first
    /// ([`shift_left_room`](Self::shift_left_room)), a right shift's after its
    /// zero case, each computed only once its room is granted.
    #[inline]
    fn shift_num_result(
        &self,
        opcode: u8,
        x: Num,
        n: u64,
        x_len: u64,
        in_hand: u64,
    ) -> Result<Num, ScriptEvaluationError> {
        let out = if opcode == OP_NOP7 {
            if x.is_zero() {
                x
            } else {
                // the room the shift's step asks first, by the mode
                let room = self.shift_left_room(&x, n, in_hand)?;
                self.number_room(in_hand, room)?;
                // the engine's refusal a decline (#514, the design's section 2.2)
                self.shl_result(&x, n, in_hand)?
            }
        } else if n >= x.bit_length() as u64 {
            Num::zero()
        } else {
            self.number_room(in_hand, 2 * x_len + 16)?;
            self.shr_result(&x, n, in_hand)?
        };
        Ok(out)
    }

    /// The room a left shift of `x` by `n` bits asks before it is computed, by
    /// the mode: under a word the exact length, judged against the era's
    /// number length and the node's stack memory count; in the default mode
    /// the local budget, the element bound and the reference's own refusal.
    #[inline]
    fn shift_left_room(&self, x: &Num, n: u64, in_hand: u64) -> Result<u64, ScriptEvaluationError> {
        // the result's bits, the magnitude's plus the count
        let bits = (x.bit_length() as u64).saturating_add(n);
        let room = if let Some(max) = self.max_script_num_length() {
            // Under a word the size test of `op_shift_num` bounds the result, and
            // its exact length is known before the shift: the
            // magnitude's bits plus the count, one byte for each 8
            // bits and one for the sign's room. The reference's size
            // test after the shift (`script_num.cpp:315-316`,
            // SCRIPTNUM_OVERFLOW) and the node's charge of the pushed
            // result (`limitedstack.h:171`) are decided on it before
            // anything is allocated.
            let len = bits / 8 + 1;
            if len > max as u64 {
                return Err(self.overflow_error(len, max));
            }
            self.check_node_budget(element_bytes(crate::primitives::saturating_usize(len)))?;
            2 * len + 16
        } else {
            // the default mode: the result's size, before allocating
            // it, against the LOCAL budget, then the 1 GiB element
            // bound (OP_CAT's and OP_NUM2BIN's, the only bound an
            // uncapped budget leaves, bsv-rs#331; the exact length
            // is the word branch's)
            let bytes = bits / 8 + 2;
            self.memory_room(ScriptResource::ElementSize, in_hand.saturating_add(bytes))?;
            // Unreachable since #383 and pinned by no test: a readable
            // value (536,870,888 bits) shifted by at most INT_MAX is
            // 335 MB, and `shift_refusal` below refuses past 2^30 bits;
            // the word branch above never comes here. Kept as the
            // element bound's guard should either figure move.
            if bits / 8 + 1 > MAX_SCRIPT_ELEMENT_SIZE as u64 {
                return Err(self.error(&format!(
                "It's not currently possible to push data larger than {MAX_SCRIPT_ELEMENT_SIZE} bytes."
            )));
            }
            // the reference's `new BigNumber(value << bits)`
            // (`Spend.ts:1066`) past V8's largest `BigInt` or its
            // longest string, its words before the shift
            // allocates; the budget's decline, above, first
            if let Some(words) = reference_read::shift_refusal(bits) {
                return Err(self.error(words));
            }
            2 * bytes + 16
        };
        Ok(room)
    }

    /// The `OP_SPLIT` position check, separate from slicing so its boundary can
    /// be tested without allocating the data: bitcoin-sv v1.2.3,
    /// `interpreter.cpp:1708-1721` at `6504a3aff65ba97c0f6c80962b033e35ecbfed4b`.
    pub(super) fn split_position(
        &self,
        position: &Num,
        data_len: usize,
    ) -> Result<usize, ScriptEvaluationError> {
        let pos = position.to_i64().unwrap_or(-1);
        let size = i64::try_from(data_len).unwrap_or(i64::MAX);
        // The range test, then the conversion it makes exact on every target:
        // one refusal for both.
        let (false, Ok(pos)) = (
            pos < 0 || pos > i64::from(i32::MAX) || pos > size,
            usize::try_from(pos),
        ) else {
            return Err(self.split_refusal());
        };
        Ok(pos)
    }

    /// `OP_SPLIT`'s refusal of a position. The default mode's sentence is the
    /// reference head's, which names the bound (`ts-stack@57c5f130`
    /// `Spend.ts:1921-1931`, bsv-rs#1079; no element there passes 1 GiB, so
    /// the bound moves no verdict); under a word the sentence stays the one
    /// the node oracle's column records.
    fn split_refusal(&self) -> ScriptEvaluationError {
        self.error(if self.flags.is_none() {
            "OP_SPLIT requires the first stack item to be a non-negative number no greater than INT32_MAX and less than or equal to the size of the second-from-top stack item."
        } else {
            "OP_SPLIT requires the first stack item to be a non-negative number less than or equal to the size of the second-from-top stack item."
        })
    }

    /// The `OP_SUBSTR`, `OP_LEFT` and `OP_RIGHT` length and offset operands.
    /// Under a word, follows bitcoin-sv v1.2.3's fixed-width construction sites
    /// (`interpreter.cpp:622-625`, `655-656`, `680-681`) and checked decoder
    /// (`int_serialization.h:61-118`), at
    /// `6504a3aff65ba97c0f6c80962b033e35ecbfed4b`. The era width and minimality
    /// checks precede conversion (`script_num.cpp:62-87`). A failed conversion
    /// is `SCRIPT_ERR_SCRIPTNUM_OVERFLOW` (`script_num.cpp:80-91`,
    /// `interpreter.cpp:1807-1809`). `getint` then saturates to the `int` range
    /// (`script_num.cpp:396-422`).
    /// The default mode reads them as the reference head's
    /// `#readSpliceOperand` does (`ts-stack@57c5f130` `Spend.ts:552-570`,
    /// bsv-rs#1079; the pin's reader of bsv-rs#382 read a longer operand by
    /// its first 8 bytes): the minimal-encoding check, then an operand longer
    /// than nine bytes refused before it is decoded and a sign-magnitude value
    /// outside `int64` refused, both in `script number overflow`, the value
    /// clamped to the `int` range.
    pub(super) fn read_splice_operand(&self, bytes: &[u8]) -> Result<i64, ScriptEvaluationError> {
        self.read_splice_operand_holding(bytes, 0)
    }

    /// [`read_splice_operand`](Self::read_splice_operand) while the step holds
    /// `others` bytes off the stacks beside `bytes` (`OP_SUBSTR`'s other operand).
    fn read_splice_operand_holding(
        &self,
        bytes: &[u8],
        others: u64,
    ) -> Result<i64, ScriptEvaluationError> {
        if self.flags.is_none() {
            const OVERFLOW: &str = "script number overflow";
            if bytes.len() > SPLICE_OPERAND_MAX_BYTES {
                if self.require_minimal && !ScriptNum::is_minimally_encoded(bytes) {
                    // the read's own refusal in its words: `from_bytes` refuses
                    // a non-minimal operand before it decodes anything, and a
                    // minimal one never reaches it (judged from the last two bytes)
                    Num::decode(bytes, true).map_err(|e| self.non_minimal(&e))?;
                }
                return Err(self.error(OVERFLOW));
            }
            // nine bytes or fewer: a magnitude below 2^72, judged against int64
            let value = self
                .read_number_holding(bytes, others)?
                .to_i64()
                .ok_or_else(|| self.error(OVERFLOW))?;
            return Ok(value.clamp(i64::from(i32::MIN), i64::from(i32::MAX)));
        }
        // Preserve the era-width/minimality ordering and their messages.
        let as_number = self.read_number_holding(bytes, others)?;
        let decode_error = || self.error("Script number overflow: operand does not fit int64.");
        if bytes.len() > SPLICE_OPERAND_MAX_BYTES
            || (bytes.len() == 9 && bytes.last().is_some_and(|last| last & 0x7f != 0))
        {
            return Err(decode_error());
        }
        // The sign-magnitude value must fit i64, including i64::MIN, whose
        // magnitude is 2^63 and whose ninth byte must be 0x80.
        let value = as_number.to_i64().ok_or_else(decode_error)?;
        Ok(value.clamp(i64::from(i32::MIN), i64::from(i32::MAX)))
    }
}

/// The number reader `op_chronicle_splice` lends its shift arm, `op_shift_num`.
type NumberRead<R> = dyn Fn(&R, &[u8]) -> Result<Num, ScriptEvaluationError>;

/// The length [`Number::encode`] would write for `x`, from the magnitude's
/// bits alone (`ScriptNum::encoded_len`: one byte for each 8 bits and the
/// sign's room, zero for zero), so the left shift's size test reads it without
/// re-encoding the operand a second time off the stack (bsv-rs#1541).
fn encoded_len_of(x: &Num) -> u64 {
    match Number::bits(x) {
        0 => 0,
        bits => bits / 8 + 1,
    }
}

/// `OP_NUM2BIN`'s result: `minimal` written into `result`, zero bytes of the
/// size asked (allocated by the caller, fallibly), its sign bit moved to the
/// last byte; `false`, and `result` left as it was, when `result` is the
/// shorter.
fn pad_into(minimal: &[u8], result: &mut [u8]) -> bool {
    // The caller judged the size no shorter than `minimal`, so `head` is
    // there; `false` when it is not, the size's own refusal then.
    let Some(head) = result.get_mut(..minimal.len()) else {
        return false;
    };
    head.copy_from_slice(minimal);
    if let Some(byte) = head.last_mut() {
        *byte &= 0x7f;
    }

    if minimal.last().is_some_and(|last| last & 0x80 != 0) {
        if let Some(byte) = result.last_mut() {
            *byte |= 0x80;
        }
    }
    true
}

#[cfg(test)]
mod encoded_len_tests {
    use super::{encoded_len_of, Num, Number};

    /// The oracle: the length the minimal re-encode actually writes, sharing
    /// no code with [`encoded_len_of`]'s bits computation.
    fn oracle(x: &Num) -> u64 {
        x.encode().len() as u64
    }

    /// A number read from `len` bytes whose top byte is `top`, the rest `fill`.
    fn from_width(len: usize, top: u8, fill: u8) -> Num {
        let mut bytes = vec![fill; len];
        bytes[len - 1] = top;
        Num::decode(&bytes, false).unwrap()
    }

    #[test]
    fn encoded_len_of_equals_the_minimal_encoding_length_1541() {
        let mut cases: Vec<Num> = vec![Num::from_i64(0)];
        // The sign byte's room and the byte boundaries at small scale.
        for v in [
            1i64,
            -1,
            2,
            -2,
            126,
            127,
            128,
            -128,
            129,
            254,
            255,
            256,
            -256,
            32_767,
            32_768,
            65_535,
            65_536,
            16_777_215,
            16_777_216,
            i64::MAX,
            i64::MIN,
            i64::MAX - 1,
            i64::MIN + 1,
        ] {
            cases.push(Num::from_i64(v));
        }
        // Across byte boundaries at every scale, by this crate's own reader:
        // the widest positive of each width (top byte `0x7f`, no sign byte),
        // the widest negative (top byte `0xff`), and a non-minimal padding
        // that re-encodes shorter (top byte `0x00`, magnitude in the low byte).
        for len in [
            1usize, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 1_000, 70_000,
        ] {
            cases.push(from_width(len, 0x7f, 0xff));
            cases.push(from_width(len, 0xff, 0xff));
            if len > 1 {
                let mut padded = vec![0u8; len];
                padded[0] = 0x05;
                cases.push(Num::decode(&padded, false).unwrap());
            }
        }
        for x in &cases {
            assert_eq!(
                encoded_len_of(x),
                oracle(x),
                "the shift's size test must read the minimal encoding's length"
            );
        }
    }
}
