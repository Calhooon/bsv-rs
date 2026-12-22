//! The opcode dispatch, two levels: `execute_opcode` sends an opcode by its
//! range to the function of its family, and each family's `match` sends it to
//! its handler in the module of its group. Split out of `mod.rs` to keep that
//! file under the 800-line ratchet ceiling (#601 step 3); cut by family so no
//! function is over 60 lines (#1323), every arm and its handler unchanged.
//!
//! An undefined opcode (`OP_RESERVED`, `OP_RESERVED1`, `OP_RESERVED2`,
//! 0xba-0xff) is refused by `invalid_opcode`, reached from the first level for
//! those outside every family's range and from a family's own `_` for one
//! inside it (`OP_RESERVED`, inside the push range). Each family's ranges at the
//! first level hold its arms and nothing else but `OP_RESERVED`, so the refusal
//! is the one the single `match` gave for every byte; the test
//! `every_byte_is_refused_as_undefined_exactly_when_it_names_no_opcode` holds
//! that over all 256 bytes.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::SpendRun;
use crate::script::evaluation_error::ScriptEvaluationError;
use crate::script::op::*;

impl SpendRun<'_> {
    /// Dispatches an opcode to the function of its family by its range; that
    /// function's `match` sends it on to its handler in the module of its
    /// group, each arm a direct call. `data` is the push data of the
    /// instruction (a slice of the script's bytes on the `Bytes` program, the
    /// chunk's data on the `Chunks` program), used only by the push arms.
    pub(super) fn execute_opcode(
        &mut self,
        opcode: u8,
        data: Option<&[u8]>,
    ) -> Result<(), ScriptEvaluationError> {
        match opcode {
            OP_0..=OP_16 => self.execute_push(opcode, data),
            OP_NOP..=OP_RETURN | OP_NOP1..=OP_NOP10 => self.execute_flow(opcode),
            OP_TOALTSTACK..=OP_TUCK => self.execute_stack(opcode),
            OP_CAT..=OP_SIZE => self.execute_splice(opcode),
            OP_INVERT..=OP_EQUALVERIFY | OP_LSHIFT | OP_RSHIFT => self.execute_bitwise(opcode),
            OP_1ADD..=OP_WITHIN => self.execute_arithmetic(opcode),
            OP_RIPEMD160..=OP_CHECKMULTISIGVERIFY => self.execute_crypto(opcode),
            // 0xba-0xff are undefined: the reference's `default:` is
            // SCRIPT_ERR_BAD_OPCODE when one is executed (interpreter.cpp:1795),
            // and this arm is only reached when executing: they fall to the
            // invalid-opcode refusal, as do OP_RESERVED1 and OP_RESERVED2.
            _ => Err(self.invalid_opcode(opcode)),
        }
    }

    /// The refusal of an undefined opcode: the first level's `_` and each family's.
    fn invalid_opcode(&self, opcode: u8) -> ScriptEvaluationError {
        self.error(&format!(
            "Invalid opcode {} (pc={}).",
            opcode, self.program_counter
        ))
    }

    /// `push.rs`: the constants and the data pushes (an executed push is
    /// handled in `step`; these arms catch any missed). `OP_RESERVED` (0x50)
    /// falls to the invalid-opcode refusal.
    #[inline]
    fn execute_push(
        &mut self,
        opcode: u8,
        data: Option<&[u8]>,
    ) -> Result<(), ScriptEvaluationError> {
        match opcode {
            OP_1NEGATE => self.op_1negate(),
            OP_0 => self.op_0(),
            OP_1..=OP_16 => self.op_small_integer(opcode),
            0x01..=0x4b | OP_PUSHDATA1 | OP_PUSHDATA2 | OP_PUSHDATA4 => self.op_push_data(data),
            _ => Err(self.invalid_opcode(opcode)),
        }
    }

    /// `flow.rs`: the NOPs, `OP_VER` and the flow control.
    #[inline]
    fn execute_flow(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        let is_executing = !self.returning && self.conditionals.is_active();

        match opcode {
            OP_NOP => Ok(()),
            OP_NOP1 | OP_NOP2 | OP_NOP3 | OP_NOP9 | OP_NOP10 => self.op_upgradable_nop(opcode),
            OP_NOP4 | OP_NOP5 | OP_NOP6 | OP_NOP7 | OP_NOP8 => self.op_nop4_to_nop8(opcode),
            OP_VER => self.op_ver(),
            OP_IF | OP_NOTIF => self.op_if(opcode, is_executing),
            OP_VERIF | OP_VERNOTIF => self.op_verif(opcode, is_executing),
            OP_ELSE => self.op_else(),
            OP_ENDIF => self.op_endif(),
            OP_VERIFY => self.op_verify(),
            OP_RETURN => self.op_return(),
            _ => Err(self.invalid_opcode(opcode)),
        }
    }

    /// `stack_ops.rs`: the stack operations.
    #[inline]
    fn execute_stack(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        match opcode {
            OP_TOALTSTACK => self.op_toaltstack(),
            OP_FROMALTSTACK => self.op_fromaltstack(),
            OP_2DROP => self.op_2drop(),
            OP_2DUP => self.op_2dup(),
            OP_3DUP => self.op_3dup(),
            OP_2OVER => self.op_2over(),
            OP_2ROT => self.op_2rot(),
            OP_2SWAP => self.op_2swap(),
            OP_IFDUP => self.op_ifdup(),
            OP_DEPTH => self.op_depth(),
            OP_DROP => self.op_drop(),
            OP_DUP => self.op_dup(),
            OP_NIP => self.op_nip(),
            OP_OVER => self.op_over(),
            OP_PICK | OP_ROLL => self.op_pick_roll(opcode),
            OP_ROT => self.op_rot(),
            OP_SWAP => self.op_swap(),
            OP_TUCK => self.op_tuck(),
            _ => Err(self.invalid_opcode(opcode)),
        }
    }

    /// `splice.rs` (the Chronicle splice at 0xb3-0xb7 is reached through
    /// `op_nop4_to_nop8`, in the flow family).
    #[inline]
    fn execute_splice(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        match opcode {
            OP_SIZE => self.op_size(),
            OP_CAT => self.op_cat(),
            OP_SPLIT => self.op_split(),
            OP_NUM2BIN => self.op_num2bin(),
            OP_BIN2NUM => self.op_bin2num(),
            _ => Err(self.invalid_opcode(opcode)),
        }
    }

    /// `bitwise.rs`: the bitwise logic, the equality and the two shifts.
    #[inline]
    fn execute_bitwise(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        match opcode {
            OP_INVERT => self.op_invert(),
            OP_AND | OP_OR | OP_XOR => self.op_bitwise_logic(opcode),
            OP_EQUAL | OP_EQUALVERIFY => self.op_equal(opcode),
            OP_LSHIFT | OP_RSHIFT => self.op_shift(opcode),
            _ => Err(self.invalid_opcode(opcode)),
        }
    }

    /// `arithmetic.rs`: the number operations (the two shifts inside this range
    /// are the bitwise family's, matched before it).
    #[inline]
    fn execute_arithmetic(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        match opcode {
            OP_1ADD | OP_1SUB | OP_2MUL | OP_2DIV | OP_NEGATE | OP_ABS | OP_NOT | OP_0NOTEQUAL => {
                self.op_unary_number(opcode)
            }
            OP_ADD
            | OP_SUB
            | OP_MUL
            | OP_DIV
            | OP_MOD
            | OP_BOOLAND
            | OP_BOOLOR
            | OP_NUMEQUAL
            | OP_NUMEQUALVERIFY
            | OP_NUMNOTEQUAL
            | OP_LESSTHAN
            | OP_GREATERTHAN
            | OP_LESSTHANOREQUAL
            | OP_GREATERTHANOREQUAL
            | OP_MIN
            | OP_MAX => self.op_binary_number(opcode),
            OP_WITHIN => self.op_within(),
            _ => Err(self.invalid_opcode(opcode)),
        }
    }

    /// `crypto.rs`: the hashes, `OP_CODESEPARATOR` and the signature checks.
    #[inline]
    fn execute_crypto(&mut self, opcode: u8) -> Result<(), ScriptEvaluationError> {
        match opcode {
            OP_RIPEMD160 => self.op_ripemd160(),
            OP_SHA1 => self.op_sha1(),
            OP_SHA256 => self.op_sha256(),
            OP_HASH160 => self.op_hash160(),
            OP_HASH256 => self.op_hash256(),
            OP_CODESEPARATOR => {
                self.op_codeseparator();
                Ok(())
            }
            OP_CHECKSIG | OP_CHECKSIGVERIFY => self.op_checksig(opcode),
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => self.op_checkmultisig(opcode),
            _ => Err(self.invalid_opcode(opcode)),
        }
    }
}
