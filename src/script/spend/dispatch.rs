//! The opcode dispatch: one static match from an opcode to its handler in the
//! module of its group. Split out of `mod.rs` to keep that file under the
//! 800-line ratchet ceiling (#601 step 3); the match is unchanged.

use super::Spend;
use crate::script::evaluation_error::ScriptEvaluationError;
use crate::script::op::*;

impl Spend {
    /// Dispatches an opcode to its handler in the module of its group: one
    /// static match, each arm a direct call. `data` is the push data of the
    /// instruction (a slice of the script's bytes on the `Bytes` program, the
    /// chunk's data on the `Chunks` program), used only by the push arms.
    pub(super) fn execute_opcode(
        &mut self,
        opcode: u8,
        data: Option<&[u8]>,
    ) -> Result<(), ScriptEvaluationError> {
        let is_executing = !self.returning && !self.if_stack.contains(&false);

        match opcode {
            // push.rs: the constants and the data pushes (an executed push is
            // handled in `step`; these arms catch any missed)
            OP_1NEGATE => self.op_1negate(),
            OP_0 => self.op_0(),
            OP_1..=OP_16 => self.op_small_integer(opcode),
            0x01..=0x4b | OP_PUSHDATA1 | OP_PUSHDATA2 | OP_PUSHDATA4 => self.op_push_data(data),

            // flow.rs: the NOPs, OP_VER and the flow control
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

            // stack_ops.rs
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

            // splice.rs (the Chronicle splice at 0xb3-0xb7 is reached through
            // op_nop4_to_nop8)
            OP_SIZE => self.op_size(),
            OP_CAT => self.op_cat(),
            OP_SPLIT => self.op_split(),
            OP_NUM2BIN => self.op_num2bin(),
            OP_BIN2NUM => self.op_bin2num(),

            // bitwise.rs
            OP_INVERT => self.op_invert(),
            OP_AND | OP_OR | OP_XOR => self.op_bitwise_logic(opcode),
            OP_EQUAL | OP_EQUALVERIFY => self.op_equal(opcode),
            OP_LSHIFT | OP_RSHIFT => self.op_shift(opcode),

            // arithmetic.rs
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

            // crypto.rs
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

            // 0xba-0xff are undefined: the reference's `default:` is
            // SCRIPT_ERR_BAD_OPCODE when one is executed (interpreter.cpp:1795),
            // and this arm is only reached when executing: they fall to the
            // invalid-opcode arm below.
            _ => Err(self.error(&format!(
                "Invalid opcode {} (pc={}).",
                opcode, self.program_counter
            ))),
        }
    }
}
