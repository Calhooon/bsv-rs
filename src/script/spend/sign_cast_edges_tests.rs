#![cfg(test)]
//! The interpreter's sign and wrap conversions are checked ones (#1366); each
//! keeps its answer at the edges the old cast sat on: zero, the last value
//! inside a range, the first outside it, a negative value and a value no
//! `i64` holds, in the default mode and under the block word. Every expectation here is
//! the answer of the tree before the change as well.

use super::hash_type::relaxed_by_default;
use super::*;
use crate::script::{ProtocolEra, Script};

/// `asm` run as a locking script over an empty unlocking script at version 2,
/// in the default mode or under the block word, its refusal as its words.
fn run(word: bool, asm: &str) -> Result<bool, String> {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_asm(asm).unwrap(),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    if word {
        spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
    }
    spend.validate().map_err(|e| e.message)
}

/// `INT32_MAX`, `INT32_MAX + 1` and 2^64 as script numbers.
const INT32_MAX: &str = "ffffff7f";
const PAST_INT32: &str = "0000008000";
const PAST_I64: &str = "000000000000000001";

#[test]
fn write_number_keeps_its_small_integer_opcodes_at_their_edges_1366() {
    for (num, bytes) in [
        (0, vec![OP_0]),
        (-1, vec![OP_1NEGATE]),
        (1, vec![OP_1]),
        (16, vec![OP_16]),
        (17, vec![1, 17]),
        (-2, vec![1, 0x82]),
        (
            i64::MAX,
            vec![8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        ),
        (
            i64::MIN + 1,
            vec![8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
    ] {
        let mut script = Script::new();
        script.write_number(num);
        assert_eq!(script.to_binary(), bytes, "{num}");
    }
}

#[test]
fn the_default_relaxation_reads_the_version_as_four_unsigned_bytes_1366() {
    for (version, relaxed) in [
        (0, false),
        (1, false),
        (2, true),
        (i32::MAX, true),
        (i32::MIN, true),
        (-1, true),
    ] {
        assert_eq!(relaxed_by_default(version), relaxed, "{version}");
    }
}

#[test]
fn pick_and_roll_take_the_deepest_item_and_refuse_one_past_it_1366() {
    for word in [false, true] {
        // three items, the deepest one taken by an index of 2
        assert_eq!(
            run(word, "OP_1 OP_2 OP_3 OP_2 OP_PICK OP_1 OP_EQUAL"),
            Ok(true)
        );
        assert_eq!(
            run(
                word,
                "OP_1 OP_2 OP_3 OP_2 OP_ROLL OP_1 OP_EQUALVERIFY OP_3 OP_EQUAL"
            ),
            Ok(true)
        );
        for (name, opcode) in [("OP_PICK", "OP_PICK"), ("OP_ROLL", "OP_ROLL")] {
            for index in ["OP_3", "OP_1NEGATE", PAST_I64] {
                assert_eq!(
                    run(word, &format!("OP_1 OP_2 OP_3 {index} {opcode}")),
                    Err(format!(
                        "{name} requires the top stack element to be 0 or a positive number less than the current size of the stack."
                    )),
                    "{name} {index} word {word}"
                );
            }
        }
    }
}

#[test]
fn a_bit_shift_at_the_element_width_discards_every_bit_1366() {
    for word in [false, true] {
        for (asm, out) in [
            ("ff OP_7 OP_LSHIFT", "80"),
            ("ff OP_8 OP_LSHIFT", "00"),
            (&format!("ff {PAST_I64} OP_LSHIFT") as &str, "00"),
            ("ff OP_7 OP_RSHIFT", "01"),
            ("ff OP_8 OP_RSHIFT", "00"),
            (&format!("ff {PAST_I64} OP_RSHIFT") as &str, "00"),
            ("0102 OP_9 OP_LSHIFT", "0400"),
            ("0102 OP_15 OP_RSHIFT", "0000"),
        ] {
            assert_eq!(
                run(word, &format!("{asm} {out} OP_EQUAL")),
                Ok(true),
                "{asm} word {word}"
            );
        }
        assert_eq!(
            run(word, "ff OP_1NEGATE OP_LSHIFT"),
            Err("OP_LSHIFT requires the top item on the stack not to be negative.".to_string())
        );
    }
}

#[test]
fn the_key_count_is_read_whole_at_each_edge_of_its_range_1366() {
    for word in [false, true] {
        assert_eq!(run(word, "OP_0 OP_0 OP_0 OP_CHECKMULTISIG"), Ok(true));
        assert_eq!(
            run(word, &format!("OP_0 OP_0 {INT32_MAX} OP_CHECKMULTISIG")),
            Err("OP_CHECKMULTISIG stack too small for keys. Need 2147483647, have 2.".to_string())
        );
        assert_eq!(
            run(word, "OP_0 OP_0 OP_1NEGATE OP_CHECKMULTISIG"),
            Err("OP_CHECKMULTISIG requires a key count between 0 and 2147483647.".to_string()),
            "word {word}"
        );
    }
    // Past INT32_MAX: the default mode reads a count of any length and refuses
    // it by its range; under the word the count's reader refuses its fifth byte.
    let past = format!("OP_0 OP_0 {PAST_INT32} OP_CHECKMULTISIG");
    assert_eq!(
        run(false, &past),
        Err("OP_CHECKMULTISIG requires a key count between 0 and 2147483647.".to_string())
    );
    assert_eq!(
        run(true, &past),
        Err("Script number overflow: 5 bytes, the limit is 4 bytes.".to_string())
    );
}

#[test]
fn num2bin_reads_its_size_whole_at_each_edge_of_its_range_1366() {
    for word in [false, true] {
        assert_eq!(
            run(word, "OP_1 OP_4 OP_NUM2BIN 01000000 OP_EQUAL"),
            Ok(true)
        );
    }
    let past = format!("OP_1 {PAST_INT32} OP_NUM2BIN");
    assert_eq!(
        run(false, &past),
        Err("OP_NUM2BIN size exceeds the node int32 push limit.".to_string())
    );
    assert_eq!(
        run(true, &past),
        Err("OP_NUM2BIN requires a size from 0 to 2147483647, found 2147483648.".to_string())
    );
    assert_eq!(
        run(false, "OP_1 OP_1NEGATE OP_NUM2BIN"),
        Err(
            "It's not currently possible to push data larger than Infinity bytes or negative size."
                .to_string()
        )
    );
    assert_eq!(
        run(true, "OP_1 OP_1NEGATE OP_NUM2BIN"),
        Err("OP_NUM2BIN requires a size from 0 to 2147483647, found -1.".to_string())
    );
    // INT32_MAX itself passes the range test in both modes and is refused by
    // what the element would cost, never by the range's words.
    for word in [false, true] {
        let refusal = run(word, &format!("OP_1 {INT32_MAX} OP_NUM2BIN")).unwrap_err();
        assert!(!refusal.contains("2147483647"), "{refusal}");
        assert!(!refusal.contains("int32"), "{refusal}");
    }
}

#[test]
fn split_takes_the_whole_length_and_refuses_one_past_it_1366() {
    for word in [false, true] {
        assert_eq!(
            run(
                word,
                "aabbcc OP_3 OP_SPLIT OP_0 OP_EQUALVERIFY aabbcc OP_EQUAL"
            ),
            Ok(true)
        );
        let words = if word {
            "OP_SPLIT requires the first stack item to be a non-negative number less than or equal to the size of the second-from-top stack item."
        } else {
            "OP_SPLIT requires the first stack item to be a non-negative number no greater than INT32_MAX and less than or equal to the size of the second-from-top stack item."
        };
        for position in ["OP_4", "OP_1NEGATE", PAST_INT32, PAST_I64] {
            assert_eq!(
                run(word, &format!("aabbcc {position} OP_SPLIT")),
                Err(words.to_string()),
                "{position} word {word}"
            );
        }
    }
}

// The script parser names 0xb3 to 0xb7 by their NOP names alone: `OP_NOP4`
// is OP_SUBSTR, `OP_NOP5` OP_LEFT, `OP_NOP6` OP_RIGHT, `OP_NOP7` OP_LSHIFTNUM
// and `OP_NOP8` OP_RSHIFTNUM, which both modes here run.

/// The answer of the block word where it differs from the default mode's.
fn by_mode(word: bool, default: &str, under_word: &str) -> String {
    if word { under_word } else { default }.to_string()
}

#[test]
fn substr_takes_its_ranges_to_the_end_and_refuses_an_offset_at_the_size_1366() {
    for word in [false, true] {
        for asm in [
            "aabbcc OP_2 OP_1 OP_NOP4 cc OP_EQUAL",
            "aabbcc OP_0 OP_3 OP_NOP4 aabbcc OP_EQUAL",
            "aabbcc OP_0 OP_0 OP_NOP4 OP_0 OP_EQUAL",
        ] {
            assert_eq!(run(word, asm), Ok(true), "{asm} word {word}");
        }
        for (operands, offset, len, room) in [
            ("OP_3 OP_0", "3", "0", "0"),
            ("OP_3 OP_1", "3", "1", "0"),
            ("OP_1 OP_3", "1", "3", "2"),
            ("OP_1NEGATE OP_1", "-1", "1", "4"),
            ("OP_0 OP_1NEGATE", "0", "-1", "3"),
        ] {
            assert_eq!(
                run(word, &format!("aabbcc {operands} OP_NOP4")),
                Err(format!(
                    "OP_SUBSTR offset ({offset}) must be in range [0, 3) and length ({len}) must be in range [0, {room}]"
                )),
                "{operands} word {word}"
            );
        }
        let overflow = by_mode(
            word,
            "script number overflow",
            "Script number overflow: operand does not fit int64.",
        );
        for operands in [format!("{PAST_I64} OP_1"), format!("OP_0 {PAST_I64}")] {
            assert_eq!(
                run(word, &format!("aabbcc {operands} OP_NOP4")),
                Err(overflow.clone()),
                "{operands} word {word}"
            );
        }
    }
}

#[test]
fn left_and_right_take_the_whole_length_and_refuse_one_past_it_1366() {
    for word in [false, true] {
        for (name, opcode) in [("OP_LEFT", "OP_NOP5"), ("OP_RIGHT", "OP_NOP6")] {
            for asm in [
                format!("aabbcc OP_3 {opcode} aabbcc OP_EQUAL"),
                format!("aabbcc OP_0 {opcode} OP_0 OP_EQUAL"),
            ] {
                assert_eq!(run(word, &asm), Ok(true), "{asm} word {word}");
            }
            for (operand, len) in [("OP_4", "4"), ("OP_1NEGATE", "-1")] {
                assert_eq!(
                    run(word, &format!("aabbcc {operand} {opcode}")),
                    Err(format!("{name} length ({len}) must be in range [0, 3]")),
                    "{name} {operand} word {word}"
                );
            }
            assert_eq!(
                run(word, &format!("aabbcc {PAST_I64} {opcode}")),
                Err(by_mode(
                    word,
                    "script number overflow",
                    "Script number overflow: operand does not fit int64."
                )),
                "{name} word {word}"
            );
        }
    }
}

#[test]
fn the_numeric_shifts_read_their_count_whole_at_each_edge_1366() {
    for word in [false, true] {
        for asm in [
            "OP_1 OP_8 OP_NOP7 0001 OP_EQUAL",
            "0001 OP_8 OP_NOP8 OP_1 OP_EQUAL",
            "OP_5 OP_0 OP_NOP7 OP_5 OP_EQUAL",
            "OP_5 OP_0 OP_NOP8 OP_5 OP_EQUAL",
            &format!("OP_1 {INT32_MAX} OP_NOP8 OP_0 OP_EQUAL"),
        ] {
            assert_eq!(run(word, asm), Ok(true), "{asm} word {word}");
        }
        for (name, opcode) in [("OP_LSHIFTNUM", "OP_NOP7"), ("OP_RSHIFTNUM", "OP_NOP8")] {
            assert_eq!(
                run(word, &format!("OP_1 OP_1NEGATE {opcode}")),
                Err(format!("{name} bits to shift must not be negative.")),
                "{name} word {word}"
            );
        }
    }
    // Past INT32_MAX: the default mode refuses the count before it reads the
    // value; under the word a left shift's size test comes first.
    for count in [PAST_INT32, PAST_I64] {
        for (name, opcode) in [("OP_LSHIFTNUM", "OP_NOP7"), ("OP_RSHIFTNUM", "OP_NOP8")] {
            assert_eq!(
                run(false, &format!("OP_1 {count} {opcode}")),
                Err(format!("{name} shift count exceeds INT_MAX.")),
                "{name} {count}"
            );
        }
    }
    for (count, value) in [
        (PAST_INT32, "2147483648"),
        (PAST_I64, "18446744073709551616"),
    ] {
        assert_eq!(
            run(true, &format!("OP_1 {count} OP_NOP8")),
            Err(format!("OP_RSHIFTNUM count ({value}) does not fit an int."))
        );
    }
    assert_eq!(
        run(true, &format!("OP_1 {PAST_INT32} OP_NOP7")),
        Err("Script number overflow: 268435457 bytes, the limit is 32000000 bytes.".to_string())
    );
}

#[test]
fn an_index_size_position_or_count_of_zero_is_taken_1366() {
    for word in [false, true] {
        for asm in [
            "OP_1 OP_2 OP_3 OP_0 OP_PICK OP_3 OP_EQUAL",
            "OP_1 OP_2 OP_3 OP_0 OP_ROLL OP_3 OP_EQUALVERIFY OP_2 OP_EQUAL",
            "OP_0 OP_0 OP_NUM2BIN OP_0 OP_EQUAL",
            "aabbcc OP_0 OP_SPLIT aabbcc OP_EQUALVERIFY OP_0 OP_EQUAL",
            "ff OP_0 OP_LSHIFT ff OP_EQUAL",
            "ff OP_0 OP_RSHIFT ff OP_EQUAL",
        ] {
            assert_eq!(run(word, asm), Ok(true), "{asm} word {word}");
        }
    }
}
