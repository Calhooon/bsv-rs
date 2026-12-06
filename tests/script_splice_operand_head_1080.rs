//! The six splice-operand vectors the reference head's corpus adds (bsv-rs#1080).
//!
//! CI's corpus checkout moved from `ts-stack@edf6e03` to `ts-stack@57c5f130`
//! with #1080, and `conformance/vectors/sdk/scripts/evaluation.json` 3.0.2
//! carries six vectors the pin did not (`script-034` to `script-039`): the
//! node's checked `int64` reading of the `OP_SUBSTR`, `OP_LEFT` and
//! `OP_RIGHT` operands (bitcoin-sv v1.2.3 `int_serialization.h:61-118`;
//! `ts-stack@57c5f130` `Spend.ts:545-570`). The default mode reads them so
//! since #1079 (`tests/script_splice_bounds_1079.rs`, its recorded cells).
//! This file holds the six exactly as the corpus writes them (the operands
//! pushed by the locking script, the unlocking script empty), so a run
//! without the corpus still pins them: in the default mode at versions 1
//! and 2, with the reference's words, and under the block word, which read
//! them so already (0.3.33, bsv-rs#41).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
use bsv_rs::primitives::from_hex;
use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

fn spend(version: i32, lock: &str) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_binary(&from_hex(lock).unwrap()).unwrap(),
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::new(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
}

fn default_mode(version: i32, lock: &str) -> Result<bool, String> {
    spend(version, lock).validate().map_err(|e| e.message)
}

fn block_word(lock: &str) -> Result<bool, String> {
    let mut s = spend(2, lock);
    s.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
    s.set_utxo_after_chronicle(true);
    s.validate().map_err(|e| e.message)
}

const OVERFLOW: &str = "script number overflow";

/// The head corpus's `script-034` to `script-039`: id, locking script (the
/// unlocking script empty), and the default mode's words (`None` valid).
const HEAD_VECTORS: &[(&str, &str, Option<&str>)] = &[
    // OP_LEFT, a nine-byte count of 2^64
    (
        "script-034",
        "02000109000000000000000001b40087",
        Some(OVERFLOW),
    ),
    // OP_RIGHT, a ten-byte count of 2^72
    (
        "script-035",
        "0200010a00000000000000000001b50087",
        Some(OVERFLOW),
    ),
    // OP_SUBSTR, a nine-byte length of 2^64 + 1
    (
        "script-036",
        "030001020009010000000000000001b382775187",
        Some(OVERFLOW),
    ),
    // OP_SUBSTR, a nine-byte offset of 2^64
    (
        "script-037",
        "030001020900000000000000000151b382775187",
        Some(OVERFLOW),
    ),
    // OP_LEFT, the nine-byte INT64_MIN: decoded, clamped, out of range
    (
        "script-038",
        "02000109000000000000008080b4",
        Some("OP_LEFT length (-2147483648) must be in range [0, 2]"),
    ),
    // OP_RIGHT, count 1 on two bytes (the control)
    ("script-039", "02000151b55187", None),
];

#[test]
fn a_splice_operand_past_the_int64_range_is_a_script_number_overflow_in_the_default_mode_1080() {
    for (id, lock, words) in HEAD_VECTORS {
        let want = match words {
            None => Ok(true),
            Some(w) => Err(w.to_string()),
        };
        for version in [1, 2] {
            assert_eq!(
                default_mode(version, lock),
                want,
                "{id} at version {version}"
            );
        }
    }
}

#[test]
fn the_block_word_refuses_the_same_head_vectors_1080() {
    for (id, lock, words) in HEAD_VECTORS {
        let got = block_word(lock);
        assert_eq!(got == Ok(true), words.is_none(), "{id}: {got:?}");
    }
}
