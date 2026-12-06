//! A count, index or length read from a script is judged against its bound at
//! full width before it is narrowed to the platform's index, so the verdict
//! and the refusal text are the same on a 32-bit target as on a 64-bit one
//! (#1195). The default mode reads the multisig count as the reference does, a
//! big integer compared with the key count (`ts-stack@edf6e03` `Spend.ts:1761-1768`);
//! under a word the node tests a left shift's result size before the shift
//! (bitcoin-sv v1.2.2 `script_num.cpp:305-308`).
//!
//! Both witnesses are refusals on every width; a 64-bit host reaches them
//! because the value fits its index, and these tests state that same answer,
//! read on a 32-bit target under the interpreter, a local check CI does not run yet.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing
use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

/// Build a spend from a locking and unlocking script alone; nothing here signs.
fn run(
    lock_hex: &str,
    unlock_hex: &str,
    version: i32,
    flags: Option<ScriptFlags>,
) -> Result<bool, String> {
    let lock_hex: String = lock_hex.chars().filter(|c| !c.is_whitespace()).collect();
    let unlock_hex: String = unlock_hex.chars().filter(|c| !c.is_whitespace()).collect();
    let mut s = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_hex(&lock_hex).unwrap(),
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_hex(&unlock_hex).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    if let Some(flags) = flags {
        s.set_flags(flags);
    }
    s.set_utxo_after_chronicle(true);
    s.validate().map_err(|e| e.message)
}

/// `OP_CHECKMULTISIG` with a signature count of 2^32 and a key count of 0, read
/// in the default mode (an unbounded count): the signature count is judged
/// against the key count at full width before it is narrowed, it is greater
/// than the key count, and the spend is refused in the same words on every
/// target.
#[test]
fn a_signature_count_above_the_platform_index_is_refused_1195() {
    assert_eq!(
        run("05 0000000001 00 ae", "00", 2, None),
        Err(
            "OP_CHECKMULTISIG requires the number of signatures to be no greater than the number of keys."
                .to_string()
        )
    );
}

/// A left shift whose result size (the value's one byte plus the count over
/// eight) is 4,294,967,297 bytes, over the era's 32,000,000-byte number limit,
/// read under the block word: the refusal names the full figure at full width,
/// the same on every target.
#[test]
fn a_script_number_overflow_names_the_figure_at_full_width_1195() {
    assert_eq!(
        run(
            "51 05 0000000008 b6 75 51",
            "",
            2,
            Some(ScriptFlags::block(ProtocolEra::PostChronicle))
        ),
        Err("Script number overflow: 4294967297 bytes, the limit is 32000000 bytes.".to_string())
    );
}
