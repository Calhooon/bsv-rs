//! Two caller-visible verdicts around the top-level `OP_RETURN` edge that the
//! other witnesses leave unpinned.
//!
//! A top-level `OP_RETURN` reached after one inside a conditional ends
//! evaluation (the `|| opcode == OP_RETURN` term of the node's `fExec` rule,
//! bitcoin-sv v1.2.3 `6504a3af` `src/script/interpreter.cpp:459`, `:856-871`),
//! so the trailing `OP_IF` is never read and the script is valid. Both shapes
//! below are valid at the node (`forge-oracle check_script`, spec@387dab35,
//! reference bitcoin-sv v1.2.3 `6504a3af`), and the other witnesses do not
//! reach either door:
//!
//! 1. The shape in the *unlocking* script. Every other case unlocks with
//!    `OP_1`, so none exercises the open conditional carried across the
//!    unlocking-to-locking switch.
//! 2. An *unfolded* `from_chunks` locking program with no `OP_VERIF`. Read in
//!    place or through `.chunks()`, the lexer folds the second top-level
//!    `OP_RETURN` (the trailing `OP_IF` becomes its data), so the stray `OP_IF`
//!    never reaches the interpreter; only a hand-built chunk list keeps the two
//!    opcodes apart.
//!
//! Every outpoint is synthetic; the previous outputs never existed on any
//! chain.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::{
    op, LockingScript, ProtocolEra, ScriptChunk, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

/// A one-input spend of `locking` by `unlocking`, at `version`, for a coin
/// created after Genesis and before Chronicle, judged under `set_flags` (or the
/// default mode when `flags` is `None`); its verdict as this crate gives it.
fn verdict(
    locking: LockingScript,
    unlocking: UnlockingScript,
    version: i32,
    flags: Option<ScriptFlags>,
) -> Result<bool, String> {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: locking,
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: unlocking,
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    });
    if let Some(f) = flags {
        spend.set_flags(f);
    }
    spend.set_utxo_after_chronicle(false);
    spend.validate().map_err(|e| e.message)
}

/// `OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN OP_IF` in the *unlocking*
/// script, with `OP_1` locking. The stray top-level `OP_RETURN` ends the
/// unlocking script before the trailing `OP_IF`, so no conditional is carried
/// across the unlocking-to-locking switch and the spend is valid, as the node
/// judges it (`forge-oracle check_script`: valid at version 2). Read in place
/// and through a held chunk list; `OP_VERIF` keeps the lexer from folding the
/// second `OP_RETURN`, so both doors carry the stray `OP_IF`.
#[test]
fn the_edge_shape_in_the_unlocking_script_is_valid_post_genesis() {
    let unlock_hex = "51636a65686a63";
    let bytes_unlock = UnlockingScript::from_hex(unlock_hex).unwrap();
    let chunks_unlock = UnlockingScript::from_chunks(bytes_unlock.chunks().to_vec());
    for unlocking in [bytes_unlock, chunks_unlock] {
        let locking = LockingScript::from_hex("51").unwrap();
        assert_eq!(
            verdict(locking, unlocking, 2, None),
            Ok(true),
            "the edge shape in the unlocking script is valid (node: valid, spec@387dab35)"
        );
    }
}

/// `from_chunks([OP_1, OP_IF, OP_RETURN, OP_ENDIF, OP_RETURN, OP_IF])`, the same
/// opcodes as the folded `51636a686a63` but kept apart as explicit chunks (no
/// `OP_VERIF` to stop the lexer's fold, so only a hand-built list reaches the
/// interpreter with the trailing `OP_IF` intact). The second top-level
/// `OP_RETURN` ends evaluation, so the trailing `OP_IF` is never read and the
/// spend is valid, as the node judges the byte shape (`forge-oracle
/// check_script`: valid). Judged under the block and standard words of both
/// eras and the default mode.
#[test]
fn an_unfolded_from_chunks_edge_shape_is_valid_post_genesis() {
    let locking_ops = [
        op::OP_1,
        op::OP_IF,
        op::OP_RETURN,
        op::OP_ENDIF,
        op::OP_RETURN,
        op::OP_IF,
    ];
    for flags in [
        Some(ScriptFlags::block(ProtocolEra::PostGenesis)),
        Some(ScriptFlags::block(ProtocolEra::PostChronicle)),
        Some(ScriptFlags::standard(ProtocolEra::PostGenesis)),
        Some(ScriptFlags::standard(ProtocolEra::PostChronicle)),
        None,
    ] {
        let locking = LockingScript::from_chunks(
            locking_ops
                .iter()
                .map(|&o| ScriptChunk::new_opcode(o))
                .collect(),
        );
        let unlocking = UnlockingScript::from_hex("51").unwrap();
        assert_eq!(
            verdict(locking, unlocking, 1, flags),
            Ok(true),
            "an unfolded from_chunks edge shape is valid (node: valid, spec@387dab35)"
        );
    }
}
