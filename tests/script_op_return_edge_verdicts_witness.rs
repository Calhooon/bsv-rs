//! Caller-visible verdicts for scripts around the top-level `OP_RETURN` /
//! conditional-depth decision.
//!
//! A script whose evaluation reaches a top-level `OP_RETURN` (the conditional
//! stack empty, era-aware) ends there and the bytes after it are the
//! `OP_RETURN`'s data; the same byte inside a conditional does not end the
//! script. The era is read the node's way (a skipped `OP_VERIF`/`OP_VERNOTIF`
//! opens a conditional after Chronicle, and after Genesis before Chronicle it
//! does not), so the same
//! bytes change verdict across the era boundaries. Each case below records the
//! answer a caller sees — valid, or refused — judged under the default mode and
//! under the block and relay (standard) words of the case's era, and over both
//! the read-in-place (`from_hex`) and held-chunk-list (`from_chunks`) doors.
//!
//! The recorded answers are the compiled specification's (`bsv-script-lean`,
//! `bsvs eval`, `spec@387dab35`, reference bitcoin-sv v1.2.3 `6504a3af`,
//! corroborated through `forge-oracle check_script`). Every outpoint is
//! synthetic; the previous outputs never existed on any chain.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::script::{
    LockingScript, ProtocolEra, Script, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

/// Which construction door builds the locking script: the bytes read in place,
/// or a held (pre-parsed) chunk list.
#[derive(Clone, Copy)]
enum Path {
    Bytes,
    Chunks,
}

/// The locking script for `path`, built from the row's hex.
fn locking(path: Path, locking_hex: &str) -> LockingScript {
    match path {
        Path::Bytes => LockingScript::from_hex(locking_hex).unwrap(),
        Path::Chunks => {
            LockingScript::from_chunks(Script::from_hex(locking_hex).unwrap().chunks().to_vec())
        }
    }
}

/// How the coin's era is expressed to the spend: an explicit flag `Word`, or
/// the default-mode toggle (`set_utxo_after_chronicle`).
#[derive(Clone, Copy)]
enum Era {
    Word(ScriptFlags),
    DefaultMode(bool),
}

/// Every way to express the case's era: its block word, its standard word, and
/// (where the era is expressible that way) the default-mode toggle.
fn eras(utxo_era: &str) -> Vec<Era> {
    match utxo_era {
        "pre-genesis" => vec![
            Era::Word(
                ScriptFlags::block(ProtocolEra::PostGenesis)
                    .without(ScriptFlags::UTXO_AFTER_GENESIS),
            ),
            Era::Word(
                ScriptFlags::standard(ProtocolEra::PostGenesis)
                    .without(ScriptFlags::UTXO_AFTER_GENESIS),
            ),
        ],
        "post-genesis" => vec![
            Era::Word(ScriptFlags::block(ProtocolEra::PostGenesis)),
            Era::Word(ScriptFlags::standard(ProtocolEra::PostGenesis)),
            Era::DefaultMode(false),
        ],
        "post-chronicle" => vec![
            Era::Word(ScriptFlags::block(ProtocolEra::PostChronicle)),
            Era::Word(ScriptFlags::standard(ProtocolEra::PostChronicle)),
            Era::DefaultMode(true),
        ],
        other => panic!("unknown utxo_era {other:?}"),
    }
}

/// The verdict this crate gives for the script built on `path`, under `era`,
/// with the given memory budget. `OP_1` (`0x51`) unlocks throughout.
fn eval(
    path: Path,
    locking_hex: &str,
    version: i32,
    era: Era,
    memory_limit: Option<usize>,
) -> Result<bool, String> {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: locking(path, locking_hex),
        transaction_version: version,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_hex("51").unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    });
    match era {
        Era::Word(flags) => spend.set_flags(flags),
        Era::DefaultMode(after) => spend.set_utxo_after_chronicle(after),
    }
    spend.validate().map_err(|e| e.message)
}

/// Assert the caller-visible verdict (`expected_valid`) for a script, on both
/// doors and every era-expression of `utxo_era`, under `memory_limit`.
fn check(
    locking_hex: &str,
    version: i32,
    utxo_era: &str,
    expected_valid: bool,
    memory_limit: Option<usize>,
) {
    for path in [Path::Bytes, Path::Chunks] {
        for era in eras(utxo_era) {
            let got = eval(path, locking_hex, version, era, memory_limit);
            assert_eq!(
                got.is_ok(),
                expected_valid,
                "locking {locking_hex} v{version} {utxo_era}: expected valid={expected_valid}, \
                 this crate gave {got:?}",
            );
        }
    }
}

/// `n` × `OP_NOP` (`0x61`).
fn nops(n: usize) -> String {
    "61".repeat(n)
}

// OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN OP_IF.

/// The skipped-OP_VERIF then top-level OP_RETURN then stray OP_IF shape, after
/// Genesis and before Chronicle: valid (the script ends at the top-level
/// OP_RETURN, so the stray OP_IF is data).
#[test]
fn the_stray_if_shape_is_valid_post_genesis() {
    check("51636a65686a63", 1, "post-genesis", true, None);
}

/// The same shape at transaction version 2: valid.
#[test]
fn the_stray_if_shape_is_valid_post_genesis_at_version_2() {
    check("51636a65686a63", 2, "post-genesis", true, None);
}

/// The same shape, still valid under a modest memory budget: the short prefix
/// fits, so the caller still sees valid.
#[test]
fn the_stray_if_shape_is_valid_post_genesis_under_a_modest_budget() {
    check("51636a65686a63", 1, "post-genesis", true, Some(4096));
}

/// The same shape after Chronicle (version 1): refused — the skipped OP_VERIF
/// opens a conditional, so the second OP_RETURN is not top-level and the stray
/// OP_IF leaves one open.
#[test]
fn the_stray_if_shape_is_refused_post_chronicle() {
    check("51636a65686a63", 1, "post-chronicle", false, None);
}

/// The same shape after Chronicle at version 2: refused.
#[test]
fn the_stray_if_shape_is_refused_post_chronicle_at_version_2() {
    check("51636a65686a63", 2, "post-chronicle", false, None);
}

/// The same shape before Genesis: refused — the executed OP_RETURN fails the
/// script (no top-level OP_RETURN data rule before Genesis).
#[test]
fn the_stray_if_shape_is_refused_pre_genesis() {
    check("51636a65686a63", 1, "pre-genesis", false, None);
}

/// OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN OP_IF OP_NOP, after Genesis:
/// valid — the OP_IF and OP_NOP after the top-level OP_RETURN are its data.
#[test]
fn a_stray_if_then_nop_after_the_top_level_op_return_is_valid_post_genesis() {
    check("51636a65686a6361", 1, "post-genesis", true, None);
}

/// OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN then a short OP_NOP run,
/// after Genesis: valid — the trailing run is the top-level OP_RETURN's data.
#[test]
fn a_short_nop_run_after_the_top_level_op_return_is_valid_post_genesis() {
    check(
        &format!("51636a65686a{}", nops(10)),
        1,
        "post-genesis",
        true,
        None,
    );
}

/// OP_1 OP_IF OP_RETURN OP_ENDIF OP_IF (no second top-level OP_RETURN), after
/// Genesis: refused — the trailing OP_IF opens a conditional never closed.
#[test]
fn a_trailing_if_without_a_second_top_level_op_return_is_refused_post_genesis() {
    check("51636a6863", 1, "post-genesis", false, None);
}

/// OP_1 OP_IF OP_RETURN OP_ENDIF then a truncated push (no second top-level
/// OP_RETURN), after Genesis: refused — the truncated push is reached.
#[test]
fn a_trailing_truncated_push_without_a_second_top_level_op_return_is_refused_post_genesis() {
    check("51636a6805aa", 1, "post-genesis", false, None);
}

/// A bare top-level OP_RETURN with a long OP_NOP run as its data, after Genesis:
/// valid — the script ends at the OP_RETURN whatever follows.
#[test]
fn a_bare_top_level_op_return_with_a_long_tail_is_valid_post_genesis() {
    check(&format!("6a{}", nops(300)), 1, "post-genesis", true, None);
}

/// The same bytes before Genesis: refused — the executed OP_RETURN fails the
/// script.
#[test]
fn a_bare_top_level_op_return_with_a_long_tail_is_refused_pre_genesis() {
    check(&format!("6a{}", nops(300)), 1, "pre-genesis", false, None);
}

/// OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN then a long OP_NOP run,
/// after Genesis: valid — the long run is the top-level OP_RETURN's data.
#[test]
fn a_verif_shape_with_a_long_tail_is_valid_post_genesis() {
    check(
        &format!("51636a65686a{}", nops(300)),
        1,
        "post-genesis",
        true,
        None,
    );
}

/// The same bytes before Genesis: refused — the first OP_RETURN executes inside
/// the taken branch and fails the script.
#[test]
fn a_verif_shape_with_a_long_tail_is_refused_pre_genesis() {
    check(
        &format!("51636a65686a{}", nops(300)),
        1,
        "pre-genesis",
        false,
        None,
    );
}

/// OP_1 OP_IF OP_RETURN OP_VERIF OP_ENDIF OP_RETURN then an OP_NOP run, after
/// Chronicle: refused — the skipped OP_VERIF opens a conditional, so no
/// top-level OP_RETURN ends the script and the opening OP_IF is unbalanced.
#[test]
fn a_verif_shape_with_a_tail_is_refused_post_chronicle() {
    check(
        &format!("51636a65686a{}", nops(7)),
        1,
        "post-chronicle",
        false,
        None,
    );
}

/// OP_1 OP_IF OP_RETURN OP_VERNOTIF OP_ENDIF OP_RETURN then a long OP_NOP run,
/// after Genesis: valid — as the OP_VERIF shape, with OP_VERNOTIF (`0x66`).
#[test]
fn a_vernotif_shape_with_a_long_tail_is_valid_post_genesis() {
    check(
        &format!("51636a66686a{}", nops(300)),
        1,
        "post-genesis",
        true,
        None,
    );
}

/// The same OP_VERNOTIF shape with a tail after Chronicle: refused — OP_VERNOTIF
/// opens a conditional, so the script is unbalanced.
#[test]
fn a_vernotif_shape_with_a_tail_is_refused_post_chronicle() {
    check(
        &format!("51636a66686a{}", nops(7)),
        1,
        "post-chronicle",
        false,
        None,
    );
}
