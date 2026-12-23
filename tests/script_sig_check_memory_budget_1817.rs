//! A signature check builds its scriptCode, and the preimage it hashes, from
//! the script's own bytes — transients several times the script's length, held
//! beside the live stacks. The memory budget
//! ([`SpendParams::memory_limit`](bsv_rs::script::SpendParams::memory_limit))
//! covers them as it covers every stack element and step: a script whose
//! scriptCode would pass the budget is declined as a resource before the copy,
//! never held and then judged. A script whose scriptCode fits the budget runs
//! unchanged. These tests drive the public `Spend` door and read its result.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test assertions

use bsv_rs::script::op::{OP_0, OP_1, OP_CHECKMULTISIG, OP_CHECKSIG, OP_CODESEPARATOR, OP_DROP};
use bsv_rs::script::{
    LockingScript, Script, ScriptEvaluationError, Spend, SpendParams, UnlockingScript,
};

/// A caller's memory budget. Each large push below is within it, so no stack
/// element alone exceeds it; the script's own length (its scriptCode) is what
/// passes it.
const BUDGET: usize = 2_000_000;
/// One body push, well within [`BUDGET`]; three of them make a ~2.7 MB script.
const CHUNK: usize = 900_000;

/// A minimal-DER FORKID signature (valid encoding, verifies nothing) so a
/// CHECKSIG reaches the scriptCode and preimage build.
fn junk_sig() -> Vec<u8> {
    vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41]
}

/// A 33-byte compressed-form public key (encoding only; the point is the
/// signature check's, which the junk signature never reaches).
fn pubkey() -> Vec<u8> {
    let mut key = vec![0x02u8];
    key.extend_from_slice(&[1u8; 32]);
    key
}

/// Drive `locking`/`unlocking` under `memory_limit` and return the refusal.
fn refuse(
    memory_limit: Option<usize>,
    locking: Script,
    unlocking: Script,
) -> ScriptEvaluationError {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(locking),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlocking),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit,
        work_limit: None,
    });
    spend.validate().expect_err("the script refuses")
}

/// A CHECKSIG whose scriptCode is several times the caller's memory budget is
/// declined as a resource before the scriptCode is copied — not judged a
/// verdict while holding the copy. The locking script is three ~0.9 MB pushes
/// (each dropped, so the live stack holds one at a time within the budget) then
/// OP_CHECKSIG, so the scriptCode is ~2.7 MB against a 2 MB budget.
#[test]
fn a_checksig_whose_scriptcode_passes_the_budget_is_declined() {
    let mut lock = Script::new();
    for _ in 0..3 {
        lock.write_bin(&vec![0u8; CHUNK]).write_opcode(OP_DROP);
    }
    lock.write_opcode(OP_CHECKSIG);

    let mut unlock = Script::new();
    unlock.write_bin(&junk_sig()).write_bin(&pubkey());

    let error = refuse(Some(BUDGET), lock, unlock);
    assert!(
        error.is_resource_limit(),
        "the budget-passing scriptCode is a resource decline, not a verdict: {error}"
    );
}

/// The same CHECKSIG, with an executed OP_CODESEPARATOR between the dropped
/// pushes and the check, is declined too. The scriptCode a check commits to
/// starts at the byte after the last executed OP_CODESEPARATOR, so the figure
/// the budget is asked for is that tail (here one byte); but the whole active
/// script is still copied before the tail is sliced from it. The copy follows
/// the script's own length, past the budget, so it is asked for before it is
/// made: the ~2.7 MB script under a 2 MB budget is a resource decline, as the
/// same check without the separator is.
#[test]
fn a_checksig_whose_scriptcode_after_a_separator_passes_the_budget_is_declined() {
    let mut lock = Script::new();
    for _ in 0..3 {
        lock.write_bin(&vec![0u8; CHUNK]).write_opcode(OP_DROP);
    }
    lock.write_opcode(OP_CODESEPARATOR)
        .write_opcode(OP_CHECKSIG);

    let mut unlock = Script::new();
    unlock.write_bin(&junk_sig()).write_bin(&pubkey());

    let error = refuse(Some(BUDGET), lock, unlock);
    assert!(
        error.is_resource_limit(),
        "the whole-script copy a separator's tail is sliced from is a resource decline, not a verdict: {error}"
    );
}

/// The same bound holds for CHECKMULTISIG, whose scriptCode the check builds
/// once for every signature it weighs: a 1-of-1 multisig over a ~0.9 MB
/// locking script under a 2 MB budget (its scriptCode built three times over is
/// past the budget) is declined, not judged.
#[test]
fn a_checkmultisig_whose_scriptcode_passes_the_budget_is_declined() {
    let mut lock = Script::new();
    lock.write_bin(&vec![0u8; CHUNK])
        .write_opcode(OP_DROP)
        .write_opcode(OP_CHECKMULTISIG);

    // dummy, sig, nSigs=1, key, nKeys=1 (CHECKMULTISIG pops nKeys from the top).
    let mut unlock = Script::new();
    unlock
        .write_opcode(OP_0)
        .write_bin(&junk_sig())
        .write_opcode(OP_1)
        .write_bin(&pubkey())
        .write_opcode(OP_1);

    let error = refuse(Some(BUDGET), lock, unlock);
    assert!(
        error.is_resource_limit(),
        "the budget-passing multisig scriptCode is a resource decline: {error}"
    );
}

/// The push a CHECKMULTISIG builds to scan each of its signatures out of the
/// scriptCode (`FindAndDelete`) is charged to the budget too: the figure adds
/// one push per signature (its length and the push header) beside the
/// scriptCode copies. Here a 1-of-1 multisig over a scriptCode tail the budget
/// holds (a ~60 kB push the check drops, then the check) carries one ~0.5 MB
/// signature; the signature push alone is what crosses the budget. The figure
/// the check asks the budget for is the active script's bytes, in bytes, so it
/// is the same at either pointer width: without the per-signature push it is
/// ~180 kB and the budget admits it, with it ~680 kB and the budget declines.
/// The decision does not hinge on the width-dependent chunk-header and
/// stack-slot overheads, which the ~120 kB gap between the signature on the
/// stack and that figure dwarfs, so the decline holds at 32 and 64 bits alike.
#[test]
fn a_checkmultisig_signature_push_is_asked_of_the_budget() {
    const SIG_LEN: usize = 500_000;
    /// A scriptCode tail the budget holds, large enough that the figure the
    /// check asks for (its length, three times over) straddles the budget on
    /// its own — the per-signature push alone crossing it.
    const TAIL: usize = 60_000;
    /// Above the ~0.5 MB signature on the stack and the ~180 kB scriptCode
    /// copies, below the ~680 kB those copies reach once the signature's push
    /// is charged beside them; every bound is a byte length, so the decision is
    /// the same at 32 and 64 bits.
    const MULTISIG_BUDGET: usize = 620_000;

    let mut lock = Script::new();
    lock.write_bin(&vec![0u8; TAIL])
        .write_opcode(OP_DROP)
        .write_opcode(OP_CHECKMULTISIG);

    // dummy, one ~0.5 MB signature, nSigs=1, key, nKeys=1. The signature is not
    // valid DER, but CHECKMULTISIG builds its scriptCode (and asks the budget)
    // before any signature's encoding is read.
    let mut unlock = Script::new();
    unlock
        .write_opcode(OP_0)
        .write_bin(&vec![0x01u8; SIG_LEN])
        .write_opcode(OP_1)
        .write_bin(&pubkey())
        .write_opcode(OP_1);

    let error = refuse(Some(MULTISIG_BUDGET), lock, unlock);
    assert!(
        error.is_resource_limit(),
        "the signature push the figure charges for is a resource decline: {error}"
    );
}

/// An ordinary signature check, whose scriptCode is a handful of bytes, runs
/// under a modest budget unchanged: its refusal is the signature's failed
/// verdict, never a resource decline. This holds the budget off honest scripts
/// — the scriptCode charge declines only a script whose own length passes it.
#[test]
fn an_ordinary_signature_check_under_the_budget_is_not_a_resource_decline() {
    let mut lock = Script::new();
    lock.write_opcode(OP_CHECKSIG);

    let mut unlock = Script::new();
    unlock.write_bin(&junk_sig()).write_bin(&pubkey());

    let error = refuse(Some(300_000), lock, unlock);
    assert!(
        !error.is_resource_limit(),
        "an honest check is a verdict, not a resource decline: {error}"
    );
}
