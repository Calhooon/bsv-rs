#![cfg(test)]

//! The work budget covers the scriptCode a signature check builds (#1793).
//!
//! `OP_CHECKSIG` and `OP_CHECKMULTISIG` build the signature's scriptCode (the
//! active script from the last `OP_CODESEPARATOR`, with the push of each
//! signature lacking `SIGHASH_FORKID` deleted) before the signature is read.
//! Building it reads the base scriptCode once and runs one `FindAndDelete`
//! pass over it per signature without `SIGHASH_FORKID`, so under the module
//! contract "one unit per opcode plus bytes hashed" a configured `work_limit`
//! charges the base length once plus one scan per such signature. These tests
//! pin that charge and its boundary: a count of work units, measured on a
//! few-kilobyte scriptCode, never a wall-clock time and never a run that needs
//! the memory it bounds.

use crate::script::evaluation_error::ScriptResource;
use crate::script::op::{OP_0, OP_1, OP_CHECKMULTISIG, OP_CHECKSIG, OP_DROP};
use crate::script::spend::{owner::OwnedRun as Spend, SpendParams};
use crate::script::{LockingScript, Script, UnlockingScript};

/// A compressed-form public key push (a valid encoding; the point is never
/// read, as the signature is empty).
fn pubkey() -> Vec<u8> {
    let mut key = vec![0x02u8];
    key.extend_from_slice(&[0x11u8; 32]);
    key
}

/// A compressed-form key whose x coordinate is above the field prime, so it is
/// a valid encoding the point reader cannot resolve: the signature check reads
/// no point and fails, the same reading in every mode (`key_point.rs`, #660).
fn key_above_the_prime() -> Vec<u8> {
    let mut key = vec![0x02u8];
    key.extend_from_slice(&[0xffu8; 32]);
    key
}

/// A minimal low-S DER signature (r = 1, s = 1) with hash type
/// `SIGHASH_ALL | SIGHASH_FORKID` (`0x41`): it carries the fork-ID bit, so a
/// signature check keeps its push in the scriptCode and reads its point.
fn forkid_signature() -> Vec<u8> {
    vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x41]
}

/// A spend of `lock` with an empty unlocking script, version 2 (the relaxed
/// default mode), and the given per-input work budget.
fn spend_with_budget(lock: Script, work_limit: Option<u64>) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(Script::new()),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: None,
        work_limit,
    })
}

/// A locking script whose `OP_CHECKSIG` runs with an empty signature over a
/// scriptCode padded by one large data push: `<data> OP_DROP OP_0 <pubkey>
/// OP_CHECKSIG OP_DROP OP_1`. The check fails (an empty signature verifies
/// nothing), its result is dropped, and `OP_1` leaves one truthy item.
/// (forge-oracle: block-consensus `pass`, `spec@387dab35`.)
fn empty_checksig_over(data_len: usize) -> Script {
    let mut lock = Script::new();
    lock.write_bin(&vec![0x42u8; data_len])
        .write_opcode(OP_DROP)
        .write_opcode(OP_0)
        .write_bin(&pubkey())
        .write_opcode(OP_CHECKSIG)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    lock
}

/// A locking script whose `OP_CHECKSIG` runs a fork-ID signature against a key
/// the point reader cannot resolve, over a scriptCode padded by one large data
/// push: `<data> OP_DROP <forkid-sig> <key> OP_CHECKSIG OP_DROP OP_1`. The
/// signature carries the bit, so its push stays in the scriptCode and the
/// check reads the point, finds none, and fails; the result is dropped and
/// `OP_1` leaves one truthy item. (forge-oracle: block-consensus `pass`,
/// `spec@387dab35`.)
fn forkid_checksig_over(data_len: usize) -> Script {
    let mut lock = Script::new();
    lock.write_bin(&vec![0x42u8; data_len])
        .write_opcode(OP_DROP)
        .write_bin(&forkid_signature())
        .write_bin(&key_above_the_prime())
        .write_opcode(OP_CHECKSIG)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    lock
}

/// A locking script whose `OP_CHECKMULTISIG` runs with `n` empty signatures
/// against `n` keys over a scriptCode padded by one large data push. Every
/// signature is empty, so the operation fails; its result is dropped and
/// `OP_1` leaves one truthy item.
fn empty_multisig_over(data_len: usize, n: u8) -> Script {
    assert!((1..=16).contains(&n), "OP_1..OP_16 encode the counts");
    let count = OP_1 + (n - 1); // OP_1 is 0x51; OP_<n> = 0x51 + (n - 1)
    let mut lock = Script::new();
    lock.write_bin(&vec![0x42u8; data_len])
        .write_opcode(OP_DROP);
    lock.write_opcode(OP_0); // the dummy element
    for _ in 0..n {
        lock.write_opcode(OP_0); // n empty signatures
    }
    lock.write_opcode(count); // n_sigs
    for _ in 0..n {
        lock.write_bin(&pubkey()); // n keys
    }
    lock.write_opcode(count); // n_keys
    lock.write_opcode(OP_CHECKMULTISIG)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    lock
}

/// A locking script whose `OP_CHECKMULTISIG` names one key and no signatures
/// (a threshold of zero) over a scriptCode padded by one large data push:
/// `<data> OP_DROP OP_0(dummy) OP_0(n_sigs) <pubkey> OP_1(n_keys)
/// OP_CHECKMULTISIG OP_DROP OP_1`. With no signature to read, the operation
/// succeeds; its result is dropped and `OP_1` leaves one truthy item.
/// (forge-oracle: block-consensus `pass`, `spec@387dab35`.)
fn signatureless_multisig_over(data_len: usize) -> Script {
    let mut lock = Script::new();
    lock.write_bin(&vec![0x42u8; data_len])
        .write_opcode(OP_DROP)
        .write_opcode(OP_0) // the dummy element
        .write_opcode(OP_0) // n_sigs = 0
        .write_bin(&pubkey())
        .write_opcode(OP_1) // n_keys = 1
        .write_opcode(OP_CHECKMULTISIG)
        .write_opcode(OP_DROP)
        .write_opcode(OP_1);
    lock
}

/// The resource of a declined evaluation, or `None` for a verdict.
fn declined(spend: &mut Spend, why: &str) -> Option<ScriptResource> {
    spend
        .validate()
        .expect_err(why)
        .resource_limit
        .map(|limit| limit.resource)
}

#[test]
fn the_work_budget_charges_a_signature_checks_scriptcode_build_1793() {
    let lock = empty_checksig_over(4096);
    // The scriptCode is the whole locking script (no code separator, locking
    // context so no append): the build reads these bytes.
    let scriptcode_len = lock.to_binary().len() as u64;
    let mut spend = spend_with_budget(lock, Some(1_000_000));
    assert_eq!(spend.validate().map_err(|e| e.message), Ok(true));
    assert!(
        spend.work_spent() >= scriptcode_len,
        "a signature check must charge its {scriptcode_len}-byte scriptCode build, \
         but the budget recorded only {} unit(s)",
        spend.work_spent()
    );
}

#[test]
fn a_work_limit_below_the_scriptcode_build_declines_a_checksig_1793() {
    // A budget far below the scriptCode length: the build alone exhausts it.
    let mut spend = spend_with_budget(empty_checksig_over(4096), Some(500));
    assert_eq!(
        declined(&mut spend, "the scriptCode build exceeds a 500-unit budget"),
        Some(ScriptResource::Work),
        "a scriptCode build past the budget is a work decline, not a verdict"
    );
}

#[test]
fn a_work_limit_below_the_scriptcode_build_declines_a_checkmultisig_1793() {
    // One OP_CHECKMULTISIG builds the scriptCode once and scans it once per
    // signature: a budget below that build over a two-kilobyte scriptCode is
    // exhausted by the single opcode.
    let mut spend = spend_with_budget(empty_multisig_over(2048, 10), Some(5_000));
    assert_eq!(
        declined(
            &mut spend,
            "the scriptCode build exceeds a 5000-unit budget"
        ),
        Some(ScriptResource::Work),
        "a scriptCode build past the budget is a work decline, not a verdict"
    );
}

#[test]
fn a_work_limit_below_the_scriptcode_build_declines_a_signatureless_checkmultisig_1793() {
    // An OP_CHECKMULTISIG that names no signature deletes nothing, yet it still
    // builds the base scriptCode once: a budget below that build declines.
    let mut spend = spend_with_budget(signatureless_multisig_over(4096), Some(500));
    assert_eq!(
        declined(
            &mut spend,
            "the base scriptCode build exceeds a 500-unit budget"
        ),
        Some(ScriptResource::Work),
        "the base scriptCode build past the budget is a work decline, not a verdict"
    );
}

#[test]
fn a_work_limit_below_the_scriptcode_build_declines_a_forkid_checksig_1793() {
    // A fork-ID signature deletes nothing from the scriptCode and (its key
    // resolving to no point) reads no digest, yet the base is still built once:
    // a budget below that build declines.
    let mut spend = spend_with_budget(forkid_checksig_over(4096), Some(500));
    assert_eq!(
        declined(
            &mut spend,
            "the base scriptCode build exceeds a 500-unit budget"
        ),
        Some(ScriptResource::Work),
        "the base scriptCode build past the budget is a work decline, not a verdict"
    );
}

#[test]
fn a_forkid_signature_check_charges_the_scriptcode_build_once_1793() {
    // A fork-ID signature's push is kept, so the build reads the base once and
    // scans nothing; with its key resolving to no point no digest is charged
    // either. The charge is one base build, between the base length and twice
    // it, never a per-signature scan.
    let lock = forkid_checksig_over(4096);
    let scriptcode_len = lock.to_binary().len() as u64;
    let mut spend = spend_with_budget(lock, Some(1_000_000));
    assert_eq!(spend.validate().map_err(|e| e.message), Ok(true));
    assert!(
        spend.work_spent() >= scriptcode_len,
        "a fork-ID signature check must charge its {scriptcode_len}-byte base build, \
         but the budget recorded only {} unit(s)",
        spend.work_spent()
    );
    assert!(
        spend.work_spent() < 2 * scriptcode_len,
        "a fork-ID signature check reads the base once, not again as a scan: \
         {} unit(s) over a {scriptcode_len}-byte scriptCode",
        spend.work_spent()
    );
}

#[test]
fn a_work_limit_at_the_charge_completes_and_one_unit_below_declines_1793() {
    // The exact boundary: a budget equal to the work an evaluation reaches
    // completes with that work spent; one unit below declines at the last
    // charge that would cross it.
    let total = {
        let mut generous = spend_with_budget(empty_checksig_over(256), Some(1_000_000));
        assert_eq!(generous.validate().map_err(|e| e.message), Ok(true));
        generous.work_spent()
    };
    let mut exact = spend_with_budget(empty_checksig_over(256), Some(total));
    assert_eq!(exact.validate().map_err(|e| e.message), Ok(true));
    assert_eq!(exact.work_spent(), total);
    let mut under = spend_with_budget(empty_checksig_over(256), Some(total - 1));
    assert_eq!(
        declined(&mut under, "one unit below the total declines"),
        Some(ScriptResource::Work),
        "one unit below the total is a work decline, not a verdict"
    );
}

#[test]
fn a_zero_work_limit_declines_at_the_first_charge_1793() {
    // A budget of zero cannot pay the opening opcode's unit.
    let mut spend = spend_with_budget(empty_checksig_over(64), Some(0));
    let error = spend
        .validate()
        .expect_err("a zero budget declines at the first charge");
    let limit = error.resource_limit.expect("a resource decline");
    assert_eq!(limit.resource, ScriptResource::Work);
    assert_eq!(
        limit.work_spent,
        Some(0),
        "nothing is charged before the decline"
    );
}

/// The scriptCode's charge is the same on both programs: each locking script
/// of this file, run from its chunks and read in place, gives the same answer
/// or the same decline, spends the same work and stops at the same
/// instruction, with the budget its run takes, one unit less, and the length
/// of the script alone.
#[test]
fn the_scriptcode_charge_is_the_same_on_both_programs_1793() {
    let read = |lock: Script, limit: u64, in_place: bool| {
        let mut spend = spend_with_budget(lock, Some(limit));
        assert_eq!(
            matches!(spend.locking_program, super::super::Program::Bytes { .. }),
            in_place
        );
        let answer = spend.validate().map_err(|e| (e.message, e.resource_limit));
        (answer, spend.work_spent(), spend.program_counter)
    };
    for lock in [
        empty_checksig_over(4096),
        forkid_checksig_over(4096),
        empty_multisig_over(4096, 3),
    ] {
        let bytes = lock.to_binary();
        let (answer, spent, _) = read(lock.clone(), u64::MAX, false);
        assert_eq!(answer, Ok(true));
        for limit in [spent, spent - 1, bytes.len() as u64] {
            let by_chunks = read(lock.clone(), limit, false);
            assert_eq!(by_chunks.0.is_ok(), limit == spent, "limit {limit}");
            let in_place = Script::from_binary(&bytes).unwrap();
            assert_eq!(read(in_place, limit, true), by_chunks, "limit {limit}");
        }
    }
}
