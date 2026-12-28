//! A signature check is charged at least a fixed floor, so a digest that
//! serialises nothing (the out-of-range `SIGHASH_SINGLE` and Chronicle
//! original-digest paths) is not charged nothing for the verification it still
//! runs. Phantom outpoints and a throwaway key; nothing is broadcast. The
//! floor is the fixed bytes of a BIP-143 preimage and its second-hash input.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use bsv_rs::primitives::bsv::sighash::{
    SIGHASH_ALL, SIGHASH_CHRONICLE, SIGHASH_FORKID, SIGHASH_SINGLE,
};
use bsv_rs::primitives::bsv::tx_signature::TransactionSignature;
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::{LockingScript, Script, Spend, SpendParams, UnlockingScript};

/// The floor the fix charges: the 156 fixed bytes of a BIP-143 preimage and the
/// 32-byte input to its second SHA-256. Held here as a plain number.
const FLOOR: u64 = 156 + 32;

/// `SIGHASH_SINGLE | SIGHASH_FORKID | SIGHASH_CHRONICLE`: at an input whose
/// index is not below the output count, the dispatch returns a constant digest
/// and hashes nothing.
const CONSTANT_ONE: u32 = SIGHASH_SINGLE | SIGHASH_FORKID | SIGHASH_CHRONICLE;

fn signature(scope: u32) -> Vec<u8> {
    let key = PrivateKey::from_hex(&format!("{:064x}", 7)).unwrap();
    let s = key.sign(&[9u8; 32]).unwrap();
    TransactionSignature::new(s, scope).to_checksig_format()
}

fn key_push() -> Vec<u8> {
    PrivateKey::from_hex(&format!("{:064x}", 11))
        .unwrap()
        .public_key()
        .to_compressed()
        .to_vec()
}

// A spend over a transaction with no outputs, so a SIGHASH_SINGLE scope at input
// zero is out of range: the constant-one digest.
fn spend(lock: Script, unlock: Script) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0xaa; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_script(lock),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_script(unlock),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: None,
        work_limit: Some(10_000_000),
    })
}

#[test]
fn a_constant_one_checksig_is_charged_at_least_the_preimage_floor_1899() {
    let mut lock = Script::new();
    lock.write_bin(&key_push()).write_opcode(0xac); // <key> OP_CHECKSIG
    let mut unlock = Script::new();
    unlock.write_bin(&signature(CONSTANT_ONE));
    let mut s = spend(lock, unlock);
    let _r = s.validate();
    // One verification runs; it must not be charged below the floor. RED before
    // the fix: the constant-one digest hashes nothing, so the whole check was
    // charged 143 (the scriptCode build, the pushes and three opcode reaches).
    assert!(
        s.work_spent() >= FLOOR,
        "a constant-one CHECKSIG charged {} < floor {FLOOR}",
        s.work_spent()
    );
}

#[test]
fn a_constant_one_multisig_charges_at_least_the_floor_per_verification_1899() {
    // A 1-of-N multisig whose one signature matches none of the keys runs one
    // verification per key (the default mode has no NULLFAIL, so the failing
    // op is no refusal). The scriptCode is built once, so without the floor the
    // N verifications are charged almost nothing each.
    const N: usize = 8;
    let k = key_push();
    let mut lock = Script::new();
    lock.write_opcode(0x51); // OP_1 (one required signature)
    for _ in 0..N {
        lock.write_bin(&k);
    }
    lock.write_opcode(0x50 + N as u8); // OP_N (the key count)
    lock.write_opcode(0xae); // OP_CHECKMULTISIG
    let mut unlock = Script::new();
    unlock.write_opcode(0x00); // dummy
    unlock.write_bin(&signature(CONSTANT_ONE));
    let mut s = spend(lock, unlock);
    let _r = s.validate();
    // N verifications run; each must carry at least the floor. RED before the
    // fix: the amortised scriptCode build left each verification charged ~68.
    assert!(
        s.work_spent() >= N as u64 * FLOOR,
        "{N} constant-one verifications charged {} < {} (N * floor)",
        s.work_spent(),
        N as u64 * FLOOR
    );
}

#[test]
fn a_full_preimage_checksig_is_unchanged_by_the_floor_1899() {
    // An in-range BIP-143 check (SIGHASH_ALL | SIGHASH_FORKID) already feeds a
    // real preimage to the hash, so its charge is far above the floor and the
    // fix does not touch it: honest checks keep their charge.
    let mut lock = Script::new();
    lock.write_bin(&key_push()).write_opcode(0xac);
    let mut unlock = Script::new();
    unlock.write_bin(&signature(SIGHASH_ALL | SIGHASH_FORKID));
    let mut s = spend(lock, unlock);
    let _r = s.validate();
    assert!(
        s.work_spent() > FLOOR * 2,
        "a BIP-143 CHECKSIG charged {} (expected well above the floor)",
        s.work_spent()
    );
}
