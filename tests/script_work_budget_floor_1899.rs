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

// ----------------------------------------------------------------------------
// The whole class of #1899: an operation is charged in proportion to the work
// it does, so a configured budget bounds it. Each test is RED on the pre-fix
// code, where the opcode did O(size) work for the one unit a step charges.
// ----------------------------------------------------------------------------

/// A spend over `lock`/`unlock` under `wl`; the work spent and whether a work
/// budget declined it.
fn run_wl(lock: Script, unlock: Script, wl: Option<u64>) -> (bool, u64, bool) {
    let mut s = Spend::new(SpendParams {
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
        work_limit: wl,
    });
    let r = s.validate();
    let declined = r
        .as_ref()
        .err()
        .and_then(|e| e.resource_limit.as_ref())
        .map(|rl| matches!(rl.resource, bsv_rs::script::ScriptResource::Work))
        .unwrap_or(false);
    (r.is_ok(), s.work_spent(), declined)
}

fn push_min(s: &mut Script, n: u64) {
    if n <= 16 {
        s.write_opcode(0x50 + n as u8);
    } else {
        let mut v = vec![];
        let mut x = n;
        while x > 0 {
            v.push((x & 0xff) as u8);
            x >>= 8;
        }
        if v.last().is_some_and(|b| b & 0x80 != 0) {
            v.push(0);
        }
        s.write_bin(&v);
    }
}

#[test]
fn an_op_roll_is_charged_its_shift_depth_1899() {
    // A stack of `depth` empty elements; `rolls` rolls of the bottom element.
    // Each `Vec::remove` shifts `depth - 1` slots, so the charge rises by that
    // much per roll. RED before the fix: the shift was free, so the whole run
    // was charged only its steps (well under the budget) and ran to completion.
    let depth = 400usize;
    let rolls = 400usize;
    let build = || {
        let mut lock = Script::new();
        for _ in 0..depth {
            lock.write_opcode(0x00); // OP_0: an empty element
        }
        for _ in 0..rolls {
            push_min(&mut lock, (depth - 1) as u64);
            lock.write_opcode(0x7a); // OP_ROLL
        }
        lock.write_opcode(0x51); // OP_1 truthy result
        let mut unlock = Script::new();
        unlock.write_opcode(0x51);
        (lock, unlock)
    };
    // The exact total at a budget that cannot decline.
    let (ok, full, declined) = run_wl(build().0, build().1, Some(100_000_000));
    assert!(ok && !declined, "the roll script must pass unbounded");
    // The shift is charged: the total far exceeds the pre-fix step-only count
    // (about depth + 3*rolls ≈ 1_600). RED before: `full` was ~1_600 there.
    assert!(
        full >= rolls as u64 * (depth as u64 - 1),
        "OP_ROLL charged {full}, below the shifted slots {}",
        rolls as u64 * (depth as u64 - 1)
    );
    // The decline boundary is exact: one unit below `full` declines, `full` passes.
    let (_, _, d_lo) = run_wl(build().0, build().1, Some(full - 1));
    assert!(
        d_lo,
        "a budget one below the full charge must decline the roll"
    );
    let (ok_hi, _, d_hi) = run_wl(build().0, build().1, Some(full));
    assert!(ok_hi && !d_hi, "the full charge must pass");
}

#[test]
fn an_op_ifdup_is_charged_the_bytes_it_scans_1899() {
    // One big all-zero (falsy) element; `ifdups` OP_IFDUPs peek and scan it
    // without consuming it. RED before the fix: each scan was charged one unit,
    // so a 100_000-byte element scanned 200 times (20 MB) cost ~200 units.
    let elt = 100_000usize;
    let ifdups = 200usize;
    let build = || {
        let mut lock = Script::new();
        lock.write_bin(&vec![0u8; elt]); // falsy; OP_IFDUP leaves it in place
        for _ in 0..ifdups {
            lock.write_opcode(0x73); // OP_IFDUP
        }
        lock.write_opcode(0x75); // OP_DROP the big element
        lock.write_opcode(0x51); // OP_1 truthy
        let mut unlock = Script::new();
        unlock.write_opcode(0x51);
        (lock, unlock)
    };
    let (ok, full, declined) = run_wl(build().0, build().1, Some(1_000_000_000));
    assert!(ok && !declined, "the ifdup script must pass unbounded");
    // Each OP_IFDUP is charged the element it scans. RED before: `full` was
    // ~`elt` (the one push) + a few hundred, not `ifdups * elt`.
    assert!(
        full >= ifdups as u64 * elt as u64,
        "OP_IFDUP charged {full}, below the bytes scanned {}",
        ifdups as u64 * elt as u64
    );
    let (_, _, d_lo) = run_wl(build().0, build().1, Some(full - 1));
    assert!(
        d_lo,
        "a budget one below the full charge must decline the ifdup"
    );
    let (ok_hi, _, d_hi) = run_wl(build().0, build().1, Some(full));
    assert!(ok_hi && !d_hi, "the full charge must pass");
}

#[test]
fn a_constant_one_multisig_charges_each_key_the_scriptcode_it_reads_1899() {
    // A 1-of-N const-one multisig over a long scriptCode: the scriptCode build
    // is charged once (#1793), but each of the N verifications walks the whole
    // scriptCode in the sighash dispatch. Each key is charged at least that
    // length, so the total exceeds N * length. RED before the fix: each key was
    // floored at FLOOR (188) regardless of the scriptCode it walked, so the
    // total was the one construction scan plus N * 188, far below N * length.
    const N: usize = 8;
    let pad = 40_000usize;
    let k = key_push();
    let mut lock = Script::new();
    lock.write_opcode(0x51); // OP_1 required
    for _ in 0..N {
        lock.write_bin(&k);
    }
    lock.write_opcode(0x50 + N as u8); // OP_N key count
    for _ in 0..pad {
        lock.write_opcode(0x61); // OP_NOP: grows the scriptCode each key reads
    }
    lock.write_opcode(0xae); // OP_CHECKMULTISIG
    let mut unlock = Script::new();
    unlock.write_opcode(0x00); // dummy
    unlock.write_bin(&signature(CONSTANT_ONE));
    let (_ok, work, _d) = run_wl(lock, unlock, Some(1_000_000_000));
    assert!(
        work >= N as u64 * pad as u64,
        "{N} const-one verifications over a {pad}-byte scriptCode charged {work}, below N * length {}",
        N as u64 * pad as u64
    );
}
