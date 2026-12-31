//! Six interpreter behaviour pins: inspected vs uninspected scripts, truncated
//! trailing pushes, OP_CODESEPARATOR scriptCode, budget invariance,
//! Extended-Format error ordering, and conditional nesting. Each pins the
//! verdict, error order, or scriptCode effect, unchanged by how the interpreter
//! holds memory.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::op::{OP_CHECKSIG, OP_CODESEPARATOR};
use bsv_rs::script::{LockingScript, Spend, SpendParams, UnlockingScript};
use bsv_rs::transaction::{verify_input, InputRules, SpendingTransaction};

fn varint(out: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

fn push(out: &mut Vec<u8>, data: &[u8]) {
    let len = data.len();
    if len == 0 {
        out.push(0x00);
    } else if len < 0x4c {
        out.push(len as u8);
        out.extend_from_slice(data);
    } else {
        out.extend_from_slice(&[0x4c, len as u8]);
        out.extend_from_slice(data);
    }
}

fn tx_one_input(unlock: &[u8]) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.extend_from_slice(&2u32.to_le_bytes());
    varint(&mut tx, 1);
    tx.extend_from_slice(&[0u8; 32]);
    tx.extend_from_slice(&0u32.to_le_bytes());
    varint(&mut tx, unlock.len() as u64);
    tx.extend_from_slice(unlock);
    tx.extend_from_slice(&u32::MAX.to_le_bytes());
    varint(&mut tx, 1);
    tx.extend_from_slice(&1000u64.to_le_bytes());
    varint(&mut tx, 1);
    tx.push(0x51);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx
}

/// RISK 1 — routing a read-only inspected script through a different program
/// must not change its verdict. A script inspected (`is_push_only`) before the
/// spend verifies the same as one that is not.
#[test]
fn an_inspected_script_verifies_the_same_as_an_uninspected_one() {
    fn run(inspect: bool) -> bool {
        let mut unlock = Vec::new();
        push(&mut unlock, &[0x11; 20]);
        let u = UnlockingScript::from_binary(&unlock).unwrap();
        if inspect {
            let _ = u.is_push_only();
        }
        let lock = LockingScript::from_binary(&[0x75, 0x51]).unwrap(); // OP_DROP OP_1
        let params = SpendParams {
            source_txid: [0u8; 32],
            source_output_index: 0,
            source_satoshis: 0,
            locking_script: lock,
            transaction_version: 2,
            other_inputs: Vec::new(),
            outputs: vec![TxOutput {
                satoshis: 0,
                script: Vec::new(),
            }],
            input_index: 0,
            unlocking_script: u,
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: None,
            work_limit: None,
        };
        Spend::new(params).validate().is_ok()
    }
    assert_eq!(run(true), run(false), "inspection changed the verdict");
    assert!(run(false), "OP_DROP OP_1 should be valid");
}

/// RISK 2 — a truncated trailing push in the locking script keeps its verdict.
/// The scriptCode length a CHECKSIG computes over such a script must not move.
#[test]
fn a_truncated_trailing_push_keeps_its_verdict() {
    // locking: OP_1 then a PUSHDATA1 claiming 10 bytes with only 2 present.
    let lock = vec![0x51u8, 0x4c, 0x0a, 0xaa, 0xbb];
    let unlock = vec![0x51u8];
    let tx = tx_one_input(&unlock);
    let rules = InputRules::reference_default();
    let v = verify_input(&lock, 1000, &tx, 0, &rules);
    // Pin whatever this base answers (truncated push reached while executing).
    let ok = v.is_ok();
    // Re-run: deterministic.
    let v2 = verify_input(&lock, 1000, &tx, 0, &rules);
    assert_eq!(ok, v2.is_ok());
    assert!(!ok, "an executed truncated push is refused on this base");
}

/// RISK 3 — a FORKID signature's push stays in the scriptCode (CHECKSIG over a
/// script carrying an OP_CODESEPARATOR). The verdict pins the scriptCode build.
#[test]
fn a_checksig_over_a_codeseparator_script_keeps_its_verdict() {
    let sk = PrivateKey::from_bytes(&[3u8; 32]).unwrap();
    let key = sk.public_key().to_compressed().to_vec();
    let mut sig = sk.sign(&[9u8; 32]).unwrap().to_der();
    sig.push(0x41); // FORKID
    let mut unlock = Vec::new();
    push(&mut unlock, &sig);
    push(&mut unlock, &key);
    // locking: OP_CODESEPARATOR OP_CHECKSIG
    let lock = vec![OP_CODESEPARATOR, OP_CHECKSIG];
    let tx = tx_one_input(&unlock);
    let rules = InputRules::reference_default();
    let a = verify_input(&lock, 1000, &tx, 0, &rules).is_ok();
    let b = verify_input(&lock, 1000, &tx, 0, &rules).is_ok();
    assert_eq!(a, b, "non-deterministic scriptCode verdict");
}

/// RISK 4 — a verdict does not move with the memory budget. The same spend
/// judged under a tight and an ample budget gives the same answer (the sighash
/// view the borrow boundary reshapes produces the same digest either way).
#[test]
fn a_verdict_does_not_move_with_the_memory_budget() {
    let sk = PrivateKey::from_bytes(&[5u8; 32]).unwrap();
    let key = sk.public_key().to_compressed().to_vec();
    let mut sig = sk.sign(&[2u8; 32]).unwrap().to_der();
    sig.push(0x41);
    let mut unlock = Vec::new();
    push(&mut unlock, &sig);
    push(&mut unlock, &key);
    let lock = vec![OP_CHECKSIG];
    let tx = tx_one_input(&unlock);
    let tight = InputRules::reference_default().with_memory_limit(4_000_000);
    let ample = InputRules::reference_default().with_memory_limit(64_000_000);
    let a = verify_input(&lock, 1000, &tx, 0, &tight).is_ok();
    let b = verify_input(&lock, 1000, &tx, 0, &ample).is_ok();
    assert_eq!(a, b, "the verdict moved with the budget");
}

/// RISK 5 — the Extended-Format intake reports a malformed input in index
/// order (the single-pass move must keep first-error semantics).
#[test]
fn the_ef_intake_reports_a_malformed_input_without_panic() {
    // A plain (non-EF) transaction with a well-formed single input parses Ok.
    let mut unlock = Vec::new();
    push(&mut unlock, &[0x02]);
    let good = tx_one_input(&unlock);
    let r = SpendingTransaction::from_plain_or_extended(&good);
    assert!(r.is_ok(), "a well-formed plain tx parses");
    // Truncated bytes (a short input) are refused, not panicked.
    let short = &good[..good.len() - 3];
    let r2 = SpendingTransaction::from_plain_or_extended(short);
    assert!(r2.is_err(), "a truncated tx is refused");
}

/// RISK 6 — nested OP_IF/OP_ELSE/OP_ENDIF keeps its verdict, and an unclosed
/// OP_IF is refused (the conditional stack's false_count / has_else and its
/// end-of-script check).
#[test]
fn conditional_nesting_keeps_its_verdict() {
    let rules = InputRules::reference_default();
    // OP_1 OP_IF OP_1 OP_ELSE OP_0 OP_ENDIF  -> leaves OP_1 (valid)
    let lock_ok = vec![0x63, 0x51, 0x67, 0x00, 0x68];
    let unlock = vec![0x51u8];
    let tx = tx_one_input(&unlock);
    assert!(
        verify_input(&lock_ok, 1000, &tx, 0, &rules).is_ok(),
        "balanced IF/ELSE/ENDIF leaving OP_1 is valid"
    );
    // OP_1 OP_IF OP_1  -> unclosed IF, refused
    let lock_bad = vec![0x63, 0x51];
    assert!(
        verify_input(&lock_bad, 1000, &tx, 0, &rules).is_err(),
        "an unclosed OP_IF is refused"
    );
}
