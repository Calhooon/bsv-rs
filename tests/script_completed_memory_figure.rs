//! A completed multisig script's accounted memory figure, pinned per target
//! pointer width, in the default mode and under a block word.
//!
//! `figure` bisects the minimal `memory_limit` at which the spend does not end
//! in a memory decline — the interpreter's accounted memory figure for a
//! completed script. Public API only.
//!
//! The figure holds one `ScriptChunk` header per instruction, whose size is
//! the target's (32 bytes on a 64-bit target, 16 on a 32-bit one); the rest of
//! the figure is width-independent, so each figure is pinned per pointer
//! width. Both modes give the same figure: the `memory_limit` decline is a
//! local resource budget on the bytes actually held on the target, never a
//! node verdict, and the node's consensus count under a word is a fixed
//! per-element overhead that does not follow the width.
#![cfg(feature = "script")]

use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptFlags, Spend, SpendParams, UnlockingScript,
};

#[derive(Clone, Copy)]
enum Mode {
    Default,
    BlockChronicle,
}

/// true == the spend ended in a memory decline (a `resource_limit` present).
fn declines(lock: &[u8], unlock: &[u8], mode: Mode, limit: u64) -> bool {
    let mut s = Spend::new(SpendParams {
        source_txid: [0u8; 32],
        source_output_index: 0,
        source_satoshis: 1000,
        locking_script: LockingScript::from_binary(lock).unwrap(),
        transaction_version: 2,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(unlock).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: Some(limit as usize),
        work_limit: Some(1u64 << 40),
    });
    if let Mode::BlockChronicle = mode {
        s.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
    }
    match s.validate() {
        Ok(_) => false,
        Err(e) => e.resource_limit.is_some(),
    }
}

/// The interpreter's accounted memory figure: the minimal non-declining budget.
fn figure(lock: &[u8], unlock: &[u8], mode: Mode) -> u64 {
    const HI: u64 = 2_000_000;
    assert!(!declines(lock, unlock, mode, HI), "declines at the ceiling");
    let (mut lo, mut hi) = (0u64, HI);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if declines(lock, unlock, mode, mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    hi
}

fn push(v: &mut Vec<u8>, data: &[u8]) {
    let n = data.len();
    if n <= 75 {
        v.push(n as u8);
    } else if n <= 255 {
        v.push(0x4c);
        v.push(n as u8);
    } else {
        v.push(0x4d);
        v.push((n & 0xff) as u8);
        v.push((n >> 8) as u8);
    }
    v.extend_from_slice(data);
}

/// Dummy sig push for a 1-of-N OP_CHECKMULTISIG unlocking script.
fn multisig_unlock() -> Vec<u8> {
    let mut u = Vec::new();
    u.push(0x00); // the dummy element OP_CHECKMULTISIG consumes
    push(&mut u, &[0x30u8; 71]); // a signature-shaped blob
    u
}

// The width-independent part of each figure is the same on every target; the
// per-instruction `ScriptChunk` header is the target's (32 bytes on 64-bit, 16
// on 32-bit), so each figure is pinned per pointer width. Both modes agree.
#[cfg(target_pointer_width = "64")]
const SLOT_DOMINATED_FIGURE: u64 = 824;
#[cfg(not(target_pointer_width = "64"))]
const SLOT_DOMINATED_FIGURE: u64 = 728;

#[cfg(target_pointer_width = "64")]
const KEY_BYTE_DOMINATED_FIGURE: u64 = 4469;
#[cfg(not(target_pointer_width = "64"))]
const KEY_BYTE_DOMINATED_FIGURE: u64 = 4133;

// A 1-of-1 OP_CHECKMULTISIG with an empty key: slot-dominated.
#[test]
fn a_slot_dominated_multisig_reports_its_pinned_figure() {
    let lock = vec![0x51u8, 0x00, 0x51, 0xae]; // OP_1 <empty key> OP_1 OP_CHECKMULTISIG
    let unlock = multisig_unlock();
    assert_eq!(figure(&lock, &unlock, Mode::Default), SLOT_DOMINATED_FIGURE);
    assert_eq!(
        figure(&lock, &unlock, Mode::BlockChronicle),
        SLOT_DOMINATED_FIGURE
    );
}

// A 1-of-16 OP_CHECKMULTISIG with sixteen 65-byte keys: key-byte-dominated.
#[test]
fn a_key_byte_dominated_multisig_reports_its_pinned_figure() {
    let mut lock = vec![0x51u8]; // OP_1 (n sigs)
    for _ in 0..16 {
        push(&mut lock, &[0x02u8; 65]);
    }
    lock.push(0x60); // OP_16 (n keys)
    lock.push(0xae); // OP_CHECKMULTISIG
    let unlock = multisig_unlock();
    assert_eq!(
        figure(&lock, &unlock, Mode::Default),
        KEY_BYTE_DOMINATED_FIGURE
    );
    assert_eq!(
        figure(&lock, &unlock, Mode::BlockChronicle),
        KEY_BYTE_DOMINATED_FIGURE
    );
}
