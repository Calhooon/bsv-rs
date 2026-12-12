#![no_main]
//! The interpreter's in-place `Bytes` program against the `Chunks` program
//! (#601 step 3, behind the unstable `a8-read-in-place` feature) on any bytes:
//! the input is split into an unlocking and a locking script, both run through
//! BOTH programs in fourteen evaluation modes under two memory budgets (the
//! node's stack memory policy figure, so one input cannot grow an element past
//! what a node's policy holds, and one byte), and their verdict, the whole
//! error, `pc`, work, instruction count and the scriptCode bytes a signature
//! check signs are compared. Built under the fuzz crate's `a8` feature alone.
//! No uncapped run here: one input can take it past 2 GB. The `Chunks` program
//! is the oracle the flag-off verify path keeps; a disagreement is a defect of
//! the new path. Never panics, save on a real disagreement, or on an input
//! that reaches the interpreter's own bound on its steps (#601), which none can.
//!
//! Input format: the first byte is the unlocking script's length (capped at the
//! bytes available), the rest is the unlocking script then the locking script.
use bsv_rs::script::read_in_place_agree_for_test;
use bsv_rs::script::{LockingScript, Spend, SpendParams, UnlockingScript};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (unlocking, locking) = match data.split_first() {
        None => (&[][..], &[][..]),
        Some((len, rest)) => rest.split_at((*len as usize).min(rest.len())),
    };
    if let Err(detail) = read_in_place_agree_for_test(unlocking, locking, false) {
        panic!("Bytes and Chunks programs disagree: {detail}");
    }
    // The in-place program by itself, in the default mode at both versions:
    // no input reaches the interpreter's own bound on its steps or on a walk
    // of its scripts (#601), which two programs wrong alike would agree on.
    for version in [1, 2] {
        let (Ok(unlocking_script), Ok(locking_script)) = (
            UnlockingScript::from_binary(unlocking),
            LockingScript::from_binary(locking),
        ) else {
            return;
        };
        let mut spend = Spend::new(SpendParams {
            source_txid: [0x11; 32],
            source_output_index: 0,
            source_satoshis: 1_000,
            locking_script,
            transaction_version: version,
            other_inputs: Vec::new(),
            outputs: Vec::new(),
            input_index: 0,
            unlocking_script,
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: Some(1 << 20),
            work_limit: Some(1 << 22),
        });
        if let Err(error) = spend.validate() {
            assert!(
                !error.message.contains("a defect of the interpreter"),
                "an input reached the interpreter's own bound: {}",
                error.message
            );
        }
    }
});
