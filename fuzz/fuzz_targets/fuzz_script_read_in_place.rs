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
//! the new path. Never panics, save on a real disagreement.
//!
//! Input format: the first byte is the unlocking script's length (capped at the
//! bytes available), the rest is the unlocking script then the locking script.
use bsv_rs::script::read_in_place_agree_for_test;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let (unlocking, locking) = match data.split_first() {
        None => (&[][..], &[][..]),
        Some((len, rest)) => rest.split_at((*len as usize).min(rest.len())),
    };
    if let Err(detail) = read_in_place_agree_for_test(unlocking, locking, false) {
        panic!("Bytes and Chunks programs disagree: {detail}");
    }
});
