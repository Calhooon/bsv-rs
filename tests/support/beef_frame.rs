//! A BEEF holding the rows given, as given: written by this crate's own
//! writers (the version, each BUMP's `to_writer`, each entry's `to_writer`)
//! and read back by `Beef::from_binary`. Since #843b a `Beef`'s rows are its
//! own and no hand push compiles, so a test that needs rows no merge builds
//! (an index naming a BUMP that does not carry the entry, a 64-byte entry
//! under a BUMP) builds them through the wire, as `tests/beef_rows_843b.rs`
//! does.

#![allow(dead_code)]

use bsv_rs::primitives::Writer;
use bsv_rs::transaction::{Beef, BeefTx, MerklePath, BEEF_V2};

/// The frame of `bumps` and `entries` at `version`, in the order given.
pub(crate) fn frame(version: u32, bumps: &[MerklePath], entries: &[BeefTx]) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u32_le(version);
    w.write_var_int(bumps.len() as u64);
    for bump in bumps {
        bump.to_writer(&mut w).expect("the BUMP is writable");
    }
    w.write_var_int(entries.len() as u64);
    for entry in entries {
        entry
            .to_writer(&mut w, version)
            .expect("the entry is writable");
    }
    w.into_bytes()
}

/// A V2 BEEF holding `bumps` and `entries` as given, read from their frame.
pub(crate) fn beef_of(bumps: Vec<MerklePath>, entries: Vec<BeefTx>) -> Beef {
    Beef::from_binary(&frame(BEEF_V2, &bumps, &entries)).expect("the frame reads back")
}
