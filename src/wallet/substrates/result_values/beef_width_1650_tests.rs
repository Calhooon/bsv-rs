#![cfg(test)]
//! The wallet's result-BEEF reader at the platform's index width and at a
//! 32-bit one (#1650): a value it keeps (a leaf's offset, a BUMP index) is
//! held at its full width, a value it drops (a BUMP's block height) is read at
//! its full width, and a count or a length past a 32-bit index is refused in
//! one class at both widths. Out of line from `beef.rs`.

use super::{parse, Envelope};
use crate::primitives::{at_both_widths, to_var_int, Writer};
use crate::transaction::{MerklePath, Transaction as Tx};

const PAST_32: u64 = 1 << 32;

/// The transaction the bundle carries, by this crate's writer.
fn tx() -> Vec<u8> {
    let one_input = [&[0x01][..], &[0x11; 36], &[0x00], &[0xff; 4]].concat();
    let bytes = [
        &[0x01, 0x00, 0x00, 0x00][..],
        &one_input,
        &[0x01],
        &[0x00; 9],
        &[0x00; 4],
    ]
    .concat();
    Tx::from_binary(&bytes).unwrap().to_binary()
}

/// A V2 bundle of one BUMP proving the transaction at `offset` of a block at
/// `height`, and the transaction as an entry claiming the BUMP `index`.
fn bundle(height: u64, offset: u64, index: u64) -> Vec<u8> {
    let tx = tx();
    let txid = Tx::from_binary(&tx).unwrap().txid();
    // The BUMP's bytes after its height varint, by this crate's writer: a
    // tree of one level whose one leaf is the txid at offset 0.
    let written = MerklePath::from_coinbase_txid(txid, 0).to_binary().unwrap();
    let after_height = &written[1..];
    let leaf = &after_height[3..]; // tree height 1, one leaf, offset 0
    let mut writer = Writer::new();
    writer.write_u32_le(0xefbe_0002);
    writer.write_var_int(1);
    writer.write_bytes(&to_var_int(height));
    writer.write_bytes(&after_height[..2]);
    writer.write_bytes(&to_var_int(offset));
    writer.write_bytes(leaf);
    writer.write_var_int(1);
    writer.write_u8(0x01);
    writer.write_bytes(&to_var_int(index));
    writer.write_bytes(&tx);
    writer.into_bytes()
}

/// What the read keeps: the BUMP index of each entry, or the refusal's words
/// with an underflow's `needed` past `u32::MAX` written as that.
fn kept(bytes: &[u8]) -> String {
    match parse(bytes) {
        Ok(Envelope { bump_indexes, .. }) => {
            format!("{:?}", bump_indexes.values().collect::<Vec<_>>())
        }
        Err(crate::Error::ReaderUnderflow { needed, available })
            if u64::try_from(needed).unwrap() >= u64::from(u32::MAX) =>
        {
            format!("ReaderUnderflow past a 32-bit index, available {available}")
        }
        Err(error) => format!("{error:?}"),
    }
}

#[test]
fn a_result_beef_keeps_its_values_or_refuses_them_alike_at_both_widths_1650() {
    let max = u64::from(u32::MAX);
    // A BUMP's block height is read and dropped: any height up to 2^53 - 1
    // reads, at both widths.
    for height in [0, max, PAST_32, (1 << 53) - 1] {
        let [wide, narrow] = at_both_widths(|| kept(&bundle(height, 0, 0)));
        assert_eq!(wide, "[Some(0)]", "height {height}");
        assert_eq!(wide, narrow, "height {height}");
    }
    // A BUMP index is kept at its full width, whether or not it names a BUMP.
    for index in [0, 1, max, PAST_32, (1 << 53) - 1] {
        let [wide, narrow] = at_both_widths(|| kept(&bundle(0, 0, index)));
        assert_eq!(wide, format!("[Some({index})]"), "index {index}");
        assert_eq!(wide, narrow, "index {index}");
    }
    // A leaf's offset is judged at its full width: past a 32-bit index it is
    // refused as malformed, and below it the lone leaf at an offset other
    // than 0 is refused by the path's own check, alike at both widths.
    for (offset, words) in [
        (1, "MissingSibling"),
        (max, "MissingSibling"),
        (PAST_32, "invalid result BEEF"),
    ] {
        let [wide, narrow] = at_both_widths(|| kept(&bundle(0, offset, 0)));
        assert!(wide.contains(words), "offset {offset}: {wide}");
        assert_eq!(wide, narrow, "offset {offset}");
    }
    // Every byte of the bundle replaced in turn by the varint 2^32, so every
    // count and length carries it: one answer at both widths.
    let bytes = bundle(0, 0, 0);
    for at in 0..bytes.len() {
        let input = [&bytes[..at], &to_var_int(PAST_32), &bytes[at + 1..]].concat();
        let [wide, narrow] = at_both_widths(|| kept(&input));
        assert_eq!(wide, narrow, "byte {at}");
    }
}
