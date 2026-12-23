#![cfg(test)]
//! A held set's counts and lengths past a 32-bit index answer alike on a
//! 64-bit target and a 32-bit one (#1650): each site carries 2^32, the read
//! runs at the platform's width and at a 32-bit index (`at_index_width`), and
//! the two answers are the same verdict and the same words.

use super::super::held_cursor::{read_held_inputs, read_held_spends};
use crate::primitives::{at_both_widths, Reader};

const PAST_32: [u8; 9] = [0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];

#[test]
fn a_held_set_answers_a_count_or_length_past_a_32_bit_index_alike_1650() {
    let input = [&[0u8; 8][..], &[0x22; 32], &[0u8; 4], &[0xff; 4]].concat();
    let inputs_at =
        |bytes: &[u8]| at_both_widths(|| read_held_inputs(&mut Reader::new(bytes)).map(|(n, _)| n));
    let [wide, narrow] = inputs_at(&[&PAST_32[..], &input].concat());
    assert_eq!(wide, Err("a count past the bytes"));
    assert_eq!(wide, narrow, "the held input count moved with the width");

    let head = [&[0x01][..], &[0x01, 0, 0, 0], &[0u8; 4]].concat();
    let output = [&[0u8; 8][..], &[0u8; 8], &[0x00]].concat();
    let sites = [
        (
            "an unlocking script's length",
            [&head[..], &PAST_32, &[0xab; 20]].concat(),
        ),
        (
            "the output count",
            [&head[..], &[0x00], &PAST_32, &output].concat(),
        ),
        (
            "a locking script's length",
            [
                &head[..],
                &[0x00],
                &[0x01],
                &[0u8; 16],
                &PAST_32,
                &[0xab; 20],
            ]
            .concat(),
        ),
    ];
    for (site, bytes) in &sites {
        let [wide, narrow] = at_both_widths(|| {
            read_held_spends(
                &mut Reader::new(bytes),
                &mut super::super::door::Ledger::default(),
                true,
                1,
            )
            .map(|held| held.is_some())
        });
        assert!(wide.is_err(), "{site}: read as {wide:?}");
        assert_eq!(wide, narrow, "{site}: moved with the width");
    }
}
