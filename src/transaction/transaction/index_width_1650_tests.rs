#![cfg(test)]
//! Every reader of the crate answers a count, a length or a kept value past a
//! 32-bit index alike on a 64-bit target and a 32-bit one (#1650). Each test
//! runs the reader at the platform's width and with `to_index`, the one
//! conversion of a wire integer to an index, set to a 32-bit index on this
//! thread (`at_index_width`). Out of line from `reader.rs`.

use super::*;
use crate::primitives::at_both_widths;

/// Two answers of one reader to one value past a 32-bit index alike: the
/// same verdict, the same value kept when both read it, the same refusal.
fn assert_alike<T: std::fmt::Debug>(site: &str, [wide, narrow]: [Result<T>; 2]) {
    match (&wide, &narrow) {
        (Ok(w), Ok(n)) => assert_eq!(
            format!("{w:?}"),
            format!("{n:?}"),
            "{site}: the value kept moved with the width"
        ),
        (Err(w), Err(n)) => assert_eq!(w, n, "{site}: the refusal moved with the width"),
        _ => panic!("{site}: the verdict moved with the width: {wide:?} against {narrow:?}"),
    }
}

/// Every reader of the crate that reads a count or a length from outside
/// bytes answers a value past a 32-bit index alike at a 64-bit width and
/// at a 32-bit one (#1650): one site of each reader at a time carries
/// 2^32, the reader runs at both widths, and the two answers are equal.
#[test]
fn every_reader_answers_a_count_past_a_32_bit_index_alike_at_both_widths_1650() {
    use crate::primitives::bsv::sighash::parse_transaction;
    use crate::transaction::{BeefTx, BEEF_V1, BEEF_V2};

    let big = [0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
    let version = [0x01, 0x00, 0x00, 0x00];
    let outpoint = [0x11; 36];
    let sequence = [0xff; 4];
    let ef_marker = [0x00, 0x00, 0x00, 0x00, 0x00, 0xef];
    let one_input = [&[0x01][..], &outpoint, &[0x00], &sequence].concat();
    let one_output = [&[0x01][..], &[0x00; 8], &[0x00]].concat();
    let lock_time = [0x00; 4];

    // The raw transaction at each count and length of its wire.
    let raw_sites = [
        ("the input count", [&version[..], &big].concat()),
        (
            "an unlocking script's length",
            [&version[..], &[0x01], &outpoint, &big].concat(),
        ),
        (
            "the output count",
            [&version[..], &one_input, &big].concat(),
        ),
        (
            "a locking script's length",
            [&version[..], &one_input, &[0x01], &[0x00; 8], &big].concat(),
        ),
    ];
    for (site, bytes) in &raw_sites {
        assert_alike(site, at_both_widths(|| Transaction::from_binary(bytes)));
        assert_alike(
            site,
            at_both_widths(|| Transaction::from_reader(&mut Reader::new(bytes))),
        );
        assert_alike(
            site,
            at_both_widths(|| Transaction::parse_script_offsets(bytes)),
        );
        assert_alike(site, at_both_widths(|| parse_transaction(bytes)));
    }

    // The extended form's input count and a spent output's script length.
    let ef_sites = [
        (
            "the EF input count",
            [&version[..], &ef_marker, &big].concat(),
        ),
        (
            "an EF spent output's script length",
            [
                &version[..],
                &ef_marker,
                &[0x01],
                &outpoint,
                &[0x00],
                &sequence,
                &[0x00; 8],
                &big,
            ]
            .concat(),
        ),
    ];
    for (site, bytes) in &ef_sites {
        assert_alike(site, at_both_widths(|| Transaction::from_ef(bytes)));
    }

    // A BEEF entry's BUMP index: kept, so never narrowed; above `u32::MAX`
    // it is refused alike (`a_bump_index_keeps_its_bytes_or_is_refused_alike_1650`).
    let tx = [&version[..], &one_input, &one_output, &lock_time].concat();
    let v2 = [&[0x01][..], &big, &tx].concat();
    let v1 = [&tx[..], &[0x01], &big].concat();
    assert_alike(
        "a BEEF V2 entry's BUMP index",
        at_both_widths(|| BeefTx::from_reader(&mut Reader::new(&v2), BEEF_V2)),
    );
    assert_alike(
        "a BEEF V1 entry's BUMP index",
        at_both_widths(|| BeefTx::from_reader(&mut Reader::new(&v1), BEEF_V1)),
    );

    // An entry's input count, compared with 0 and never kept.
    for (site, raw) in [
        ("no input", [&version[..], &[0x00]].concat()),
        (
            "an input count past a 32-bit index",
            [&version[..], &big].concat(),
        ),
    ] {
        let [wide, narrow] =
            at_both_widths(|| BeefTx::from_framed_raw_tx(raw.clone(), None).has_no_inputs());
        assert_eq!(wide, narrow, "{site}: has_no_inputs moved with the width");
    }
}

/// A BEEF entry's BUMP index is kept and written back, so it is never
/// narrowed (#1650): an index up to `u32::MAX` is read and written back as the
/// same bytes at both widths, in both forms of the entry, and one above it is
/// refused alike, `Error::BeefError`.
#[test]
fn a_bump_index_keeps_its_bytes_or_is_refused_alike_1650() {
    use crate::primitives::{to_var_int, Writer};
    use crate::transaction::{BeefTx, BEEF_V1, BEEF_V2};

    let one_input = [&[0x01][..], &[0x11; 36], &[0x00], &[0xff; 4]].concat();
    let tx = [
        &[0x01, 0x00, 0x00, 0x00][..],
        &one_input,
        &[0x01],
        &[0x00; 9],
        &[0x00; 4],
    ]
    .concat();
    let entry = |version: u32, index: u64| match version {
        BEEF_V2 => [&[0x01][..], &to_var_int(index), &tx].concat(),
        _ => [&tx[..], &[0x01], &to_var_int(index)].concat(),
    };
    let written = |bytes: &[u8], version: u32| {
        BeefTx::from_reader(&mut Reader::new(bytes), version).map(|read| {
            let mut writer = Writer::new();
            read.to_writer(&mut writer, version).unwrap();
            (read.bump_index_as_written(), writer.into_bytes())
        })
    };
    let max = u64::from(u32::MAX);
    for version in [BEEF_V1, BEEF_V2] {
        for index in [0, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, max] {
            let bytes = entry(version, index);
            for answer in at_both_widths(|| written(&bytes, version)) {
                let held = usize::try_from(index).ok();
                assert_eq!(answer.unwrap(), (held, bytes.clone()), "index {index}");
            }
        }
        for index in [max + 1, u64::MAX] {
            let bytes = entry(version, index);
            for answer in at_both_widths(|| written(&bytes, version)) {
                assert_eq!(
                    answer.unwrap_err(),
                    crate::Error::BeefError(format!("BUMP index {index} is above u32::MAX")),
                );
            }
        }
    }
}

/// A script length on either side of `u32::MAX`, read by every transaction
/// reader at both widths: one answer (#1650). Up to `u32::MAX` it is a length,
/// and the bytes end inside the script; above it the reader refuses it at the
/// length, by its value (#1863).
#[test]
fn a_script_length_past_a_32_bit_index_is_refused_at_the_length_at_both_widths_1650() {
    use crate::primitives::bsv::sighash::parse_transaction;
    use crate::primitives::to_var_int;
    use crate::Error::{CompactSizeTooLarge, ReaderUnderflow};

    let version = [0x01, 0x00, 0x00, 0x00];
    let outpoint = [0x11; 36];
    let one_input = [&[0x01][..], &outpoint, &[0x00], &[0xff; 4]].concat();
    let ef_marker = [0x00, 0x00, 0x00, 0x00, 0x00, 0xef];
    let max = u64::from(u32::MAX);
    let (mut read, mut refused) = (0, 0);
    for length in [
        max - 1,
        max,
        max + 1,
        max + 2,
        (1 << 53) - 1,
        1 << 53,
        u64::MAX,
    ] {
        let big = to_var_int(length);
        let raw_sites = [
            [&version[..], &[0x01], &outpoint, &big, &[0xab; 3]].concat(),
            [&version[..], &one_input, &[0x01], &[0x00; 8], &big, &[0xab]].concat(),
        ];
        let ef_site = [
            &version[..],
            &ef_marker,
            &[0x01],
            &outpoint,
            &[0x00],
            &[0xff; 4],
            &[0x00; 8],
            &big,
        ]
        .concat();
        let mut answers: Vec<[Result<()>; 2]> = Vec::new();
        for bytes in &raw_sites {
            answers.extend([
                at_both_widths(|| Transaction::parse_script_offsets(bytes).map(|_| ())),
                at_both_widths(|| Transaction::from_binary(bytes).map(|_| ())),
                at_both_widths(|| Transaction::from_reader(&mut Reader::new(bytes)).map(|_| ())),
                at_both_widths(|| parse_transaction(bytes).map(|_| ())),
            ]);
        }
        answers.push(at_both_widths(|| {
            Transaction::from_ef(&ef_site).map(|_| ())
        }));
        for (at, [wide, narrow]) in answers.iter().enumerate() {
            assert_eq!(wide, narrow, "length {length}, answer {at}");
            match wide {
                Err(CompactSizeTooLarge(value)) => {
                    assert!(length > max && *value == length, "length {length}: {value}");
                    refused += 1;
                }
                Err(ReaderUnderflow { needed, .. }) => {
                    assert!(length <= max, "length {length} was read as a length");
                    assert_eq!(u64::try_from(*needed).unwrap(), length);
                    read += 1;
                }
                other => panic!("length {length}, answer {at}: {other:?}"),
            }
        }
    }
    assert_eq!((read, refused), (2 * 9, 5 * 9));
}
