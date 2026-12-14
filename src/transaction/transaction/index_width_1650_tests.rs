#![cfg(test)]
//! Every reader of the crate answers a count, a length or a kept value past a
//! 32-bit index alike on a 64-bit target and a 32-bit one (#1650). Each test
//! runs the reader at the platform's width and with `to_index`, the one
//! conversion of a wire integer to an index, set to a 32-bit index on this
//! thread (`at_index_width`). Out of line from `reader.rs`.

use super::*;
use crate::primitives::at_both_widths;

/// A count above `u32::MAX` answers the same refusal on every target
/// (#1650): the reader takes it at the varint's 64-bit width and goes on
/// to read the first element, which the bytes do not hold. A length above
/// `u32::MAX` is the same variant on every target, its `needed` the widest
/// figure the target holds.
#[test]
fn a_count_past_a_32_bit_index_is_refused_alike_on_every_target_1650() {
    let past_32 = [0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
    let version = [0x01, 0x00, 0x00, 0x00];
    let underflow = |needed: usize| crate::Error::ReaderUnderflow {
        needed,
        available: 0,
    };

    let inputs = [&version[..], &past_32].concat();
    assert_eq!(
        Transaction::from_binary(&inputs).unwrap_err(),
        underflow(32)
    );
    let mut reader = Reader::new(&inputs);
    assert_eq!(
        Transaction::from_reader(&mut reader).unwrap_err(),
        underflow(32)
    );
    assert_eq!(
        Transaction::parse_script_offsets(&inputs).unwrap_err(),
        underflow(36)
    );

    let outputs = [&version[..], &[0x00], &past_32].concat();
    assert_eq!(
        Transaction::from_binary(&outputs).unwrap_err(),
        underflow(8)
    );

    let ef_marker = [0x00, 0x00, 0x00, 0x00, 0x00, 0xef];
    let ef = [&version[..], &ef_marker, &past_32].concat();
    assert_eq!(Transaction::from_ef(&ef).unwrap_err(), underflow(32));

    // An unlocking script's length of 2^32: the bytes end at once.
    let script = [&version[..], &[0x01], &[0x11; 36], &past_32].concat();
    assert_eq!(
        Transaction::from_binary(&script).unwrap_err(),
        underflow(crate::primitives::saturating_usize(1 << 32))
    );
}

/// Two answers of one reader to one value past a 32-bit index alike: the
/// same verdict, the same value kept when both read it, the same refusal
/// class, and the same refusal wherever
/// both widths can hold its figures (an underflow's `needed` above
/// `u32::MAX` is the largest figure a 32-bit index holds).
fn assert_alike<T: std::fmt::Debug>(site: &str, [wide, narrow]: [crate::Result<T>; 2]) {
    use crate::Error::ReaderUnderflow;
    match (&wide, &narrow) {
        (Ok(w), Ok(n)) => assert_eq!(
            format!("{w:?}"),
            format!("{n:?}"),
            "{site}: the value kept moved with the width"
        ),
        (Err(w), Err(n)) => {
            assert_eq!(
                std::mem::discriminant(w),
                std::mem::discriminant(n),
                "{site}: the refusal's class moved with the width: {w:?} against {n:?}"
            );
            let held = |e: &crate::Error| match e {
                ReaderUnderflow { needed, .. } => u32::try_from(*needed).is_ok(),
                _ => true,
            };
            if held(w) && held(n) {
                assert_eq!(w, n, "{site}: the refusal moved with the width");
            }
        }
        _ => panic!("{site}: the verdict moved with the width: {wide:?} against {narrow:?}"),
    }
}

/// Every reader of the crate that reads a count or a length from outside
/// bytes answers a value past a 32-bit index alike at a 64-bit width and
/// at a 32-bit one (#1650): one site of each reader at a time carries
/// 2^32, the reader runs at both widths, and the two answers agree in
/// verdict and class, and in figure wherever both widths hold it.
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

/// A script length above `u32::MAX`, read by every transaction reader at
/// both widths (#1650): the answers are equal but for one figure, an
/// underflow's `needed`, which is the length itself on a 64-bit target and
/// `u32::MAX`, the largest figure a 32-bit index holds, on a 32-bit one
/// (`Error::ReaderUnderflow`'s doc). The variant and `available` are equal.
/// The narrow leg's figure is asserted on every target; the two legs differ
/// only where the host's index is wider than the switch's 32 bits (on a
/// 32-bit target both legs are narrow and equal).
#[test]
fn a_script_length_past_a_32_bit_index_differs_only_in_the_needed_figure_1650() {
    use crate::primitives::bsv::sighash::parse_transaction;
    use crate::primitives::to_var_int;
    use crate::Error::ReaderUnderflow;

    let version = [0x01, 0x00, 0x00, 0x00];
    let outpoint = [0x11; 36];
    let one_input = [&[0x01][..], &outpoint, &[0x00], &[0xff; 4]].concat();
    let ef_marker = [0x00, 0x00, 0x00, 0x00, 0x00, 0xef];
    let max = u64::from(u32::MAX);
    let mut narrowed = 0;
    for length in [max + 1, max + 2, (1 << 53) - 1, 1 << 53, u64::MAX] {
        let big = to_var_int(length);
        let sites = [
            [&version[..], &[0x01], &outpoint, &big, &[0xab; 3]].concat(),
            [&version[..], &one_input, &[0x01], &[0x00; 8], &big, &[0xab]].concat(),
            [
                &version[..],
                &ef_marker,
                &[0x01],
                &outpoint,
                &[0x00],
                &[0xff; 4],
                &[0x00; 8],
                &big,
            ]
            .concat(),
        ];
        for (at, bytes) in sites.iter().enumerate() {
            let pairs: [[crate::Result<()>; 2]; 5] = [
                at_both_widths(|| Transaction::parse_script_offsets(bytes).map(|_| ())),
                at_both_widths(|| Transaction::from_binary(bytes).map(|_| ())),
                at_both_widths(|| Transaction::from_reader(&mut Reader::new(bytes)).map(|_| ())),
                at_both_widths(|| Transaction::from_ef(bytes).map(|_| ())),
                at_both_widths(|| parse_transaction(bytes).map(|_| ())),
            ];
            for [wide, narrow] in &pairs {
                let Err(ReaderUnderflow {
                    needed: n,
                    available: an,
                }) = narrow
                else {
                    assert_eq!(wide, narrow, "length {length}, site {at}");
                    continue;
                };
                narrowed += 1;
                assert_eq!(
                    *n,
                    usize::try_from(max).unwrap(),
                    "length {length}, site {at}"
                );
                if usize::BITS == 32 {
                    assert_eq!(wide, narrow, "length {length}, site {at}");
                    continue;
                }
                match wide {
                    Err(ReaderUnderflow {
                        needed: w,
                        available: aw,
                    }) => {
                        assert_eq!(aw, an, "length {length}, site {at}");
                        assert_eq!(*w, crate::primitives::saturating_usize(length));
                    }
                    _ => panic!("length {length}, site {at}: {wide:?} against {narrow:?}"),
                }
            }
        }
    }
    assert!(
        narrowed > 0,
        "no reader met a script length past a 32-bit index"
    );
}
