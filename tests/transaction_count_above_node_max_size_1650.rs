//! The whole-transaction readers refuse a count or a script length above the
//! node's `MAX_SIZE` (`u32::MAX`) at the count, `Error::CompactSizeTooLarge`,
//! as the node's `ReadCompactSize` does (`bitcoin-sv@6504a3af`
//! `src/serialize.h:34,336-337`, "size too large") and as the streaming
//! [`TxReader`] does (`TxReadReason::LengthTooLarge`) (#1863).
//!
//! Until #1863 the whole readers took such a value and went on to the byte it
//! announces (#1650), so the same bytes ended in `Error::ReaderUnderflow`; this
//! witness pinned that and now pins the refusal. Migration: a caller that
//! matched `ReaderUnderflow` for such bytes matches `CompactSizeTooLarge`. A
//! count or a length at `u32::MAX` is read, and the bytes end behind it.

#![cfg(feature = "transaction")]

use bsv_rs::primitives::bsv::sighash::parse_transaction;
use bsv_rs::primitives::Reader;
use bsv_rs::transaction::{SpendingTransaction, Transaction, TxReadReason, TxReader, TxStep};
use bsv_rs::Error;

/// The canonical CompactSize for 2^32 (one past the node's `MAX_SIZE`).
const V_2P32: [u8; 9] = [0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
/// Version 1, little-endian.
const VERSION: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
/// The Extended Format marker: five zero bytes then `0xef`.
const EF_MARKER: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0x00, 0xef];

/// One valid input: a zero outpoint, an empty scriptSig and a sequence.
fn one_input() -> Vec<u8> {
    let mut v = vec![0x01u8]; // input count 1
    v.extend_from_slice(&[0u8; 32]); // prev txid
    v.extend_from_slice(&[0, 0, 0, 0]); // vout
    v.push(0x00); // scriptSig length 0
    v.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // sequence
    v
}

/// A raw transaction whose single output claims `script_len` bytes of locking
/// script, with none behind it.
fn tx_with_output_script_len(script_len: &[u8]) -> Vec<u8> {
    let mut v = VERSION.to_vec();
    v.extend_from_slice(&one_input());
    v.push(0x01); // output count 1
    v.extend_from_slice(&[0u8; 8]); // value
    v.extend_from_slice(script_len); // output locking-script length
    v
}

/// The whole reader refused the value 2^32 at the count or length.
#[track_caller]
fn assert_refused_at_the_count(name: &str, res: Result<(), Error>) {
    assert_eq!(res, Err(Error::CompactSizeTooLarge(1 << 32)), "{name}");
}

/// The whole reader read the count or length and went on to the byte it
/// announces, where the bytes end.
#[track_caller]
fn assert_read_as_a_count(name: &str, res: Result<(), Error>) {
    assert!(
        matches!(res, Err(Error::ReaderUnderflow { .. })),
        "{name}: {res:?}"
    );
}

/// The answer of every whole reader of a raw transaction to `raw`, by name,
/// the signature hash's own reader among them.
fn raw_readers(raw: &[u8]) -> [(&'static str, Result<(), Error>); 6] {
    let text = bsv_rs::primitives::to_hex(raw);
    [
        ("from_binary", Transaction::from_binary(raw).map(|_| ())),
        ("from_hex", Transaction::from_hex(&text).map(|_| ())),
        (
            "from_reader",
            Transaction::from_reader(&mut Reader::new(raw)).map(|_| ()),
        ),
        (
            "parse_script_offsets",
            Transaction::parse_script_offsets(raw).map(|_| ()),
        ),
        (
            "SpendingTransaction::from_bytes",
            SpendingTransaction::from_bytes(raw).map(|_| ()),
        ),
        (
            "the sighash parse_transaction",
            parse_transaction(raw).map(|_| ()),
        ),
    ]
}

/// The answer of every reader of an Extended Format transaction to `ef`.
fn ef_readers(ef: &[u8]) -> [(&'static str, Result<(), Error>); 2] {
    let text = bsv_rs::primitives::to_hex(ef);
    [
        ("from_ef", Transaction::from_ef(ef).map(|_| ())),
        ("from_hex_ef", Transaction::from_hex_ef(&text).map(|_| ())),
    ]
}

/// The streaming reader refuses the same bytes at the count, as the node does.
#[track_caller]
fn assert_stream_refuses_at_the_count(name: &str, bytes: &[u8]) {
    let mut reader = TxReader::new();
    let mut input = bytes;
    loop {
        match reader.next(&mut input) {
            Ok(TxStep::Event(_)) => {}
            Ok(_) => {
                panic!("{name}: the streaming reader did not refuse the over-MAX_SIZE count")
            }
            Err(refusal) => {
                assert_eq!(
                    refusal.reason,
                    TxReadReason::LengthTooLarge,
                    "{name}: the streaming reader refused for another reason: {refusal:?}"
                );
                println!(
                    "{name}: the streaming reader refused at byte {} with LengthTooLarge",
                    refusal.offset
                );
                return;
            }
        }
    }
}

/// Every count and length of a raw transaction's wire set to `value`, the
/// bytes ending behind it.
fn raw_sites(value: &[u8]) -> [(&'static str, Vec<u8>); 4] {
    let version = &VERSION[..];
    [
        ("the input count", [version, value].concat()),
        (
            "an unlocking script's length",
            [version, &[0x01], &[0u8; 36], value].concat(),
        ),
        ("the output count", [version, &one_input(), value].concat()),
        (
            "a locking script's length",
            tx_with_output_script_len(value),
        ),
    ]
}

/// Every count and length of an Extended Format transaction's wire set to
/// `value`, the bytes ending behind it.
fn ef_sites(value: &[u8]) -> [(&'static str, Vec<u8>); 5] {
    let head = [&VERSION[..], &EF_MARKER].concat();
    // the one input, then the spent output's value
    let spent_value = [&head[..], &one_input(), &[0u8; 8]].concat();
    // the spent output's empty script, which ends the inputs
    let inputs = [&spent_value[..], &[0x00]].concat();
    [
        ("the input count", [&head[..], value].concat()),
        (
            "an unlocking script's length",
            [&head[..], &[0x01], &[0u8; 36], value].concat(),
        ),
        (
            "a spent output's script length",
            [&spent_value[..], value].concat(),
        ),
        ("the output count", [&inputs[..], value].concat()),
        (
            "a locking script's length",
            [&inputs[..], &[0x01], &[0u8; 8], value].concat(),
        ),
    ]
}

/// A count or a length of 2^32 at each place of the wire: every whole reader
/// of a raw transaction refuses it at the count, and so does the streaming reader.
#[test]
fn a_count_or_length_above_the_node_max_size_is_refused_at_the_count() {
    let mut asked = 0;
    for (site, raw) in raw_sites(&V_2P32) {
        for (reader, answer) in raw_readers(&raw) {
            assert_refused_at_the_count(&format!("{reader}, {site}"), answer);
            asked += 1;
        }
        assert_stream_refuses_at_the_count(site, &raw);
    }
    assert_eq!(asked, 4 * 6);
}

/// The same at each place of the Extended Format's wire, at its two readers.
#[test]
fn an_extended_format_count_or_length_above_the_node_max_size_is_refused_at_the_count() {
    let mut asked = 0;
    for (site, ef) in ef_sites(&V_2P32) {
        for (reader, answer) in ef_readers(&ef) {
            assert_refused_at_the_count(&format!("{reader}, {site}"), answer);
            asked += 1;
        }
    }
    assert_eq!(asked, 5 * 2);
}

/// The line is the node's `MAX_SIZE` exactly: a count or a length of 2^32 - 1
/// is read at each place of the wire, and the bytes end behind it.
#[test]
fn a_count_or_length_at_the_node_max_size_is_read() {
    let at_max = [0xfe, 0xff, 0xff, 0xff, 0xff];
    for (site, raw) in raw_sites(&at_max) {
        for (reader, answer) in raw_readers(&raw) {
            assert_read_as_a_count(&format!("{reader}, {site}"), answer);
        }
    }
    for (site, ef) in ef_sites(&at_max) {
        for (reader, answer) in ef_readers(&ef) {
            assert_read_as_a_count(&format!("{reader}, {site}"), answer);
        }
    }
}
