//! The whole-transaction readers accept a count or a script length above the
//! node's `MAX_SIZE` (`u32::MAX`), reading on to the byte the count or length
//! announces, where the node's `ReadCompactSize` refuses it at the count
//! (`bitcoin-sv@6504a3af` `src/serialize.h:34,336-337`, "size too large") and
//! the streaming [`TxReader`] refuses it at the count
//! (`TxReadReason::LengthTooLarge`). This is #1650's uniform-across-targets
//! design: a count or a length past a 32-bit index flows to the byte read on
//! both a 64-bit and a 32-bit target (`index_width_1650_tests.rs`), rather than
//! being refused at the count as the node and the streaming reader refuse it.
//! The divergence is in `docs/DIVERGENCES.md`.
//!
//! This witness pins the current behaviour of the whole readers (the varint
//! read reaches the byte it announces, so the bytes end and the reader answers
//! `Error::ReaderUnderflow`, never `Error::CompactSizeTooLarge`) beside the
//! streaming reader's refusal of the same count and length. It carries no
//! bytes behind the announced count or length, so it allocates nothing; the
//! literal accept (an `Ok` where the node refuses) needs the full >= 4 GiB of
//! bytes behind the count, which no test materialises.

#![cfg(feature = "transaction")]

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

/// The whole reader read the count or length and went on to the byte it
/// announces, so the bytes end there: `ReaderUnderflow`, never the node's
/// refusal of the count.
#[track_caller]
fn assert_flows_to_the_byte_read(name: &str, res: Result<(), Error>) {
    match res {
        Err(Error::ReaderUnderflow { needed, available }) => {
            println!(
                "{name}: ReaderUnderflow needed={needed} available={available} \
                 (the count/length was accepted; the node refuses it at the count)"
            );
        }
        Err(Error::CompactSizeTooLarge(n)) => panic!(
            "{name}: refused the count at MAX_SIZE (CompactSizeTooLarge {n}); \
             the whole readers no longer flow to the byte read"
        ),
        other => panic!("{name}: unexpected {other:?}"),
    }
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

/// A transaction whose input count is 2^32: the whole readers accept the count
/// and read on to the first input, which the bytes do not hold; the streaming
/// reader refuses the count.
#[test]
fn a_count_above_the_node_max_size_flows_to_the_byte_read() {
    let raw = [&VERSION[..], &V_2P32].concat();
    assert_flows_to_the_byte_read("from_binary", Transaction::from_binary(&raw).map(|_| ()));
    assert_flows_to_the_byte_read(
        "parse_script_offsets",
        Transaction::parse_script_offsets(&raw).map(|_| ()),
    );
    assert_flows_to_the_byte_read(
        "SpendingTransaction::from_bytes",
        SpendingTransaction::from_bytes(&raw).map(|_| ()),
    );

    let ef = [&VERSION[..], &EF_MARKER, &V_2P32].concat();
    assert_flows_to_the_byte_read("from_ef", Transaction::from_ef(&ef).map(|_| ()));

    // The streaming reader reads a raw transaction; it refuses the same count.
    assert_stream_refuses_at_the_count("from_binary", &raw);
}

/// A transaction whose one output claims a 2^32-byte locking script: the whole
/// readers accept the length and read on to the script bytes, which the bytes
/// do not hold; the streaming reader refuses the length.
#[test]
fn a_length_above_the_node_max_size_flows_to_the_byte_read() {
    let raw = tx_with_output_script_len(&V_2P32);
    assert_flows_to_the_byte_read("from_binary", Transaction::from_binary(&raw).map(|_| ()));
    assert_flows_to_the_byte_read(
        "parse_script_offsets",
        Transaction::parse_script_offsets(&raw).map(|_| ()),
    );
    assert_flows_to_the_byte_read(
        "SpendingTransaction::from_bytes",
        SpendingTransaction::from_bytes(&raw).map(|_| ()),
    );

    // The Extended Format spent-output script length, the same leniency.
    let ef = [
        &VERSION[..],
        &EF_MARKER,
        &[0x01],                   // input count 1
        &[0u8; 32],                // prev txid
        &[0, 0, 0, 0],             // vout
        &[0x00],                   // scriptSig length 0
        &[0xff, 0xff, 0xff, 0xff], // sequence
        &[0u8; 8],                 // source output value
        &V_2P32,                   // source locking-script length
    ]
    .concat();
    assert_flows_to_the_byte_read("from_ef", Transaction::from_ef(&ef).map(|_| ()));

    assert_stream_refuses_at_the_count("from_binary", &raw);
}

/// The boundary the whole readers do not draw: 2^32 - 1 (= `MAX_SIZE`, which the
/// node accepts) and 2^32 (which the node refuses) both flow to the byte read
/// here; no line is drawn at the node's `MAX_SIZE`.
#[test]
fn no_line_is_drawn_at_the_node_max_size() {
    let at_max = [&VERSION[..], &[0xfe, 0xff, 0xff, 0xff, 0xff]].concat(); // input count 2^32 - 1
    let over = [&VERSION[..], &V_2P32].concat(); // input count 2^32
    assert_flows_to_the_byte_read(
        "from_binary at MAX_SIZE",
        Transaction::from_binary(&at_max).map(|_| ()),
    );
    assert_flows_to_the_byte_read(
        "from_binary over MAX_SIZE",
        Transaction::from_binary(&over).map(|_| ()),
    );
}
