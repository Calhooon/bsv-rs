//! `fuzz_tx_reader`'s seeds (#1842): byte 0 the cut the target reads the rest in, then
//! `fuzz_transaction_parser`'s transactions, an amount of 2^64 - 1, two transactions in one
//! buffer, and the first transaction cut short, with a count written wide and with one above 32
//! bits.
use super::{bigtx, tx_valid, Corpus};
use bsv_rs::primitives::from_hex;
use std::path::Path;

pub(crate) fn tx_reader_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_tx_reader");
    let mut add = |name: &str, cut: u8, tx: &[u8]| seeds.add(name, &[&[cut], tx].concat());
    for (i, hex) in tx_valid::TX_VALID_VECTORS.iter().enumerate() {
        add(&format!("tx-valid-{i}"), 0, &from_hex(hex).unwrap());
    }
    let simple = from_hex(tx_valid::TX_SIMPLE).unwrap();
    add("multi-io", 36, &from_hex(bigtx::MULTI_IO_TX_HEX).unwrap());
    add("large", 255, &from_hex(bigtx::LARGE_TX_HEX).unwrap());
    // No input and one output of the greatest amount.
    let mut amount = vec![1, 0, 0, 0, 0, 1];
    amount.extend_from_slice(&[0xFF; 8]);
    amount.extend_from_slice(&[1, 0x51, 0, 0, 0, 0]);
    add("amount-u64-max", 3, &amount);
    add(
        "two-transactions",
        7,
        &[simple.as_slice(), &simple].concat(),
    );
    add("cut-short", 1, &simple[..simple.len() - 1]);
    let with_count = |count: &[u8]| [&simple[..4], count, &simple[5..]].concat();
    add("count-wide", 4, &with_count(&[0xFD, simple[4], 0]));
    let large = [0xFF, 0, 0, 0, 0, 1, 0, 0, 0];
    add("count-above-32-bits", 4, &with_count(&large));
    seeds.report("fuzz_tx_reader");
}
