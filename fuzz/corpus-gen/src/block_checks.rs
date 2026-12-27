//! `fuzz_block_checks`'s seeds (#1849): the header, the context, the size limit, the fees and the
//! transactions, for a block that passes and one for each rule a block can break.
use super::Corpus;
use std::path::Path;

/// One transaction of one input and one output of 9 satoshis.
fn tx(txid: u8, index: u32, unlocking: &[u8], locking: &[u8], lock_time: u32) -> Vec<u8> {
    let mut out = vec![1, 0, 0, 0, 1];
    out.extend_from_slice(&[txid; 32]);
    out.extend_from_slice(&index.to_le_bytes());
    out.push(unlocking.len() as u8);
    out.extend_from_slice(unlocking);
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&[1, 9, 0, 0, 0, 0, 0, 0, 0, locking.len() as u8]);
    out.extend_from_slice(locking);
    out.extend_from_slice(&lock_time.to_le_bytes());
    out
}

pub(crate) fn block_checks_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_block_checks");
    let mut add = |name: &str, context: u8, limit: u32, fees: u64, txs: &[Vec<u8>]| {
        let mut header = [0; 80];
        header[68..72].copy_from_slice(&1_500_000_000_u32.to_le_bytes());
        let head = [
            &header[..],
            &[context],
            &limit.to_le_bytes(),
            &fees.to_le_bytes(),
        ]
        .concat();
        seeds.add(name, &[head, txs.concat()].concat());
    };
    // the parent at 15 and at 9,999; the transactions' own root; the activation heights at 0
    let (low, genesis) = (0x89, 0x8E);
    let coinbase = tx(0, u32::MAX, &[0x60, 0x51], &[0x51], 0);
    let at_genesis = tx(0, u32::MAX, &[2, 0x10, 0x27], &[0x51], 0);
    let spend = |index, lock_time| tx(7, index, &[], &[0x51], lock_time);
    let p2sh = [&[0xa9, 0x14][..], &[1; 20], &[0x87]].concat();
    let block = [coinbase.clone(), spend(1, 0), spend(2, 0)];
    add("valid", low, 0, 0, &block);
    add(
        "valid-at-genesis",
        genesis,
        0,
        0,
        &[at_genesis.clone(), spend(1, 0)],
    );
    add("other-root", 0x81, 0, 0, &block);
    add("repeated", low | 0x10, 0, 0, &block);
    add("no-transaction", low, 0, 0, &[]);
    add("above-the-limit", low, 100, 0, &block);
    add("no-coinbase", low, 0, 0, &block[1..]);
    add(
        "two-coinbases",
        low,
        0,
        0,
        &[coinbase.clone(), at_genesis.clone()],
    );
    add(
        "script-hash",
        genesis,
        0,
        0,
        &[at_genesis, tx(7, 1, &[], &p2sh, 0)],
    );
    add("not-final", low, 0, 0, &[coinbase.clone(), spend(1, 16)]);
    add(
        "time-lock",
        low,
        0,
        0,
        &[coinbase.clone(), spend(1, 1_500_000_002)],
    );
    add(
        "before-csv",
        0x0B,
        0,
        0,
        &[coinbase.clone(), spend(1, 1_499_999_999)],
    );
    add("no-parent", low | 0x40, 0, 0, &block);
    add("other-height", low ^ 3, 0, 0, &block);
    add("last-height", 0x8F, 0, 0, &block);
    add("pays-the-fees", low | 0x20, 0, 5_000_000_001, &block);
    add("pays-every-satoshi", low | 0x20, 0, u64::MAX, &block);
    seeds.report("fuzz_block_checks");
}
