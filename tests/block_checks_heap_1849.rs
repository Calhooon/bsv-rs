//! What the block checks allocate (#1849): one hash for each transaction given, and what the
//! checks of each transaction by itself allocate, no byte more. The transactions are read from
//! their bytes, so each holds its own.
#![cfg(all(feature = "block", feature = "transaction"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::{
    block_merkle_root, check_block, check_block_in_context, check_coinbase_value, BlockHeader,
    BlockRefusal, ChainParams, HeaderLink,
};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    check_coinbase_transaction, check_regular_transaction, Transaction, TransactionInput,
    TransactionOutput, Txid,
};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;
use heap_count::least_heap;

/// The bytes of a coinbase that begins with the height 1,000, then of `count - 1` spends of one
/// to three inputs.
fn block_bytes(count: u32) -> Vec<Vec<u8>> {
    let tx = |inputs: Vec<(u8, u32)>, script: &str| {
        let inputs = inputs.into_iter().map(|(txid, index)| {
            let mut input = TransactionInput::new(Txid::from_wire_bytes([txid; 32]), index);
            input.set_unlocking_script(UnlockingScript::from_hex(script).unwrap());
            input
        });
        let output = TransactionOutput::new(1, LockingScript::from_hex("51").unwrap());
        Transaction::with_params(1, inputs.collect(), vec![output], 0).to_binary()
    };
    let coinbase = tx(vec![(0, u32::MAX)], "02e803");
    let spends =
        (1..count).map(|seed| tx((0..=seed % 3).map(|at| (7, seed * 3 + at)).collect(), ""));
    std::iter::once(coinbase).chain(spends).collect()
}

#[test]
fn a_block_is_judged_with_one_hash_for_each_transaction_and_no_more_1849() {
    let params = ChainParams::regtest()
        .with_bip34_height(1)
        .with_csv_height(1);
    let link = |height| HeaderLink {
        height,
        time: height,
        bits: 0,
    };
    let chain: Vec<_> = (0..1_000).map(link).collect();
    for count in [1, 2, 100, 1_000] {
        let bytes = block_bytes(count);
        let read = || -> Vec<_> {
            let txs = bytes
                .iter()
                .map(|bytes| Transaction::from_binary(bytes).unwrap());
            txs.collect()
        };
        let mut header = BlockHeader::from_binary(&[0; 80]).unwrap();
        header.merkle_root = block_merkle_root(&read()).root;

        let (alone, ()) = least_heap(read, |txs| {
            check_coinbase_transaction(&txs[0], 1_000, &params).unwrap();
            for tx in &txs[1..] {
                check_regular_transaction(tx, 1_000, &params).unwrap();
            }
            std::mem::forget(txs);
        });
        let (whole, ()) = least_heap(read, |txs| {
            check_block(&header, &txs, 1_000, &params, Some(1 << 30)).unwrap();
            std::mem::forget(txs);
        });
        let hashes = u64::from(count) * 32;
        println!("{count}: {whole:?}, the transactions alone {alone:?}");
        assert_eq!(
            (whole.blocks, whole.bytes),
            (alone.blocks + 1, alone.bytes + hashes)
        );
        assert_eq!(whole.live, 0);

        // a block refused at its root asks nothing of a transaction but its hash
        let (refused, answer) = least_heap(read, |txs| {
            let answer = check_block(
                &BlockHeader {
                    merkle_root: [0; 32],
                    ..header
                },
                &txs,
                1_000,
                &params,
                None,
            );
            std::mem::forget(txs);
            answer
        });
        assert!(matches!(answer, Err(BlockRefusal::MerkleRoot { .. })));
        assert_eq!((refused.blocks, refused.bytes), (1, hashes));

        // in context, the eleven times of the median; of the coinbase's value, nothing
        let txs = read();
        let (context, ()) = least_heap(
            || (),
            |()| {
                check_block_in_context(&header, &txs, &params, &chain[..], 999).unwrap();
            },
        );
        assert_eq!((context.blocks, context.bytes), (1, 11 * 8));
        let (value, ()) = least_heap(
            || (),
            |()| {
                check_coinbase_value(&txs[0], 1_000, u64::MAX, &params).unwrap();
            },
        );
        assert_eq!((value.blocks, value.bytes), (0, 0));
    }
}
