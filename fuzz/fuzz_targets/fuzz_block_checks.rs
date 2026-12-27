#![no_main]
//! The checks of a block from its header and transactions (#1849), `check_block`,
//! `check_block_in_context` and `check_coinbase_value`, on arbitrary bytes.
//!
//! The input: the header (80 bytes), byte 80 the context (bits 0 to 2 the parent's height, of
//! `HEIGHTS`; bit 3 the header takes the transactions' own root; bit 4 the last transaction is
//! given twice; bit 5 the first amount is the fees'; bit 6 the parent is not held; bit 7 the
//! activation heights are 0), the size limit (4 bytes, little-endian, 0 for none), the fees (8
//! bytes, little-endian), then transactions, read until one is refused.
//!
//! The assertions: nothing panics; a root refusal is given exactly where the roots differ, and a
//! repeat only where the tree has one; the answer of no limit is the answer of a limit the block
//! is within; a refusal names a transaction the block has, and by itself that transaction is
//! refused for the same reason; a block that passes has a coinbase first and valid regular
//! transactions after it; a block that passes in context has final transactions alone, and is
//! never undecided before the CSV height; the coinbase's value is the sum in 128 bits against
//! the subsidy and the fees in 128 bits.
use bsv_rs::block::{
    block_subsidy, check_block, check_block_in_context, check_coinbase_value, median_time_past,
    merkle_root, BlockHeader, BlockRefusal, ChainParams, HeaderLink,
};
use bsv_rs::primitives::Reader;
use bsv_rs::transaction::{
    check_coinbase_transaction, check_regular_transaction, is_final, Transaction,
};
use libfuzzer_sys::fuzz_target;

const MAX_MONEY: u128 = 2_100_000_000_000_000;
/// Regtest's CSV height is 576 and its Genesis is at 10,000.
const HEIGHTS: [u32; 8] = [0, 15, 126, 574, 575, 9_998, 9_999, u32::MAX];

fn judge(data: &[u8]) -> Option<()> {
    let mut reader = Reader::new(data);
    let mut header = BlockHeader::from_reader(&mut reader).ok()?;
    let context = reader.read_u8().ok()?;
    let limit = u64::from(reader.read_u32_le().ok()?);
    let fees = u64::from_le_bytes(reader.read_bytes(8).ok()?.try_into().ok()?);
    let has = |bit: u8| context >> bit & 1 == 1;
    let mut txs = Vec::new();
    while let Ok(tx) = Transaction::from_reader(&mut reader) {
        txs.push(tx);
    }
    if has(4) {
        txs.extend(txs.last().cloned());
    }
    if has(5) {
        let first = txs.first_mut().and_then(|tx| tx.outputs_mut().first_mut());
        first
            .into_iter()
            .for_each(|output| output.satoshis = Some(fees));
    }
    let leaves: Vec<_> = txs.iter().map(Transaction::hash).collect();
    let tree = merkle_root(&leaves);
    if has(3) {
        header.merkle_root = tree.root;
    }
    let prev = HEIGHTS[usize::from(context & 7)];
    let height = prev.saturating_add(1);
    let mut params = ChainParams::regtest();
    if has(7) {
        params = params.with_bip34_height(0).with_csv_height(0);
    }

    let size = 80
        + 9
        + txs
            .iter()
            .map(|tx| tx.to_binary().len() as u64)
            .sum::<u64>();
    let whole = check_block(&header, &txs, height, &params, None);
    assert_eq!(
        whole,
        check_block(&header, &txs, height, &params, Some(size))
    );
    let root_differs = tree.root != header.merkle_root;
    assert_eq!(
        matches!(whole, Err(BlockRefusal::MerkleRoot { .. })),
        root_differs
    );
    let repeats = matches!(whole, Err(BlockRefusal::RepeatedTransactions));
    assert_eq!(repeats, tree.mutated && !root_differs);
    let alone = |index: usize| match index {
        0 => check_coinbase_transaction(&txs[0], height, &params),
        _ => check_regular_transaction(&txs[index], height, &params),
    };
    match whole {
        Ok(()) => assert!(!txs.is_empty() && (0..txs.len()).all(|index| alone(index).is_ok())),
        Err(BlockRefusal::NoTransactions) => assert!(txs.is_empty()),
        Err(BlockRefusal::Transaction { index, refusal }) => {
            assert!((0..index).all(|index| alone(index).is_ok()));
            assert_eq!(alone(index), Err(refusal));
        }
        Err(BlockRefusal::TooManySigOps {
            index,
            count,
            limit,
        }) => {
            assert!(height < params.genesis_height && count > limit);
            assert!((0..=index).all(|index| alone(index).is_ok()));
        }
        Err(BlockRefusal::MerkleRoot { .. } | BlockRefusal::RepeatedTransactions) => {}
        Err(other) => panic!("not a refusal of the block by itself: {other}"),
    }
    if limit != 0 {
        let limited = check_block(&header, &txs, height, &params, Some(limit));
        if !matches!(limited, Err(BlockRefusal::Oversize { .. })) {
            assert_eq!(limited, whole);
        }
    }

    let held = if has(6) { prev.saturating_sub(1) } else { prev };
    let chain: Vec<_> = (prev.saturating_sub(10)..=held)
        .map(|height| HeaderLink {
            height,
            time: header.time ^ (height & 7),
            bits: 0,
        })
        .collect();
    let median = median_time_past(&chain[..], prev);
    let answer = check_block_in_context(&header, &txs, &params, &chain[..], prev);
    let cutoff = if height >= params.csv_height {
        assert_eq!(
            median.is_err(),
            answer.is_err_and(|refusal| refusal.is_undecided())
        );
        median.ok()?
    } else {
        i64::from(header.time)
    };
    let unfinal = txs.iter().position(|tx| !is_final(tx, height, cutoff));
    match answer {
        Err(BlockRefusal::NotFinal { index }) => assert_eq!(unfinal, Some(index)),
        Err(BlockRefusal::CoinbaseHeight { .. }) => {
            assert!(unfinal.is_none() && height >= params.bip34_height);
        }
        Ok(()) => assert_eq!(unfinal, None),
        Err(other) => panic!("not a refusal of the block in its context: {other}"),
    }

    let coinbase = txs.first()?;
    let amounts = coinbase
        .outputs()
        .iter()
        .map(|output| output.satoshis.unwrap());
    let paid: u128 = amounts.map(u128::from).sum();
    let allowed = u128::from(block_subsidy(height, &params)) + u128::from(fees);
    let ours = check_coinbase_value(coinbase, height, fees, &params);
    assert_eq!(ours.is_ok(), paid <= allowed && paid <= MAX_MONEY);
    Some(())
}

fuzz_target!(|data: &[u8]| {
    judge(data);
});
