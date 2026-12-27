//! A block judged by itself and in its context, from its header and its transactions (#1849),
//! against SV Node at v1.2.3 (`6504a3aff65ba97c0f6c80962b033e35ecbfed4b`): `CheckBlock`
//! (`src/validation.cpp:5749-5901`), `ContextualCheckBlock` (`:6039-6104`) and
//! `ConnectBlock`'s rule of the coinbase's value (`:3655-3667`). The specification's rows are
//! judged by `tests/spec_corpora.rs`, and the height's push by the unit test of
//! `src/block/body.rs`, height by height.
#![cfg(all(feature = "block", feature = "transaction"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::{
    block_merkle_root, block_subsidy, check_block, check_block_in_context, check_coinbase_value,
    BlockHeader, BlockRefusal, ChainParams, HeaderLink,
};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Transaction, TransactionInput, TransactionOutput, TransactionRefusal, Txid,
};

/// Regtest's Genesis is at 10,000.
const BEFORE: u32 = 9_999;
const GENESIS: u32 = 10_000;
const MAX_MONEY: u64 = 2_100_000_000_000_000;
const CHECKSIG: u8 = 0xac;
const FINAL: u32 = u32::MAX;

fn input(txid: [u8; 32], index: u32, script: &[u8]) -> TransactionInput {
    let mut input = TransactionInput::new(Txid::from_wire_bytes(txid), index);
    input.set_unlocking_script(UnlockingScript::from_binary(script).unwrap());
    input
}

fn output(satoshis: u64, script: &[u8]) -> TransactionOutput {
    TransactionOutput::new(satoshis, LockingScript::from_binary(script).unwrap())
}

fn tx(inputs: Vec<TransactionInput>, outputs: Vec<TransactionOutput>) -> Transaction {
    Transaction::with_params(1, inputs, outputs, 0)
}

fn coinbase(script: &[u8]) -> Transaction {
    tx(
        vec![input([0; 32], u32::MAX, script)],
        vec![output(1, &[0x51])],
    )
}

/// A regular transaction of its own outpoint that pays to `script`.
fn pays_to(seed: u32, script: &[u8]) -> Transaction {
    tx(vec![input([7; 32], seed, &[])], vec![output(1, script)])
}

fn spend(seed: u32) -> Transaction {
    pays_to(seed, &[0x51])
}

/// A coinbase and `count - 1` regular transactions.
fn block(count: u32) -> Vec<Transaction> {
    let coinbase = std::iter::once(coinbase(&[0x51, 0x51]));
    coinbase.chain((1..count).map(spend)).collect()
}

fn header_of(txs: &[Transaction]) -> BlockHeader {
    let mut header = BlockHeader::from_binary(&[0; 80]).unwrap();
    header.merkle_root = block_merkle_root(txs).root;
    header
}

/// The block's own checks on regtest, under a header with the root of `txs`.
fn check(txs: &[Transaction], height: u32, limit: Option<u64>) -> Result<(), BlockRefusal> {
    check_block(&header_of(txs), txs, height, &ChainParams::regtest(), limit)
}

fn size_of(txs: &[Transaction]) -> u64 {
    assert!(txs.len() < 0xfd);
    81 + txs
        .iter()
        .map(|tx| tx.to_binary().len() as u64)
        .sum::<u64>()
}

// ============================================================================
// The node's order
// ============================================================================

/// One broken rule of `check_block` on a block of three transactions, in the node's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Broken {
    Root,
    Repeated,
    Empty,
    Size,
    Coinbase,
    /// The second transaction by itself.
    Second,
    /// The block's signature operations, above the limit at the second transaction.
    SigOps,
    /// The third transaction by itself.
    Third,
}
use Broken::{Coinbase, Empty, Repeated, Root, Second, SigOps, Size, Third};
const ORDER: [Broken; 8] = [Root, Repeated, Empty, Size, Coinbase, Second, SigOps, Third];

impl Broken {
    /// The node's reason and the transaction it is given for.
    fn answer(self) -> (&'static str, Option<usize>) {
        match self {
            Root => ("bad-txnmrklroot", None),
            Repeated => ("bad-txns-duplicate", None),
            Empty => ("bad-cb-missing", None),
            Size => ("bad-blk-length", None),
            Coinbase => ("bad-cb-length", Some(0)),
            Second => ("bad-txns-inputs-duplicate", Some(1)),
            SigOps => ("bad-blk-sigops", Some(1)),
            Third => ("bad-txns-vout-empty", Some(2)),
        }
    }
}

/// The answer for a block that breaks exactly the rules of `broken`.
fn broken(broken: &[Broken]) -> Result<(), BlockRefusal> {
    let has = |rule| broken.contains(&rule);
    let ops = |count| vec![CHECKSIG; if has(SigOps) { count } else { 1 }];
    let script: &[u8] = if has(Coinbase) {
        &[CHECKSIG]
    } else {
        &[CHECKSIG, 0x51]
    };
    let mut second = pays_to(1, &ops(20_000));
    if has(Second) {
        let again = second.inputs()[0].clone();
        second.inputs_mut().push(again);
    }
    let mut third = spend(2);
    if has(Third) {
        third.outputs_mut().clear();
    }
    let mut txs = vec![coinbase(script), second, third];
    if has(Repeated) {
        txs.push(txs[2].clone());
    }
    if has(Empty) {
        txs.clear();
    }
    let mut header = header_of(&txs);
    if has(Root) {
        header.merkle_root[0] ^= 1;
    }
    let limit = has(Size).then(|| size_of(&txs) - 1);
    check_block(&header, &txs, BEFORE, &ChainParams::regtest(), limit)
}

/// Whether one block can break both: a block of no transaction repeats none and has none at fault.
fn compatible(first: Broken, second: Broken) -> bool {
    first != Empty && second != Empty || matches!((first, second), (Root, Empty) | (Empty, Size))
}

#[test]
fn a_block_that_breaks_two_rules_gets_the_refusal_the_node_gives_first() {
    let answer = |refusal: BlockRefusal| (refusal.reject_reason(), refusal.transaction_index());
    let expected = |rule: Broken| {
        let (reason, index) = rule.answer();
        (Some(reason), index)
    };
    assert_eq!(broken(&[]), Ok(()));
    for rule in ORDER {
        assert_eq!(
            answer(broken(&[rule]).unwrap_err()),
            expected(rule),
            "{rule:?}"
        );
    }
    let (mut pairs, mut adjacent) = (0, 0);
    for (at, &first) in ORDER.iter().enumerate() {
        let later = ORDER[at + 1..].iter().copied();
        for (place, second) in later
            .filter(|&second| compatible(first, second))
            .enumerate()
        {
            let ours = answer(broken(&[first, second]).unwrap_err());
            assert_eq!(ours, expected(first), "{first:?} and {second:?}");
            pairs += 1;
            adjacent += usize::from(place == 0);
        }
    }
    println!("{pairs} pairs of broken rules, {adjacent} of neighbours in the node's order");
    // the 28 pairs less the five of a block of no transaction with a transaction's rule or a repeat
    assert_eq!((pairs, adjacent), (23, 7));
}

#[test]
fn in_context_an_unfinal_transaction_is_refused_before_the_height() {
    let params = ChainParams::regtest()
        .with_bip34_height(1)
        .with_csv_height(1);
    let chain = links(20, 1_000);
    let mut txs = block(3);
    let check =
        |txs: &[Transaction]| check_block_in_context(&header_of(txs), txs, &params, &chain[..], 20);
    let wrong_height = Err(BlockRefusal::CoinbaseHeight { height: 21 });
    assert_eq!(check(&txs), wrong_height);
    lock(&mut txs[2], 21, 0);
    assert_eq!(check(&txs), Err(BlockRefusal::NotFinal { index: 2 }));
    lock(&mut txs[1], 21, 0);
    assert_eq!(check(&txs), Err(BlockRefusal::NotFinal { index: 1 }));
    lock(&mut txs[0], 21, 0);
    assert_eq!(check(&txs), Err(BlockRefusal::NotFinal { index: 0 }));
    // the cutoff is read before any transaction is asked
    let answer = check_block_in_context(&header_of(&txs), &txs, &params, &chain[1..], 9);
    assert_eq!(answer, Err(BlockRefusal::MissingAncestor { height: 0 }));
}

// ============================================================================
// The reasons
// ============================================================================

/// Every reason these functions give, each from a block that earns it: the node's words, the
/// transaction at fault, and the two that a damaged copy may earn.
#[test]
fn each_refusal_carries_the_node_reason_and_its_transaction() {
    let with = |second: Transaction| vec![coinbase(&[0x51, 0x51]), second];
    let paying = |amounts: &[u64]| {
        let outputs = amounts.iter().map(|&amount| output(amount, &[0x51]));
        with(tx(vec![input([7; 32], 1, &[])], outputs.collect()))
    };
    let own = |txs: Vec<Transaction>, height| check(&txs, height, None);
    let p2sh = [&[0xa9, 0x14][..], &[1; 20], &[0x87]].concat();
    let null = || input([0; 32], u32::MAX, &[]);
    let repeated = [block(3), vec![spend(2)]].concat();
    let mut bad_root = header_of(&block(3));
    bad_root.merkle_root = [9; 32];
    let regtest = ChainParams::regtest();
    let in_context = |txs: &[Transaction]| {
        let params = regtest.clone().with_bip34_height(1);
        check_block_in_context(&header_of(txs), txs, &params, &links(20, 1_000)[..], 20)
    };
    let mut unfinal = block(2);
    lock(&mut unfinal[1], 21, 0);
    let rich = tx(vec![], vec![output(5_000_000_001, &[])]);
    let table = [
        (
            "bad-txnmrklroot",
            None,
            check_block(&bad_root, &block(3), GENESIS, &regtest, None),
        ),
        ("bad-txns-duplicate", None, own(repeated, GENESIS)),
        ("bad-cb-missing", None, own(vec![], GENESIS)),
        ("bad-blk-length", None, check(&block(3), GENESIS, Some(100))),
        ("bad-cb-missing", Some(0), own(vec![spend(1)], GENESIS)),
        (
            "bad-cb-length",
            Some(0),
            own(vec![coinbase(&[0x51; 101])], GENESIS),
        ),
        (
            "bad-tx-coinbase",
            Some(1),
            own(with(coinbase(&[0x52, 0x52])), GENESIS),
        ),
        (
            "bad-txns-vin-empty",
            Some(1),
            own(with(tx(vec![], vec![output(1, &[])])), GENESIS),
        ),
        (
            "bad-txns-vout-empty",
            Some(1),
            own(with(tx(vec![input([7; 32], 1, &[])], vec![])), GENESIS),
        ),
        (
            "bad-txns-oversize",
            Some(1),
            own(with(pays_to(1, &vec![0x51; 1_000_000])), BEFORE),
        ),
        (
            "bad-txns-vout-negative",
            Some(1),
            own(paying(&[1 << 63]), GENESIS),
        ),
        (
            "bad-txns-vout-toolarge",
            Some(1),
            own(paying(&[MAX_MONEY + 1]), GENESIS),
        ),
        (
            "bad-txns-txouttotal-toolarge",
            Some(1),
            own(paying(&[MAX_MONEY, 1]), GENESIS),
        ),
        (
            "bad-txn-sigops",
            Some(1),
            own(with(pays_to(1, &vec![CHECKSIG; 20_001])), BEFORE),
        ),
        (
            "bad-txns-vout-p2sh",
            Some(1),
            own(with(pays_to(1, &p2sh)), GENESIS),
        ),
        (
            "bad-txns-prevout-null",
            Some(1),
            own(
                with(tx(vec![null(), null()], vec![output(1, &[])])),
                GENESIS,
            ),
        ),
        (
            "bad-txns-inputs-duplicate",
            Some(1),
            own(
                with(tx(vec![input([7; 32], 1, &[]); 2], vec![output(1, &[])])),
                GENESIS,
            ),
        ),
        (
            "bad-blk-sigops",
            Some(2),
            own(ops_block(&[10_000, 10_001]), BEFORE),
        ),
        ("bad-txns-nonfinal", Some(1), in_context(&unfinal)),
        ("bad-cb-height", Some(0), in_context(&block(2))),
        (
            "bad-cb-amount",
            Some(0),
            check_coinbase_value(&rich, 0, 0, &regtest),
        ),
    ];
    for (reason, index, answer) in table {
        let refusal = answer.expect_err(reason);
        assert_eq!(refusal.reject_reason(), Some(reason));
        assert_eq!(refusal.transaction_index(), index, "{reason}");
        assert!(
            refusal.to_string().starts_with(&format!("{reason}: ")),
            "{refusal}"
        );
        let damaged = matches!(reason, "bad-txnmrklroot" | "bad-txns-duplicate");
        assert_eq!(refusal.corruption_possible(), damaged, "{reason}");
        assert!(!refusal.is_undecided(), "{reason}");
    }
    let undecided = BlockRefusal::MissingAncestor { height: 3 };
    assert_eq!(
        (undecided.reject_reason(), undecided.transaction_index()),
        (None, None)
    );
    assert!(undecided.is_undecided() && !undecided.corruption_possible());
    // an amount that was never set is a state the node does not have
    let mut unset = block(2);
    unset[1].outputs_mut()[0].satoshis = None;
    let refusal = check(&unset, GENESIS, None).unwrap_err();
    assert_eq!(
        (refusal.reject_reason(), refusal.transaction_index()),
        (None, Some(1))
    );
}

// ============================================================================
// The root, the size and the signature operations
// ============================================================================

/// `count` transactions and then the run at their end that a merkle tree of `count` leaves pads
/// with: the same root, and equal siblings (`src/consensus/merkle.cpp:18-50`).
#[test]
fn a_repeated_run_that_keeps_the_root_is_refused_at_every_size_that_has_one() {
    let mut refused = 0;
    for count in (1..=64_u32).filter(|count| !count.is_power_of_two()) {
        let good = block(count);
        let header = header_of(&good);
        let check =
            |txs: &[Transaction]| check_block(&header, txs, GENESIS, &ChainParams::regtest(), None);
        assert_eq!(check(&good), Ok(()), "{count}");
        let run = 1 << count.trailing_zeros();
        let copy = [&good[..], &good[good.len() - run..]].concat();
        assert_eq!(block_merkle_root(&copy).root, header.merkle_root, "{count}");
        assert_eq!(
            check(&copy),
            Err(BlockRefusal::RepeatedTransactions),
            "{count}"
        );
        refused += 1;
    }
    println!("{refused} sizes refused");
    assert_eq!(refused, 57);
}

#[test]
fn the_size_is_the_serialization_and_the_limit_is_the_callers() {
    // 252 transactions take a count of one byte, 253 one of three
    for (count, varint) in [(1, 1), (252, 1), (253, 3)] {
        let txs = block(count);
        let bytes: usize = txs.iter().map(|tx| tx.to_binary().len()).sum();
        let size = (80 + varint + bytes) as u64;
        assert_eq!(check(&txs, GENESIS, Some(size)), Ok(()));
        let limit = size - 1;
        let refused = Err(BlockRefusal::Oversize { size, limit });
        assert_eq!(check(&txs, GENESIS, Some(limit)), refused);
        assert_eq!(check(&txs, GENESIS, Some(u64::MAX)), Ok(()));
        assert_eq!(check(&txs, GENESIS, None), Ok(()));
    }
}

/// A coinbase of no signature operation, then a transaction for each of `counts`.
fn ops_block(counts: &[usize]) -> Vec<Transaction> {
    let scripts = counts.iter().map(|&count| vec![CHECKSIG; count]);
    let spends = (1..)
        .zip(scripts)
        .map(|(seed, script)| pays_to(seed, &script));
    std::iter::once(coinbase(&[0x51, 0x51]))
        .chain(spends)
        .collect()
}

/// `txs` and one more transaction, of no signature operation, that makes the block `size` bytes.
fn padded(mut txs: Vec<Transaction>, size: u64) -> Vec<Transaction> {
    txs.push(pays_to(1_000, &vec![0x51; 100_000]));
    let short = usize::try_from(size - size_of(&txs)).unwrap();
    *txs.last_mut().unwrap() = pays_to(1_000, &vec![0x51; 100_000 + short]);
    assert_eq!(size_of(&txs), size);
    txs
}

#[test]
fn before_genesis_the_signature_operations_are_held_to_the_started_megabytes() {
    let refused = |index, count, limit| {
        Err(BlockRefusal::TooManySigOps {
            index,
            count,
            limit,
        })
    };
    // a block under a megabyte
    let (at, above) = (ops_block(&[10_000, 10_000]), ops_block(&[10_000, 10_001]));
    assert!(size_of(&above) < 1_000_000);
    assert_eq!(check(&at, BEFORE, None), Ok(()));
    assert_eq!(check(&above, BEFORE, None), refused(2, 20_001, 20_000));
    // one of 1,000,001 bytes, and one of a megabyte exactly
    let two = |last| ops_block(&[20_000, 10_000, last]);
    assert_eq!(check(&padded(two(10_000), 1_000_001), BEFORE, None), Ok(()));
    let above = padded(two(10_001), 1_000_001);
    assert_eq!(check(&above, BEFORE, None), refused(3, 40_001, 40_000));
    let whole = |last| padded(ops_block(&[10_000, last]), 1_000_000);
    assert_eq!(check(&whole(10_000), BEFORE, None), Ok(()));
    assert_eq!(
        check(&whole(10_001), BEFORE, None),
        refused(2, 20_001, 20_000)
    );
    // from Genesis on they are not counted
    assert_eq!(check(&above, GENESIS, None), Ok(()));
}

#[test]
fn a_coinbase_may_pay_to_a_script_hash_after_genesis_and_there_is_one_coinbase() {
    let script = [&[0xa9, 0x14][..], &[1; 20], &[0x87]].concat();
    let mut txs = block(2);
    txs[0].outputs_mut()[0] = output(1, &script);
    assert_eq!(check(&txs, GENESIS, None), Ok(()));
    txs[1] = coinbase(&[0x52, 0x52]);
    let refusal = TransactionRefusal::IsCoinbase;
    let refused = Err(BlockRefusal::Transaction { index: 1, refusal });
    assert_eq!(check(&txs, GENESIS, None), refused);
}

// ============================================================================
// In context
// ============================================================================

/// The headers from the genesis to `tip`, their times one second apart from `time` on.
fn links(tip: u32, time: u32) -> Vec<HeaderLink> {
    let link = |height| HeaderLink {
        height,
        time: time + height,
        bits: 0x207f_ffff,
    };
    (0..=tip).map(link).collect()
}

fn lock(tx: &mut Transaction, lock_time: u32, sequence: u32) {
    tx.set_lock_time(lock_time);
    tx.inputs_mut()[0].sequence = sequence;
}

#[test]
fn a_time_lock_is_held_to_the_median_from_the_csv_height_on_and_to_the_blocks_time_before() {
    const T: u32 = 1_500_000_000;
    // the parent at 20: the median of the times of 10 to 20 is that of 15
    let (chain, median) = (links(20, T), T + 15);
    let mut txs = block(3);
    let mut header = header_of(&txs);
    header.time = T + 1_000;
    let mut answer = |csv, lock_time, sequence| {
        lock(&mut txs[1], lock_time, sequence);
        let params = ChainParams::regtest().with_csv_height(csv);
        check_block_in_context(&header, &txs, &params, &chain[..], 20)
    };
    let refused = Err(BlockRefusal::NotFinal { index: 1 });
    for (csv, cutoff) in [(20, median), (21, median), (22, header.time)] {
        assert_eq!(answer(csv, cutoff - 1, 0), Ok(()), "{csv}");
        assert_eq!(answer(csv, cutoff, 0), refused, "{csv}");
        assert_eq!(answer(csv, cutoff, FINAL), Ok(()), "{csv}");
    }
    // a lock time that is a height is held to the block's own, 21, on either side
    for csv in [21, 22] {
        assert_eq!(answer(csv, 20, 0), Ok(()));
        assert_eq!(answer(csv, 21, 0), refused);
    }
}

#[test]
fn an_ancestor_is_asked_for_only_where_the_median_is() {
    let txs = block(2);
    let answer = |csv, chain: &[HeaderLink]| {
        let params = ChainParams::regtest().with_csv_height(csv);
        check_block_in_context(&header_of(&txs), &txs, &params, chain, 20)
    };
    let chain = links(20, 1_000);
    assert_eq!(answer(22, &[]), Ok(()));
    assert_eq!(answer(21, &chain[10..]), Ok(()));
    for (held, height) in [(&chain[11..], 10), (&chain[..20], 20), (&[], 10)] {
        assert_eq!(
            answer(21, held),
            Err(BlockRefusal::MissingAncestor { height })
        );
    }
}

#[test]
fn from_the_bip34_height_on_the_coinbase_begins_with_the_height() {
    let answer = |bip34, prev: u32, txs: &[Transaction]| {
        let params = ChainParams::regtest()
            .with_bip34_height(bip34)
            .with_csv_height(FINAL);
        check_block_in_context(&header_of(txs), txs, &params, &[][..], prev)
    };
    let refused = |height| Err(BlockRefusal::CoinbaseHeight { height });
    for (height, push) in [
        (1, &[0x51][..]),
        (16, &[0x60]),
        (17, &[1, 17]),
        (127, &[1, 0x7f]),
        (128, &[2, 0x80, 0]),
        (227_931, &[3, 0x5b, 0x7a, 3]),
        (0x7f_ffff, &[3, 0xff, 0xff, 0x7f]),
        (0x80_0000, &[4, 0, 0, 0x80, 0]),
        (0x7fff_ffff, &[4, 0xff, 0xff, 0xff, 0x7f]),
    ] {
        for more in [&[][..], &[0xde, 0xad]] {
            let good = [coinbase(&[push, more].concat())];
            assert_eq!(answer(0, height - 1, &good), Ok(()), "{height}");
            assert_eq!(answer(height, height - 1, &good), Ok(()), "{height}");
        }
        for wrong in [&push[..push.len() - 1], &[&[0x61], push].concat()] {
            let wrong = [coinbase(wrong)];
            assert_eq!(answer(height, height - 1, &wrong), refused(height));
            assert_eq!(
                answer(height + 1, height - 1, &wrong),
                Ok(()),
                "{height}: below"
            );
        }
    }
    // a block with nothing to begin with its height: no transaction, no input, no script
    let bare = tx(
        vec![TransactionInput::new(Txid::from_wire_bytes([0; 32]), FINAL)],
        vec![],
    );
    for txs in [&[][..], &[tx(vec![], vec![])], &[bare]] {
        assert_eq!(answer(5, 9, txs), refused(10));
        assert_eq!(answer(11, 9, txs), Ok(()));
    }
    // no height follows the last one, and nothing wraps to 0
    let params = ChainParams::regtest().with_bip34_height(1);
    let link = |height| HeaderLink {
        height,
        time: 0,
        bits: 0,
    };
    let chain: Vec<_> = (FINAL - 10..=FINAL).map(link).collect();
    let txs = [coinbase(&[0, 0])];
    let answer = check_block_in_context(&header_of(&txs), &txs, &params, &chain[..], FINAL);
    assert_eq!(answer, refused(FINAL));
}

// ============================================================================
// What the coinbase pays
// ============================================================================

#[test]
fn the_coinbase_pays_at_most_the_subsidy_and_the_fees_and_the_sum_never_wraps() {
    let main = ChainParams::main();
    let paying = |amounts: &[u64]| {
        tx(
            vec![],
            amounts.iter().map(|&amount| output(amount, &[])).collect(),
        )
    };
    for height in [0, 209_999, 210_000, 840_000, 6_930_000, u32::MAX] {
        for fees in [0, 1, 7, 100_000_000] {
            let allowed = block_subsidy(height, &main) + fees;
            let check =
                |amounts: &[u64]| check_coinbase_value(&paying(amounts), height, fees, &main);
            assert_eq!(check(&[allowed]), Ok(()));
            assert_eq!(check(&[]), Ok(()));
            for amounts in [&[allowed + 1][..], &[allowed, 1], &[1, allowed]] {
                let paid = allowed + 1;
                let refused = Err(BlockRefusal::CoinbaseValue { paid, allowed });
                assert_eq!(check(amounts), refused, "{height}, {fees}");
            }
        }
    }
    // fees no block has: the sum stops at the last number, where one that wrapped would be small
    let subsidy = block_subsidy(0, &main);
    for fees in [
        u64::MAX - subsidy,
        u64::MAX - subsidy + 1,
        u64::MAX - 1,
        u64::MAX,
    ] {
        assert_eq!(
            check_coinbase_value(&paying(&[MAX_MONEY]), 0, fees, &main),
            Ok(())
        );
        // and what is no sum of money is refused whatever the fees
        for (amounts, reason) in [
            (&[1 << 63][..], "bad-txns-vout-negative"),
            (&[MAX_MONEY + 1], "bad-txns-vout-toolarge"),
            (&[MAX_MONEY, 1], "bad-txns-txouttotal-toolarge"),
        ] {
            let refusal = check_coinbase_value(&paying(amounts), 0, fees, &main).unwrap_err();
            assert_eq!(refusal.reject_reason(), Some(reason));
            assert_eq!(refusal.transaction_index(), Some(0));
        }
    }
}
