//! One rule, two doors (#1844): the transaction checks of a block and the BEEF reader give 20,000
//! generated transactions the same accept or refuse, for every rule both apply: the counts, the
//! amounts, the null and the repeated outpoint, the pay-to-script-hash output, finality, coinbase
//! maturity and value.
//!
//! Each case is one transaction over proven parents of its own, read by `verify_stream` out of a
//! BEEF and by the functions from the same bytes. Every lock is `OP_TRUE`, so no script decides.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::collections::BTreeMap;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::{sha256d, Hash32, Writer};
use bsv_rs::transaction::beef_stream::{ChainTip, SpendRefusal};
use bsv_rs::transaction::{
    check_inputs, check_regular_transaction, is_final, verify_stream, CoinFacts, CoinOrigin,
    CoinsRefusal, Headers, Kind, TransactionRefusal, Verdict, BEEF_V2,
};

#[path = "support/parsed_tx.rs"]
mod parsed_tx;
use parsed_tx::parsed_tx;

const CASES: usize = 20_000;
const SEED: u64 = 0x1844;
const MAX_MONEY: u64 = 2_100_000_000_000_000;
const GENESIS: u32 = 1_000;
const CSV: u32 = 998;
const MEDIAN: u32 = 1_600_000_000;
const NEXT_TIME: u32 = MEDIAN + 600;

/// A seeded xorshift64*: the cases replay from their seed.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let word = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33;
        usize::try_from(word).unwrap() % n
    }
    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
    /// True once in `n`.
    fn once_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

type Outpoint = (Hash32, u32);

/// A transaction's bytes: inputs of an outpoint, a script and a sequence.
fn bytes(inputs: &[(Outpoint, u32)], outputs: &[(u64, Vec<u8>)], lock_time: u32) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32_le(1);
    writer.write_var_int(inputs.len() as u64);
    for ((txid, index), sequence) in inputs {
        writer.write_bytes(txid);
        writer.write_u32_le(*index);
        writer.write_var_int(0);
        writer.write_u32_le(*sequence);
    }
    writer.write_var_int(outputs.len() as u64);
    for (satoshis, script) in outputs {
        writer.write_u64_le(*satoshis);
        writer.write_var_int(script.len() as u64);
        writer.write_bytes(script);
    }
    writer.write_u32_le(lock_time);
    writer.into_bytes()
}

/// A proven transaction: alone in the block at `height`, so its txid is the block's root.
struct Parent {
    raw: Vec<u8>,
    txid: Hash32,
    height: u32,
    coinbase: bool,
    values: Vec<u64>,
}

fn parent(rng: &mut Rng, tag: u32, spend: u32) -> Parent {
    let coinbase = rng.once_in(3);
    let spends = if coinbase {
        ([0; 32], u32::MAX)
    } else {
        ([0xAA; 32], tag)
    };
    let mut left = MAX_MONEY;
    let values: Vec<u64> = (0..=rng.below(3))
        .map(|_| {
            let value = rng.pick(&[
                1_000,
                1_000,
                1_000,
                0,
                1,
                MAX_MONEY / 2,
                MAX_MONEY - 1,
                MAX_MONEY,
            ]);
            let value = value.min(left);
            left -= value;
            value
        })
        .collect();
    let outputs: Vec<_> = values.iter().map(|&value| (value, vec![0x51])).collect();
    // the lock time keeps two parents of one shape apart
    let raw = bytes(&[(spends, u32::MAX)], &outputs, tag);
    let depth = rng.pick(&[99, 100, 101, 1, 500, 500, 500]);
    Parent {
        txid: sha256d(&raw),
        raw,
        height: spend - depth,
        coinbase,
        values,
    }
}

/// The headers the parents' blocks stand in, and the tip.
struct Chain {
    roots: Vec<(u64, Hash32)>,
    tip: ChainTip,
}

impl Headers for Chain {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        self.roots.contains(&(height, *root))
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        Some(self.tip)
    }
}

/// The BEEF of the parents, each under a BUMP of one leaf, then the transaction with none.
fn beef(parents: &[Parent], raw: &[u8]) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32_le(BEEF_V2);
    writer.write_var_int(parents.len() as u64);
    for parent in parents {
        writer.write_var_int(u64::from(parent.height));
        writer.write_bytes(&[1, 1, 0, 2]);
        writer.write_bytes(&parent.txid);
    }
    writer.write_var_int(parents.len() as u64 + 1);
    for (index, parent) in parents.iter().enumerate() {
        writer.write_bytes(&[1]);
        writer.write_var_int(index as u64);
        writer.write_bytes(&parent.raw);
    }
    writer.write_bytes(&[0]);
    writer.write_bytes(raw);
    writer.into_bytes()
}

/// The rule a door refused by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rule {
    Coinbase,
    NoInputs,
    NoOutputs,
    Amounts,
    ScriptHash,
    Null,
    Duplicate,
    NotFinal,
    Missing,
    Immature,
    CoinValues,
    Value,
}

/// The rule the BEEF reader refused by. A decline is no verdict and fails the test.
fn readers(verdict: &Verdict) -> Option<Rule> {
    Some(match verdict {
        Verdict::Valid { .. } => return None,
        Verdict::Invalid { kind, .. } => match kind {
            Kind::UnprovenCoinbase => Rule::Coinbase,
            Kind::NoInputs => Rule::NoInputs,
            Kind::NoOutputs => Rule::NoOutputs,
            Kind::ValueOutOfRange => Rule::Amounts,
            Kind::NullOutpoint => Rule::Null,
            Kind::DuplicateInput => Rule::Duplicate,
            Kind::InputNamesNoElement => Rule::Missing,
            other => panic!("the frame is refused: {other:?}"),
        },
        Verdict::SpendRefused { why, .. } => match why {
            SpendRefusal::P2shOutput { .. } => Rule::ScriptHash,
            SpendRefusal::NonFinal { .. } => Rule::NotFinal,
            SpendRefusal::OutputNotAvailable { .. } => Rule::Missing,
            SpendRefusal::PrematureCoinbase { .. } => Rule::Immature,
            SpendRefusal::InputValueOutOfRange => Rule::CoinValues,
            SpendRefusal::CreatesValue => Rule::Value,
            other => panic!("not a rule of both doors: {other:?}"),
        },
        other => panic!("no verdict: {other:?}"),
    })
}

/// The rule the functions refuse by, asked in the order a block asks them.
fn ours(raw: &[u8], parents: &[Parent], spend: u32) -> Option<Rule> {
    let tx = parsed_tx(raw);
    let params = ChainParams::main().with_genesis_height(GENESIS);
    if let Err(refusal) = check_regular_transaction(&tx, spend, &params) {
        return Some(match refusal {
            TransactionRefusal::IsCoinbase => Rule::Coinbase,
            TransactionRefusal::NoInputs => Rule::NoInputs,
            TransactionRefusal::NoOutputs => Rule::NoOutputs,
            TransactionRefusal::AmountNegative { .. }
            | TransactionRefusal::AmountTooLarge { .. }
            | TransactionRefusal::TotalTooLarge { .. } => Rule::Amounts,
            TransactionRefusal::PayToScriptHash { .. } => Rule::ScriptHash,
            TransactionRefusal::NullOutpoint { .. } => Rule::Null,
            TransactionRefusal::DuplicateOutpoint { .. } => Rule::Duplicate,
            other => panic!("not a rule of both doors: {other:?}"),
        });
    }
    let cutoff = if spend >= CSV { MEDIAN } else { NEXT_TIME };
    if !is_final(&tx, spend, i64::from(cutoff)) {
        return Some(Rule::NotFinal);
    }
    let coin = |txid: &bsv_rs::transaction::Txid, index: u32| {
        let made_by = parents.iter().find(|p| &p.txid == txid.as_wire_bytes())?;
        let value = *made_by.values.get(index as usize)?;
        let origin = CoinOrigin::MinedAt(made_by.height);
        Some(CoinFacts::new(value, origin).with_coinbase(made_by.coinbase))
    };
    let refusal = check_inputs(&tx, spend, coin).err()?;
    Some(match refusal {
        CoinsRefusal::MissingCoin { .. } => Rule::Missing,
        CoinsRefusal::PrematureCoinbase { .. } => Rule::Immature,
        CoinsRefusal::ValueOutOfRange { .. } => Rule::CoinValues,
        CoinsRefusal::InputsBelowOutputs { .. } => Rule::Value,
        other => panic!("not a rule of both doors: {other:?}"),
    })
}

/// A transaction over the parents: most cases hold one fault or none, some several.
fn case(rng: &mut Rng, parents: &[Parent], spend: u32) -> Vec<u8> {
    let coins: Vec<(Outpoint, u64)> = parents
        .iter()
        .flat_map(|p| {
            (0..)
                .zip(&p.values)
                .map(|(index, &value)| ((p.txid, index), value))
        })
        .collect();
    let count = 1 + rng.below(coins.len());
    let first = rng.below(coins.len());
    let taken: Vec<_> = (0..count)
        .map(|i| coins[(first + i) % coins.len()])
        .collect();
    let sequences = rng.pick(&[&[u32::MAX][..], &[0, u32::MAX], &[u32::MAX - 1]]);
    let mut inputs: Vec<(Outpoint, u32)> = Vec::new();
    for (outpoint, _) in &taken {
        inputs.push((*outpoint, rng.pick(sequences)));
    }
    let null = ([0; 32], u32::MAX);
    if rng.once_in(12) {
        let at = rng.below(inputs.len() + 1);
        let twice = inputs[rng.below(inputs.len())].0;
        let missing = (parents[0].txid, 7);
        let unknown = ([0x77; 32], 0);
        let outpoint = rng.pick(&[null, null, twice, twice, missing, unknown]);
        inputs.insert(at, (outpoint, u32::MAX));
    }
    if rng.once_in(60) {
        inputs = rng.pick(&[&[][..], &[(null, u32::MAX)]]).to_vec();
    }
    // the outputs spend the coins to the last satoshi, now and then one more
    let mut left = taken
        .iter()
        .fold(0_u64, |sum, coin| sum.saturating_add(coin.1))
        .min(MAX_MONEY);
    let mut outputs = Vec::new();
    for _ in 0..rng.below(3) {
        let value = rng.pick(&[0, 1, left / 2, left]).min(left);
        left -= value;
        outputs.push((value, vec![0x51]));
    }
    let more = u64::from(rng.once_in(10));
    outputs.push((left.saturating_add(more), vec![0x51]));
    if rng.once_in(12) {
        let script = [&[0xa9, 0x14][..], &[7; 20], &[0x87]].concat();
        outputs.push((0, script));
    }
    if rng.once_in(25) {
        let amounts = [MAX_MONEY, MAX_MONEY + 1, 1 << 53, 1 << 63, u64::MAX];
        let at = rng.below(outputs.len() + 1);
        outputs.insert(at, (rng.pick(&amounts), vec![0x51]));
    }
    if rng.once_in(60) {
        outputs.clear();
    }
    let lock_time = rng.pick(&[
        0,
        0,
        0,
        spend - 1,
        spend,
        spend + 1,
        499_999_999,
        500_000_000,
        MEDIAN - 1,
        MEDIAN,
        NEXT_TIME - 1,
        NEXT_TIME,
        u32::MAX,
    ]);
    bytes(&inputs, &outputs, lock_time)
}

#[test]
fn the_functions_and_the_beef_reader_agree_on_20_000_transactions() {
    let mut rng = Rng(SEED);
    let mut answers: BTreeMap<(Option<Rule>, Option<Rule>), usize> = BTreeMap::new();
    for number in 0..CASES {
        let spend = rng.pick(&[CSV - 1, CSV, GENESIS - 1, GENESIS, GENESIS + 1, 5_000]);
        let parents: Vec<Parent> = (0..=u32::try_from(rng.below(3)).unwrap())
            .map(|tag| parent(&mut rng, tag, spend))
            .collect();
        let raw = case(&mut rng, &parents, spend);
        let chain = Chain {
            roots: parents
                .iter()
                .map(|p| (u64::from(p.height), p.txid))
                .collect(),
            tip: ChainTip::new(spend - 1, MEDIAN)
                .with_genesis_height(GENESIS)
                .with_csv_height(CSV)
                .with_next_block_time(NEXT_TIME),
        };
        let verdict = verify_stream(&beef(&parents, &raw)[..], &chain, None).unwrap();
        let (ours, theirs) = (ours(&raw, &parents, spend), readers(&verdict));
        assert_eq!(
            ours.is_some(),
            theirs.is_some(),
            "case {number}: {ours:?} here, {theirs:?} by the reader: {}",
            hex::encode(&raw)
        );
        *answers.entry((ours, theirs)).or_default() += 1;
    }
    for ((ours, theirs), cases) in &answers {
        println!("{cases:>6} {ours:?} {theirs:?}");
    }
    // where a transaction breaks two rules the reader may name the other: it asks of the outpoints
    // before the pay-to-script-hash outputs, and looks for a coin as it comes to its input
    let named_otherwise = [
        (Rule::ScriptHash, Rule::Null),
        (Rule::ScriptHash, Rule::Duplicate),
        (Rule::ScriptHash, Rule::Missing),
        (Rule::NotFinal, Rule::Missing),
        (Rule::Missing, Rule::Immature),
        (Rule::Missing, Rule::CoinValues),
    ];
    for (ours, theirs) in answers.keys() {
        let known = |&(a, b): &(Rule, Rule)| (Some(a), Some(b)) == (*ours, *theirs);
        assert!(
            ours == theirs || named_otherwise.iter().any(known),
            "{ours:?} {theirs:?}"
        );
    }
    // every rule decides some of the cases at both doors, and most pass
    let rules = [
        None,
        Some(Rule::Coinbase),
        Some(Rule::NoInputs),
        Some(Rule::NoOutputs),
        Some(Rule::Amounts),
        Some(Rule::ScriptHash),
        Some(Rule::Null),
        Some(Rule::Duplicate),
        Some(Rule::NotFinal),
        Some(Rule::Missing),
        Some(Rule::Immature),
        Some(Rule::CoinValues),
        Some(Rule::Value),
    ];
    for rule in rules {
        let cases = answers.get(&(rule, rule)).copied().unwrap_or_default();
        assert!(cases >= 50, "{rule:?} decides {cases} cases");
    }
}
