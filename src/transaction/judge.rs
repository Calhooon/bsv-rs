//! One entry that judges a transaction against the coins its caller supplies (#1848).
//!
//! A caller that validates blocks holds coins, not proofs. It hands
//! [`SpendingTransaction::from_plain_or_extended`] the transaction's bytes and
//! [`SpendingTransaction::judge_against_coins`] one coin for each input, a [`CoinFacts`] and its
//! locking script, and gets one typed answer: the fee and the work, or a [`JudgeRefusal`] that
//! keeps a verdict apart from what was not judged.
//!
//! The rules are SV Node's at v1.2.3, in its order: the money range of the outputs, which it
//! asks before it looks at any input (`CheckTransactionCommon`, `src/validation.cpp:540-557`),
//! then its `CheckInputs` (`:2840-2925`): the coins ([`check_inputs`](super::check_inputs), its
//! `Consensus::CheckTxInputs`, `:2552-2664`), then each input's scripts under the word the node
//! composes for it (`CheckInputScripts`, `:2676-2706`). The script word of an input follows where
//! its coin stands, [`CoinOrigin`], and is settled for every input before any coin rule runs.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::Arc;

use thiserror::Error;

use super::beef_stream::MAX_MONEY;
use super::checks::{inputs_against_coins, is_confiscation_script};
use super::spending::{
    judge_input, sighash_of, CarriedCoin, InputRefusal, InputRules, SpendingTransaction,
};
use super::transaction::write_plain;
use super::{
    CoinFacts, CoinOrigin, CoinsRefusal, NodeFigures, Transaction, TransactionRefusal, Txid,
};
use crate::block::ChainParams;
use crate::primitives::bsv::sighash::SpentTransaction;
use crate::primitives::sha256d;
use crate::script::{NotJudgedCause, ScriptFlags, Word};

/// `SpendingTransaction` and what judges with it are shared across threads.
const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<SpendingTransaction>();
    shareable::<InputRules>();
    shareable::<NodeFigures>();
    shareable::<InputRefusal>();
    shareable::<SpendContext>();
    shareable::<JudgeRefusal>();
};

/// Which bytes [`SpendingTransaction::from_plain_or_extended`] read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TxFormat {
    /// A transaction as a block holds it.
    Plain,
    /// The Extended Format (BRC-30): after the version the six bytes `00 00 00 00 00 EF`, and
    /// after each input the amount and the locking script of the coin it spends.
    Extended,
}

/// Where and how a transaction is judged: the chain's activation heights, the height of the
/// spend, the node's word, and the local budgets of the evaluation.
///
/// The spend's height is the height of the block that holds the transaction under
/// [`Word::Block`], and of the next block (the tip's height plus one) under [`Word::Standard`].
///
/// ```
/// use bsv_rs::block::ChainParams;
/// use bsv_rs::script::Word;
/// use bsv_rs::transaction::SpendContext;
/// let unbounded = SpendContext::new(ChainParams::main(), 900_000, Word::Block);
/// let bounded = unbounded.clone().with_work_limit(1_000_000);
/// assert_ne!(bounded, unbounded);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendContext {
    params: ChainParams,
    spend_height: u32,
    word: Word,
    memory_limit: Option<usize>,
    work_limit: Option<u64>,
}

impl SpendContext {
    /// A context with no work budget and the default memory budget.
    #[must_use]
    pub const fn new(params: ChainParams, spend_height: u32, word: Word) -> Self {
        Self {
            params,
            spend_height,
            word,
            memory_limit: None,
            work_limit: None,
        }
    }

    /// A LOCAL work budget for the whole transaction, in the units of
    /// [`InputRules::with_work_limit`]: one for each opcode reached and each byte hashed. Every
    /// input's evaluation is charged to it, in input order, and the input that exhausts it is
    /// answered [`InputRefusal::Declined`], never a verdict. Without one the work is counted and
    /// not bounded.
    #[must_use]
    pub const fn with_work_limit(mut self, units: u64) -> Self {
        self.work_limit = Some(units);
        self
    }

    /// A LOCAL memory budget in bytes for each input's evaluation
    /// ([`InputRules::with_memory_limit`]); without one it is 32,000,000 bytes.
    #[must_use]
    pub const fn with_memory_limit(mut self, bytes: usize) -> Self {
        self.memory_limit = Some(bytes);
        self
    }
}

/// A transaction judged valid against its coins.
///
/// ```
/// use bsv_rs::transaction::TransactionJudged;
/// fn total(judged: &[TransactionJudged]) -> u64 {
///     judged.iter().map(|judged| judged.fee).sum()
/// }
/// assert_eq!(total(&[]), 0);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TransactionJudged {
    /// The fee in satoshis: the value of the coins less the value of the outputs.
    pub fee: u64,
    /// The work the evaluations of the inputs spent, the sum of
    /// [`InputVerified::work_spent`](super::InputVerified::work_spent): the transaction's sighash
    /// midstates are hashed once for all its inputs.
    pub work_spent: u64,
}

crate::util::non_exhaustive::assert_no_drop!(
    TransactionJudged,
    bsv_rs::transaction::TransactionJudged
);

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::JudgeRefusal;
/// Why [`SpendingTransaction::judge_against_coins`] does not answer a fee, the variants in the
/// order they are asked. Inputs are named by their index.
///
/// A refusal is a verdict, the node's rules refuse the transaction, or it is not judged: the
/// caller lacks a fact, no rule of the node has refused the transaction at that point, and with
/// the fact it may be valid or refused. [`Self::not_judged`] tells the two apart, variant by
/// variant. Neither is ever a fee.
///
/// ```
/// use bsv_rs::transaction::{CoinsRefusal, JudgeRefusal};
/// let unknown = JudgeRefusal::OriginUnknown { input: 2 };
/// assert!(unknown.not_judged());
/// let below = CoinsRefusal::InputsBelowOutputs { value_in: 1, value_out: 2 };
/// assert!(!JudgeRefusal::Coins(below).not_judged());
/// assert!(JudgeRefusal::Coins(CoinsRefusal::MaturityNotJudged { input: 0 }).not_judged());
/// // outputs above the money limit are a verdict, whatever is known of the coins
/// assert!(!JudgeRefusal::Coins(CoinsRefusal::OutputsOutOfRange { output: 0 }).not_judged());
/// ```
///
/// It is its own type and converts into no other error: `?` carries it as it is.
///
/// ```compile_fail,E0277
/// fn lost(refusal: bsv_rs::transaction::JudgeRefusal) -> bsv_rs::Error {
///     refusal.into()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum JudgeRefusal {
    /// A verdict: an output's amount, or the sum of the outputs up to it, is outside the money
    /// range, as [`check_regular_transaction`](super::check_regular_transaction) names it. The
    /// node asks this before it looks at any input (`src/validation.cpp:540-557`), and so does
    /// this entry: before the coins are counted, before any origin is read and before any script
    /// runs. The entry gives [`TransactionRefusal::AmountNegative`] (`bad-txns-vout-negative`,
    /// `:542-545`), [`TransactionRefusal::AmountTooLarge`] (`bad-txns-vout-toolarge`, `:547-550`)
    /// and [`TransactionRefusal::TotalTooLarge`] (`bad-txns-txouttotal-toolarge`, `:552-556`),
    /// and no other. Of the type's other variants [`TransactionRefusal::AmountNotSet`] alone is
    /// not judged: the caller lacks the output's amount, and no rule of the node has refused
    /// the transaction at that point.
    #[error(transparent)]
    Outputs(TransactionRefusal),
    /// Not judged: the caller gave another number of coins than the transaction has inputs, so
    /// it lacks the coin of an input, or which coin is which input's. No rule of the node has
    /// refused the transaction at this point. Asked before any coin or input is read.
    #[error("not judged: {coins} coins for {inputs} inputs")]
    CoinCount {
        /// The coins given.
        coins: usize,
        /// The transaction's inputs.
        inputs: usize,
    },
    /// Not judged: the bytes were extended, and the coin they carry for an input has another
    /// amount or another locking script than the caller's. The carried coin is the sender's
    /// claim and is never judged in the caller's coin's place. The caller lacks which of the two
    /// coins the input spends; no rule of the node has refused the transaction at this point.
    #[error("not judged: the coin the extended bytes carry for input {input} is not the caller's")]
    CarriedCoinDiffers {
        /// The first such input.
        input: usize,
    },
    /// Not judged: the coin's origin is [`CoinOrigin::Unknown`], which names no era for its
    /// scripts. The caller lacks where the coin stands; no rule of the node has refused the
    /// transaction at this point.
    #[error("not judged: the origin of the coin of input {input} is not known")]
    OriginUnknown {
        /// The first such input.
        input: usize,
    },
    /// Not judged: the coin is [`CoinOrigin::MinedAt`] a height above the spend's. The caller
    /// lacks a height of the spend at which the coin exists; no rule of the node has refused the
    /// transaction at this point.
    #[error("not judged: the coin of input {input} is at height {height}, above the spend's")]
    CoinAboveSpend {
        /// The first such input.
        input: usize,
        /// The coin's height.
        height: u32,
    },
    /// Not judged: the coin is [`CoinOrigin::SameBlock`] and the word is [`Word::Standard`],
    /// where the spend is in no block. The caller lacks the block the two share; no rule of the
    /// node has refused the transaction at this point.
    #[error("not judged: the coin of input {input} is of the spend's block, and the spend is in none")]
    SameBlockOutsideBlock {
        /// The first such input.
        input: usize,
    },
    /// A verdict: under [`Word::Block`] an input spends a coin that is in no block,
    /// [`CoinOrigin::Unmined`]. A block spends the coins of the blocks before it and of its own
    /// earlier transactions (`src/validation.cpp:3326-3331`, `:3436-3444`). Refused before any
    /// script runs.
    #[error("bad-txns-inputs-missingorspent: input {input} spends a coin that is in no block")]
    UnminedInBlock {
        /// The first such input.
        input: usize,
    },
    /// Not judged: the chain's parameters give the spend or the coin no word, as
    /// [`ChainParams::word_for_input`] answers: an activation height of zero, a spend from before
    /// Genesis, or a coin from before it under
    /// [`ChainParams::with_pre_genesis_coins_not_judged`]. The caller lacks a script word for the
    /// input, every [`NotJudgedCause`] alike; no rule of the node has refused the transaction at
    /// this point.
    #[error("not judged: input {input}: {cause}")]
    Word {
        /// The first such input.
        input: usize,
        /// Why there is no word.
        cause: NotJudgedCause,
    },
    /// The coins' refusal, [`check_inputs`](super::check_inputs)'s. Three are not judged, and
    /// at each no rule of the node has refused the transaction:
    /// [`CoinsRefusal::ConfiscationNotJudged`], where the caller lacks the node's list of
    /// confiscation transactions; [`CoinsRefusal::MaturityNotJudged`], where it lacks the height
    /// to count the coin's depth from; [`CoinsRefusal::AmountNotSet`], where it lacks an output's
    /// amount. Every other is a verdict, [`CoinsRefusal::OutputsOutOfRange`] among them: the
    /// node's sum of the outputs is refused there (`src/primitives/transaction.cpp:97-107`), and
    /// this entry has answered [`Self::Outputs`] for such a transaction before it reads a coin.
    #[error(transparent)]
    Coins(CoinsRefusal),
    /// An input's scripts: a verdict for [`InputRefusal::Invalid`]. Not judged, with no rule
    /// of the node having refused the transaction at that point: [`InputRefusal::Declined`],
    /// where the caller lacks the budget to finish the evaluation;
    /// [`InputRefusal::Transaction`], where it lacks a transaction that was read; and
    /// [`InputRefusal::InputIndex`], where it lacks the input named. This entry gives neither of
    /// the last two.
    #[error("input {input}: {refusal}")]
    Script {
        /// The first input refused, in input order.
        input: usize,
        /// The refusal, as [`SpendingTransaction::verify_input`] gives it under the input's word.
        refusal: InputRefusal,
    },
}
}

impl JudgeRefusal {
    /// Whether this is no verdict: the caller lacks a fact, and no rule of the node has refused
    /// the transaction. `false` for a verdict of the node's rules.
    ///
    /// Decided for each variant by name, and for each variant of a refusal it wraps: a variant
    /// added to any of them has no answer here until it is given one.
    #[must_use]
    pub const fn not_judged(&self) -> bool {
        use {CoinsRefusal as Coins, InputRefusal as Input, TransactionRefusal as Outputs};
        match self {
            Self::Outputs(refusal) => match refusal {
                Outputs::AmountNotSet { .. } => true,
                Outputs::NotCoinbase
                | Outputs::IsCoinbase
                | Outputs::NoInputs
                | Outputs::NoOutputs
                | Outputs::Oversize { .. }
                | Outputs::AmountNegative { .. }
                | Outputs::AmountTooLarge { .. }
                | Outputs::TotalTooLarge { .. }
                | Outputs::TooManySigOps { .. }
                | Outputs::CoinbaseScriptLength { .. }
                | Outputs::PayToScriptHash { .. }
                | Outputs::NullOutpoint { .. }
                | Outputs::DuplicateOutpoint { .. } => false,
            },
            Self::CoinCount { .. }
            | Self::CarriedCoinDiffers { .. }
            | Self::OriginUnknown { .. }
            | Self::CoinAboveSpend { .. }
            | Self::SameBlockOutsideBlock { .. }
            | Self::Word { .. } => true,
            Self::UnminedInBlock { .. } => false,
            Self::Coins(refusal) => match refusal {
                Coins::ConfiscationNotJudged
                | Coins::MaturityNotJudged { .. }
                | Coins::AmountNotSet { .. } => true,
                Coins::MissingCoin { .. }
                | Coins::PrematureCoinbase { .. }
                | Coins::PrematureConfiscation { .. }
                | Coins::ValueOutOfRange { .. }
                | Coins::OutputsOutOfRange { .. }
                | Coins::InputsBelowOutputs { .. } => false,
            },
            Self::Script { refusal, .. } => match refusal {
                Input::Invalid(_) => false,
                Input::Declined(_) | Input::Transaction(_) | Input::InputIndex { .. } => true,
            },
        }
    }
}

impl SpendingTransaction {
    /// Reads one transaction from plain or extended (BRC-30) bytes, in one parse, and says which
    /// they were. Every amount is read as any 64-bit value, as [`Self::from_bytes`] reads it: the
    /// money range is [`Self::judge_against_coins`]'s to refuse, not the reader's.
    ///
    /// Extended bytes have the six bytes `00 00 00 00 00 EF` after the version, all six. The
    /// coin they carry for each input is kept as the sender's claim, for
    /// [`Self::judge_against_coins`] to hold against the caller's.
    ///
    /// ```
    /// use bsv_rs::transaction::{SpendingTransaction, TxFormat};
    /// let plain = "0100000001070707070707070707070707070707070707070707070707070707070707070700000000\
    ///              00ffffffff01e803000000000000015100000000";
    /// let (tx, format) = SpendingTransaction::from_plain_or_extended(&hex::decode(plain)?)?;
    /// assert_eq!((tx.input_count(), format), (1, TxFormat::Plain));
    /// // the same transaction, extended: the marker, and after the input its coin of 1,001
    /// let extended = [
    ///     "01000000", "0000000000ef", "01", &"07".repeat(32), "00000000", "00", "ffffffff",
    ///     "e903000000000000", "0151", "01e803000000000000015100000000",
    /// ];
    /// let (carrying, format) =
    ///     SpendingTransaction::from_plain_or_extended(&hex::decode(extended.concat())?)?;
    /// assert_eq!(format, TxFormat::Extended);
    /// assert_eq!(carrying.txid(), tx.txid());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The reader's error for bytes that are not exactly one transaction of either form: bytes
    /// that end early, a byte after the lock time.
    pub fn from_plain_or_extended(bytes: &[u8]) -> crate::Result<(Self, TxFormat)> {
        let (transaction, extended, reference_refusal) =
            Transaction::from_plain_or_extended_as_node(bytes)?;
        let (format, carried) = if extended {
            (TxFormat::Extended, Some(carried_coins(&transaction)))
        } else {
            (TxFormat::Plain, None)
        };
        let prepared = Self {
            transaction: sighash_of(&transaction)?,
            reference_refusal,
            carried,
        };
        Ok((prepared, format))
    }

    /// The transaction's plain bytes, as a block holds it: what was read, without the coins
    /// extended bytes carry.
    ///
    /// ```
    /// use bsv_rs::transaction::SpendingTransaction;
    /// let plain = hex::decode("01000000000000000000")?;
    /// let (tx, _) = SpendingTransaction::from_plain_or_extended(&plain)?;
    /// assert_eq!(tx.plain_bytes(), plain);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn plain_bytes(&self) -> Vec<u8> {
        let tx = &self.transaction;
        let inputs = tx.inputs().iter();
        let inputs = inputs.map(|input| {
            (
                input.txid,
                input.output_index,
                &input.script,
                input.sequence,
            )
        });
        let outputs = tx.outputs().iter();
        let outputs = outputs.map(|output| (output.satoshis, &output.script));
        write_plain(tx.version().cast_unsigned(), inputs, outputs, tx.locktime())
    }

    /// The transaction's id: the double SHA-256 of [`Self::plain_bytes`].
    ///
    /// ```
    /// use bsv_rs::transaction::{SpendingTransaction, Transaction};
    /// let plain = hex::decode("01000000000000000000")?;
    /// let (tx, _) = SpendingTransaction::from_plain_or_extended(&plain)?;
    /// assert_eq!(tx.txid().to_string(), Transaction::from_binary(&plain)?.id());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn txid(&self) -> Txid {
        Txid::from_wire_bytes(sha256d(&self.plain_bytes()))
    }

    /// Judges the transaction against one coin for each input: `coins[i]` is the coin input `i`
    /// spends, as the caller holds it, and its locking script.
    ///
    /// In this order, each stopping at its first refusal:
    ///
    /// 1. Each output's amount and the running sum of the outputs are in the money range, 0 to
    ///    2,100,000,000,000,000 satoshis ([`JudgeRefusal::Outputs`]): a verdict that needs no
    ///    coin, given before anything that is not judged (`src/validation.cpp:540-557`).
    /// 2. The number of coins is the number of inputs ([`JudgeRefusal::CoinCount`]).
    /// 3. Where the bytes were extended, the coin they carry for each input has the amount and
    ///    the locking script of the caller's ([`JudgeRefusal::CarriedCoinDiffers`]). The caller's
    ///    coin is the one judged, always.
    /// 4. Each input has a script word, by its coin's [`CoinOrigin`]. The transaction's part of
    ///    the word follows the spend's height, the coin's two bits follow the coin's
    ///    (`src/validation.cpp:2692-2696`):
    ///    - [`CoinOrigin::MinedAt`]: the coin's height is the one given; above the spend's it is
    ///      [`JudgeRefusal::CoinAboveSpend`].
    ///    - [`CoinOrigin::SameBlock`]: the coin's height is the spend's. Under [`Word::Standard`]
    ///      it is [`JudgeRefusal::SameBlockOutsideBlock`].
    ///    - [`CoinOrigin::Unmined`]: the spend's height stands for the coin's
    ///      (`src/validation.cpp:2667-2674`). Under [`Word::Block`] it is
    ///      [`JudgeRefusal::UnminedInBlock`].
    ///    - [`CoinOrigin::Unknown`]: [`JudgeRefusal::OriginUnknown`]; it is given no era.
    ///
    ///    A spend's height from before Genesis is [`JudgeRefusal::Word`]. A coin's is judged:
    ///    its word is the spend's without the coin's two bits; under
    ///    [`ChainParams::with_pre_genesis_coins_not_judged`] it is not, and is
    ///    [`JudgeRefusal::Word`] too.
    /// 5. The coins: [`check_inputs`](super::check_inputs)'s rules and order, maturity, the money
    ///    range of each coin and of the running sum, then value in against value out
    ///    ([`JudgeRefusal::Coins`]).
    /// 6. Each input's scripts, in input order, under its word ([`JudgeRefusal::Script`]), with
    ///    one set of sighash midstates for all of them, charged to the context's budgets.
    ///
    /// The other checks that need no coin are the caller's:
    /// [`check_regular_transaction`](super::check_regular_transaction) (sizes, duplicate inputs)
    /// and [`is_final`](super::is_final). A frozen coin is not known here.
    ///
    /// ```
    /// use bsv_rs::block::ChainParams;
    /// use bsv_rs::script::Word;
    /// use bsv_rs::transaction::{
    ///     CoinFacts, CoinOrigin, JudgeRefusal, SpendContext, SpendingTransaction,
    /// };
    /// let bytes = hex::decode(
    ///     "0100000001070707070707070707070707070707070707070707070707070707070707070700000000\
    ///      00ffffffff01e803000000000000015100000000",
    /// )?;
    /// let (tx, _) = SpendingTransaction::from_plain_or_extended(&bytes)?;
    /// let context = SpendContext::new(ChainParams::main(), 950_000, Word::Block);
    /// let script: &[u8] = &[0x51];
    /// let coin = CoinFacts::new(1_001, CoinOrigin::MinedAt(949_000));
    /// let judged = tx.judge_against_coins(&[(coin, script)], &context)?;
    /// assert_eq!(judged.fee, 1);
    ///
    /// let unknown = CoinFacts::new(1_001, CoinOrigin::Unknown);
    /// let refusal = tx.judge_against_coins(&[(unknown, script)], &context).unwrap_err();
    /// assert_eq!(refusal, JudgeRefusal::OriginUnknown { input: 0 });
    /// assert!(refusal.not_judged());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The first [`JudgeRefusal`] in the order above.
    pub fn judge_against_coins(
        &self,
        coins: &[(CoinFacts, &[u8])],
        context: &SpendContext,
    ) -> Result<TransactionJudged, JudgeRefusal> {
        judge_coins(
            self.transaction.as_ref(),
            self.carried.as_deref(),
            coins,
            context,
        )
    }
}

/// [`SpendingTransaction::judge_against_coins`] of a transaction in either holding, with the
/// coins its extended bytes carry.
pub(super) fn judge_coins(
    transaction: &dyn SpentTransaction,
    carried: Option<&[CarriedCoin]>,
    coins: &[(CoinFacts, &[u8])],
    context: &SpendContext,
) -> Result<TransactionJudged, JudgeRefusal> {
    let outputs = || (0..transaction.output_count()).filter_map(|at| transaction.output(at));
    outputs_in_range(outputs().map(|(satoshis, _)| satoshis)).map_err(JudgeRefusal::Outputs)?;
    let inputs = transaction.input_count();
    if coins.len() != inputs {
        return Err(JudgeRefusal::CoinCount {
            coins: coins.len(),
            inputs,
        });
    }
    if let Some(carried) = carried {
        let same = |(carried, (coin, locking)): (&CarriedCoin, &(CoinFacts, &[u8]))| {
            let carried = carried.as_ref();
            carried.is_some_and(|(satoshis, script)| {
                *satoshis == coin.satoshis && script.as_slice() == *locking
            })
        };
        if let Some(input) = carried.iter().zip(coins).position(|pair| !same(pair)) {
            return Err(JudgeRefusal::CarriedCoinDiffers { input });
        }
    }
    for (input, (coin, _)) in coins.iter().enumerate() {
        word_of(context, input, coin.origin)?;
    }
    let inputs = || (0..inputs).filter_map(|at| transaction.input(at));
    let coin_of = |input: usize| coins.get(input).map(|(coin, _)| *coin);
    let fee = inputs_against_coins(
        inputs().map(|input| (*input.txid, input.output_index)),
        outputs().map(|(satoshis, _)| Some(satoshis)),
        outputs()
            .next()
            .is_some_and(|(_, script)| is_confiscation_script(script)),
        context.spend_height,
        |input, _, _| coin_of(input),
    )
    .map_err(JudgeRefusal::Coins)?;
    let mut work_spent: u64 = 0;
    for (input, (spends, (coin, locking))) in inputs().zip(coins).enumerate() {
        let word = word_of(context, input, coin.origin)?;
        // what is left of the transaction's budget; with none, counted and not bounded
        let left = context
            .work_limit
            .map_or(u64::MAX, |limit| limit.saturating_sub(work_spent));
        let rules = InputRules::for_verifier(Some(word), context.memory_limit, Some(left));
        let judged = judge_input(
            transaction,
            input,
            locking,
            spends.script,
            coin.satoshis,
            &rules,
        );
        work_spent = work_spent.saturating_add(judged.work_spent);
        if let Err(refusal) = judged.result {
            return Err(JudgeRefusal::Script { input, refusal });
        }
    }
    Ok(TransactionJudged { fee, work_spent })
}

/// The money range of the outputs, the amounts loop of `CheckTransactionCommon`
/// (`src/validation.cpp:540-557`): an amount the node reads as negative, one above the limit,
/// then the running sum.
fn outputs_in_range(amounts: impl Iterator<Item = u64>) -> Result<(), TransactionRefusal> {
    let mut total: u64 = 0;
    for (output, amount) in amounts.enumerate() {
        if i64::try_from(amount).is_err() {
            return Err(TransactionRefusal::AmountNegative { output });
        }
        if amount > MAX_MONEY {
            return Err(TransactionRefusal::AmountTooLarge { output });
        }
        // both are at most the limit, so the sum does not wrap
        total = total.saturating_add(amount);
        if total > MAX_MONEY {
            return Err(TransactionRefusal::TotalTooLarge { output });
        }
    }
    Ok(())
}

/// The script word of one input, by where its coin stands (`src/validation.cpp:2667-2696`).
fn word_of(
    context: &SpendContext,
    input: usize,
    origin: CoinOrigin,
) -> Result<ScriptFlags, JudgeRefusal> {
    let spend = context.spend_height;
    let block = context.word == Word::Block;
    let coin_height = match origin {
        CoinOrigin::MinedAt(height) if height > spend => {
            return Err(JudgeRefusal::CoinAboveSpend { input, height });
        }
        CoinOrigin::MinedAt(height) => height,
        // the node adds a block's coins at the block's own height (`:3436-3444`, `:2494`)
        CoinOrigin::SameBlock if block => spend,
        CoinOrigin::SameBlock => return Err(JudgeRefusal::SameBlockOutsideBlock { input }),
        CoinOrigin::Unmined if block => return Err(JudgeRefusal::UnminedInBlock { input }),
        // `GetInputScriptBlockHeight` (`:2667-2674`): the next block's height, the spend's
        CoinOrigin::Unmined => spend,
        CoinOrigin::Unknown => return Err(JudgeRefusal::OriginUnknown { input }),
    };
    context
        .params
        .word_for_input(context.word, Some(spend), Some(coin_height))
        .map_err(|cause| JudgeRefusal::Word { input, cause })
}

/// The coin extended bytes carry for each input: its amount and its locking script's bytes. The
/// extended reader holds one on every input; `None` is equal to no caller's coin.
fn carried_coins(transaction: &Transaction) -> Arc<[CarriedCoin]> {
    let coin_of = |input: &super::TransactionInput| {
        let output = input.source_output.as_ref()?;
        Some((output.satoshis?, output.locking_script.to_binary()))
    };
    transaction.inputs().iter().map(coin_of).collect()
}

#[cfg(test)]
mod tests;
