//! Typed reasons why a verifier cannot judge an input within its scope or resources.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use crate::block::ActivationHeightsError;

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::script::NotJudgedCause;
/// A refusal of the verifier's scope or resources, never a transaction judgment.
///
/// The transaction and stream verifiers carry this cause beside the input index.
/// Match its fields instead of parsing its diagnostic text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotJudgedCause {
    /// The input exhausted the verifier's local work budget before its next charge.
    WorkBudgetExceeded {
        /// The index of the input whose evaluation stopped.
        input: u32,
        /// The local per-input budget in `SpendParams::work_limit` units.
        budget: u64,
        /// Work already charged, at or below the budget; excludes the refused charge.
        work_done: u64,
    },
    /// The total charged after this input exceeded the transaction's local budget.
    TransactionWorkBudgetExceeded {
        /// The input where the running total crossed the bound, in verification order.
        input: u32,
        /// The local per-transaction bound in `SpendParams::work_limit` units.
        limit: u64,
        /// Work charged across this transaction's evaluated inputs, including this one.
        /// Saturates at `u64::MAX` if the counter overflows; overflow also declines.
        total: u64,
    },
    /// The total charged after this input exceeded the whole verification's
    /// local budget, across every unproven transaction it has run (#1724).
    StreamWorkBudgetExceeded {
        /// The input where the stream's running total crossed the bound, in
        /// the transaction the verdict names.
        input: u32,
        /// The local per-stream bound in `SpendParams::work_limit` units.
        limit: u64,
        /// Work charged across every evaluated input of the verification,
        /// including this one. Saturates at `u64::MAX` if the counter
        /// overflows; overflow also declines.
        total: u64,
    },
    /// The proven coin was created before Genesis.
    ///
    /// Given only under
    /// [`ChainParams::with_pre_genesis_coins_not_judged`](crate::block::ChainParams::with_pre_genesis_coins_not_judged),
    /// off by default, wherever chain parameters decide the coin's word:
    /// [`ChainParams::word_for_input`](crate::block::ChainParams::word_for_input),
    /// the stream verifiers, the whole-transaction verifier's entries with
    /// chain parameters and `judge_against_coins`
    /// ([`input_script_flags`](super::input_script_flags) gives its words).
    /// Without the setting such a coin is judged under its own word.
    PreGenesisCoin {
        /// The coin's verified BUMP height.
        height: u32,
        /// The inclusive Genesis activation height in `ChainParams`.
        genesis_height: u32,
    },
    /// The candidate spend predates the interpreter's supported eras.
    PreGenesisSpend {
        /// The candidate spend height.
        height: u32,
        /// The inclusive Genesis activation height in `ChainParams`.
        genesis_height: u32,
    },
    /// The tip has no representable next block height.
    TipHeightOverflow {
        /// The supplied tip height.
        tip: u32,
    },
    /// A public activation field was set to zero.
    ZeroActivationHeight(ActivationHeightsError),
    /// A streaming BUMP's height cannot be passed to the word selector.
    ///
    /// Reachable through synchronous streaming `Headers`, which accepts
    /// `u64` heights. The in-memory `MerklePath` conversion and asynchronous
    /// `ChainTracker` path reject such heights before word selection.
    SourceHeightOverflow {
        /// The coin's verified BUMP height.
        height: u64,
    },
    /// An unproven source coin's protocol era is not settled: its creation
    /// height lies in `[floor, spend_height]`, an interval the verifier
    /// judged under spans more than one protocol era, and the eras disagree
    /// on the input. The verifier never takes such a coin (#1793).
    CoinEraUnsettled {
        /// The highest proven ancestor height below the coin: the interval's
        /// lower bound (the activation `ChainParams::genesis_height` when no
        /// proven ancestor bounds it).
        floor: u32,
        /// The candidate spend height: the interval's upper bound.
        spend_height: u32,
    },
    /// This unproven transaction is a confiscation transaction: its first
    /// locking script begins with the bytes `00 6a 04 63 66 74 78`
    /// (bitcoin-sv v1.2.3 `src/frozentxo_db.cpp:614-636`). A confiscation
    /// transaction is valid only when it is on the node's confiscation
    /// whitelist, which no library holds, so the reader declines it rather
    /// than take it. A caller that holds the whitelist judges it through
    /// `crate::transaction::check_inputs`.
    Confiscation,
}
}

impl NotJudgedCause {
    // Preserve the standalone word selector's existing error API and text.
    pub(crate) fn flags_message(self) -> &'static str {
        match self {
            Self::WorkBudgetExceeded { .. } => {
                "The input exceeded the verifier's local work budget."
            }
            Self::TransactionWorkBudgetExceeded { .. } => {
                "The transaction exceeded the verifier's local work budget."
            }
            Self::StreamWorkBudgetExceeded { .. } => {
                "The stream exceeded the verifier's local work budget."
            }
            Self::PreGenesisCoin { .. } => {
                "The source output was created before Genesis; its script era is unsupported."
            }
            Self::PreGenesisSpend { .. } => {
                "The spending transaction is before Genesis; its script era is unsupported."
            }
            Self::TipHeightOverflow { .. } => "The mining tip has no next block height in u32.",
            Self::ZeroActivationHeight(error) => error.message(),
            Self::SourceHeightOverflow { .. } => "The source output's proven height exceeds u32.",
            Self::CoinEraUnsettled { .. } => {
                "The source coin's protocol era is not settled over its proven-floor interval."
            }
            Self::Confiscation => {
                "This transaction is a confiscation transaction; its validity requires the node's confiscation whitelist."
            }
        }
    }
}

impl fmt::Display for NotJudgedCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WorkBudgetExceeded {
                budget, work_done, ..
            } => write!(
                f,
                "exceeded work budget {budget} units after {work_done} units of work."
            ),
            Self::TransactionWorkBudgetExceeded { limit, total, .. } => write!(
                f,
                "exceeded transaction work budget {limit} units after {total} units of work."
            ),
            Self::StreamWorkBudgetExceeded { limit, total, .. } => write!(
                f,
                "exceeded stream work budget {limit} units after {total} units of work."
            ),
            Self::PreGenesisCoin {
                height,
                genesis_height,
            } => write!(
                f,
                "coin height {height} is before Genesis height {genesis_height}."
            ),
            Self::PreGenesisSpend {
                height,
                genesis_height,
            } => write!(
                f,
                "spend height {height} is before Genesis height {genesis_height}."
            ),
            Self::TipHeightOverflow { tip } => write!(
                f,
                "tip height {tip} cannot produce a spend height within u32 (maximum {}).",
                u32::MAX
            ),
            Self::ZeroActivationHeight(error) => {
                let name = match error {
                    ActivationHeightsError::ZeroGenesis => "Genesis",
                    ActivationHeightsError::ZeroChronicle => "Chronicle",
                };
                write!(
                    f,
                    "{name} activation height 0 is outside the supported range 1..={}.",
                    u32::MAX
                )
            }
            Self::SourceHeightOverflow { height } => write!(
                f,
                "coin height {height} exceeds the supported maximum height {}.",
                u32::MAX
            ),
            Self::CoinEraUnsettled {
                floor,
                spend_height,
            } => write!(
                f,
                "source coin era unsettled over heights {floor}..={spend_height}."
            ),
            Self::Confiscation => write!(
                f,
                "this is a confiscation transaction, valid only on the node's confiscation whitelist."
            ),
        }
    }
}
