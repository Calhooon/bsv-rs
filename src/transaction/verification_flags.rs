//! Height facts shared by the streaming and whole-transaction verifiers.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::spending::{InputRefusal, InputVerified, Judged};
use crate::block::ChainParams;
use crate::script::{NotJudgedCause, ScriptFlags, Word};

pub(super) fn verification_flags(
    chain: &ChainParams,
    tip_height: Option<u32>,
    source_height: Option<u32>,
) -> Result<ScriptFlags, NotJudgedCause> {
    let spend_height = tip_height
        .map(|height| {
            height
                .checked_add(1)
                .ok_or(NotJudgedCause::TipHeightOverflow { tip: height })
        })
        .transpose()?;
    chain.word_for_input(Word::Standard, spend_height, source_height)
}

/// An unproven source coin whose proven-floor interval `[floor, spend]` spans
/// the Chronicle boundary, so it could sit in either supported protocol era.
#[derive(Clone, Copy)]
pub(super) struct CoinEraStraddle {
    /// The word for the oldest era the coin could sit in (its proven floor),
    /// beside the caller's already-resolved spend-era word.
    pub(super) floor_word: ScriptFlags,
    /// The interval's lower bound, for the diagnostic.
    pub(super) floor: u32,
    /// The interval's upper bound (the candidate spend height), for the diagnostic.
    pub(super) spend_height: u32,
}

/// Whether an unproven coin, whose creation height lies in `[floor, spend]`,
/// could sit in more than one protocol era. The only coin bit that varies
/// across the supported eras is `UTXO_AFTER_CHRONICLE`, so this is a straddle
/// exactly when the spend is post-Chronicle and no proven ancestor pins the
/// coin there (its floor below the Chronicle height).
///
/// `spend_word` is the already-resolved spend-era word (so a tip overflow was
/// caught by the caller); `floor` is read only when the spend is
/// post-Chronicle, yielding the highest proven ancestor height, or `None` when
/// no proven ancestor bounds the coin (the conservative Genesis floor applies).
pub(super) fn coin_era_straddle(
    chain: &ChainParams,
    tip_height: Option<u32>,
    spend_word: ScriptFlags,
    floor: impl FnOnce() -> Option<u64>,
) -> Result<Option<CoinEraStraddle>, NotJudgedCause> {
    if !spend_word.contains(ScriptFlags::UTXO_AFTER_CHRONICLE) {
        // The spend is pre-Chronicle, so an older coin is too: one era.
        return Ok(None);
    }
    let floor = floor().map_or(chain.genesis_height, |height| {
        u32::try_from(height)
            .unwrap_or(u32::MAX)
            .max(chain.genesis_height)
    });
    if floor >= chain.chronicle_height {
        // A proven ancestor pins the coin at or after Chronicle: one era.
        return Ok(None);
    }
    let spend_height = match tip_height {
        Some(tip) => tip
            .checked_add(1)
            .ok_or(NotJudgedCause::TipHeightOverflow { tip })?,
        None => chain.genesis_height.max(chain.chronicle_height),
    };
    let floor_word = verification_flags(chain, tip_height, Some(floor))?;
    Ok(Some(CoinEraStraddle {
        floor_word,
        floor,
        spend_height,
    }))
}

/// The outcome of judging one input across the two protocol eras its unproven
/// source could sit in ([`judge_across_eras`]).
pub(crate) enum AcrossEras {
    /// A single result to surface, with the total work charged across the runs
    /// performed: the eras agreed on a verdict, or one declined on a local
    /// resource (a decline is surfaced, never reconciled against a verdict).
    Resolved {
        /// The result to answer.
        result: Result<InputVerified, InputRefusal>,
        /// The work charged across the runs performed (the sum when both ran).
        work_spent: u64,
    },
    /// The eras disagree on the verdict: the source coin's era could not be
    /// settled from what the verifier holds. Never a take.
    Unsettled {
        /// The work charged across both runs.
        work_spent: u64,
    },
}

/// Judges one input under the spend-era word and the floor-era word and
/// reconciles their results (#1793): both eras verify, or both refuse with a
/// verdict, resolves to the spend-era result; either era declines on a local
/// resource resolves to that decline (a decline is not a verdict); a verdict
/// disagreement is [`AcrossEras::Unsettled`], never a take. `run` performs one
/// evaluation under a word; the total charged is the sum of the runs performed
/// (the spend-era run alone when it declines before the floor run).
pub(crate) fn judge_across_eras(
    spend_word: ScriptFlags,
    floor_word: ScriptFlags,
    mut run: impl FnMut(ScriptFlags) -> Judged,
) -> AcrossEras {
    let spend = run(spend_word);
    if is_decline(&spend.result) {
        return AcrossEras::Resolved {
            result: spend.result,
            work_spent: spend.work_spent,
        };
    }
    let floor = run(floor_word);
    let work_spent = spend.work_spent.saturating_add(floor.work_spent);
    if is_decline(&floor.result) {
        return AcrossEras::Resolved {
            result: floor.result,
            work_spent,
        };
    }
    // Both runs reached a verdict (or the same pre-evaluation refusal, which is
    // era-independent and so identical): agreement resolves to the spend-era
    // result, a disagreement cannot be settled.
    if spend.result.is_ok() == floor.result.is_ok() {
        AcrossEras::Resolved {
            result: spend.result,
            work_spent,
        }
    } else {
        AcrossEras::Unsettled { work_spent }
    }
}

/// A local-budget decline (never a verdict): surfaced as is, not reconciled.
fn is_decline(result: &Result<InputVerified, InputRefusal>) -> bool {
    matches!(result, Err(InputRefusal::Declined(_)))
}
