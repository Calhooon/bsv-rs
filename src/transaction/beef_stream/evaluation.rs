//! Local script settings, absent from the cursor and reapplied on resume.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::io::{Read, Seek, SeekFrom};

use crate::block::ChainParams;
use crate::script::{NotJudgedCause, ScriptFlags, Word};
use crate::transaction::WorkBudget;

use super::index_bound::IndexBound;
use super::{
    referenced_outpoints, AsyncStreamVerifier, ChainTip, Hash32, Headers, StreamError,
    StreamVerifier, Verdict,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Evaluation {
    pub(super) work: WorkBudget,
    pub(super) memory: Option<usize>,
    pub(super) chain: Option<ChainParams>,
    /// The caller's spend height, read only when no tip is given (#1720).
    pub(super) spend_height: Option<u32>,
    /// The caller's index bound (#91).
    pub(super) index: IndexBound,
}

impl Evaluation {
    pub(super) const NONE: Self = Self {
        work: WorkBudget::NONE,
        memory: None,
        chain: None,
        spend_height: None,
        index: IndexBound::NONE,
    };

    /// The height of the block an unproven transaction would be mined in:
    /// the tip's height + 1, else the caller's spend height, else none (the
    /// latest era).
    pub(super) fn spend_height(&self, tip: Option<ChainTip>) -> Option<u64> {
        tip.map_or_else(
            || self.spend_height.map(u64::from),
            |t| Some(u64::from(t.height) + 1),
        )
    }

    pub(super) fn flags(
        &self,
        tip: Option<ChainTip>,
        source_height: Option<u64>,
    ) -> Result<Option<ScriptFlags>, NotJudgedCause> {
        if let Some(chain) = &self.chain {
            let source_height = source_height
                .map(|height| {
                    u32::try_from(height)
                        .map_err(|_| NotJudgedCause::SourceHeightOverflow { height })
                })
                .transpose()?;
            return match tip {
                Some(tip) => super::super::verification_flags::verification_flags(
                    chain,
                    Some(tip.height),
                    source_height,
                ),
                None => chain.word_for_input(Word::Standard, self.spend_height, source_height),
            }
            .map(Some);
        }
        Ok(None)
    }
}

impl<R: Read, H: Headers> StreamVerifier<R, H> {
    /// Selects the node's standard script word from these chain parameters,
    /// the headers' mining tip + 1 and each source's verified BUMP height.
    /// With no tip the spend height given by [`Self::with_spend_height`]
    /// applies, else the latest era in the parameters. An unproven source is
    /// judged under every protocol era its proven-floor interval touches,
    /// taken only when every era agrees it spends; a verdict disagreement is
    /// [`Verdict::NotJudged`] with [`NotJudgedCause::CoinEraUnsettled`]
    /// (#1793), never a take. Unsupported chain facts return
    /// [`Verdict::NotJudged`], with a typed cause, before script execution.
    ///
    /// Proven transactions still rely on their BUMP and run no script.
    /// Existing constructors without this builder keep SDK default evaluation.
    /// This is local configuration: reapply after every `resume`, including
    /// an in-memory cursor. Set it before stepping any transaction.
    #[must_use]
    pub fn with_chain_params(mut self, chain: ChainParams) -> Self {
        self.evaluation.chain = Some(chain);
        self
    }

    /// Sets the spend's height: the height of the block the unproven
    /// transactions would be mined in, the chain's tip height + 1.
    ///
    /// Read only when the headers answer no mining tip. It then chooses the
    /// era of each unproven transaction, as the tip's height + 1 does: the
    /// script word under [`Self::with_chain_params`], and the P2SH output
    /// rule. With a tip, the tip decides and this height is not read. It
    /// answers no mining check: finality and coinbase maturity still need a
    /// tip and are [`Verdict::Unverifiable`] without one, as with no height.
    /// Without either, the latest era the parameters know applies.
    ///
    /// This is local configuration, not cursor state: reapply it after every
    /// `resume`, as the chain's parameters are. Set it before stepping any
    /// transaction.
    #[must_use]
    pub fn with_spend_height(mut self, height: u32) -> Self {
        self.evaluation.spend_height = Some(height);
        self
    }
}

impl AsyncStreamVerifier {
    /// As [`StreamVerifier::with_spend_height`]: read only when the chain
    /// tracker answers no mining tip. Reapply after `resume` and set before
    /// feeding any transaction.
    #[must_use]
    pub fn with_spend_height(mut self, height: u32) -> Self {
        self.evaluation.spend_height = Some(height);
        self
    }

    /// As [`StreamVerifier::with_chain_params`], using the chain tracker's tip.
    /// Reapply after `resume` and set before feeding any transaction.
    #[must_use]
    pub fn with_chain_params(mut self, chain: ChainParams) -> Self {
        self.evaluation.chain = Some(chain);
        self
    }
}

/// Two-pass verification retaining only referenced output scripts, with the
/// node's standard word resolved inside the verifier.
///
/// The word is resolved from chain parameters,
/// the headers' tip and each source's verified BUMP height.
///
/// The no-tip and pre-Genesis rules are [`StreamVerifier::with_chain_params`]'s.
/// Structural, atomic, mining, value and resource checks are unchanged.
///
/// # Errors
/// Returns an I/O error if reading, seeking or rewinding the source fails;
/// byte and script refusals are returned as a [`Verdict`].
pub fn verify_stream_two_pass_with_chain_params<R: Read + Seek, H: Headers>(
    source: R,
    headers: H,
    subject: Option<Hash32>,
    chain: &ChainParams,
) -> std::io::Result<Verdict> {
    two_pass(source, headers, subject, Some(chain.clone()))
}

pub(super) fn two_pass<R: Read + Seek, H: Headers>(
    mut source: R,
    headers: H,
    subject: Option<Hash32>,
    chain: Option<ChainParams>,
) -> std::io::Result<Verdict> {
    let start = source.stream_position()?;
    let referenced = match referenced_outpoints(&mut source) {
        Ok(referenced) => referenced,
        Err(StreamError::Io(e)) => return Err(e),
        Err(StreamError::Refused(r)) => return Ok(r.into()),
        Err(StreamError::ReaderDeclined(d)) => return Ok(Verdict::ReaderDeclined(d)),
    };
    source.seek(SeekFrom::Start(start))?;
    let mut verifier = StreamVerifier::retaining(source, headers, subject, referenced);
    verifier.evaluation.chain = chain;
    verifier.run()
}
