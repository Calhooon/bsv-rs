//! What a reading comes to: [`SpendRefusal`], [`MiningCheck`], `Folded`, [`Stop`], [`Verdict`], moved unchanged from `beef_stream.rs` (#1187).

use std::fmt;

use super::{Hash32, Kind, Reason, Refusal};

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::beef_stream::SpendRefusal;
/// Why a spend was refused: a transaction judgment or a verifier decline,
/// never a rule about the BEEF's bytes or one of the twenty-eight [`Kind`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpendRefusal {
    /// The parent is a txid-only entry: its output is not in the BEEF.
    ParentIsTxidOnly,
    /// The parent has no unspent output at the index the input names: it
    /// never had one, or an earlier input of this BEEF spent it.
    OutputNotAvailable {
        /// The index.
        vout: u32,
    },
    /// The script interpreter refused the spend.
    Script(String),
    /// The evaluator declined on a LOCAL resource, never an invalid script.
    Resource(crate::script::ScriptResourceLimit),
    /// The transaction's outputs are worth more than its inputs.
    CreatesValue,
    /// An input value or running input total outside the sibling's MoneyRange.
    InputValueOutOfRange,
    /// An exact P2SH output template in a regular transaction mined after Genesis.
    P2shOutput {
        /// Output index, named at the output value field.
        vout: u32,
    },
    /// Not final for mining in the next block under the supplied headers.
    NonFinal {
        /// Transaction lock time, named at its leading byte.
        lock_time: u32,
    },
    /// A proven coinbase output has not matured for the next block.
    PrematureCoinbase {
        /// The coinbase's verified block height; named at the spending input.
        height: u64,
    },
    /// The input was not judged within the verifier's scope or local work budget.
    NotJudged {
        /// The index of the input whose verification stopped.
        input: u32,
        /// The typed scope, configuration or resource refusal.
        cause: crate::script::NotJudgedCause,
    },
}
}

impl SpendRefusal {
    /// `true` when this refusal is a DECLINE: the evaluator stopped at a local
    /// resource budget ([`SpendRefusal::Resource`]) or the input fell outside
    /// the verifier's scope or work budget ([`SpendRefusal::NotJudged`]), so
    /// the spend was not judged, valid or invalid. Every other arm is a
    /// verdict on the transaction and answers `false`. The same reading as
    /// [`Error::is_decline`](crate::Error::is_decline); one match names every
    /// arm, so an arm added here does not compile until it is classed.
    ///
    /// ```
    /// use bsv_rs::transaction::beef_stream::SpendRefusal;
    ///
    /// assert!(!SpendRefusal::CreatesValue.is_decline());
    /// ```
    #[must_use]
    pub fn is_decline(&self) -> bool {
        match self {
            Self::Resource(_) | Self::NotJudged { .. } => true,
            Self::ParentIsTxidOnly
            | Self::OutputNotAvailable { .. }
            | Self::Script(_)
            | Self::CreatesValue
            | Self::InputValueOutOfRange
            | Self::P2shOutput { .. }
            | Self::NonFinal { .. }
            | Self::PrematureCoinbase { .. } => false,
        }
    }
}

/// The refusal as one sentence (#213): the interpreter's words for a script,
/// the interpreter's resource sentence for a decline, each other arm its
/// rule. The texts are pinned (`tests/beef_stream.rs`,
/// `a_spend_refusal_prints_*`): a host matches typed variants and fields.
impl fmt::Display for SpendRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpendRefusal::NotJudged { input, cause } => {
                write!(f, "input {input} not judged: {cause}")
            }
            SpendRefusal::ParentIsTxidOnly => write!(
                f,
                "the parent is a txid-only entry: its output is not in the BEEF"
            ),
            SpendRefusal::OutputNotAvailable { vout } => {
                write!(f, "the parent has no unspent output at vout {vout}")
            }
            SpendRefusal::Script(reason) => f.write_str(reason),
            // The interpreter's own sentence, from the one place it lives
            // (`ScriptResourceLimit`'s `Display`, #228).
            SpendRefusal::Resource(limit) => limit.fmt(f),
            SpendRefusal::CreatesValue => {
                write!(f, "the transaction's outputs are worth more than its inputs")
            }
            SpendRefusal::InputValueOutOfRange => write!(
                f,
                "an input value or running input total is outside MoneyRange"
            ),
            SpendRefusal::P2shOutput { vout } => write!(
                f,
                "an exact P2SH output template at vout {vout} in a regular transaction mined after Genesis"
            ),
            SpendRefusal::NonFinal { lock_time } => write!(
                f,
                "the transaction is not final for mining in the next block under the supplied headers: lock_time {lock_time}"
            ),
            SpendRefusal::PrematureCoinbase { height } => write!(
                f,
                "a proven coinbase output at height {height} has not matured for the next block"
            ),
        }
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::beef_stream::MiningCheck;
/// A mining check that cannot be judged without header context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MiningCheck {
    /// Next-block transaction finality.
    Finality,
    /// Coinbase maturity at the next block's height.
    CoinbaseMaturity,
}
}

/// What [`BeefIndex::fold_one`] came to.
pub(super) enum Folded {
    /// Paused before this input.
    Paused(u32),
    /// Held until a parent is in ([`Deferred`]).
    Held,
    /// Folded in; `new` when its txid was not in the index before.
    In { txid: Hash32, new: bool },
}

/// What stops a step: invalid bytes, or a spend the interpreter refused.
///
/// `#[non_exhaustive]` since 0.9.0 (bsv-rs#240), as [`Kind`] and [`Reason`]
/// are: a `match` outside the crate ends in a wildcard arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Stop {
    /// The reader declined: missing context is never invalid bytes or an invalid spend.
    Unverifiable {
        /// Transaction or input offset.
        offset: u64,
        /// Spending transaction.
        txid: Hash32,
        /// Input, when named.
        input: Option<u32>,
        /// Check whose context is absent.
        check: MiningCheck,
    },
    /// The bytes are invalid; or, at the public [`BeefIndex::fold`](super::BeefIndex::fold) and
    /// [`BeefIndex::fold_bump`](super::BeefIndex::fold_bump) alone, the element handed to them disagrees
    /// with itself ([`Kind::ElementDisagrees`]): the caller's own record, no bytes.
    Invalid(Refusal),
    /// A spend was refused.
    Spend {
        /// The offset of the input (or of the transaction, for the value rule).
        offset: u64,
        /// The spending transaction.
        txid: Hash32,
        /// The input, when one input is named.
        input: Option<u32>,
        /// Why.
        why: SpendRefusal,
    },
}

impl From<Refusal> for Stop {
    fn from(r: Refusal) -> Self {
        Stop::Invalid(r)
    }
}

// ---------------------------------------------------------------------------
// The verdict
// ---------------------------------------------------------------------------

/// The verdict of a reading.
///
/// `#[non_exhaustive]` since 0.9.0 (bsv-rs#240), as [`Kind`] and [`Reason`]
/// are: a `match` outside the crate ends in a wildcard arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// A decline for missing mining context, never a transaction verdict.
    Unverifiable {
        /// Transaction or input offset.
        offset: u64,
        /// Spending transaction.
        txid: Hash32,
        /// Input, when named.
        input: Option<u32>,
        /// Check whose context is absent.
        check: MiningCheck,
    },
    /// Every element checked, every root carried.
    Valid {
        /// The subject the atomic rule was held to, if there was one.
        subject: Option<Hash32>,
        /// The roots checked, by BUMP position: block height and root (wire
        /// order).
        roots: Vec<(u64, Hash32)>,
    },
    /// The bytes are invalid: the offset of the byte and one of the twenty-eight
    /// kinds.
    Invalid {
        /// The stream offset of the byte the refusal names.
        offset: u64,
        /// The kind.
        kind: Kind,
        /// The kind with its data.
        reason: Reason,
    },
    /// The BEEF's bytes are well formed up to here and the interpreter
    /// refused a spend. Not one of the twenty-eight kinds: the verdict is the
    /// script's, on a transaction. `SpendRefusal::Resource` is a LOCAL
    /// evaluator decline: this spend was not judged invalid.
    SpendRefused {
        /// The offset of the input (or of the transaction, for the value
        /// rule).
        offset: u64,
        /// The spending transaction.
        txid: Hash32,
        /// The input, when one input is named.
        input: Option<u32>,
        /// Why.
        why: SpendRefusal,
    },
    /// The verifier stopped at its scope or local work budget; no transaction judgment.
    NotJudged {
        /// The offset of the input.
        offset: u64,
        /// The spending transaction.
        txid: Hash32,
        /// The index of the input whose verification stopped.
        input: u32,
        /// The typed scope, configuration or resource refusal.
        cause: crate::script::NotJudgedCause,
    },
}

impl Verdict {
    /// The reading ended without a refusal.
    pub fn is_valid(&self) -> bool {
        matches!(self, Verdict::Valid { .. })
    }
}

impl From<Refusal> for Verdict {
    fn from(r: Refusal) -> Self {
        Verdict::Invalid {
            offset: r.offset,
            kind: r.reason.kind(),
            reason: r.reason,
        }
    }
}

impl From<Stop> for Verdict {
    fn from(stop: Stop) -> Self {
        match stop {
            Stop::Unverifiable {
                offset,
                txid,
                input,
                check,
            } => Verdict::Unverifiable {
                offset,
                txid,
                input,
                check,
            },
            Stop::Invalid(r) => r.into(),
            Stop::Spend {
                offset,
                txid,
                why: SpendRefusal::NotJudged { input, cause },
                ..
            } => Verdict::NotJudged {
                offset,
                txid,
                input,
                cause,
            },
            Stop::Spend {
                offset,
                txid,
                input,
                why,
            } => Verdict::SpendRefused {
                offset,
                txid,
                input,
                why,
            },
        }
    }
}
