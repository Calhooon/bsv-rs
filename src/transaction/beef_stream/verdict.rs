//! What a reading comes to: [`SpendRefusal`], [`MiningCheck`], `Folded`, [`Stop`], [`Verdict`], moved unchanged from `beef_stream.rs` (#1187).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;

use super::cursor_tip::{RawEntry, RawProof};
use super::{Element, Hash32, Kind, ReaderDecline, Reason, Refusal};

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
    /// An input value or running input total outside the sibling's `MoneyRange`.
    InputValueOutOfRange,
    /// An exact P2SH output template in a regular transaction mined after Genesis.
    /// The rule reads the next block's height even when every proven ancestor of
    /// the transaction lies below the Genesis height. A transaction mined below
    /// that height is presented with its proof.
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
    /// A proven confiscation transaction's output has not matured for the next
    /// block. The node holds a confiscation transaction's outputs for
    /// `CONFISCATION_MATURITY` (1000) blocks, as it holds a coinbase's for 100;
    /// a spend before then is refused as a transaction judgment on the bytes
    /// and the tip, the depth read as the coinbase's is.
    PrematureConfiscation {
        /// The confiscation maker's verified block height; named at the
        /// spending input.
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
            | Self::PrematureCoinbase { .. }
            | Self::PrematureConfiscation { .. } => false,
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
            Self::NotJudged { input, cause } => {
                write!(f, "input {input} not judged: {cause}")
            }
            Self::ParentIsTxidOnly => write!(
                f,
                "the parent is a txid-only entry: its output is not in the BEEF"
            ),
            Self::OutputNotAvailable { vout } => {
                write!(f, "the parent has no unspent output at vout {vout}")
            }
            Self::Script(reason) => f.write_str(reason),
            // The interpreter's own sentence, from the one place it lives
            // (`ScriptResourceLimit`'s `Display`, #228).
            Self::Resource(limit) => limit.fmt(f),
            Self::CreatesValue => {
                write!(f, "the transaction's outputs are worth more than its inputs")
            }
            Self::InputValueOutOfRange => write!(
                f,
                "an input value or running input total is outside MoneyRange"
            ),
            Self::P2shOutput { vout } => write!(
                f,
                "an exact P2SH output template at vout {vout} in a regular transaction mined after Genesis"
            ),
            Self::NonFinal { lock_time } => write!(
                f,
                "the transaction is not final for mining in the next block under the supplied headers: lock_time {lock_time}"
            ),
            Self::PrematureCoinbase { height } => write!(
                f,
                "a proven coinbase output at height {height} has not matured for the next block"
            ),
            Self::PrematureConfiscation { height } => write!(
                f,
                "a proven confiscation output at height {height} has not matured for the next block"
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
    /// Confiscation-transaction maturity at the next block's height.
    ConfiscationMaturity,
}
}

/// What [`BeefIndex::fold_one`](super::BeefIndex::fold_one) came to.
pub(super) enum Folded {
    /// Paused before this input.
    Paused(u32),
    /// Held until a parent is in ([`Deferred`](super::deferred::Deferred)).
    Held,
    /// Folded in, and what waited on it woken.
    In,
}

/// Where the element a step folds came from (#91): left in hand by an earlier
/// call, or read by this one, with the pending the call began with, which a
/// decline of the element gives back so the cursor stands as it stood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Came {
    InHand,
    Read(Option<super::Pending>),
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
    /// The reader stopped at a bound its caller set
    /// ([`StreamMemoryBudget`](super::StreamMemoryBudget)): local policy, never
    /// invalid bytes and never an invalid spend. The index's public fold doors
    /// take no budget and never answer it, on a clone of a reader's index too.
    ReaderDeclined(ReaderDecline),
}

impl From<Refusal> for Stop {
    fn from(r: Refusal) -> Self {
        Self::Invalid(r)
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
    /// The reader stopped at a bound its caller set
    /// ([`StreamMemoryBudget`](super::StreamMemoryBudget)) before the reading
    /// ended. Local policy: the bytes are neither invalid nor valid by it, and
    /// the same bytes may read to their end under a larger budget.
    ReaderDeclined(ReaderDecline),
}

impl Verdict {
    /// The reading ended without a refusal. `false` is not "invalid": a
    /// decline ([`is_decline`](Self::is_decline)) is `false` too, a reading
    /// that stopped at a local bound or without its context before it reached
    /// a verdict on the bytes. A caller that sets a budget
    /// ([`StreamMemoryBudget`](super::StreamMemoryBudget)) asks `is_decline`
    /// first; [`Verdict::Invalid`] is the one verdict on the bytes' fault.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid { .. })
    }

    /// `true` when the reading stopped short of a verdict on the bytes: the
    /// caller's memory bound ([`Verdict::ReaderDeclined`]), missing mining
    /// context ([`Verdict::Unverifiable`]), the verifier's scope or work budget
    /// ([`Verdict::NotJudged`]), or a spend the evaluator declined on a local
    /// resource ([`SpendRefusal::is_decline`]). The BEEF is then neither valid
    /// nor invalid by this reading: supply what was missing or try under a
    /// larger budget. [`Verdict::Valid`], [`Verdict::Invalid`] and a spend
    /// refused on its merits answer `false`. One match names every arm, so an
    /// arm added here does not compile until it is classed.
    ///
    /// The two declines of a local resource differ in where they are carried:
    /// a script's resource limit belongs to one input, so it rides inside a
    /// spend's refusal ([`SpendRefusal::Resource`]); the reader's memory bound
    /// belongs to no spend, so it is an arm of its own
    /// ([`Verdict::ReaderDeclined`]). Both answer `true` here.
    ///
    /// ```
    /// use bsv_rs::transaction::beef_stream::{HeadersFn, StreamMemoryBudget};
    /// use bsv_rs::transaction::StreamVerifier;
    ///
    /// // A BEEF V2 frame with no BUMP and no transaction, under a budget.
    /// let bytes = [0x02, 0x00, 0xBE, 0xEF, 0x00, 0x00];
    /// let headers = HeadersFn(|_: u64, _: &[u8; 32]| false);
    /// let verdict = StreamVerifier::new(&bytes[..], headers, None)
    ///     .with_stream_memory_budget(StreamMemoryBudget::new().with_element_bytes(Some(1)))
    ///     .run()
    ///     .unwrap();
    /// assert!(verdict.is_valid() && !verdict.is_decline());
    /// ```
    #[must_use]
    pub fn is_decline(&self) -> bool {
        match self {
            Self::ReaderDeclined(_) | Self::Unverifiable { .. } | Self::NotJudged { .. } => true,
            Self::SpendRefused { why, .. } => why.is_decline(),
            Self::Valid { .. } | Self::Invalid { .. } => false,
        }
    }
}

impl From<Refusal> for Verdict {
    fn from(r: Refusal) -> Self {
        Self::Invalid {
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
            } => Self::Unverifiable {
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
            } => Self::NotJudged {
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
            } => Self::SpendRefused {
                offset,
                txid,
                input,
                why,
            },
            Stop::ReaderDeclined(decline) => Self::ReaderDeclined(decline),
        }
    }
}

/// The [`LastEntrySpend`] answer from a stream reader's state: the txid of the
/// last raw transaction folded, whether an element written before it entered
/// the same txid ([`last_raw_entered_earlier`](super::BeefIndex::last_raw_entered_earlier)),
/// and the candidate `(peeked txid, its earliest held spender, whether its
/// txid was already an entry)` recorded at the last raw transaction element
/// (bsv-rs#1296). The candidate's txid is the last raw transaction (the last
/// raw element read is the one with the greatest offset), so it answers for
/// [`last_raw`](super::BeefIndex::last_raw_txid).
///
/// When the last entry's txid was written before it, raw or txid-only, a
/// spender may have folded against the earlier entry and left no trace, so the
/// answer is [`LastEntryUndetermined::RepeatedLastEntry`]. When the candidate
/// does not cover the current last raw transaction (its txid differs, or no
/// candidate was recorded this reading), the last entry's spend relationship
/// is not available: a reader resumed from a [`Cursor`](super::Cursor) taken
/// after the last transaction folded does not carry the candidate, which is
/// read before the fold wakes its waiters, so it answers
/// [`LastEntrySpend::NotDetermined`] with [`LastEntryUndetermined::Resumed`]
/// rather than guess.
pub(super) fn last_entry_spend_of(
    last_raw: Option<Hash32>,
    entered_earlier: bool,
    candidate: Option<(Hash32, Option<Hash32>, bool)>,
) -> LastEntrySpend {
    let Some(last) = last_raw else {
        return LastEntrySpend::NoTransaction;
    };
    if entered_earlier {
        return LastEntrySpend::NotDetermined {
            reason: LastEntryUndetermined::RepeatedLastEntry,
        };
    }
    match candidate {
        Some((peeked, _, true)) if peeked == last => LastEntrySpend::NotDetermined {
            reason: LastEntryUndetermined::RepeatedLastEntry,
        },
        Some((peeked, Some(by), false)) if peeked == last => LastEntrySpend::UnprovenSpender {
            by: crate::transaction::Txid::from_wire_bytes(by),
        },
        Some((peeked, None, false)) if peeked == last => LastEntrySpend::NoUnprovenSpender,
        // The candidate does not cover the current last raw transaction: a
        // reader resumed past it (the candidate is read before the last
        // transaction's fold wakes its waiters and is not carried in the
        // cursor), so the relationship is not available here.
        _ => LastEntrySpend::NotDetermined {
            reason: LastEntryUndetermined::Resumed,
        },
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::beef_stream::LastEntrySpend;
/// Whether any UNPROVEN entry of a BEEF spends the bundle's last-written full
/// transaction.
///
/// That is the last entry written as a transaction, not as a txid alone.
/// The variant names carry this scope: only an unproven entry's inputs count
/// as a spend, so [`NoUnprovenSpender`](Self::NoUnprovenSpender) is not a
/// guarantee that nothing spends the last entry. A caller that must also rule
/// out a PROVEN spender (a confirmed entry that names the last-written
/// transaction as one of its inputs, which this answer does not reflect) names
/// the subject ([`from_beef`](crate::transaction::Transaction::from_beef) with
/// `Some(txid)`), uses Atomic BEEF
/// ([`from_atomic_beef`](crate::transaction::Transaction::from_atomic_beef)), or
/// checks the last-written transaction's own proof and chain state.
///
/// Since the reader accepts a BEEF in any entry order (bsv-rs#240), the last
/// entry is no longer guaranteed to be the bundle's dependency sink: another
/// entry of the same bundle may spend one of its outputs. This answer names
/// that relationship at the stream's end, so a caller that must know it keeps
/// no per-input source id to learn it.
///
/// # Which transaction
///
/// The answer concerns the last full transaction written (the stream's
/// [`Cursor::tip`](crate::transaction::beef_stream::Cursor); the whole-buffer
/// reader's last raw entry). That is the transaction
/// [`Transaction::from_beef`](crate::transaction::Transaction::from_beef) with
/// no txid returns from a non-Atomic BEEF (the TypeScript SDK's `fromAnyBeef`
/// "last entry" fallback) unless a txid-only entry is written after it: then
/// the answer still concerns the last full transaction, while a no-txid
/// `from_beef` targets the txid-only entry and refuses, so the answer is not
/// about the transaction that door would return. On an Atomic BEEF the answer
/// likewise concerns the last full transaction written, not the subject the
/// header names.
///
/// # When to read it
///
/// Read it after a reading that ended [`Valid`](crate::transaction::beef_stream::Verdict::Valid).
/// On any other verdict the reading stopped where it refused, so the answer
/// covers only the transactions folded before that point (a refusal ahead of
/// every full transaction answers [`NoTransaction`](Self::NoTransaction)). A
/// `Valid` verdict is NOT this answer: validity means the bundle is well
/// formed and its proofs check, never that the last (or any) entry is unspent.
///
/// # What a spend means here, and its bounds
///
/// Only an UNPROVEN entry's inputs count as a spend: an entry written in full
/// without a BUMP index. An entry whose proof vouches for its inputs does not
/// carry its input txids (bsv-rs#240), and the streaming reader resolves
/// spends against the unproven entries it already holds, so a PROVEN entry
/// that names the last-written transaction as one of its inputs is NOT
/// reflected: the readers answer [`NoUnprovenSpender`](Self::NoUnprovenSpender)
/// for it. A proven ancestor sits in every ordinary bundle (the funding
/// proof), so refusing to answer whenever one is present would answer nothing
/// useful.
///
/// Where a shape cannot be answered within the streaming reader's flat memory
/// the answer is [`NotDetermined`](Self::NotDetermined) by its type: a reader
/// resumed from a [`Cursor`](crate::transaction::beef_stream::Cursor) taken
/// after the last transaction folded
/// ([`Resumed`](LastEntryUndetermined::Resumed)), and a bundle in which the
/// last full transaction's txid is written before it, in full or as a txid
/// alone, where a spender may have folded against the earlier entry
/// ([`RepeatedLastEntry`](LastEntryUndetermined::RepeatedLastEntry)). A txid
/// alone written AFTER the last full transaction is no repeat.
///
/// On bundles of up to six entries generated from a small alphabet (raw
/// unproven, raw proven and txid-only entries, spend edges in every direction
/// against the wire order, a txid written more than once), every reader that
/// accepts a bundle (the whole-buffer reader read before a sort, and the
/// synchronous and asynchronous streaming readers with and without spend
/// checks) answers what the definition above answers
/// (`tests/beef_last_entry_spend_property_1296.rs`, 40,000 seeded cases).
///
/// Entry ORDER is not judged and no "ordered" mode is offered: the reference's
/// writers produce bundles whose entries are not in dependency order (0.8.1
/// dropped that refusal; `Transaction::to_beef` and the Go and TypeScript
/// writers), so a reader that refused on order would refuse honest bundles.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LastEntrySpend {
    /// No unproven entry of the bundle spends the last-written transaction. A
    /// proven entry that names it as an input is not reflected (see the bounds
    /// on proven entries above), so this is not a guarantee that nothing spends
    /// the last entry.
    NoUnprovenSpender,
    /// An unproven entry of the bundle spends the last-written transaction.
    UnprovenSpender {
        /// The earliest spender in wire order.
        by: crate::transaction::Txid,
    },
    /// The bundle carries no full transaction, so there is none to ask about.
    NoTransaction,
    /// The relationship cannot be determined within the reader's flat memory;
    /// the reader does not guess. The [`reason`](Self::NotDetermined::reason)
    /// names the shape.
    NotDetermined {
        /// Why the last entry's spend relationship is not available.
        reason: LastEntryUndetermined,
    },
}
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::beef_stream::LastEntryUndetermined;
/// Why [`LastEntrySpend::NotDetermined`] was answered.
///
/// It names a shape the streaming
/// reader cannot resolve in flat memory without keeping one record per entry,
/// which it does not (bsv-rs#1296). The reader never guesses a
/// [`NoUnprovenSpender`](LastEntrySpend::NoUnprovenSpender) for these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LastEntryUndetermined {
    /// The reader was resumed from a [`Cursor`](crate::transaction::beef_stream::Cursor)
    /// taken after the last-written transaction folded. The spend candidate is
    /// read before that transaction's fold wakes its waiters and is not carried
    /// in the cursor, so a resumed reader that does not read a later
    /// transaction cannot recover it. A single pass (no resume), or a resume
    /// whose remaining bytes carry the last-written transaction, answers
    /// without this. A reading paused inside a transaction's scripts
    /// ([`Timed::Paused`](crate::transaction::beef_stream::Timed)) answers
    /// `NotDetermined` too, with this reason unless the paused transaction's
    /// txid is the last one folded (then [`RepeatedLastEntry`](Self::RepeatedLastEntry)):
    /// its candidate is read and it has not folded yet.
    Resumed,
    /// The last full transaction's txid is written before it in the bundle,
    /// in full or as a txid alone. A spender of it may have folded against the
    /// earlier entry without being held, leaving no trace in the reader's flat
    /// state, so the reader does not assert it unspent. A txid alone written
    /// after it is no repeat.
    RepeatedLastEntry,
    /// The whole-buffer [`Beef`](crate::transaction::Beef)'s entries are not in
    /// the order they were read: it was sorted or edited (e.g. by
    /// [`verify_valid`](crate::transaction::Beef::verify_valid)), or it was
    /// built in memory (`Beef::new` and the merge doors) rather than read, so
    /// the last-WRITTEN transaction can no longer be told from the entry list.
    /// Ask on a BEEF in the order read (before a sort), or use the streaming
    /// reader, which tracks the last-written transaction by its wire position.
    NotInWireOrder,
}
}

/// What the last-entry answer reads of the index (bsv-rs#1296), moved from
/// `index.rs` (#91).
impl super::BeefIndex {
    /// The last raw transaction on the wire, a held one included, with its
    /// length and the verifier's fold-time proof decision (never derived
    /// again); the subject's entry its latest copy, as the in-memory index.
    pub(super) fn note_raw(&mut self, txid: &Hash32, offset: u64, length: u64, proof: RawProof) {
        let entry = RawEntry::new(*txid, offset, length, proof);
        let later = |held: Option<RawEntry>| held.is_none_or(|e| e.offset <= offset);
        if later(self.last_raw) {
            self.last_raw = Some(entry);
        }
        if self.subject == Some(*txid) && later(self.subject_entry) {
            self.subject_entry = Some(entry);
        }
    }

    /// The txid of the last raw transaction folded in (the bundle's
    /// last-written transaction), when one has been.
    pub(super) fn last_raw_txid(&self) -> Option<Hash32> {
        self.last_raw.map(|e| e.txid)
    }

    /// Whether `txid` is already an entry of the index, raw or txid-only
    /// (bsv-rs#1296): read when a raw transaction is peeked, so the last-entry
    /// answer can tell that the last-written txid was written before (a
    /// spender may have folded against the earlier entry without being held).
    pub(super) fn is_entered(&self, txid: &Hash32) -> bool {
        self.txs.contains_key(txid)
    }

    /// Whether the last raw transaction's txid was folded again from a copy
    /// written before it (bsv-rs#1296): a copy held for a parent when the last
    /// one was read, which the peek's [`is_entered`](Self::is_entered) cannot
    /// see, released and folded after the txid was entered.
    pub(super) fn last_raw_entered_earlier(&self) -> bool {
        self.last_raw
            .is_some_and(|last| self.last_raw_repeat == Some(last.txid))
    }

    /// The [`LastEntrySpend`] answer from this index
    /// and a reader's last candidate ([`last_entry_spend_of`]).
    pub(super) fn last_entry_spend(
        &self,
        candidate: Option<(Hash32, Option<Hash32>, bool)>,
    ) -> LastEntrySpend {
        last_entry_spend_of(
            self.last_raw_txid(),
            self.last_raw_entered_earlier(),
            candidate,
        )
    }

    /// The earliest transaction in wire order held to spend `parent`
    /// ([`Deferred::earliest_spender_of`](super::deferred::Deferred::earliest_spender_of)),
    /// read before `parent`'s fold wakes its waiters (bsv-rs#1296).
    pub(super) fn earliest_spender_of(&self, parent: &Hash32) -> Option<Hash32> {
        self.deferred.earliest_spender_of(parent)
    }

    /// The last-entry spend candidate at `element`, read BEFORE it folds and
    /// wakes its waiters (bsv-rs#1296): for a raw transaction, its txid, its
    /// earliest held spender and whether its txid was already an entry; `None` for
    /// any other element, so a caller leaves its current candidate. Both the
    /// synchronous and asynchronous readers record through this one peek.
    pub(super) fn candidate_for(
        &self,
        element: &Element,
    ) -> Option<(Hash32, Option<Hash32>, bool)> {
        match element {
            Element::Tx { txid, .. } => {
                Some((*txid, self.earliest_spender_of(txid), self.is_entered(txid)))
            }
            _ => None,
        }
    }
}
