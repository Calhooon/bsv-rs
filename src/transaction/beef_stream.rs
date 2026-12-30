//! A BEEF of any size: the streaming reader.
//!
//! A valid BEEF is never refused for its size or its counts. A refusal is for
//! invalid bytes only, and names them: the offset of the byte and one of
//! twenty-six kinds, none of which is a size or a count (a twenty-seventh,
//! `ElementDisagrees`, is answered by the index's public fold doors alone, to an
//! element built or changed by hand, #1033; a twenty-eighth, `StepIsTransaction`,
//! BRC-240 section 3.2, refuses a proven path's step that decodes as a transaction).
//!
//! The specification is the Lean definition `BeefOfAnySize` of bsv-stack-lean
//! (`lean/BeefOfAnySize.lean`, its report `docs/p0/nl-1.md`), which states six
//! theorems about a reader that is a state machine over the elements of a
//! BEEF. This module is that reader over a byte source:
//!
//! - [`BeefDecoder`] cuts a byte stream into the header and the elements
//!   (the Lean's `cut` and `parseElement`, interleaved). It is fed slices and
//!   holds at most the one element it is building, so it serves a
//!   [`std::io::Read`] ([`BeefStream`]) and an asynchronous body
//!   ([`AsyncByteSource`], [`verify_stream_async`]) alike.
//! - [`BeefIndex`] is the reader's state (the Lean's `Index` and `fold`): the
//!   BUMPs by position, the txids their level 0 carries, the transactions by
//!   txid, the last raw transaction, and under a subject the txids each raw
//!   transaction's inputs name (the edges the atomic walk follows). One
//!   entry per element and one per level-0 txid, plus, only under a subject,
//!   32 bytes per input of a raw transaction (0.8.1, the Lean's `prevs`; an
//!   input is 41 bytes or more on the wire, so this too is linear in the
//!   bytes read); never a sibling hash, never a transaction's bytes after its
//!   step.
//! - A BEEF is valid whatever its order on the wire (bsv-rs#240): an
//!   unproven transaction an input of which names a txid the index does not
//!   hold yet is held by its index entry, never its raw bytes, until that
//!   txid is folded in, then folded in (in wire order); at the end one still
//!   held is refused,
//!   [`Kind::InputNamesNoElement`] at its input that names nothing. The
//!   whole-BEEF reader sorts before judging, as the reference does
//!   (`ts-stack@edf6e03 packages/sdk/src/transaction/Beef.ts:1054-1073`), so
//!   the two give one verdict. A BEEF in BRC-62's order (parents before
//!   children, `BRCs@5119a9b transactions/0062.md:72-74`, as every writer
//!   writes it) holds nothing; one written children first holds, per
//!   transaction read ahead of a parent, its txid and per input the
//!   outpoint and sequence, and with spends checked the unlocking scripts and
//!   the outputs (`deferred.rs`), under no bound: a valid BEEF is never
//!   refused for its size or its counts (the stack's charter,
//!   `bsv-stack-lean docs/charters/beef-of-any-size.md`).
//! - [`verify_stream`] is one pass: one step per element, each BUMP's root
//!   checked against the [`Headers`] as it streams, each unproven
//!   transaction's inputs resolved against the index (or held until they
//!   are) and executed against the parent output the index retained. The verdict is [`Verdict`].
//!   [`verify_stream_two_pass`] reads a source at rest twice and keeps only
//!   the outputs that are spent.
//! - [`Cursor`] is the state after `k` elements, serializable;
//!   [`StreamVerifier::resume`] over the rest of the stream yields the verdict
//!   of the whole.
//! - The scripts run under the caller's two LOCAL budgets per input, set on
//!   the reader and absent from the cursor ([`StreamVerifier::set_work_limit`],
//!   [`StreamVerifier::set_memory_limit`], `Transaction::verify`'s `memory_limit`,
//!   bsv-rs#373): no work bound and 32,000,000 bytes of memory
//!   by default. Work exhaustion is [`Verdict::NotJudged`]
//!   with [`crate::script::NotJudgedCause::WorkBudgetExceeded`] (#378); memory
//!   exhaustion is [`SpendRefusal::Resource`]. The reference's `verify` has
//!   no work bound; [`StreamVerifier::with_work_budget`] shares the counter
//!   of `Transaction::verify_with_work_budget` and `SpendParams::work_limit`.
//!   These are local policies, never invalid-script verdicts. The reader's
//!   own bound is the charter's: none, unless the caller sets one
//!   ([`StreamMemoryBudget`], [`Verdict::ReaderDeclined`], #91).
//!
//! # The format, at the pin
//!
//! BEEF: `BRCs@5119a9b transactions/0062.md:63-69` (the version word, nBUMPs,
//! the BUMPs, nTransactions, each raw transaction then the has-BUMP byte and
//! the index), `:172-191` (the validation; the soonest failure stops). BUMP:
//! `transactions/0074.md:50-68` (block height, tree height "max 64", the
//! levels, a leaf's offset, flags and hash). Atomic BEEF:
//! `transactions/0095.md:31-43,65-69`. The raw transaction:
//! `transactions/0012.md:15-41`. BEEF V2 and the txid-only entry:
//! `ts-stack@edf6e03 packages/sdk/src/transaction/BeefTx.ts:288-312`.
//!
//! # What is and is not the Lean's
//!
//! The twenty-six [`Kind`]s, the offsets and the order of the checks inside one
//! element are the Lean's. Things are outside it and say so in the type
//! ([`Kind::ElementDisagrees`], which no bytes reach, bsv-rs#1033; and
//! [`Kind::StepIsTransaction`], BRC-240 section 3.2):
//!
//! - Script execution and the value rule are the interpreter's verdict on a
//!   spend, not a rule about the BEEF's bytes (the Lean leaves them to the
//!   node). A spend that fails is [`Verdict::SpendRefused`], never one of the
//!   twenty-eight kinds. [`StreamVerifier::structure_only`] turns the spend
//!   checks off and leaves exactly the Lean's validity.
//!   Chain facts outside the live verifier's scope, or work beyond the local
//!   budget, yield [`Verdict::NotJudged`] with a typed cause and input index.
//! - Next-block mining context: P2SH's Genesis era, finality and coinbase
//!   maturity are spend checks. Missing finality or maturity context yields
//!   [`Verdict::Unverifiable`], a decline outside the Lean's byte validity.
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::transaction::beef_stream::{verify_stream, Verdict};
//!
//! let verdict = verify_stream(body, &headers, None)?;
//! match verdict {
//!     Verdict::Valid { subject, roots } => { /* every root was carried */ }
//!     Verdict::Invalid { offset, kind, .. } => { /* the byte and the kind */ }
//!     Verdict::SpendRefused { offset, why, .. } => { /* a spend said no */ }
//!     Verdict::Unverifiable { check, .. } => { /* supply the mining context */ }
//!     Verdict::NotJudged { input, cause, .. } => { /* scope or local work budget */ }
//!     Verdict::ReaderDeclined(decline) => { /* a memory bound the caller set */ }
//! }
//! ```
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use sha2::{Digest, Sha256};

use crate::primitives::{to_hex, SeededHashSet};
use crate::transaction::beef_tx::BEEF_V2;

/// A 32-byte digest in the order the wire carries it (a txid or a merkle
/// node; its display form is the bytes reversed, in hex).
pub use crate::primitives::Hash32;

/// The display form of a digest: the bytes reversed, in hex.
#[must_use]
pub fn display_hex(hash: &Hash32) -> String {
    let mut bytes = *hash;
    bytes.reverse();
    to_hex(&bytes)
}

mod ambiguous_length;
mod budget;
mod bump_root;
mod content;
pub(crate) use bump_root::bump_root;
pub(crate) use content::{check_transaction, no_transaction, MAX_MONEY};
mod cursor_ranges;
#[cfg(test)]
mod cursor_ranges_tests;
mod cursor_tip;
pub use cursor_tip::{CursorTip, TipProof};
use cursor_tip::{RawEntry, RawProof};
mod deferred;
mod door;
mod evaluation;
mod held_cursor;
#[cfg(test)]
mod not_judged_tests;
#[cfg(test)]
pub(super) mod proven_floor_1793_tests;
#[cfg(test)]
mod proven_floor_shapes_1793_tests;
mod reason;
mod rederive;
mod spends;
mod stream_error;
mod tip;
use budget::WorkSpent;
use deferred::{Deferred, TxFields};
pub use evaluation::verify_stream_two_pass_with_chain_params;
use evaluation::Evaluation;
use reason::truncated;
pub use reason::{Kind, Reason};
pub use tip::ChainTip;
mod atomic;
pub(crate) use atomic::{atomic_unreached, AtomicNode};
mod async_verifier;
pub use async_verifier::{verify_stream_async, AsyncByteSource, AsyncVerifyError};
mod cursor;
mod decoder;
mod element;
pub use element::{Bump, Element, InputRef, Leaf, Node, OutputRef, Refusal, Step, TxBody};
mod headers;
mod held;
#[cfg(test)]
mod held_tests;
pub use headers::{Headers, HeadersFn};
mod index;
mod index_bound;
mod memory_budget;
use memory_budget::ElementBound;
pub use memory_budget::{ReaderDecline, StreamMemoryBound, StreamMemoryBudget};
mod stream;
pub use stream::StreamError;
mod verdict;
use verdict::{Came, Folded};
pub use verdict::{
    LastEntrySpend, LastEntryUndetermined, MiningCheck, SpendRefusal, Stop, Verdict,
};
mod verifier;
pub use verifier::{
    referenced_outpoints, resume, verify_stream, verify_stream_structure, verify_stream_two_pass,
    Progress, Timed,
};

// ---------------------------------------------------------------------------
// The decoder
// ---------------------------------------------------------------------------

/// Where the frame stands between two elements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Nothing read: the version word is next.
    Head,
    /// Among the BUMPs.
    Bumps,
    /// Among the transactions.
    Txs,
}

/// The decoder's position between two elements: what a [`Cursor`] keeps of
/// the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Frame {
    /// The offset of the next byte.
    pos: u64,
    /// The elements yielded.
    k: u64,
    phase: Phase,
    version: u32,
    /// The atomic subject, when the prefix led.
    subject: Option<Hash32>,
    bumps_left: u64,
    txs_left: u64,
}

impl Frame {
    fn start() -> Self {
        Self {
            pos: 0,
            k: 0,
            phase: Phase::Head,
            version: 0,
            subject: None,
            bumps_left: 0,
            txs_left: 0,
        }
    }
}

/// The field the decoder reads next, and the element it is building: a
/// field of a BUMP holds the BUMP, a field of a transaction the transaction,
/// so no state reads an element it does not hold. Each field is typed by the
/// shape it is read in (a fixed width, a varint, a script), so each handler
/// matches the fields of its one shape and no other (#1320).
enum St {
    /// Between two elements: the frame decides what comes.
    Boundary,
    /// A field of the frame, no element in hand.
    Frame(FrameField),
    /// A field of a BUMP, the BUMP in hand.
    Bump(BumpField, BumpBuilder),
    /// A field of a transaction, the transaction in hand.
    Tx(TxField, TxBuilder),
    /// The frame is complete: a byte after it is a trailing byte.
    Done,
}

impl St {
    /// The field after a boundary, as the frame decides.
    fn following(frame: &Frame) -> Self {
        match frame.phase {
            Phase::Head => Self::Frame(FrameField::Fixed(FrameFixed::Word)),
            Phase::Bumps if frame.bumps_left > 0 => Self::Bump(
                BumpField::Varint(BumpVarint::Height),
                BumpBuilder {
                    offset: frame.pos,
                    block_height: 0,
                    tree_height: 0,
                    levels: Vec::new(),
                    open: Vec::new(),
                    leaves_left: 0,
                    leaf_at: 0,
                    leaf_offset: 0,
                    leaf_client: false,
                    offsets_seen: SeededHashSet::default(),
                },
            ),
            Phase::Bumps => Self::Frame(FrameField::Varint(FrameVarint::NTxs)),
            Phase::Txs if frame.txs_left > 0 => {
                if frame.version == BEEF_V2 {
                    Self::Frame(FrameField::Fixed(FrameFixed::V2Format))
                } else {
                    Self::begin_tx(frame.pos, None)
                }
            }
            Phase::Txs => Self::Done,
        }
    }

    /// A transaction begins at `offset`: its version is the field read next.
    fn begin_tx(offset: u64, bump_index: Option<u64>) -> Self {
        Self::Tx(
            TxField::Fixed(TxFixed::Version),
            TxBuilder {
                offset,
                bump_index,
                hasher: Sha256::new(),
                raw: Vec::new(),
                version: 0,
                inputs: Vec::new(),
                outputs: Vec::new(),
                ins_left: 0,
                outs_left: 0,
                in_at: 0,
                in_prev: [0u8; 32],
                in_vout: 0,
                script_start: 0,
                out_satoshis: 0,
                out_at: 0,
                txid: [0u8; 32],
                lock_time: 0,
            },
        )
    }
}

/// A field of the frame, by its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameField {
    Fixed(FrameFixed),
    Varint(FrameVarint),
}

/// A fixed-width field of the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameFixed {
    Word,
    Subject,
    Version,
    V2Format,
    StubTxid,
}

/// A varint of the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameVarint {
    NBumps,
    NTxs,
    V2Index,
}

/// A field of a BUMP, by its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BumpField {
    Fixed(BumpFixed),
    Varint(BumpVarint),
}

/// A fixed-width field of a BUMP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BumpFixed {
    TreeHeight,
    LeafFlag,
    LeafHash,
}

/// A varint of a BUMP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BumpVarint {
    Height,
    NLeaves,
    LeafOffset,
}

/// A field of a transaction, its frame bytes after it included, by its
/// shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxField {
    Fixed(TxFixed),
    Varint(TxVarint),
    /// A script: its bytes passed into the transaction as they arrive.
    Run(TxRun),
}

/// A fixed-width field of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxFixed {
    Version,
    InPrev,
    InVout,
    InSequence,
    OutValue,
    LockTime,
    V1Has,
}

/// A varint of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxVarint {
    NIn,
    InScriptLen,
    NOut,
    OutScriptLen,
    V1Index,
}

/// A script of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxRun {
    InScript,
    OutScript,
}

impl FrameFixed {
    /// The field's width in bytes.
    fn width(self) -> usize {
        match self {
            Self::Word | Self::Version => 4,
            Self::Subject | Self::StubTxid => 32,
            Self::V2Format => 1,
        }
    }
}

impl BumpFixed {
    /// The field's width in bytes.
    fn width(self) -> usize {
        match self {
            Self::TreeHeight | Self::LeafFlag => 1,
            Self::LeafHash => 32,
        }
    }
}

impl TxFixed {
    /// The field's width in bytes.
    fn width(self) -> usize {
        match self {
            Self::Version | Self::InVout | Self::InSequence | Self::LockTime => 4,
            Self::InPrev => 32,
            Self::OutValue => 8,
            Self::V1Has => 1,
        }
    }

    /// The field is part of the raw transaction, not of the frame after it:
    /// its bytes are hashed and kept.
    fn in_raw_tx(self) -> bool {
        self != Self::V1Has
    }
}

impl TxVarint {
    /// The field is part of the raw transaction, not of the frame after it:
    /// its bytes are hashed and kept.
    fn in_raw_tx(self) -> bool {
        self != Self::V1Index
    }
}

/// The BUMP under construction.
struct BumpBuilder {
    offset: u64,
    block_height: u64,
    tree_height: u8,
    /// The levels read whole.
    levels: Vec<Vec<Leaf>>,
    /// The leaves of the level being read.
    open: Vec<Leaf>,
    leaves_left: u64,
    leaf_at: u64,
    leaf_offset: u64,
    leaf_client: bool,
    offsets_seen: SeededHashSet<(u8, u64)>,
}

/// The transaction under construction.
struct TxBuilder {
    offset: u64,
    bump_index: Option<u64>,
    hasher: Sha256,
    raw: Vec<u8>,
    version: u32,
    inputs: Vec<InputRef>,
    outputs: Vec<OutputRef>,
    ins_left: u64,
    outs_left: u64,
    in_at: u64,
    in_prev: Hash32,
    in_vout: u32,
    script_start: usize,
    out_satoshis: u64,
    out_at: u64,
    txid: Hash32,
    lock_time: u32,
}

/// The frame and the elements of a BEEF, read from slices as they arrive.
///
/// The decoder never reads ahead of the element it is building and holds
/// nothing of the elements it has yielded. A count read from the stream
/// reserves nothing: the bytes it promises are either there or the refusal
/// names where they ran out.
pub struct BeefDecoder {
    frame: Frame,
    st: St,
    /// The bytes of the small field in hand.
    scratch: [u8; 32],
    have: usize,
    /// The offset of the leading byte of the field in hand.
    field_at: u64,
    /// The length of the script in hand, and what is left of it.
    run_len: u64,
    run_left: u64,
    /// Collecting (the whole-BEEF reader, bsv-rs#86): a transaction whose
    /// content is refused is yielded, its refusal kept here.
    collect: bool,
    deferred: Option<Refusal>,
    /// Terminal once it refuses: a decode call that returns a refusal keeps it
    /// here, and every later [`next`](BeefDecoder::next),
    /// [`next_raw`](BeefDecoder::next_raw) or [`finish`](BeefDecoder::finish)
    /// answers that same refusal and reads no more.
    poison: Option<Refusal>,
    /// The caller's bound on the element in hand, and its decline (#91).
    bound: ElementBound,
}

impl BeefDecoder {
    /// The refusal a terminal decoder answers again, or `Ok` while it may
    /// still read on.
    fn if_refused(&self) -> Result<(), Refusal> {
        self.poison.clone().map_or(Ok(()), Err)
    }

    /// Keeps `refusal` as the terminal state and answers it, so a later drive
    /// never reads past a refusal.
    fn refuse(&mut self, refusal: Refusal) -> Refusal {
        self.poison = Some(refusal.clone());
        refusal
    }
}

/// The elements of a BEEF from a [`Read`](std::io::Read), one at a time.
///
/// The stream holds one chunk of the source and the one element in hand. An
/// element handed out is the caller's; the stream keeps nothing of it.
pub struct BeefStream<R> {
    source: R,
    decoder: BeefDecoder,
    buf: Box<[u8]>,
    start: usize,
    end: usize,
    ended: bool,
}

// ---------------------------------------------------------------------------
// The index
// ---------------------------------------------------------------------------

/// An output a later input may spend: kept until it is spent, then dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Retained {
    satoshis: u64,
    script: door::Boxed<u8>,
}

/// The maturity gate a proven output-making transaction's outputs carry: a
/// coinbase matures 100 blocks on, a confiscation transaction 1000 (the node's
/// `COINBASE_MATURITY` and `CONFISCATION_MATURITY`, `consensus/consensus.h`). A
/// transaction that is both is held as a confiscation (the longer gate, so no
/// coin matures sooner than the node allows). It carries the verified block
/// height, read from the transaction's BUMP when it is folded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Matured {
    /// A proven coinbase, matured 100 blocks on.
    Coinbase(u64),
    /// A proven confiscation transaction, matured 1000 blocks on.
    Confiscation(u64),
}

impl Matured {
    /// The verified block height its outputs were made at.
    fn height(self) -> u64 {
        match self {
            Self::Coinbase(h) | Self::Confiscation(h) => h,
        }
    }
}

/// A transaction the index knows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TxEntry {
    /// The stream offset of its earliest entry.
    at: u64,
    /// The txids its inputs name, in input order, when it is raw and the
    /// index is held to a subject: the edges the atomic walk follows (the
    /// Lean's `prevs`, 0.8.1). Empty otherwise.
    prevs: door::Boxed<Hash32>,
    /// Its raw bytes were read (a txid-only entry leaves this false).
    raw: bool,
    /// The atomic walk's mark ([`atomic_unreached`]): false between walks,
    /// never stored.
    reached: bool,
    /// The maturity a proven output-making transaction's outputs carry when
    /// spends are checked: a proven coinbase's or a proven confiscation
    /// transaction's (its first output the `OP_FALSE OP_RETURN "cftx"` marker).
    /// No other transaction has one; an unproven confiscation transaction is
    /// declined at its fold before it is stored. Size-neutral with the former
    /// `Option<u64>`, so [`INDEX_TX_ENTRY_HEAP`] is unchanged.
    matured: Option<Matured>,
    /// Its unspent outputs by index, when spends are checked. A spent output
    /// is `None`; the whole table goes when the last one is spent.
    outputs: Option<door::Boxed<Option<Retained>>>,
    /// The outputs of the table still unspent: the table goes at zero, with
    /// no walk over it per spend (bsv-low #591). Derived; never stored.
    live: usize,
    /// Its merkle path proved a transaction of the ambiguous 64-byte length
    /// (CVE-2017-12842, `proof_ambiguity::classify_proof_claim`): the path is
    /// set aside and the era read reads no height from this source, so a spend
    /// of it is judged as an unproven source's. Only a raw entry carries the
    /// mark; its txid stays in `proven` (a BUMP does carry it), so a txid-only
    /// stub of it is still proven. The mark rides the cursor (the BSC6 flags
    /// byte's bit 0) across a resume.
    proof_set_aside: bool,
    /// The proven floor of an unproven raw entry when spends are checked (#1793): the BUMP position of the
    /// highest proven height among its parents and its unproven parents' floors, found once when the entry
    /// is written (a parent is always written before its child) and read in constant time by each spend of
    /// it ([`BeefIndex::proven_floor`]) while the index keeps its floors. `0` is no floor, `k` is position
    /// `k - 1`, [`FLOOR_UNKEPT`](spends::FLOOR_UNKEPT) a floor the next read walks. It sits in the padding
    /// of a 64-bit target's entry (72 bytes); on a 32-bit target the entry is 56 bytes where a 64-bit
    /// integer aligns to 8 (wasm32 among them) and 48 where it aligns to 4. Derived; never stored.
    floor: u32,
}

/// The heap one entry of the structure-check index's transaction map
/// ([`BeefIndex::txs`]) occupies: one hashbrown slot of a txid key and a
/// [`TxEntry`] value. The parse-side budget
/// ([`BeefParseBudget`](crate::transaction::BeefParseBudget)) charges this per
/// transaction it admits, a long-lived term that grows with the total of
/// transactions the index holds; it is read there, where a `const` assertion
/// fails the build if a growth in `TxEntry` pushes this size past the bound that
/// accounting assumes. `size_of` is evaluated for the build target.
pub(crate) const INDEX_TX_ENTRY_HEAP: usize = size_of::<(Hash32, TxEntry)>();

/// The reader's state: what it keeps of the elements it has read.
///
/// One entry per BUMP, one per transaction, and one per txid a BUMP carries
/// at level 0. When spends are checked, each transaction's unspent outputs
/// are kept until a later input spends them: every output in one pass (the
/// reader cannot know which will be spent), or only the outputs a first pass
/// named ([`BeefIndex::retaining`]). Never a sibling hash, never a
/// transaction's bytes after its step, and never an unlocking script save an
/// unproven transaction's read ahead of a parent, held by its index entry
/// (the outpoints and sequences, the unlocking scripts and the outputs, its
/// raw bytes dropped) until the parent is in (bsv-rs#240,
/// [`deferred`](Self::deferred)).
///
/// The tables are keyed by digests a stranger chose (a BUMP's leaves are not
/// hashed here), so they keep the standard library's keyed hasher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeefIndex {
    /// Height and root of each BUMP, by position.
    bumps: door::List<(u64, Hash32)>,
    /// Each level-0 txid and the earliest BUMP that carries it.
    proven: door::Table<Hash32, u64>,
    /// A txid carried again by a later BUMP.
    proven_again: door::Set<(Hash32, u64)>,
    /// For a txid carried by more than one BUMP, the greatest position in
    /// [`proven_again`](Self::proven_again): the LAST carrier the
    /// proven-source coin-height read takes, in O(1) with no scan of the set
    /// ([`note_later_carrier`](Self::note_later_carrier)). Kept only when the
    /// index checks spends (the read's only caller), beside `proven_again`
    /// wherever a pair enters it (the fold and a cursor load), and empty for
    /// every honest bundle (a txid confirms in at most one main-chain block).
    /// Counted in the ledger ([`held_bytes`](Self::held_bytes)) and bounded by
    /// `proven_again`; not serialized (a resume rebuilds it) and not in
    /// [`spec_size`](Self::spec_size), as the Lean model has no such table.
    proven_last: door::Table<Hash32, u64>,
    txs: door::Table<Hash32, TxEntry>,
    /// The last raw transaction: its txid, offset, serialized length and the
    /// verifier's fold-time proof decision (the one reading of the
    /// ambiguous-length rule), read back through [`Cursor::tip`].
    /// [`RawProof::NotRecorded`] for a cursor an earlier version wrote.
    last_raw: Option<RawEntry>,
    /// A txid folded a second time from a copy written before the last raw
    /// transaction while that txid was the last raw transaction's (a copy
    /// held for a parent and released after the later copy was read;
    /// bsv-rs#1296, [`StreamVerifier::last_entry_spend`]). One `Option`, never
    /// a table: it answers only while it names the last raw transaction.
    last_raw_repeat: Option<Hash32>,
    /// The atomic subject folded as a raw transaction (its latest copy, as
    /// `last_raw`), read through [`Cursor::subject`]; `None` until it is read.
    subject_entry: Option<RawEntry>,
    /// The atomic subject's txid (the caller's or the prefix's), set by
    /// [`BeefIndex::hold_to_subject`] so a fold can tell when it IS the subject.
    /// Not serialized: a resume reconstructs it from the cursor.
    subject: Option<Hash32>,
    /// A subject is known, so the atomic rule will be judged and each raw
    /// transaction's `prevs` are kept ([`BeefIndex::hold_to_subject`]).
    atomic: bool,
    /// The inputs of the raw transactions folded in, a repeat counted again:
    /// the Lean's `edges`, kept or not (a count, not a table).
    inputs: u64,
    steps: u64,
    work: u64,
    script_work: WorkSpent,
    check_spends: bool,
    /// A spend reads the kept floors ([`TxEntry::floor`]) in place of the
    /// walk (#1793): see [`BeefIndex::floors_off`]. Derived; never stored.
    floors_kept: bool,
    /// The outputs worth keeping, when a first pass named them: the outpoints
    /// the unproven inputs of the BEEF spend, less the ones spent so far.
    /// `None` keeps every output until it is spent.
    wanted: Option<door::Set<(Hash32, u32)>>,
    /// The transactions read ahead of a parent, held until it arrives
    /// (bsv-rs#240).
    deferred: Deferred,
    /// Outpoints the folded entries of the BEEF have spent, read to refuse a
    /// second spend of one coin ([`BeefIndex::judge_spends`] and its proven
    /// arm). In one pass it holds a spend whose maker is not a raw entry of the
    /// BEEF — a coin no raw entry carries, such as an external coin or one a
    /// txid-only entry makes — because a raw maker's own output carries the
    /// spent state; an entry's own coins leave the set as it folds. In two
    /// passes it holds every spend. A coin a raw entry of the BEEF makes is
    /// spent at most once through that output; metered through the ledger.
    /// Carried on a cursor by the BSC7 magic ([`Cursor::to_binary`]).
    spent: door::Set<(Hash32, u32)>,
    /// The retained outputs, their bytes and the edges, counted at each
    /// change of `txs` (#91). Derived; never stored.
    held: held::Held,
    /// What the collections above asked for and hold (#91). Derived; never stored.
    ledger: door::Ledger,
}

/// The outpoints the unproven transactions of a BEEF spend: what a first
/// pass over the stream learns, so that the verifying pass keeps the outputs
/// that will be spent and no others ([`referenced_outpoints`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Referenced(SeededHashSet<(Hash32, u32)>);

impl Referenced {
    /// The outpoints named.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// No outpoint is named.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

// ---------------------------------------------------------------------------
// The cursor
// ---------------------------------------------------------------------------

/// The reader's state after `k` elements: the frame's position, the index,
/// and nothing of the elements read.
///
/// A cursor is the verifier's own state. Its bytes are trusted as the state
/// they encode: keep them where the party sending the BEEF cannot write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    frame: Frame,
    index: BeefIndex,
    /// The subject the caller named.
    subject: Option<Hash32>,
    /// A reading paused inside a transaction: the frame and the index are
    /// the state before it, and this names it and the input reached.
    pending: Option<Pending>,
}

/// The transaction a paused reading stands in and the input it reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pending {
    /// The transaction's stream offset (its raw bytes' leading byte; the
    /// frame stands at the element's first byte, at or before it, or, for a
    /// transaction held for a parent and released, after the last element
    /// read, bsv-rs#240).
    offset: u64,
    txid: Hash32,
    /// The first input whose script has not run.
    input: u32,
}

/// The index and the subject: the half of the reader that judges, shared by
/// the reader over a [`Read`](std::io::Read) and the asynchronous one.
struct Judge {
    index: BeefIndex,
    /// The subject the caller named.
    subject: Option<Hash32>,
    /// The caller's subject was held against the prefix's.
    subject_checked: bool,
    /// A resumed reading's transaction paused inside, until it is read.
    resume_at: Option<Pending>,
}

/// The reader over a [`Read`](std::io::Read): one step per element, a cursor between any
/// two, and, under a budget, between two inputs of a transaction.
pub struct StreamVerifier<R, H> {
    source: BeefStream<R>,
    judge: Judge,
    headers: H,
    verdict: Option<Verdict>,
    /// The frame before the element in hand: after the last element folded.
    boundary: Frame,
    /// The transaction a pause left in hand and the input it reached.
    held: Option<(Element, u32)>,
    evaluation: Evaluation,
    /// The last raw transaction element read, the earliest entry held to spend
    /// it (if any), and whether its txid was already an entry, raw or
    /// txid-only, when it was read (bsv-rs#1296,
    /// [`StreamVerifier::last_entry_spend`]). Peeked before
    /// each raw transaction folds, so the last one's spenders are complete; one
    /// `Option`, never a per-input table.
    last_spend: Option<(Hash32, Option<Hash32>, bool)>,
}

/// The asynchronous reader: the decoder and the index between two chunks.
pub struct AsyncStreamVerifier {
    decoder: BeefDecoder,
    judge: Judge,
    evaluation: Evaluation,
    /// As [`StreamVerifier`]'s own (bsv-rs#1296,
    /// [`AsyncStreamVerifier::last_entry_spend`]).
    last_spend: Option<(Hash32, Option<Hash32>, bool)>,
    /// Terminal once a verdict is reached: a [`run`](AsyncStreamVerifier::run)
    /// that reaches a verdict keeps it here, and every later `run` answers that
    /// same verdict and reads no more, as the synchronous reader latches its
    /// verdict (#1512). A retryable error (the source or the header lookup)
    /// is not a verdict and is not kept here.
    verdict: Option<Verdict>,
    /// An element decoded but not yet folded: held here BEFORE its fold is
    /// awaited (its `from`, the input a resumed reading reached in it, beside
    /// it), so the next `run` re-asks the tracker and folds it, never
    /// re-decoding it, whether the pause was a retryable header-lookup error
    /// `run` returned or a `run` future dropped mid-fold and driven again
    /// (#1512, bsv-rs#1547); the read stays aligned either way.
    unfolded: Option<(Element, u32)>,
    /// Where the element in hand came from in the current `run` ([`Came`], #91).
    read_in_run: Came,
    /// The current chunk and the offset consumed in it (`chunk_at`), held here
    /// BEFORE each fold is awaited: a pause (a retryable error `run` returned,
    /// or a `run` future dropped mid-fold) resumes at the right byte rather
    /// than asking the source for the next chunk and losing the rest of this
    /// one (#1512, bsv-rs#1547). The whole chunk is kept by one move per
    /// chunk, never a copy per element, so a chunk of many elements stays
    /// linear.
    chunk: Option<Vec<u8>>,
    /// The bytes of [`chunk`](Self::chunk) already read.
    chunk_at: usize,
    /// The frame before the element in hand: after the last element folded, as
    /// [`StreamVerifier`]'s own boundary is. A [`cursor`](AsyncStreamVerifier::cursor)
    /// taken while an element is held for a retryable error (`unfolded`) stands
    /// here, before that element, with the input it reached, so a resume
    /// re-reads it rather than skipping it (#1512).
    boundary: Frame,
}
