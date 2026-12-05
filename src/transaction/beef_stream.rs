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
//!   bsv-rs#373): `None` uncapped. Work exhaustion is [`Verdict::NotJudged`]
//!   with [`crate::script::NotJudgedCause::WorkBudgetExceeded`] (#378); memory
//!   exhaustion is [`SpendRefusal::Resource`]. The reference's `verify` has
//!   no work bound; [`StreamVerifier::with_work_budget`] shares the counter
//!   of `Transaction::verify_with_work_budget` and `SpendParams::work_limit`.
//!   These are local policies, never invalid-script verdicts. The reader's
//!   own bound is the charter's.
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
//! }
//! ```

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::io::{Read, Seek};

use sha2::Sha256;

use crate::primitives::{saturating_usize, to_hex, Reader, SeededHashMap, SeededHashSet, Writer};

use super::chain_tracker::{ChainTracker, ChainTrackerError};
use super::proof_ambiguity::{classify_proof_claim, is_ambiguous_merkle_leaf, ProofClaim};

/// A 32-byte digest in the order the wire carries it (a txid or a merkle
/// node; its display form is the bytes reversed, in hex).
pub use crate::primitives::Hash32;

/// The display form of a digest: the bytes reversed, in hex.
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
use content::is_coinbase;
pub(crate) use content::{check_transaction, no_transaction, MAX_MONEY};
mod cursor_ranges;
#[cfg(test)]
mod cursor_ranges_tests;
mod cursor_tip;
pub use cursor_tip::{CursorTip, TipProof};
use cursor_tip::{RawEntry, RawProof};
mod deferred;
mod evaluation;
#[cfg(test)]
mod not_judged_tests;
mod reason;
mod rederive;
mod spends;
mod stream_error;
mod tip;
use budget::WorkSpent;
use deferred::{read_held, write_held, Deferred, TxFields};
pub use evaluation::verify_stream_two_pass_with_chain_params;
use evaluation::Evaluation;
pub use reason::{Kind, Reason};
pub use tip::ChainTip;
mod decoder;
pub use decoder::Step;
mod element;
pub use element::{Bump, Element, InputRef, Leaf, Node, OutputRef, Refusal, TxBody};
mod headers;
pub use headers::{Headers, HeadersFn};
mod stream;
pub use stream::StreamError;
mod verdict;
use verdict::Folded;
pub use verdict::{MiningCheck, SpendRefusal, Stop, Verdict};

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

/// The field the decoder reads next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    /// Between two elements: the frame decides what comes.
    Boundary,
    Word,
    Subject,
    Version,
    NBumps,
    BumpHeight,
    TreeHeight,
    NLeaves,
    LeafOffset,
    LeafFlag,
    LeafHash,
    NTxs,
    V2Format,
    V2Index,
    StubTxid,
    TxVersion,
    NIn,
    InPrev,
    InVout,
    InScriptLen,
    InScript,
    InSequence,
    NOut,
    OutValue,
    OutScriptLen,
    OutScript,
    LockTime,
    V1Has,
    V1Index,
    Done,
}

/// The shape of a field.
enum Field {
    /// Exactly this many bytes, at most 32.
    Fixed(usize),
    /// A varint.
    Varint,
    /// A script: this many bytes, passed into the element as they arrive.
    Run,
}

impl St {
    fn field(self) -> Field {
        match self {
            St::Word | St::Version | St::TxVersion | St::InVout | St::InSequence | St::LockTime => {
                Field::Fixed(4)
            }
            St::Subject | St::LeafHash | St::StubTxid | St::InPrev => Field::Fixed(32),
            St::TreeHeight | St::LeafFlag | St::V2Format | St::V1Has => Field::Fixed(1),
            St::OutValue => Field::Fixed(8),
            St::InScript | St::OutScript => Field::Run,
            _ => Field::Varint,
        }
    }

    /// The field is part of a raw transaction: its bytes are hashed and kept.
    fn in_raw_tx(self) -> bool {
        matches!(
            self,
            St::TxVersion
                | St::NIn
                | St::InPrev
                | St::InVout
                | St::InScriptLen
                | St::InScript
                | St::InSequence
                | St::NOut
                | St::OutValue
                | St::OutScriptLen
                | St::OutScript
                | St::LockTime
        )
    }
}

/// The BUMP under construction.
struct BumpBuilder {
    offset: u64,
    block_height: u64,
    tree_height: u8,
    levels: Vec<Vec<Leaf>>,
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
    bump: Option<BumpBuilder>,
    tx: Option<TxBuilder>,
    /// Collecting (the whole-BEEF reader, bsv-rs#86): a transaction whose
    /// content is refused is yielded, its refusal kept here.
    collect: bool,
    deferred: Option<Refusal>,
}

/// The elements of a BEEF from a [`Read`], one at a time.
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
    script: Box<[u8]>,
}

/// A transaction the index knows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TxEntry {
    /// The stream offset of its earliest entry.
    at: u64,
    /// The txids its inputs name, in input order, when it is raw and the
    /// index is held to a subject: the edges the atomic walk follows (the
    /// Lean's `prevs`, 0.8.1). Empty otherwise.
    prevs: Box<[Hash32]>,
    /// Its raw bytes were read (a txid-only entry leaves this false).
    raw: bool,
    /// The atomic walk's mark ([`atomic_unreached`]): false between walks,
    /// never stored.
    reached: bool,
    /// Verified height of a proven coinbase; no other transaction has one.
    coinbase_height: Option<u64>,
    /// Its unspent outputs by index, when spends are checked. A spent output
    /// is `None`; the whole table goes when the last one is spent.
    outputs: Option<Box<[Option<Retained>]>>,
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
}

/// The unspent outputs of a table.
fn live_of(outputs: &Option<Box<[Option<Retained>]>>) -> usize {
    outputs
        .as_ref()
        .map_or(0, |o| o.iter().filter(|slot| slot.is_some()).count())
}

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
    bumps: Vec<(u64, Hash32)>,
    /// Each level-0 txid and the earliest BUMP that carries it.
    proven: SeededHashMap<Hash32, u64>,
    /// A txid carried again by a later BUMP.
    proven_again: SeededHashSet<(Hash32, u64)>,
    txs: SeededHashMap<Hash32, TxEntry>,
    /// The last raw transaction: its txid, offset, serialized length and the
    /// verifier's fold-time proof decision (the one reading of the
    /// ambiguous-length rule), read back through [`Cursor::tip`].
    /// [`RawProof::NotRecorded`] for a cursor an earlier version wrote.
    last_raw: Option<RawEntry>,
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
    /// The outputs worth keeping, when a first pass named them: the outpoints
    /// the unproven inputs of the BEEF spend, less the ones spent so far.
    /// `None` keeps every output until it is spent.
    wanted: Option<SeededHashSet<(Hash32, u32)>>,
    /// The transactions read ahead of a parent, held until it arrives
    /// (bsv-rs#240).
    deferred: Deferred,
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

impl BeefIndex {
    /// An empty index that checks spends.
    pub fn new() -> Self {
        Self::with_spend_checks(true)
    }

    /// An empty index for the BEEF's structure alone: the Lean's validity.
    pub fn structure_only() -> Self {
        Self::with_spend_checks(false)
    }

    fn with_spend_checks(check_spends: bool) -> Self {
        Self {
            bumps: Vec::new(),
            proven: SeededHashMap::default(),
            proven_again: SeededHashSet::default(),
            txs: SeededHashMap::default(),
            last_raw: None,
            subject_entry: None,
            subject: None,
            atomic: false,
            inputs: 0,
            steps: 0,
            work: 0,
            script_work: WorkSpent::default(),
            check_spends,
            wanted: None,
            deferred: Deferred::default(),
        }
    }

    /// An empty index that checks spends and keeps only the outputs
    /// `referenced` names. With the set a first pass over the same stream
    /// gave, the verdict is the verdict of [`BeefIndex::new`]; with any other
    /// set an output a spend needs may be missing, which refuses the spend
    /// and never accepts one.
    pub fn retaining(referenced: Referenced) -> Self {
        let mut index = Self::with_spend_checks(true);
        index.wanted = Some(referenced.0);
        index
    }

    /// The outpoints still waited for, when a first pass named them.
    pub fn wanted_outpoints(&self) -> Option<u64> {
        self.wanted.as_ref().map(|w| w.len() as u64)
    }

    /// The elements folded in.
    pub fn steps(&self) -> u64 {
        self.steps
    }

    /// Keeps what the atomic rule needs: the txids each raw transaction's
    /// inputs name, the edges of the subject's graph (0.8.1). The readers
    /// call it when a subject is known (the caller's, or the prefix's once
    /// the header is read), before the first element; a transaction folded
    /// without it carries no edges, so [`finish`](Self::finish) under a
    /// subject reaches less and refuses more, never accepts wrongly. The
    /// readers set the `subject` field beside it so a fold can tell when it IS
    /// the subject ([`Cursor::subject`]).
    pub fn hold_to_subject(&mut self) {
        self.atomic = true;
    }

    /// The entries the index holds: one per BUMP, one per transaction, one
    /// per (level-0 txid, BUMP) pair, and, under a subject, one per input of
    /// a raw transaction (its edge, 41 bytes or more on the wire).
    pub fn entries(&self) -> u64 {
        let edges: usize = self.txs.values().map(|e| e.prevs.len()).sum();
        (self.bumps.len() + self.proven.len() + self.proven_again.len() + self.txs.len() + edges)
            as u64
    }

    /// The Lean's `Index.size` for this state: its index keeps a BUMP's
    /// level-0 txids twice (the BUMP's own set and the proven set) and one
    /// edge per input of every raw transaction read, a repeat's again, with
    /// or without a subject (0.8.1). So this is the BUMPs, the transactions,
    /// the (level-0 txid, BUMP) pairs, the distinct proven txids once more,
    /// and the inputs counted. The bound `memory_bounded_per_element` is
    /// stated on this number; this index keeps the edges only under a
    /// subject, and a repeat's once. The sum saturates at `u64::MAX`.
    pub fn spec_size(&self) -> u64 {
        let tables = self.bumps.len() + 2 * self.proven.len() + self.proven_again.len();
        ((tables + self.txs.len()) as u64).saturating_add(self.inputs)
    }

    /// The Lean cost model's count for the elements folded in: one unit per
    /// byte, per table operation and per hash (`Parsed.cost`). A count, for
    /// comparison with the Lean's rows; not a measurement.
    pub fn model_work(&self) -> u64 {
        self.work
    }

    /// The outputs kept for later inputs, and their script bytes.
    pub fn retained_outputs(&self) -> (u64, u64) {
        let mut count = 0u64;
        let mut bytes = 0u64;
        for entry in self.txs.values() {
            for out in entry.outputs.iter().flat_map(|o| o.iter()).flatten() {
                count += 1;
                bytes += out.script.len() as u64;
            }
        }
        (count, bytes)
    }

    /// The transactions held for a parent not read yet (bsv-rs#240), and
    /// the bytes their index entries hold: none for a BEEF in BRC-62's order
    /// (parents before children); for one written children first, at most
    /// every unproven transaction read, by its entry (56 bytes, 48 per
    /// input, and with spends checked 8, the unlocking scripts and 16 per
    /// output with its script), until its parents are in.
    pub fn deferred(&self) -> (u64, u64) {
        (self.deferred.held.len() as u64, self.deferred.bytes)
    }

    /// The roots checked, by BUMP position: height and root (wire order).
    pub fn roots(&self) -> &[(u64, Hash32)] {
        &self.bumps
    }

    /// BUMP `index` carries `txid` at level 0.
    fn bump_carries(&self, index: u64, txid: &Hash32) -> bool {
        self.proven.get(txid) == Some(&index) || self.proven_again.contains(&(*txid, index))
    }

    /// Whether the source `txid` is a raw transaction of the ambiguous 64-byte
    /// length whose path was set aside (CVE-2017-12842): its era read reads no
    /// height, so a spend that follows it is judged as an unproven source's.
    /// Its txid still sits in `proven` (a BUMP carries it), so a txid-only stub
    /// of it stays proven and only the era read consults this.
    pub(super) fn source_set_aside(&self, txid: &Hash32) -> bool {
        self.txs.get(txid).is_some_and(|e| e.proof_set_aside)
    }

    /// [`fold`](Self::fold) for an element this crate's decoder yielded (the Lean's `fold`): its
    /// root, its txid and its body trusted as computed while the bytes passed, where the public
    /// door works them out again (#1033, `rederive.rs`). On a refusal the index is unchanged.
    pub(crate) fn fold_decoded<H: Headers + ?Sized>(
        &mut self,
        element: &Element,
        headers: &H,
    ) -> Result<(), Stop> {
        match element {
            Element::Bump(bump) => {
                let carried = headers.carries(bump.block_height, &bump.root);
                self.fold_bump_decoded(bump, carried)
            }
            other => self.fold_checked(other, headers.mining_tip()),
        }
    }

    /// [`fold_bump`](Self::fold_bump) for a decoder's BUMP, its root trusted.
    pub(crate) fn fold_bump_decoded(&mut self, bump: &Bump, carried: bool) -> Result<(), Stop> {
        if !carried {
            return Err(Refusal::new(
                bump.offset,
                Reason::RootNotCarried {
                    height: bump.block_height,
                    root: bump.root,
                },
            )
            .into());
        }
        bump_root(bump.offset, &bump.levels, true)?; // a proven txid's own-path step (BRC-240 3.2)
        let position = self.bumps.len() as u64;
        self.bumps.push((bump.block_height, bump.root));
        let mut hashed = 0u64;
        for txid in bump.proven() {
            hashed += 1;
            match self.proven.get(txid) {
                None => {
                    self.proven.insert(*txid, position);
                }
                Some(earliest) if *earliest != position => {
                    self.proven_again.insert((*txid, position));
                }
                Some(_) => {}
            }
        }
        let leaves: u64 = bump.levels.iter().map(|l| l.len() as u64).sum();
        let walk = 2 * leaves + 6 * bump.levels.len() as u64 * hashed;
        self.count_fold(bump.wire_len.saturating_add(walk + 1 + 2 * hashed));
        Ok(())
    }

    /// A transaction or a txid-only entry, and every held transaction it
    /// releases (bsv-rs#240), in wire order.
    fn fold_checked(&mut self, element: &Element, tip: Option<ChainTip>) -> Result<(), Stop> {
        let evaluation = Evaluation::NONE;
        self.fold_checked_from(element, 0, &mut || false, &evaluation, tip)
            .map(|paused| debug_assert!(paused.is_none(), "a budget never spent"))?;
        while self
            .release_one(0, &mut || false, &evaluation, tip)?
            .is_some()
        {}
        Ok(())
    }

    /// [`fold_checked`](Self::fold_checked) with the scripts run from input
    /// `from` and `spent` asked between inputs. `Ok(Some(i))` is a pause
    /// before input `i`: the index is unchanged.
    ///
    /// An unproven transaction an input of which names a txid the index does
    /// not hold yet is held ([`Deferred`], bsv-rs#240) and folded in when the
    /// last such txid is: a BEEF is valid whatever its order on the wire.
    /// The transactions an element releases are left ready, and the readers
    /// fold them in one per step ([`release_one`](Self::release_one)), in
    /// wire order, under the caller's budget, before the next element.
    fn fold_checked_from(
        &mut self,
        element: &Element,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Option<u32>, Stop> {
        match self.fold_one(element, from, spent, evaluation, tip)? {
            Folded::Paused(input) => return Ok(Some(input)),
            Folded::In { txid, new: true } => self.deferred.wake(&txid),
            Folded::Held | Folded::In { new: false, .. } => {}
        }
        Ok(None)
    }

    /// One element folded in, or held ([`Folded`]).
    fn fold_one(
        &mut self,
        element: &Element,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Folded, Stop> {
        match element {
            Element::Bump(_) => unreachable!("a BUMP is folded with its header answer"),
            Element::TxidOnly { offset, txid } => self.fold_txid_only(*offset, txid),
            Element::Tx {
                offset,
                txid,
                bump_index,
                body,
            } => {
                // CVE-2017-12842 (the fourth way): a transaction whose
                // serialized length equals a merkle inner node's (two
                // concatenated child hashes) has a txid that cannot be told
                // from one, so its BUMP is not used as proof. The claim's
                // consistency is judged through the one shared order
                // (`classify_proof_claim`): the as-written index, WHATEVER the
                // entry's length, so a 64-byte entry's false claim is refused
                // here as any entry's is (`BumpIndexNamesNoBump`,
                // `TxidNotInBump`), BEFORE the ambiguous-length rule sets a
                // consistent 64-byte entry aside. The entry set aside is judged
                // as an unproven transaction, exactly as if it carried no BUMP
                // index: its inputs must name transactions of this BEEF (held
                // until they are in, refused at the end if they never are) and
                // its spends are checked. The structure reader applies the same
                // rule, so both readers agree. The verify folds the as-written
                // index (`BeefDecoder::next_raw`); the index external element
                // readers see answers through the rule.
                let as_written = *bump_index;
                // An index past `usize` names no BUMP, saturated so the range
                // check refuses it, as the collecting reader reads it
                // (`beef/collect.rs`).
                let bump_index: Option<u64> = match classify_proof_claim(
                    as_written.map(saturating_usize),
                    self.bumps.len(),
                    body.raw.len(),
                    |index| self.bump_carries(index as u64, txid),
                ) {
                    ProofClaim::IndexOutOfRange => {
                        return Err(Refusal::new(
                            *offset,
                            Reason::BumpIndexNamesNoBump {
                                index: as_written.unwrap_or(0),
                            },
                        )
                        .into());
                    }
                    ProofClaim::NotCarried => {
                        return Err(Refusal::new(
                            *offset,
                            Reason::TxidNotInBump {
                                index: as_written.unwrap_or(0),
                                txid: *txid,
                            },
                        )
                        .into());
                    }
                    ProofClaim::SetAside => None,
                    ProofClaim::Unclaimed => None,
                    ProofClaim::Proven => as_written,
                };
                // Hand-built elements obey the decoder's mining byte checks
                // in the same order, even when the index has seen this txid.
                check_transaction(*offset, &body.inputs, &body.outputs, bump_index)?;
                // The Lean's `checkTx`: with a BUMP index, the BUMP carries
                // the txid (judged above) and its proof vouches for the inputs;
                // without one, each input names a transaction of this BEEF,
                // folded in ahead of it (bsv-rs#240: one read ahead of a parent
                // is held until the parent is in, and refused at the end if it
                // never is).
                match bump_index {
                    Some(_index) => {}
                    None if self.held_for_a_parent(*offset, txid, body) => return Ok(Folded::Held),
                    None => {}
                }
                let coinbase = is_coinbase(&body.inputs);
                self.fold_tx(
                    *offset, txid, bump_index, coinbase, body, from, spent, evaluation, tip,
                )
            }
        }
    }

    /// A txid-only entry: a BUMP of the BEEF proves it.
    fn fold_txid_only(&mut self, offset: u64, txid: &Hash32) -> Result<Folded, Stop> {
        if !self.proven.contains_key(txid) {
            return Err(Refusal::new(offset, Reason::StubNotProven { txid: *txid }).into());
        }
        let new = !self.txs.contains_key(txid);
        self.txs.entry(*txid).or_insert(TxEntry {
            at: offset,
            prevs: Box::default(),
            raw: false,
            reached: false,
            coinbase_height: None,
            outputs: None,
            live: 0,
            proof_set_aside: false,
        });
        self.count_fold(32 + 3);
        Ok(Folded::In { txid: *txid, new })
    }

    /// An unproven transaction whose inputs resolve, or a proven one, folded
    /// in from its fields: read in order ([`TxBody`]) or released from the
    /// held set ([`HeldTx`]), one fold for both.
    #[allow(clippy::too_many_arguments)] // The element's frame fields and its resumed spend.
    fn fold_tx<T: TxFields>(
        &mut self,
        offset: u64,
        txid: &Hash32,
        bump_index: Option<u64>,
        coinbase: bool,
        body: &T,
        from: u32,
        spent: &mut dyn FnMut() -> bool,
        evaluation: &Evaluation,
        tip: Option<ChainTip>,
    ) -> Result<Folded, Stop> {
        // A transaction read before was judged then; its bytes are the same
        // bytes.
        let seen = self.txs.get(txid).is_some_and(|e| e.raw);
        let n_inputs = body.input_count();
        if self.check_spends && !seen {
            if bump_index.is_none() {
                // [SRC] sibling@87f0461 Properties/P2SH.lean:198-204. Without
                // chain parameters the default path reads the tip's Genesis
                // height, mainnet's without a tip.
                let genesis_height = evaluation.chain.as_ref().map_or_else(
                    || {
                        tip.map_or(crate::block::ChainParams::mainnet().genesis_height, |t| {
                            t.genesis_height
                        })
                    },
                    |chain| chain.genesis_height,
                );
                if tip.is_none_or(|t| u64::from(t.height) + 1 >= u64::from(genesis_height)) {
                    for vout in 0..body.output_count() {
                        let (at, _, script) = body.output(vout);
                        if script.len() == 23
                            && script[0] == 0xa9
                            && script[1] == 0x14
                            && script[22] == 0x87
                        {
                            return Err(Stop::Spend {
                                offset: at,
                                txid: *txid,
                                input: None,
                                why: SpendRefusal::P2shOutput {
                                    vout: u32::try_from(vout).unwrap_or(u32::MAX),
                                },
                            });
                        }
                    }
                }
                // [SRC] sibling@87f0461 BLOCK-CONSENSUS.md:83-88,
                // node@879fc8b42 validation.cpp:228-248 as cited there.
                let lock_time = body.lock_time();
                if lock_time != 0 && (0..n_inputs).any(|i| body.input(i).sequence != u32::MAX) {
                    let unavailable = || Stop::Unverifiable {
                        offset,
                        txid: *txid,
                        input: None,
                        check: MiningCheck::Finality,
                    };
                    let context = tip.ok_or_else(unavailable)?;
                    let next_height = u64::from(context.height) + 1;
                    let limit = if lock_time < 500_000_000 {
                        next_height
                    } else if next_height >= u64::from(context.csv_height) {
                        u64::from(context.median_time_past)
                    } else {
                        u64::from(context.next_block_time.ok_or_else(unavailable)?)
                    };
                    if u64::from(lock_time) >= limit {
                        return Err(Stop::Spend {
                            offset,
                            txid: *txid,
                            input: None,
                            why: SpendRefusal::NonFinal { lock_time },
                        });
                    }
                }
                if let Some(next) =
                    self.check_spends_of(offset, txid, body, from, spent, evaluation, tip)?
                {
                    return Ok(Folded::Paused(next));
                }
            }
            for i in 0..n_inputs {
                let input = body.input(i);
                self.spend_output(&input.prev, input.vout);
            }
        }
        self.inputs = self.inputs.saturating_add(n_inputs as u64);
        let prevs = if self.atomic {
            (0..n_inputs).map(|i| body.input(i).prev).collect()
        } else {
            Box::default()
        };
        let keep = |vout: usize| match &self.wanted {
            Some(wanted) => u32::try_from(vout).is_ok_and(|v| wanted.contains(&(*txid, v))),
            None => true,
        };
        let outputs = (self.check_spends && !seen)
            .then(|| {
                (0..body.output_count())
                    .map(|vout| {
                        keep(vout).then(|| {
                            let (_, satoshis, script) = body.output(vout);
                            Retained {
                                satoshis,
                                script: script.into(),
                            }
                        })
                    })
                    .collect::<Box<[_]>>()
            })
            .filter(|outputs| outputs.iter().any(Option::is_some));
        let coinbase_height = if coinbase {
            bump_index.map(|index| self.bumps[saturating_usize(index)].0)
        } else {
            None
        };
        // A set-aside 64-byte source (CVE-2017-12842): its path proves nothing,
        // so the era read reads no height from it, judging a spend of it as an
        // unproven source's. The entry reads no proof here (`bump_index` is
        // `None`), yet its txid sits in `proven` because a BUMP carries it, and
        // it is of the colliding length. Its txid stays in `proven`, so a stub
        // of it is still proven and `bump_carries` still reports the BUMP; only
        // the era read consults the mark. A held transaction released here is
        // unproven, so this names it the same way from its retained wire length.
        let set_aside = bump_index.is_none()
            && usize::try_from(body.wire_len()).is_ok_and(is_ambiguous_merkle_leaf)
            && self.proven.contains_key(txid);
        let new = !self.txs.contains_key(txid);
        match self.txs.get_mut(txid) {
            Some(entry) => {
                if !entry.raw {
                    entry.raw = true;
                    entry.prevs = prevs;
                    entry.coinbase_height = coinbase_height;
                    entry.live = live_of(&outputs);
                    entry.outputs = outputs;
                    entry.proof_set_aside = set_aside;
                }
            }
            None => {
                self.txs.insert(
                    *txid,
                    TxEntry {
                        at: offset,
                        prevs,
                        raw: true,
                        reached: false,
                        coinbase_height,
                        live: live_of(&outputs),
                        outputs,
                        proof_set_aside: set_aside,
                    },
                );
            }
        }
        self.note_raw(
            txid,
            offset,
            body.wire_len(),
            RawProof::Recorded(bump_index),
        );
        self.count_fold(body.wire_len().saturating_add(5 + 2 * n_inputs as u64));
        Ok(Folded::In { txid: *txid, new })
    }

    /// The last raw transaction on the wire, a held one included, with its
    /// length and the verifier's fold-time proof decision (never derived
    /// again); the subject's entry its latest copy, as the in-memory index.
    fn note_raw(&mut self, txid: &Hash32, offset: u64, length: u64, proof: RawProof) {
        let entry = RawEntry::new(*txid, offset, length, proof);
        let later = |held: Option<RawEntry>| held.is_none_or(|e| e.offset <= offset);
        if later(self.last_raw) {
            self.last_raw = Some(entry);
        }
        if self.subject == Some(*txid) && later(self.subject_entry) {
            self.subject_entry = Some(entry);
        }
    }

    /// The output an input names is spent: dropped, and its table with it
    /// when it was the last.
    fn spend_output(&mut self, prev: &Hash32, vout: u32) {
        if let Some(wanted) = self.wanted.as_mut() {
            wanted.remove(&(*prev, vout));
        }
        let Some(parent) = self.txs.get_mut(prev) else {
            return;
        };
        let Some(outputs) = parent.outputs.as_mut() else {
            return;
        };
        if let Some(slot) = outputs.get_mut(vout as usize) {
            if slot.take().is_some() {
                parent.live -= 1;
            }
        }
        if parent.live == 0 {
            parent.outputs = None;
        }
    }

    /// The atomic check at the end (the Lean's `finish`), on the subject's
    /// graph (BRC-95, 0.8.1): the subject is a raw transaction of the BEEF,
    /// else `SubjectMissing` at `subject_at`; then one walk from the subject
    /// over the inputs of raw entries (the `prevs` kept under the subject),
    /// and every entry, raw or txid-only, must be reached. Position is not
    /// judged. The entry a refusal names is the earliest the walk does not
    /// reach in the Lean's trie order (the txid's bytes, each byte's bits
    /// reversed, least first), at its offset.
    ///
    /// Ahead of it, a transaction still held for a parent that never came
    /// (bsv-rs#240) is refused: the earliest held on the wire, at its
    /// earliest input that names no transaction of the index,
    /// [`Kind::InputNamesNoElement`].
    pub fn finish(&mut self, subject: Option<&Hash32>, subject_at: u64) -> Result<(), Refusal> {
        if let Some((at, txid)) = self.deferred.unresolved(|t| self.txs.contains_key(t)) {
            return Err(Refusal::new(at, Reason::InputNamesNoElement { txid }));
        }
        let Some(subject) = subject else {
            return Ok(());
        };
        let unreached = atomic_unreached(subject, &mut self.txs)
            .map_err(|_| Refusal::new(subject_at, Reason::SubjectMissing { subject: *subject }))?;
        if let Some(txid) = unreached {
            return Err(Refusal::new(
                self.txs[&txid].at,
                Reason::UnrelatedTransaction { txid },
            ));
        }
        // The pass over the table and the walk's fuel three times (one per
        // entry, one per edge, two for the subject).
        let entries = self.txs.len() as u64;
        self.count_end(entries);
        Ok(())
    }
}

impl Default for BeefIndex {
    fn default() -> Self {
        Self::new()
    }
}

/// BRC-95's atomic rule on the subject's dependency graph: the one walk of
/// both readers ([`BeefIndex::finish`] and `Beef::verify_structure`, 0.8.1;
/// the Lean's `finish`). `table` holds the BEEF's entries by txid (internal
/// byte order), raw or not, with the txids their inputs name ([`AtomicNode`]).
/// The subject is a raw entry, else [`Kind::SubjectMissing`]; the answer is
/// the entry the walk from it over the inputs of raw entries does not reach
/// that comes earliest in the Lean's trie order (the txid's bytes, each
/// byte's bits reversed, least first), or none when it reaches every entry.
///
/// Position is not judged: BRC-95 (`BRCs transactions/0095.md`) defines the
/// rule on the graph, the TypeScript writer puts the proven transactions
/// first (a raw unproven ancestor can follow its proven descendant), the Go
/// writer the subject last; until 0.8.0 both readers counted a spend only
/// after its parent and refused the former (the bsv-dd x402 refund, P0-65).
/// The graph follows the inputs of every raw entry, proven or not (the
/// owner's ruling, 2026-10-22); `@bsv/sdk` 3 cuts it at each proven
/// transaction (`Beef.ts:420-434`) and refuses a raw ancestor behind a proof,
/// a stated divergence; `Beef::to_binary_atomic` emits the cut closure.
pub(crate) fn atomic_unreached<T: AtomicNode>(
    subject: &Hash32,
    table: &mut SeededHashMap<Hash32, T>,
) -> Result<Option<Hash32>, Kind> {
    if !table.get(subject).is_some_and(|e| e.raw()) {
        return Err(Kind::SubjectMissing);
    }
    // The Lean's `walk`: a txid the table carries and the walk has not
    // reached is reached, and the txids its inputs name are to be taken. The
    // mark is the entry's own: the walk allocates no table beside it.
    let mut todo: Vec<Hash32> = vec![*subject];
    while let Some(txid) = todo.pop() {
        if let Some(entry) = table.get_mut(&txid) {
            if !*entry.reached() {
                *entry.reached() = true;
                todo.extend_from_slice(entry.prevs());
            }
        }
    }
    // The Lean's `failing`, the marks cleared, the unreached by their bytes.
    let left: BTreeSet<Hash32> = table
        .iter_mut()
        .filter_map(|(txid, entry)| (!std::mem::take(entry.reached())).then_some(*txid))
        .collect();
    let trie_order = |txid: &Hash32| txid.map(u8::reverse_bits);
    let mut unreached: Option<Hash32> = None;
    for txid in left {
        if unreached.is_none_or(|u| trie_order(&txid) < trie_order(&u)) {
            unreached = Some(txid);
        }
    }
    Ok(unreached)
}

/// An entry as the atomic walk reads it ([`atomic_unreached`]).
pub(crate) trait AtomicNode {
    /// Its raw bytes are in the BEEF (a txid-only entry's are not).
    fn raw(&self) -> bool;
    /// The txids its inputs name, when it is raw.
    fn prevs(&self) -> &[Hash32];
    /// The walk's mark, false between walks.
    fn reached(&mut self) -> &mut bool;
}

impl AtomicNode for TxEntry {
    fn raw(&self) -> bool {
        self.raw
    }
    fn prevs(&self) -> &[Hash32] {
        &self.prevs
    }
    fn reached(&mut self) -> &mut bool {
        &mut self.reached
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

const CURSOR_MAGIC: &[u8; 4] = b"BSC3";
/// BSC3 and, after the outputs named, the transactions held for a parent
/// (bsv-rs#240): written only when one is held, so a cursor of a BEEF in
/// BRC-62's order keeps BSC3's bytes.
const CURSOR_MAGIC_BSC4: &[u8; 4] = b"BSC4";
/// BSC3, a held-set presence byte and optional BSC4 entries, then the current
/// transaction's charged work before its optional pause.
const CURSOR_MAGIC_BSC5: &[u8; 4] = b"BSC5";
/// 0.5.0 to 0.8.0's layout: BSC3 without the input count and the edges,
/// and a transaction's flags byte carrying a spent bit (ignored).
const CURSOR_MAGIC_BSC2: &[u8; 4] = b"BSC2";
/// The only magic this version writes: BSC3's body with the last raw
/// transaction's length and fold-time proof word after its offset
/// ([`Cursor::tip`]), the subject's entry after it ([`Cursor::subject`]), and
/// the held set (bsv-rs#240) and metered work behind two presence bytes. BSC2
/// to BSC5 are still read; they carried no length, proof word or subject
/// entry, so their last raw transaction answers [`RawProof::NotRecorded`] and
/// they name no subject. An earlier version refuses BSC6 at its leading word.
const CURSOR_MAGIC_BSC6: &[u8; 4] = b"BSC6";

impl Cursor {
    /// The elements read.
    pub fn elements_read(&self) -> u64 {
        self.frame.k
    }

    /// The stream offset the rest of the BEEF starts at: where the source
    /// handed to [`StreamVerifier::resume`] must be positioned.
    pub fn offset(&self) -> u64 {
        self.frame.pos
    }

    /// The index.
    pub fn index(&self) -> &BeefIndex {
        &self.index
    }

    /// The input a reading paused inside a transaction reached: the
    /// transaction starts at [`offset`](Self::offset), the scripts of the
    /// inputs before this one have run, and a resume runs them from this one
    /// on. `None` between two elements.
    pub fn input_reached(&self) -> Option<u32> {
        self.pending.map(|p| p.input)
    }

    /// The cursor's bytes. These are this crate's own versioned format and are
    /// OPAQUE: read the cursor through its typed words ([`Cursor::tip`],
    /// [`offset`](Self::offset), [`input_reached`](Self::input_reached)), never
    /// by their layout; the layout is a version's own and a later version may
    /// change it. Equal states give equal bytes.
    ///
    /// This version writes one magic, BSC6: the verified coinbase heights, the
    /// inputs counted and the edges the atomic walk follows (each raw
    /// transaction's prevs, by txid strictly ascending), the last raw
    /// transaction's serialized length and fold-time proof word after its
    /// offset, the atomic subject's entry (the same fields, once it has been
    /// folded, read through [`Cursor::subject`]), then two explicit presence
    /// bytes, one for the transactions held for a parent (bsv-rs#240, by
    /// offset, each its index entry: `deferred.rs`, `write_held`, never its raw
    /// bytes) and one for the current transaction's charged work (its hash and
    /// `u64` total). Work limits remain local configuration and are never
    /// serialized.
    /// [`from_binary`](Self::from_binary) reads a cursor an earlier version
    /// wrote (BSC2, BSC3, BSC4, BSC5); a BSC2 cursor reads as BSC3 with no edge
    /// for a transaction read before it (the walk reaches less, so it only
    /// refuses more, never accepts wrongly), and BSC1 is refused (restart its
    /// reading). An earlier version refuses BSC6 at its leading word. A
    /// transaction's flags byte this writes is 0 or 2;
    /// [`from_binary`](Self::from_binary) refuses any other.
    /// A paused cursor appends the transaction and the input reached.
    pub fn to_binary(&self) -> Vec<u8> {
        fn put_hash(w: &mut Writer, h: &Option<Hash32>) {
            match h {
                Some(h) => {
                    w.write_u8(1);
                    w.write_bytes(h);
                }
                None => {
                    w.write_u8(0);
                }
            }
        }
        let mut w = Writer::new();
        let held = &self.index.deferred.held;
        let metered = self.index.script_work.txid.is_some();
        w.write_bytes(CURSOR_MAGIC_BSC6);
        w.write_u8(self.index.check_spends as u8);
        put_hash(&mut w, &self.subject);
        w.write_u64_le(self.frame.pos);
        w.write_u64_le(self.frame.k);
        w.write_u8(match self.frame.phase {
            Phase::Head => 0,
            Phase::Bumps => 1,
            Phase::Txs => 2,
        });
        w.write_u32_le(self.frame.version);
        put_hash(&mut w, &self.frame.subject);
        w.write_u64_le(self.frame.bumps_left);
        w.write_u64_le(self.frame.txs_left);

        let index = &self.index;
        w.write_u64_le(index.steps);
        w.write_u64_le(index.work);
        // BSC6: the last raw transaction (txid, offset, length, proof word) and
        // the atomic subject's entry (the same, once folded), each behind a
        // presence byte.
        cursor_tip::write_entry(&mut w, &index.last_raw);
        cursor_tip::write_entry(&mut w, &index.subject_entry);
        w.write_var_int(index.bumps.len() as u64);
        for (height, root) in &index.bumps {
            w.write_u64_le(*height);
            w.write_bytes(root);
        }
        let mut proven: Vec<(&Hash32, &u64)> = index.proven.iter().collect();
        proven.sort_unstable();
        w.write_var_int(proven.len() as u64);
        for (txid, position) in proven {
            w.write_bytes(txid);
            w.write_u64_le(*position);
        }
        let mut again: Vec<&(Hash32, u64)> = index.proven_again.iter().collect();
        again.sort_unstable();
        w.write_var_int(again.len() as u64);
        for (txid, position) in again {
            w.write_bytes(txid);
            w.write_u64_le(*position);
        }
        let mut txs: Vec<(&Hash32, &TxEntry)> = index.txs.iter().collect();
        txs.sort_unstable_by_key(|(txid, _)| *txid);
        w.write_var_int(txs.len() as u64);
        for (txid, entry) in txs {
            w.write_bytes(txid);
            w.write_u64_le(entry.at);
            // BSC6 flags byte: bit 1 the raw bit, bit 0 the ambiguous-length
            // set-aside mark (CVE-2017-12842), set only on a raw entry.
            w.write_u8(((entry.raw as u8) << 1) | u8::from(entry.proof_set_aside));
            match entry.coinbase_height {
                Some(height) => {
                    w.write_u8(1);
                    w.write_u64_le(height);
                }
                None => {
                    w.write_u8(0);
                }
            }
            match &entry.outputs {
                None => {
                    w.write_var_int(0);
                }
                Some(outputs) => {
                    w.write_var_int(outputs.len() as u64);
                    for slot in outputs.iter() {
                        match slot {
                            None => {
                                w.write_u8(0);
                            }
                            Some(out) => {
                                w.write_u8(1);
                                w.write_u64_le(out.satoshis);
                                w.write_var_bytes(&out.script);
                            }
                        }
                    }
                }
            }
        }
        // The atomic walk's edges (0.8.1): the inputs counted, then each raw
        // transaction's prevs, by txid ascending.
        w.write_u64_le(index.inputs);
        let mut edges: Vec<(&Hash32, &TxEntry)> = index
            .txs
            .iter()
            .filter(|(_, e)| !e.prevs.is_empty())
            .collect();
        edges.sort_unstable_by_key(|(txid, _)| *txid);
        w.write_var_int(edges.len() as u64);
        for (txid, entry) in edges {
            w.write_bytes(txid);
            w.write_var_int(entry.prevs.len() as u64);
            for prev in entry.prevs.iter() {
                w.write_bytes(prev);
            }
        }
        match &index.wanted {
            None => {
                w.write_u8(0);
            }
            Some(wanted) => {
                w.write_u8(1);
                let mut wanted: Vec<&(Hash32, u32)> = wanted.iter().collect();
                wanted.sort_unstable();
                w.write_var_int(wanted.len() as u64);
                for (txid, vout) in wanted {
                    w.write_bytes(txid);
                    w.write_u32_le(*vout);
                }
            }
        }
        // BSC6 carries the held set and the metered work by explicit presence
        // bytes (the magic no longer tells them apart): the held transactions
        // (bsv-rs#240) by offset, each its index entry, then the current
        // transaction's hash and `u64` charged total.
        w.write_u8(u8::from(!held.is_empty()));
        if !held.is_empty() {
            write_held(&mut w, &self.index.deferred);
        }
        w.write_u8(u8::from(metered));
        if let Some(txid) = self.index.script_work.txid {
            w.write_bytes(&txid);
            w.write_u64_le(self.index.script_work.total);
        }
        if let Some(pending) = &self.pending {
            w.write_u8(1);
            w.write_u64_le(pending.offset);
            w.write_bytes(&pending.txid);
            w.write_u32_le(pending.input);
        }
        w.into_bytes()
    }

    /// A cursor from its bytes. These bytes are this crate's own versioned format and are OPAQUE: a
    /// caller reads the cursor through its typed words ([`Cursor::tip`] and the rest), never by
    /// their layout. A BSC6 (and the earlier BSC3, BSC4, BSC5) transaction's flags byte is 0 or 2,
    /// the raw bit; any other value is refused. A cursor an earlier version wrote reads here and
    /// resumes; its last raw transaction answers [`TipProof::NotRecorded`] where a proof carries
    /// it. A field whose use could index, cast, sum or vouch for a proof and that holds a value
    /// this crate's writer never writes is refused before any use, as `BeefError("not a cursor:
    /// ...")`; past the bytes left, a retained output's script length is [`crate::Error::ReaderUnderflow`]
    /// and a held transaction's is `BeefError("not a cursor: bytes cut short")`, on every target.
    pub fn from_binary(bin: &[u8]) -> crate::Result<Self> {
        fn bad(what: &str) -> crate::Error {
            crate::Error::BeefError(format!("not a cursor: {what}"))
        }
        fn hash(r: &mut Reader) -> crate::Result<Hash32> {
            let mut h = [0u8; 32];
            h.copy_from_slice(r.read_bytes(32)?);
            Ok(h)
        }
        fn opt_hash(r: &mut Reader) -> crate::Result<Option<Hash32>> {
            match r.read_u8()? {
                0 => Ok(None),
                1 => Ok(Some(hash(r)?)),
                _ => Err(bad("a presence byte")),
            }
        }
        let mut r = Reader::new(bin);
        let (bsc3, bsc4, metered, bsc6) = match r.read_bytes(4)? {
            magic if magic == CURSOR_MAGIC_BSC6 => (true, false, false, true),
            magic if magic == CURSOR_MAGIC_BSC5 => (true, true, true, false),
            magic if magic == CURSOR_MAGIC_BSC4 => (true, true, false, false),
            magic if magic == CURSOR_MAGIC => (true, false, false, false),
            magic if magic == CURSOR_MAGIC_BSC2 => (false, false, false, false),
            _ => return Err(bad("the leading word")),
        };
        let check_spends = match r.read_u8()? {
            0 => false,
            1 => true,
            _ => return Err(bad("the mode byte")),
        };
        let subject = opt_hash(&mut r)?;
        let pos = r.read_u64_le()?;
        let k = r.read_u64_le()?;
        let phase = match r.read_u8()? {
            0 => Phase::Head,
            1 => Phase::Bumps,
            2 => Phase::Txs,
            _ => return Err(bad("the phase byte")),
        };
        let version = r.read_u32_le()?;
        let frame_subject = opt_hash(&mut r)?;
        let bumps_left = r.read_u64_le()?;
        let txs_left = r.read_u64_le()?;
        let frame = Frame {
            pos,
            k,
            phase,
            version,
            subject: frame_subject,
            bumps_left,
            txs_left,
        };

        let mut index = BeefIndex::with_spend_checks(check_spends);
        index.steps = r.read_u64_le()?;
        index.work = r.read_u64_le()?;
        // BSC6 records the last raw transaction's length and proof word after
        // its offset, then the atomic subject's entry; an earlier magic
        // recorded neither.
        index.last_raw = cursor_tip::read_entry(&mut r, bsc6, bsc6)?;
        index.subject_entry = if bsc6 {
            cursor_tip::read_entry(&mut r, true, true)?
        } else {
            None
        };
        for _ in 0..r.read_var_int()? {
            let height = r.read_u64_le()?;
            index.bumps.push((height, hash(&mut r)?));
        }
        for _ in 0..r.read_var_int()? {
            let txid = hash(&mut r)?;
            index.proven.insert(txid, r.read_u64_le()?);
        }
        for _ in 0..r.read_var_int()? {
            let txid = hash(&mut r)?;
            index.proven_again.insert((txid, r.read_u64_le()?));
        }
        for _ in 0..r.read_var_int()? {
            let txid = hash(&mut r)?;
            let at = r.read_u64_le()?;
            let flags = r.read_u8()?;
            let raw = flags & 2 == 2;
            // BSC6 carries the ambiguous-length set-aside mark on bit 0
            // (CVE-2017-12842), set only on a raw entry.
            let proof_set_aside = bsc6 && flags & 1 == 1;
            // BSC2's spent bit (bit 0) is read and dropped; BSC3-BSC5 write no
            // bit 0; a BSC6 set-aside bit without the raw bit the writer never
            // produces. Any value above the two bits is refused on every magic.
            if flags > 3 || (bsc3 && !bsc6 && flags & 1 == 1) || (proof_set_aside && !raw) {
                return Err(bad("a transaction's flags"));
            }
            let coinbase_height = match r.read_u8()? {
                0 => None,
                1 => Some(r.read_u64_le()?),
                _ => return Err(bad("a coinbase height presence byte")),
            };
            let n = r.read_var_int()?;
            let outputs = if n == 0 {
                None
            } else {
                let mut outputs = Vec::new();
                for _ in 0..n {
                    outputs.push(match r.read_u8()? {
                        0 => None,
                        1 => {
                            let satoshis = r.read_u64_le()?;
                            Some(Retained {
                                satoshis,
                                script: cursor_ranges::var_bytes(&mut r)?.into(),
                            })
                        }
                        _ => return Err(bad("a presence byte")),
                    });
                }
                Some(outputs.into_boxed_slice())
            };
            index.txs.insert(
                txid,
                TxEntry {
                    at,
                    prevs: Box::default(),
                    raw,
                    reached: false,
                    coinbase_height,
                    live: live_of(&outputs),
                    outputs,
                    proof_set_aside,
                },
            );
        }
        // A BSC2 cursor carries no edges: the walk from it reaches less and
        // refuses more, never accepts wrongly.
        if bsc3 {
            index.inputs = r.read_u64_le()?;
            let mut previous: Option<Hash32> = None;
            for _ in 0..r.read_var_int()? {
                let txid = hash(&mut r)?;
                if previous.is_some_and(|p| p >= txid) {
                    return Err(bad("edges out of order"));
                }
                previous = Some(txid);
                let n = r.read_var_int()?;
                let mut prevs = Vec::new();
                for _ in 0..n {
                    prevs.push(hash(&mut r)?);
                }
                match index.txs.get_mut(&txid) {
                    Some(entry) if entry.raw && !prevs.is_empty() => {
                        entry.prevs = prevs.into_boxed_slice();
                    }
                    _ => return Err(bad("edges of no raw transaction")),
                }
            }
        }
        // The readers hold the index to a subject once one is known: the
        // caller's, or the prefix's once the header is read. The subject's txid
        // is seeded so a resume that folds more records its entry; the two raw
        // entries are held to what the rest of the cursor says.
        index.subject = subject.or(frame_subject);
        index.atomic = subject.is_some() || frame_subject.is_some();
        index.check_raw_entries(frame.pos).map_err(bad)?;
        index.check_recorded_proofs().map_err(bad)?;
        index.wanted = match r.read_u8()? {
            0 => None,
            1 => {
                let mut wanted = SeededHashSet::default();
                for _ in 0..r.read_var_int()? {
                    let txid = hash(&mut r)?;
                    wanted.insert((txid, r.read_u32_le()?));
                }
                Some(wanted)
            }
            _ => return Err(bad("a presence byte")),
        };
        // BSC6 and BSC5 carry a held-set presence byte; BSC4 is held by its
        // magic; BSC2/BSC3 hold nothing.
        let has_held = if bsc6 || metered {
            match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(bad("a held transaction presence byte")),
            }
        } else {
            bsc4
        };
        if has_held {
            let BeefIndex { deferred, txs, .. } = &mut index;
            read_held(&mut r, deferred, check_spends, frame.pos, |txid| {
                txs.contains_key(txid)
            })
            .map_err(bad)?;
        }
        // BSC6 carries a metered-work presence byte after the held set; an
        // earlier magic's metered flag is its magic (BSC5).
        let has_metered = if bsc6 {
            match r.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(bad("a metered work presence byte")),
            }
        } else {
            metered
        };
        if has_metered {
            index.script_work = WorkSpent {
                txid: Some(hash(&mut r)?),
                total: r.read_u64_le()?,
            };
        }
        let pending = if r.is_empty() {
            None
        } else {
            if r.read_u8()? != 1 {
                return Err(bad("a presence byte"));
            }
            let offset = r.read_u64_le()?;
            let txid = hash(&mut r)?;
            let input = r.read_u32_le()?;
            cursor_ranges::check_pause(&index.deferred, frame.pos, offset, &txid, input)
                .map_err(bad)?;
            Some(Pending {
                offset,
                txid,
                input,
            })
        };
        if !r.is_empty() {
            return Err(bad("bytes after its end"));
        }
        Ok(Self {
            frame,
            index,
            subject,
            pending,
        })
    }
}

// ---------------------------------------------------------------------------
// The verifier
// ---------------------------------------------------------------------------

/// The index and the subject: the half of the reader that judges, shared by
/// the reader over a [`Read`] and the asynchronous one.
struct Judge {
    index: BeefIndex,
    /// The subject the caller named.
    subject: Option<Hash32>,
    /// The caller's subject was held against the prefix's.
    subject_checked: bool,
    /// A resumed reading's transaction paused inside, until it is read.
    resume_at: Option<Pending>,
}

impl Judge {
    fn new(subject: Option<Hash32>, mut index: BeefIndex) -> Self {
        if subject.is_some() {
            index.hold_to_subject();
            index.subject = subject;
        }
        Self {
            index,
            subject,
            subject_checked: false,
            resume_at: None,
        }
    }

    fn resumed(cursor: Cursor) -> (Frame, Self) {
        let mut judge = Self::new(cursor.subject, cursor.index);
        if cursor.frame.subject.is_some() {
            judge.index.hold_to_subject(); // `from_binary` seeded `index.subject`
        }
        judge.resume_at = cursor.pending;
        (cursor.frame, judge)
    }

    fn cursor(&self, decoder: &BeefDecoder) -> Cursor {
        Cursor {
            frame: decoder.frame.clone(),
            index: self.index.clone(),
            subject: self.subject,
            pending: self.resume_at,
        }
    }

    /// The input the scripts of `element` run from: the input a paused
    /// reading reached, when `element` is the transaction it paused in, else
    /// the first.
    fn start_of(&mut self, element: &Element) -> u32 {
        match (self.resume_at.take(), element) {
            (Some(p), Element::Tx { offset, txid, .. })
                if p.offset == *offset && p.txid == *txid =>
            {
                p.input
            }
            _ => 0,
        }
    }

    /// A subject the caller named and a prefix that names another: the 32
    /// bytes at offset 4 are not the subject asked for.
    fn check_named_subject(&mut self, decoder: &BeefDecoder) -> Result<(), Refusal> {
        if self.subject_checked || !decoder.header_read() {
            return Ok(());
        }
        self.subject_checked = true;
        // The header precedes the first element: a prefix's subject is known
        // before anything is folded.
        if decoder.subject().is_some() {
            self.index.hold_to_subject();
            // The caller's subject takes precedence; else the prefix's.
            self.index.subject = self.subject.or(decoder.subject());
        }
        match (self.subject, decoder.subject()) {
            (Some(named), Some(prefixed)) if named != prefixed => {
                Err(Refusal::new(4, Reason::SubjectMissing { subject: named }))
            }
            _ => Ok(()),
        }
    }

    /// The end of the stream: the atomic rule, then the verdict.
    fn conclude(&mut self, decoder: &BeefDecoder) -> Verdict {
        if let Err(r) = self.check_named_subject(decoder) {
            return r.into();
        }
        let subject = self.subject.or(decoder.subject());
        // Where a missing subject is named (the prefix's 32 bytes, else the
        // last raw transaction, else the stream's end): the public line on
        // `Reason::SubjectMissing`.
        let subject_at = if decoder.subject().is_some() {
            4
        } else {
            self.index.last_raw.map_or(decoder.offset(), |e| e.offset)
        };
        match self.index.finish(subject.as_ref(), subject_at) {
            Ok(()) => Verdict::Valid {
                subject,
                roots: self.index.bumps.clone(),
            },
            Err(r) => r.into(),
        }
    }
}

/// What one call to [`StreamVerifier::step`] came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// One element was read and folded in, or one transaction held for a
    /// parent and released by an earlier step was (bsv-rs#240).
    Stepped,
    /// The reading is over.
    Verdict(Verdict),
}

/// What one call to [`StreamVerifier::step_until`] came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Timed {
    /// As [`StreamVerifier::step`].
    Progress(Progress),
    /// The budget was spent between two inputs of an unproven transaction:
    /// [`StreamVerifier::cursor`] stands before the transaction (after the
    /// last element read, for one held for a parent and released, bsv-rs#240)
    /// and names the input reached ([`Cursor::input_reached`]).
    Paused,
}

/// The reader over a [`Read`]: one step per element, a cursor between any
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
}

impl<R: Read, H: Headers> StreamVerifier<R, H> {
    /// A reader at the start of a stream. `subject` holds the reading to the
    /// atomic rule for that txid (wire order) whether or not the Atomic
    /// prefix leads; `None` holds it to the prefix's subject when there is
    /// one.
    pub fn new(source: R, headers: H, subject: Option<Hash32>) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::new()),
            source,
            headers,
        )
    }

    /// The same reader for the BEEF's structure alone: no script is run and
    /// no output is kept. Exactly the Lean's validity.
    pub fn structure_only(source: R, headers: H, subject: Option<Hash32>) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::structure_only()),
            source,
            headers,
        )
    }

    /// The reader of [`new`](Self::new) that keeps only the outputs
    /// `referenced` names: the second of two passes (see
    /// [`referenced_outpoints`]).
    pub fn retaining(
        source: R,
        headers: H,
        subject: Option<Hash32>,
        referenced: Referenced,
    ) -> Self {
        Self::from_parts(
            BeefDecoder::new(),
            Judge::new(subject, BeefIndex::retaining(referenced)),
            source,
            headers,
        )
    }

    /// A reader resumed from a cursor. `source` is positioned at
    /// [`Cursor::offset`]; the verdict is the verdict of the whole.
    ///
    /// A cursor paused inside a transaction is positioned at that
    /// transaction: it is read again and its scripts run from the input
    /// reached. Applying a work budget to an old or unmetered cursor replays
    /// its prefix to recover charges; metered cursors retain them. One paused inside a
    /// transaction held for a parent (bsv-rs#240) carries it: the source
    /// continues after the last element read.
    pub fn resume(cursor: Cursor, source: R, headers: H) -> Self {
        let (frame, judge) = Judge::resumed(cursor);
        Self::from_parts(BeefDecoder::at(frame), judge, source, headers)
    }

    fn from_parts(decoder: BeefDecoder, judge: Judge, source: R, headers: H) -> Self {
        Self {
            boundary: decoder.frame.clone(),
            source: BeefStream::with_decoder(source, decoder),
            judge,
            headers,
            verdict: None,
            held: None,
            evaluation: Evaluation::NONE,
        }
    }

    /// The state after the elements read so far, or, paused inside a
    /// transaction, the state before it and the input reached.
    pub fn cursor(&self) -> Cursor {
        match &self.held {
            Some((Element::Tx { offset, txid, .. }, input)) => Cursor {
                frame: self.boundary.clone(),
                index: self.judge.index.clone(),
                subject: self.judge.subject,
                pending: Some(Pending {
                    offset: *offset,
                    txid: *txid,
                    input: *input,
                }),
            },
            _ => self.judge.cursor(&self.source.decoder),
        }
    }

    /// The index.
    pub fn index(&self) -> &BeefIndex {
        &self.judge.index
    }

    /// Reads and folds one element, or ends the reading.
    pub fn step(&mut self) -> std::io::Result<Progress> {
        match self.step_until(&mut || false)? {
            Timed::Progress(progress) => Ok(progress),
            Timed::Paused => unreachable!("a budget never spent never pauses"),
        }
    }

    /// [`step`](Self::step) under a budget: `spent` is asked between two
    /// inputs of an unproven transaction, and when it answers `true` the
    /// reading pauses there ([`Timed::Paused`]) with at least one input of
    /// the step run. The next call continues the same transaction from the
    /// input reached; so does a reader resumed from [`cursor`](Self::cursor).
    /// Between two elements the caller asks its own clock.
    pub fn step_until(&mut self, spent: &mut dyn FnMut() -> bool) -> std::io::Result<Timed> {
        if let Some(verdict) = &self.verdict {
            return Ok(Timed::Progress(Progress::Verdict(verdict.clone())));
        }
        // A held transaction an earlier step released (bsv-rs#240): one per
        // step, under the caller's budget, ahead of the next element.
        if self.held.is_none() && self.judge.index.deferred.has_ready() {
            let tip = self.headers.mining_tip();
            return Ok(
                match self.judge.release_next(spent, &self.evaluation, tip) {
                    Some(Ok(true)) => Timed::Paused,
                    Some(Err(stop)) => self.latch(stop.into()),
                    Some(Ok(false)) | None => Timed::Progress(Progress::Stepped),
                },
            );
        }
        let (element, from) = match self.held.take() {
            Some(held) => held,
            None => {
                let element = match self.source.next_element_raw() {
                    Err(StreamError::Io(e)) => return Err(e),
                    Err(StreamError::Refused(r)) => return Ok(self.latch(r.into())),
                    Ok(element) => element,
                };
                if let Err(r) = self.judge.check_named_subject(&self.source.decoder) {
                    return Ok(self.latch(r.into()));
                }
                let Some(element) = element else {
                    let verdict = self.judge.conclude(&self.source.decoder);
                    return Ok(self.latch(verdict));
                };
                let from = self.judge.start_of(&element);
                (element, from)
            }
        };
        let folded = match &element {
            Element::Bump(_) => self
                .judge
                .index
                .fold_decoded(&element, &self.headers)
                .map(|()| None),
            other => self.judge.index.fold_checked_from(
                other,
                from,
                spent,
                &self.evaluation,
                self.headers.mining_tip(),
            ),
        };
        match folded {
            Ok(None) => {
                self.boundary = self.source.decoder.frame.clone();
                Ok(Timed::Progress(Progress::Stepped))
            }
            Ok(Some(next)) => {
                self.held = Some((element, next));
                Ok(Timed::Paused)
            }
            Err(stop) => Ok(self.latch(stop.into())),
        }
    }

    fn latch(&mut self, verdict: Verdict) -> Timed {
        self.verdict = Some(verdict.clone());
        Timed::Progress(Progress::Verdict(verdict))
    }

    /// Reads to the end.
    pub fn run(mut self) -> std::io::Result<Verdict> {
        loop {
            if let Progress::Verdict(verdict) = self.step()? {
                return Ok(verdict);
            }
        }
    }
}

/// Verifies a BEEF from a byte source in one pass: each BUMP's root checked
/// against `headers` as it streams, each unproven transaction's inputs
/// resolved against the index and their scripts executed against the parent
/// output the index kept, the subject held to the atomic rule.
///
/// Memory is the one element in hand and the index, and the transactions
/// held for a parent not read yet (none for a BEEF in BRC-62's order);
/// nothing is refused for its size or its counts. `Err` is the source's
/// failure and says nothing about the bytes.
pub fn verify_stream<R: Read, H: Headers>(
    source: R,
    headers: H,
    subject: Option<Hash32>,
) -> std::io::Result<Verdict> {
    StreamVerifier::new(source, headers, subject).run()
}

/// [`verify_stream`] for the BEEF's structure alone (no script is run).
pub fn verify_stream_structure<R: Read, H: Headers>(
    source: R,
    headers: H,
    subject: Option<Hash32>,
) -> std::io::Result<Verdict> {
    StreamVerifier::structure_only(source, headers, subject).run()
}

/// The first of two passes: the outpoints the unproven transactions of the
/// stream spend. Nothing is verified; the stream is cut into its elements and
/// each input of a transaction without a BUMP index is noted (36 bytes an
/// input). A refusal here is the refusal the verifying pass would give for
/// the frame.
pub fn referenced_outpoints<R: Read>(source: R) -> Result<Referenced, StreamError> {
    let mut referenced = SeededHashSet::default();
    for element in BeefStream::new(source) {
        if let Element::Tx {
            bump_index: None,
            body,
            ..
        } = element?
        {
            referenced.extend(body.inputs.iter().map(|i| (i.prev, i.vout)));
        }
    }
    Ok(Referenced(referenced))
}

/// [`verify_stream`] in two passes over a source that can be read again (an
/// object at rest): the first learns which outputs are spent, the second
/// verifies and keeps those outputs alone until they are spent. One pass
/// keeps every unspent output's script, which for transactions that carry
/// large outputs nothing spends is their bytes; two passes keep one entry per
/// element and one outpoint per input, never a script nothing spends.
pub fn verify_stream_two_pass<R: Read + Seek, H: Headers>(
    source: R,
    headers: H,
    subject: Option<Hash32>,
) -> std::io::Result<Verdict> {
    evaluation::two_pass(source, headers, subject, None)
}

/// Resumes a reading from a cursor over the rest of the stream (`source`
/// positioned at [`Cursor::offset`]): the verdict of the whole.
pub fn resume<R: Read, H: Headers>(
    cursor: Cursor,
    source: R,
    headers: H,
) -> std::io::Result<Verdict> {
    StreamVerifier::resume(cursor, source, headers).run()
}

// ---------------------------------------------------------------------------
// The asynchronous source
// ---------------------------------------------------------------------------

/// A byte source that yields its chunks asynchronously: a request body, an
/// object store's body stream. The crate ships the reader over [`Read`]; a
/// Worker implements this over its body.
pub trait AsyncByteSource {
    /// The next chunk, or `None` at the stream's end.
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>>;
}

/// What stops an asynchronous reading short of a verdict. Neither says
/// anything about the bytes, and neither is an acceptance.
///
/// `#[non_exhaustive]` since 0.9.0 (bsv-rs#240), as [`Kind`] and [`Reason`]
/// are: a `match` outside the crate ends in a wildcard arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum AsyncVerifyError {
    /// The source failed.
    Source(std::io::Error),
    /// The header lookup failed.
    Headers(ChainTrackerError),
}

impl fmt::Display for AsyncVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AsyncVerifyError::Source(e) => write!(f, "the BEEF source failed: {e}"),
            AsyncVerifyError::Headers(e) => write!(f, "the header lookup failed: {e}"),
        }
    }
}

impl std::error::Error for AsyncVerifyError {}

/// The asynchronous reader: the decoder and the index between two chunks.
pub struct AsyncStreamVerifier {
    decoder: BeefDecoder,
    judge: Judge,
    evaluation: Evaluation,
}

impl AsyncStreamVerifier {
    /// A reader at the start of a stream (see [`StreamVerifier::new`]).
    pub fn new(subject: Option<Hash32>) -> Self {
        Self {
            decoder: BeefDecoder::new(),
            judge: Judge::new(subject, BeefIndex::new()),
            evaluation: Evaluation::NONE,
        }
    }

    /// The same for the BEEF's structure alone.
    pub fn structure_only(subject: Option<Hash32>) -> Self {
        Self {
            decoder: BeefDecoder::new(),
            judge: Judge::new(subject, BeefIndex::structure_only()),
            evaluation: Evaluation::NONE,
        }
    }

    /// A reader resumed from a cursor; the source continues at
    /// [`Cursor::offset`].
    pub fn resume(cursor: Cursor) -> Self {
        let (frame, judge) = Judge::resumed(cursor);
        Self {
            decoder: BeefDecoder::at(frame),
            judge,
            evaluation: Evaluation::NONE,
        }
    }

    /// The state after the elements read so far: meaningful between two
    /// elements, so take it only when [`run`](Self::run) has returned.
    pub fn cursor(&self) -> Cursor {
        self.judge.cursor(&self.decoder)
    }

    /// Reads the source to its end, asking `tracker` for each BUMP's root as
    /// it streams.
    pub async fn run<S: AsyncByteSource>(
        &mut self,
        source: &mut S,
        tracker: &dyn ChainTracker,
    ) -> Result<Verdict, AsyncVerifyError> {
        // A cursor taken between a release and its fold.
        if let Some(verdict) = self.release_all(tracker).await? {
            return Ok(verdict);
        }
        loop {
            let chunk = source
                .next_chunk()
                .await
                .map_err(AsyncVerifyError::Source)?;
            let Some(chunk) = chunk else {
                if let Err(r) = self.decoder.finish() {
                    return Ok(r.into());
                }
                return Ok(self.judge.conclude(&self.decoder));
            };
            let mut input = chunk.as_slice();
            loop {
                let step = match self.decoder.next_raw(&mut input) {
                    Ok(step) => step,
                    Err(r) => return Ok(r.into()),
                };
                if let Err(r) = self.judge.check_named_subject(&self.decoder) {
                    return Ok(r.into());
                }
                let folded = match step {
                    Step::NeedMore | Step::Done => break,
                    Step::Element(Element::Bump(bump)) => {
                        let carried = match u32::try_from(bump.block_height) {
                            Ok(height) => tracker
                                .is_valid_root_for_height(&display_hex(&bump.root), height)
                                .await
                                .map_err(AsyncVerifyError::Headers)?,
                            Err(_) => false,
                        };
                        self.judge.index.fold_bump_decoded(&bump, carried)
                    }
                    Step::Element(other) => {
                        let from = self.judge.start_of(&other);
                        // An unproven transaction's spends read the mining
                        // tip.
                        let tip = if self.judge.index.check_spends
                            && matches!(
                                &other,
                                Element::Tx {
                                    bump_index: None,
                                    ..
                                }
                            ) {
                            tracker
                                .mining_tip()
                                .await
                                .map_err(AsyncVerifyError::Headers)?
                        } else {
                            None
                        };
                        self.judge
                            .index
                            .fold_checked_from(&other, from, &mut || false, &self.evaluation, tip)
                            .map(|_| ())
                    }
                };
                if let Err(stop) = folded {
                    return Ok(stop.into());
                }
                // The held transactions this element released.
                if let Some(verdict) = self.release_all(tracker).await? {
                    return Ok(verdict);
                }
            }
        }
    }
}

/// [`verify_stream`] over an asynchronous source and the crate's
/// [`ChainTracker`]. A tracker that answers `false` is a root not carried; a
/// tracker that fails is an `Err`, never an acceptance.
pub async fn verify_stream_async<S: AsyncByteSource>(
    source: &mut S,
    tracker: &dyn ChainTracker,
    subject: Option<Hash32>,
) -> Result<Verdict, AsyncVerifyError> {
    AsyncStreamVerifier::new(subject).run(source, tracker).await
}
