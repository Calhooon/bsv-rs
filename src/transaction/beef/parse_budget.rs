//! An opt-in budget on the heap the in-memory BEEF and BUMP readers hold while
//! they parse ([`BeefParseBudget`]): a child module of `beef` beside
//! [`link`](super::link), the read sibling of the link bound (bsv-rs #1244).
//!
//! The link bound ([`link_limits`](super::link_limits)) caps what LINKING a
//! BEEF's input ancestry re-materializes, after the whole BEEF is parsed and
//! held; the doors that read one output and link nothing
//! ([`Transaction::from_beef_subject`](crate::transaction::Transaction::from_beef_subject))
//! never reach it. This budget bounds what PARSING holds: the [`MerklePath`] per
//! BUMP (its leaf structs and transient walk), the struct per transaction, input
//! and output, the reader's cached input-txid list, each transaction's raw bytes
//! held beside its scripts' own cached bytes, and the structure-check index rows
//! for the whole parse (one per BUMP, per transaction, and per level-0 hash a BUMP
//! proves). From a count-only pre-scan the reader charges that heap and refuses
//! before the allocation that would cross a budget the caller sets.
//!
//! The fixed and shared forms count the whole heap an admitted parse retains for
//! its lifetime, the per-byte retention above included (it scales with the input
//! and is bounded by a door's input byte cap), so an admitted parse's real peak
//! heap is at most about twice the budget; the proportional form instead judges
//! each element's struct overhead against its own wire ([`BeefParseBudget`]).
//!
//! OFF BY DEFAULT: with nothing set every door reads every valid BEEF of any
//! size, as before this module, and the readers do no extra scanning.
//!
//! The weights are the `size_of` of the structures the reader builds and the
//! index holds on this target; a growth past the const assertions fails the
//! build. The pre-scan reads every count at the decoder's full varint width
//! (`u64`) and the charge saturates, so it reaches and charges every frame the
//! decoder admits on a 64- and a 32-bit target alike.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use crate::primitives::{saturating_usize, Hash32, Reader};
use crate::transaction::beef_stream::{Leaf, INDEX_TX_ENTRY_HEAP};
use crate::transaction::beef_tx::{BeefTx, ATOMIC_BEEF, BEEF_V1, BEEF_V2};
use crate::transaction::merkle_path::{MerkleHash, MerklePath, MerklePathLeaf};
use crate::transaction::txid::Txid;
use crate::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
use crate::Result;

/// An opt-in budget, in heap bytes, on what an in-memory BEEF or BUMP parse
/// holds, in one of four forms (the read sibling of
/// [`BeefLinkBudget`](crate::transaction::BeefLinkBudget)).
///
/// A caller that knows its memory ceiling weighs the heap the parse would hold
/// from a count-only pre-scan and refuses, before the allocation that would cross
/// the budget it set, with a resource decline of its own class, never read as an
/// invalid or absent BEEF. The fixed and shared forms, the absolute bounds, refuse
/// with [`Error::BeefResourceLimit`](crate::Error::BeefResourceLimit), the link
/// bound's variant; the proportional form with its own,
/// [`Error::BeefElementResourceLimit`](crate::Error::BeefElementResourceLimit), so a
/// caller tells the two apart by the variant. Both are declines
/// ([`Error::is_decline`](crate::Error::is_decline)).
///
/// The fixed and shared forms count the whole heap an admitted parse retains for
/// its lifetime: the per-element structs, the cached input-txid list at the growth
/// slot it reaches, the long-lived structure-check index rows (so a bundle of many
/// elements is charged what it holds to the parse's end), and each transaction's
/// serialized bytes held twice over -- once as the entry's raw bytes
/// (`BeefTx.raw_tx`) and once as the scripts' cached bytes inside its inputs and
/// outputs, each at most the entry's wire span, so a script-heavy bundle retains
/// about twice its transaction bytes. Not counted is the transient scratch the
/// decoder frees as it reads each element; it is bounded by a door's input byte
/// cap, so an admitted parse's real peak heap is at most about twice the budget.
/// The proportional form instead judges each element's struct overhead against its
/// own wire (below).
///
/// OFF BY DEFAULT: [`default`](Self::default) is [`unbounded`](Self::unbounded).
///
/// The four forms:
///
/// - [`per_element_overhead_multiple`](Self::per_element_overhead_multiple): a
///   PROPORTIONAL bound. Each element (each BUMP, each transaction entry) is
///   admitted only when its own struct overhead is at most the multiple times its
///   own wire bytes, so an honestly proportioned element is admitted at any size
///   and one whose overhead is disproportionate to its wire is refused. Bounds no
///   total; a caller needing an absolute ceiling composes it with a door's input
///   cap or [`per_parse_bytes`](Self::per_parse_bytes).
/// - [`per_parse_bytes`](Self::per_parse_bytes): each parse gets its own budget
///   of the figure the caller passes (`None` leaves it unbounded).
/// - [`shared`](Self::shared): a fixed-size pool drawn down by every parse given
///   the SAME handle (clone it into each concurrent task), so a caller reading
///   several answers at once bounds their total peak heap against one pool; a
///   parse's reservation returns to the pool when the parse returns.
/// - [`unbounded`](Self::unbounded): no bound, the default.
///
/// Read a shared pool's free bytes with [`remaining`](Self::remaining).
#[derive(Debug, Clone)]
pub struct BeefParseBudget(ParseBudgetRepr);

#[derive(Debug, Clone)]
enum ParseBudgetRepr {
    /// Each parse independent; `None` disables the bound (unbounded).
    PerParse(Option<u64>),
    /// A pool shared by every clone of the handle: `pool` is the overhead bytes
    /// still available, `capacity` the size it was built with (for the error).
    Shared { pool: Arc<AtomicU64>, capacity: u64 },
    /// A proportional per-element bound: each element's own struct overhead may
    /// reach this multiple of that element's own wire bytes before it is
    /// refused. Bounds no total, only each element's overhead-to-wire ratio.
    PerElementMultiple(u64),
}

impl Default for BeefParseBudget {
    /// No bound: reads every valid BEEF of any size, as before this type existed.
    fn default() -> Self {
        Self::unbounded()
    }
}

/// The heap the reader retains per BUMP leaf once the BUMP is read: the leaf
/// struct in its level's `Vec`, committed so a later BUMP is charged against what
/// the earlier ones hold.
fn retained_heap_per_leaf() -> u64 {
    core::mem::size_of::<MerklePathLeaf>() as u64
}

/// The heap the reader holds per BUMP leaf at its PEAK while the one BUMP is read:
/// the decoder's leaf and the path leaf it is read into at once, with a hash node
/// for the tree walk. Its measured upper bound is pinned by the heap test.
fn peak_heap_per_leaf() -> u64 {
    use core::mem::size_of;
    (size_of::<Leaf>() as u64)
        .saturating_add(size_of::<MerklePathLeaf>() as u64)
        .saturating_add(size_of::<MerkleHash>() as u64)
}

/// The per-element struct overhead a parsed transaction entry retains, from its
/// input and output counts: the transaction struct and each input's and output's
/// whole struct (the input's inline source-output slot charged at full size even
/// when unset). Script bytes are held with the input and bounded by it, not charged
/// here. The proportional form's per-element overhead.
fn tx_entry_heap(n_in: u64, n_out: u64) -> u64 {
    (core::mem::size_of::<Transaction>() as u64).saturating_add(io_heap(n_in, n_out))
}

// The inputs' and outputs' struct backings, shared by both transaction charges.
fn io_heap(n_in: u64, n_out: u64) -> u64 {
    use core::mem::size_of;
    n_in.saturating_mul(size_of::<TransactionInput>() as u64)
        .saturating_add(n_out.saturating_mul(size_of::<TransactionOutput>() as u64))
}

// The index rows the budget also charges (bsv-rs #1609) sit in a `Vec` (at most
// twice its elements across a copy) or a hashbrown table (doubles at seven-eighths
// full): two Vec slots and three table buckets per entry bound each across a grow.
const RETAINED_VEC_SLOTS: u64 = 2;
const INDEX_TABLE_SLOTS: u64 = 3;

// A parsed transaction entry keeps its serialized bytes twice over: once as the
// entry's raw bytes (shrunk to length) and once as the scripts' cached bytes in
// its inputs and outputs. Each is at most the wire span (the scripts are part of
// the serialized bytes), so twice the wire span bounds both (bsv-rs #1609).
const RETAINED_RAW_COPIES: u64 = 2;

// A BUMP's accumulated heap for the fixed and shared budgets (bsv-rs #1609):
// `per_leaf` per leaf, one index slot per level-0 hash it proves, and its own
// retained rows (its (height, root) and leading-root slots and its `MerklePath`).
fn bump_heap(leaves: u64, level0_hashes: u64, per_leaf: u64) -> u64 {
    use core::mem::size_of;
    let per_hash = INDEX_TABLE_SLOTS.saturating_mul(size_of::<(Hash32, u64)>() as u64);
    let roots_slot = size_of::<(u64, Hash32)>() as u64;
    let fixed = RETAINED_VEC_SLOTS
        .saturating_mul(roots_slot)
        .saturating_add(INDEX_TABLE_SLOTS.saturating_mul(roots_slot))
        .saturating_add(RETAINED_VEC_SLOTS.saturating_mul(size_of::<MerklePath>() as u64));
    leaves
        .saturating_mul(per_leaf)
        .saturating_add(level0_hashes.saturating_mul(per_hash))
        .saturating_add(fixed)
}

fn bump_peak_heap(leaves: u64, level0_hashes: u64) -> u64 {
    bump_heap(leaves, level0_hashes, peak_heap_per_leaf())
}

fn bump_committed_heap(leaves: u64, level0_hashes: u64) -> u64 {
    bump_heap(leaves, level0_hashes, retained_heap_per_leaf())
}

// The whole heap a parsed transaction entry retains for the fixed and shared
// budgets, so an admitted parse's real peak stays within the documented bound
// (bsv-rs #1609): the `BeefTx` wrapper, its inputs' and outputs' backings, the
// cached input-txid list at its doubling slot (`RETAINED_VEC_SLOTS` per txid, the
// slot it grew to), its index slot, and the entry's serialized bytes held twice
// over (`RETAINED_RAW_COPIES` times the wire span -- the entry's raw bytes and the
// scripts' cached bytes inside its inputs and outputs).
fn tx_committed_heap(n_in: u64, n_out: u64, wire_span: u64) -> u64 {
    use core::mem::size_of;
    RETAINED_VEC_SLOTS
        .saturating_mul(size_of::<BeefTx>() as u64)
        .saturating_add(io_heap(n_in, n_out))
        .saturating_add(
            RETAINED_VEC_SLOTS
                .saturating_mul(n_in)
                .saturating_mul(size_of::<Txid>() as u64),
        )
        .saturating_add(INDEX_TABLE_SLOTS.saturating_mul(INDEX_TX_ENTRY_HEAP as u64))
        .saturating_add(RETAINED_RAW_COPIES.saturating_mul(wire_span))
}

// The weights are target-sized (`size_of` is evaluated for the build target, so
// the wasm32 charge uses the smaller wasm32 structs). These assertions recompile
// on every target the crate builds (the wasm32 slice among them), so a struct
// grown past these bounds, which would make the accounting above stale, fails
// the build.
const _: () = assert!(core::mem::size_of::<Leaf>() <= 256);
const _: () = assert!(core::mem::size_of::<MerkleHash>() <= 64);
const _: () = assert!(core::mem::size_of::<MerklePathLeaf>() <= 256);
const _: () = assert!(core::mem::size_of::<Transaction>() <= 1024);
const _: () = assert!(core::mem::size_of::<TransactionInput>() <= 512);
const _: () = assert!(core::mem::size_of::<TransactionOutput>() <= 512);
// The structures the committed charge adds (bsv-rs #1609), held the same way.
const _: () = {
    assert!(core::mem::size_of::<BeefTx>() <= 512);
    assert!(core::mem::size_of::<Txid>() <= 64);
    assert!(core::mem::size_of::<(Hash32, u64)>() <= 64);
    assert!(core::mem::size_of::<(u64, Hash32)>() <= 64);
    assert!(INDEX_TX_ENTRY_HEAP <= 512);
};

/// A parse's claim on a shared [`BeefParseBudget`] pool: the heap it has
/// reserved, returned to the pool when this is dropped. Reserving is atomic, so
/// concurrent parses on clones of the handle cannot together overdraw the pool,
/// and dropping returns exactly what was reserved, once.
#[derive(Debug)]
struct SharedReservation {
    pool: Arc<AtomicU64>,
    capacity: u64,
    reserved: u64,
}

impl SharedReservation {
    /// Raise this parse's reservation to `want` heap bytes, taking the delta
    /// from the pool, or refuse before any allocation if the pool cannot cover
    /// it. A parse's reservation only grows (its peak), never shrinks until it
    /// is dropped.
    fn reserve_up_to(&mut self, want: u64) -> Result<()> {
        let extra = want.saturating_sub(self.reserved);
        if extra == 0 {
            return Ok(());
        }
        let mut available = self.pool.load(Ordering::Acquire);
        loop {
            let Some(remaining) = available.checked_sub(extra) else {
                return Err(shared_limit_error(available, self.capacity));
            };
            match self.pool.compare_exchange_weak(
                available,
                remaining,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.reserved = self.reserved.saturating_add(extra);
                    return Ok(());
                }
                Err(actual) => available = actual,
            }
        }
    }
}

impl Drop for SharedReservation {
    fn drop(&mut self) {
        // Return exactly what this parse reserved, on the error path (a refused
        // parse returns the partial reservation) and the success path alike
        // (when the parse returns, freeing the peak it accounted for).
        self.pool.fetch_add(self.reserved, Ordering::Release);
    }
}

/// How one parse meters the heap its BUMPs and transactions hold: against a
/// per-parse budget, or against a shared pool.
enum MeterKind {
    /// A budget local to this one parse; `None` is unbounded.
    Local(Option<u64>),
    /// A shared pool bounding the total peak parse heap of every concurrent parse
    /// drawing on it.
    Shared { reservation: SharedReservation },
    /// A proportional per-element bound: the multiple each element's own struct
    /// overhead may reach of that element's own wire bytes. Each element is
    /// judged alone, so this meter accumulates nothing across elements.
    PerElement(u64),
}

/// The heap a parse holds: `committed` is what the BUMPs and transactions already
/// read still retain, `in_bump` the peak the BUMP being read adds (its leaves and
/// transient walk), released when that BUMP is read. The peak at any moment is
/// `committed + in_bump`, bounded by the budget; a BUMP or transaction is refused
/// before the allocation that would cross it.
pub(crate) struct ParseMeter {
    committed: u64,
    in_bump: u64,
    kind: MeterKind,
}

impl ParseMeter {
    /// Whether this meter bounds nothing (a local budget of `None`). The default
    /// [`BeefParseBudget`] is unbounded, so the pre-scan the charging functions
    /// run is skipped entirely in that case and an unbounded parse costs exactly
    /// what it cost before this module existed.
    pub(crate) fn is_unbounded(&self) -> bool {
        matches!(self.kind, MeterKind::Local(None))
    }

    /// Charge the peak of reading a BUMP of `leaves` leaves, `level0_hashes` of
    /// them carrying a hash the index keeps, from `wire_span` bytes, and refuse
    /// before the reader builds it (the counts come from the pre-scan). A
    /// proportional budget judges this BUMP's leaves against its own wire and
    /// keeps no total; the fixed and shared budgets accumulate the whole peak.
    pub(crate) fn charge_bump(
        &mut self,
        leaves: u64,
        level0_hashes: u64,
        wire_span: u64,
    ) -> Result<()> {
        if let MeterKind::PerElement(k) = &self.kind {
            let peak = leaves.saturating_mul(peak_heap_per_leaf());
            return check_proportional(peak, wire_span, *k);
        }
        self.in_bump = self
            .in_bump
            .saturating_add(bump_peak_heap(leaves, level0_hashes));
        self.enforce()
    }

    /// Commit a read BUMP's retained heap (its leaf structs and the long-lived
    /// index rows) and release its transient walk, so a later BUMP is charged
    /// against what this one still holds. Inert for a proportional budget.
    pub(crate) fn commit_bump_leaves(&mut self, leaves: u64, level0_hashes: u64) {
        self.committed = self
            .committed
            .saturating_add(bump_committed_heap(leaves, level0_hashes));
        self.in_bump = 0;
    }

    /// Charge a whole transaction entry, read from `wire_span` bytes, refusing
    /// before the reader builds it. `overhead` is the per-element overhead the
    /// proportional budget judges against the entry's own wire ([`tx_entry_heap`]);
    /// `committed` is the whole heap the entry retains ([`tx_committed_heap`]),
    /// accumulated by the fixed and shared budgets.
    pub(crate) fn charge_tx(
        &mut self,
        overhead: u64,
        committed: u64,
        wire_span: u64,
    ) -> Result<()> {
        if let MeterKind::PerElement(k) = &self.kind {
            return check_proportional(overhead, wire_span, *k);
        }
        self.committed = self.committed.saturating_add(committed);
        self.enforce()
    }

    /// Refuse if the parse's peak (`committed + in_bump`) crosses its bound, and
    /// on a shared pool reserve the peak so concurrent parses cannot together
    /// overdraw it.
    fn enforce(&mut self) -> Result<()> {
        let want = self.committed.saturating_add(self.in_bump);
        match &mut self.kind {
            // Local(None) is unbounded; PerElement judges each element in
            // `charge_bump`/`charge_tx` and never reaches here. Both admit.
            MeterKind::Local(None) | MeterKind::PerElement(_) => Ok(()),
            MeterKind::Local(Some(budget)) => {
                if want > *budget {
                    Err(parse_limit_error(*budget))
                } else {
                    Ok(())
                }
            }
            MeterKind::Shared { reservation } => reservation.reserve_up_to(want),
        }
    }
}

/// Refuse when one element's own struct `overhead` passes `multiple` times its
/// own `wire_span` bytes: the proportional per-element bound. A valid element
/// clears a multiple at or above its kind's figure (the table of
/// [`BeefParseBudget::per_element_overhead_multiple`]); one whose struct overhead
/// is larger against its own wire does not, and is refused before it is built.
fn check_proportional(overhead: u64, wire_span: u64, multiple: u64) -> Result<()> {
    let allowed = multiple.saturating_mul(wire_span);
    if overhead > allowed {
        Err(per_element_limit_error(overhead, wire_span, multiple))
    } else {
        Ok(())
    }
}

/// Pre-scan a whole BEEF frame and charge the heap its in-memory reading will
/// hold against `meter`, refusing before the decoder builds and validates it.
///
/// The decoder is never refused for a size or a count (its contract), so a BEEF's
/// parse heap is bounded HERE, at the in-memory door, by reading only the frame's
/// leaf and element counts (no allocation, every read bounded by the bytes) and
/// charging what the reader will hold, before the decoder runs. A frame whose
/// bytes this scan cannot read is left to the decoder's own refusal: the scan
/// charges only what it could count.
pub(crate) fn charge_frame(bin: &[u8], meter: &mut ParseMeter) -> Result<()> {
    // Off by default: an unbounded meter refuses nothing, so skip the pre-scan
    // and leave the parse exactly as it was before this module existed.
    if meter.is_unbounded() {
        return Ok(());
    }
    let mut r = Reader::new(bin);
    let Ok(mut version) = r.read_u32_le() else {
        return Ok(());
    };
    if version == ATOMIC_BEEF {
        if r.read_bytes(32).is_err() {
            return Ok(());
        }
        let Ok(v) = r.read_u32_le() else {
            return Ok(());
        };
        version = v;
    }
    if version != BEEF_V1 && version != BEEF_V2 {
        return Ok(());
    }
    let Ok(bump_count) = r.read_var_int() else {
        return Ok(());
    };
    for _ in 0..bump_count {
        // A malformed BUMP (false) the streaming decoder refuses: stop scanning.
        if !scan_and_charge_bump(&mut r, meter)? {
            return Ok(());
        }
    }
    scan_tx_section(&mut r, version, meter)
}

/// Pre-scan the transaction section of a BEEF frame (`r` positioned at the
/// transaction count) and charge the heap each entry's in-memory reading will
/// retain, refusing before the decoder builds it. Reads the BRC-62 V1 and V2
/// entry framing, counting a transaction's inputs and outputs without building
/// anything; a frame whose bytes this scan cannot read is left to the decoder.
fn scan_tx_section(r: &mut Reader, version: u32, meter: &mut ParseMeter) -> Result<()> {
    let Ok(tx_count) = r.read_var_int() else {
        return Ok(());
    };
    for _ in 0..tx_count {
        let entry_start = r.position();
        // `tx_bytes` is the raw transaction's own byte span the two retained raw
        // copies hold ([`BeefTx::serialized_len`]); `wire_span` is the whole entry
        // with its framing, the proportional form's unit.
        let Some((n_in, n_out, tx_bytes)) = scan_one_entry(r, version) else {
            return Ok(());
        };
        let wire_span = (r.position() - entry_start) as u64;
        meter.charge_tx(
            tx_entry_heap(n_in, n_out),
            tx_committed_heap(n_in, n_out, tx_bytes),
            wire_span,
        )?;
    }
    Ok(())
}

/// Read one BEEF entry's framing at `r` and return its transaction's `(n_in,
/// n_out, tx_bytes)`; `None` when the bytes run short (left to the decoder). A
/// txid-only entry (BRC-96) holds no raw transaction, so its counts are zero.
fn scan_one_entry(r: &mut Reader, version: u32) -> Option<(u64, u64, u64)> {
    if version == BEEF_V2 {
        match r.read_u8().ok()? {
            // TxidOnly: a 32-byte txid; its wrapper and index slot are charged.
            2 => {
                r.read_bytes(32).ok()?;
                Some((0, 0, 0))
            }
            // RawTxAndBumpIndex: a bump index varint, then the raw tx.
            1 => {
                r.read_var_int().ok()?;
                scan_one_tx_with_span(r)
            }
            // RawTx (0) or an unknown byte the reader reads as RawTx.
            _ => scan_one_tx_with_span(r),
        }
    } else {
        // V1: the raw tx, then a has-bump byte and an optional index.
        let counts = scan_one_tx_with_span(r)?;
        if r.read_u8().ok()? != 0 {
            r.read_var_int().ok()?;
        }
        Some(counts)
    }
}

/// Scan one BUMP at `r` and charge its leaves' overhead against `meter`, judged
/// by the BUMP's own wire span and committed after its transient walk. `Ok(true)`
/// when a BUMP was read and charged, `Ok(false)` when the bytes ran short (the
/// streaming decoder refuses them), `Err` when the budget refused it. The one
/// place a BUMP is scanned and charged, shared by the frame scan and the
/// standalone [`MerklePath`] scan.
fn scan_and_charge_bump(r: &mut Reader, meter: &mut ParseMeter) -> Result<bool> {
    let start = r.position();
    let Some((leaves, level0_hashes)) = scan_one_bump(r) else {
        return Ok(false);
    };
    let wire_span = (r.position() - start) as u64;
    meter.charge_bump(leaves, level0_hashes, wire_span)?;
    meter.commit_bump_leaves(leaves, level0_hashes);
    Ok(true)
}

/// The input and output counts of one raw transaction at `r`, advancing the
/// reader past it; `None` when the bytes run short of the structure the
/// transaction declares (the decoder refuses them). Reads the transaction wire
/// shape, counting the inputs and outputs and skipping past each script, every
/// read bounded by the bytes. The caller turns the counts and the entry's wire
/// span into the overhead ([`tx_entry_heap`]) and the retained heap
/// ([`tx_committed_heap`]).
fn scan_one_tx(r: &mut Reader) -> Option<(u64, u64)> {
    r.read_bytes(4).ok()?; // version
    let n_in = r.read_var_int().ok()?;
    for _ in 0..n_in {
        r.read_bytes(36).ok()?; // outpoint: 32-byte txid + 4-byte vout
        let script_len = r.read_var_int().ok()?;
        r.read_bytes(saturating_usize(script_len)).ok()?;
        r.read_bytes(4).ok()?; // sequence
    }
    let n_out = r.read_var_int().ok()?;
    for _ in 0..n_out {
        r.read_bytes(8).ok()?; // amount
        let script_len = r.read_var_int().ok()?;
        r.read_bytes(saturating_usize(script_len)).ok()?;
    }
    r.read_bytes(4).ok()?; // lock time
    Some((n_in, n_out))
}

/// [`scan_one_tx`] with the transaction's own byte span: `(n_in, n_out,
/// tx_bytes)`, where `tx_bytes` is the length the entry's two retained raw
/// copies hold ([`BeefTx::serialized_len`], the raw transaction alone, no entry
/// framing). The one place the raw span is measured, shared by the frame scan
/// and the standalone transaction scan.
fn scan_one_tx_with_span(r: &mut Reader) -> Option<(u64, u64, u64)> {
    let start = r.position();
    let (n_in, n_out) = scan_one_tx(r)?;
    let tx_bytes = (r.position() - start) as u64;
    Some((n_in, n_out, tx_bytes))
}

/// Scan the one BUMP at `r`, advancing the reader past it and returning
/// `(leaves, level0_hashes)`: its total leaves over every level (the per-leaf
/// charge) and the level-0 leaves carrying a hash (flag `00` or `02`, not the
/// duplicate flag `01`), the hashes the structure-check index keeps. `None` when
/// the bytes run short of the structure the BUMP declares (the decoder refuses
/// them). Reads the BRC-74 BUMP shape (block height, tree height, then per level
/// a leaf count and each leaf's offset, flag and, unless duplicate, a 32-byte
/// hash), counting without building anything, every read bounded by the bytes.
fn scan_one_bump(r: &mut Reader) -> Option<(u64, u64)> {
    let _block_height = r.read_var_int().ok()?;
    let tree_height = r.read_u8().ok()? as usize;
    let mut leaves: u64 = 0;
    let mut level0_hashes: u64 = 0;
    for level in 0..tree_height {
        let n_leaves = r.read_var_int().ok()?;
        for _ in 0..n_leaves {
            let _offset = r.read_var_int().ok()?;
            match r.read_u8().ok()? {
                // A duplicate leaf carries no hash (flag `01`).
                1 => {}
                // A hash follows (flag `00` or `02`); any other flag the decoder
                // refuses, so stop and leave it to the decoder.
                0 | 2 => {
                    r.read_bytes(32).ok()?;
                    if level == 0 {
                        level0_hashes = level0_hashes.saturating_add(1);
                    }
                }
                _ => return None,
            }
            leaves = leaves.saturating_add(1);
        }
    }
    Some((leaves, level0_hashes))
}

/// Pre-scan one BUMP (no BEEF frame) and charge the heap its in-memory reading
/// will hold, for the standalone [`MerklePath`] reader.
fn charge_one_bump(bin: &[u8], meter: &mut ParseMeter) -> Result<()> {
    if meter.is_unbounded() {
        return Ok(());
    }
    let mut r = Reader::new(bin);
    scan_and_charge_bump(&mut r, meter)?;
    Ok(())
}

/// Pre-scan one raw transaction (no BEEF frame) and charge the heap its
/// in-memory reading will retain, for the standalone [`Transaction`] reader. A
/// frame whose bytes this scan cannot read is left to the decoder's own refusal.
fn charge_one_tx(bin: &[u8], meter: &mut ParseMeter) -> Result<()> {
    if meter.is_unbounded() {
        return Ok(());
    }
    let mut r = Reader::new(bin);
    if let Some((n_in, n_out, tx_bytes)) = scan_one_tx_with_span(&mut r) {
        // A standalone transaction has no entry framing, so its whole span is
        // its raw bytes: `wire_span` and `tx_bytes` are the same here.
        let wire_span = r.position() as u64;
        meter.charge_tx(
            tx_entry_heap(n_in, n_out),
            tx_committed_heap(n_in, n_out, tx_bytes),
            wire_span,
        )?;
    }
    Ok(())
}

fn parse_limit_error(budget: u64) -> crate::Error {
    crate::Error::BeefResourceLimit(format!(
        "reading this BEEF in memory would hold more than {budget} bytes of parse heap at once \
         (bsv-rs #1244, the parse sibling of the link bound). Raise or disable the budget with \
         Beef::from_binary_with_parse_budget / MerklePath::from_binary_with_parse_budget / \
         BeefParseBudget::unbounded."
    ))
}

fn shared_limit_error(available: u64, capacity: u64) -> crate::Error {
    crate::Error::BeefResourceLimit(format!(
        "reading this BEEF in memory would hold more parse heap than the shared parse budget's \
         remaining bytes ({available} of {capacity}) at once (bsv-rs #1244, the parse sibling of \
         the link bound). Let an in-flight parse return, raise the pool, or read a trusted source \
         unbounded."
    ))
}

/// The refusal of the proportional per-element form (bsv-rs #1293): its own
/// variant, distinct from the fixed and shared forms' link-and-absolute bound.
fn per_element_limit_error(overhead: u64, wire_span: u64, multiple: u64) -> crate::Error {
    crate::Error::BeefElementResourceLimit(format!(
        "one element of {wire_span} wire bytes would retain {overhead} bytes of per-element \
         struct overhead, past the proportional parse budget of {multiple} per wire byte set for \
         this read (bsv-rs #1293). Raise the multiple, choose a per_parse_bytes or shared form, \
         or read a source you trust with BeefParseBudget::unbounded."
    ))
}

impl Beef {
    /// As [`from_binary`](Self::from_binary), but with an explicit
    /// [`BeefParseBudget`] on the heap the in-memory reader holds for this BEEF's
    /// BUMPs and transaction entries, refused before the frame is built (the read
    /// sibling of the link bound). A trusted source passes
    /// [`BeefParseBudget::unbounded`].
    ///
    /// # Errors
    ///
    /// The budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// BEEF's parse heap would pass `budget`, else a parse error as
    /// [`from_binary`](Self::from_binary).
    pub fn from_binary_with_parse_budget(bin: &[u8], budget: &BeefParseBudget) -> Result<Self> {
        let mut meter = budget.meter();
        charge_frame(bin, &mut meter)?;
        Self::from_binary(bin)
    }
}

impl Transaction {
    /// As [`from_binary`](Self::from_binary), but with an explicit
    /// [`BeefParseBudget`] on the heap the in-memory reader holds for this one
    /// raw transaction. Mainly for a caller reading several raw transactions under
    /// one shared pool.
    ///
    /// # Errors
    ///
    /// The budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// transaction's parse heap would pass `budget`, else a parse error as
    /// [`from_binary`](Self::from_binary).
    pub fn from_binary_with_parse_budget(bin: &[u8], budget: &BeefParseBudget) -> Result<Self> {
        let mut meter = budget.meter();
        charge_one_tx(bin, &mut meter)?;
        Self::from_binary(bin)
    }

    /// As [`from_beef`](Self::from_beef), but with an explicit
    /// [`BeefParseBudget`] on the heap the whole-BEEF parse holds, refused before
    /// the frame is built. The default link bound applies besides, as
    /// [`from_beef`](Self::from_beef) applies it; size the link
    /// re-materialization with [`from_beef_with_limits`](Self::from_beef_with_limits).
    /// With no txid the last non-Atomic entry is not guaranteed the dependency
    /// sink (bsv-rs#240, see [`from_beef`](Self::from_beef)).
    ///
    /// # Errors
    ///
    /// The budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// parse heap would pass `budget`, else an error as
    /// [`from_beef`](Self::from_beef).
    pub fn from_beef_with_parse_budget(
        beef: &[u8],
        txid: Option<Txid>,
        budget: &BeefParseBudget,
    ) -> Result<Self> {
        let mut meter = budget.meter();
        charge_frame(beef, &mut meter)?;
        Self::from_beef(beef, txid)
    }

    /// As [`from_beef_with_limits`](Self::from_beef_with_limits), but also with an
    /// explicit [`BeefParseBudget`] on the parse heap, refused before the frame is
    /// built, beside the link [`BeefLinkLimits`](crate::transaction::BeefLinkLimits)
    /// bound on ancestry re-materialization. The one door that both links an
    /// outside answer's ancestry and bounds its base parse.
    ///
    /// # Errors
    ///
    /// [`BeefResourceLimit`](crate::Error::BeefResourceLimit) when the parse heap
    /// or the link re-materialization would pass its bound, else an error as
    /// [`from_beef_with_limits`](Self::from_beef_with_limits).
    pub fn from_beef_with_limits_and_parse_budget(
        beef: &[u8],
        txid: Option<Txid>,
        limits: &crate::transaction::BeefLinkLimits,
        budget: &BeefParseBudget,
    ) -> Result<Self> {
        let mut meter = budget.meter();
        charge_frame(beef, &mut meter)?;
        Self::from_beef_with_limits(beef, txid, limits)
    }

    /// As [`from_atomic_beef`](Self::from_atomic_beef), but with an explicit
    /// [`BeefParseBudget`] on the parse heap, refused before the frame is built;
    /// see [`from_beef_with_parse_budget`](Self::from_beef_with_parse_budget).
    ///
    /// # Errors
    ///
    /// The budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// parse heap would pass `budget`, else an error as
    /// [`from_atomic_beef`](Self::from_atomic_beef).
    pub fn from_atomic_beef_with_parse_budget(
        beef: &[u8],
        budget: &BeefParseBudget,
    ) -> Result<Self> {
        let mut meter = budget.meter();
        charge_frame(beef, &mut meter)?;
        Self::from_atomic_beef(beef)
    }

    /// As [`from_beef_subject`](Self::from_beef_subject), but with an explicit
    /// [`BeefParseBudget`] on the parse heap, refused before the frame is built.
    /// The subject door links nothing, so this is the parse budget alone. With no
    /// txid the last non-Atomic entry is not guaranteed the dependency sink
    /// (bsv-rs#240, see [`from_beef`](Self::from_beef)).
    ///
    /// # Errors
    ///
    /// The budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// parse heap would pass `budget`, else an error as
    /// [`from_beef_subject`](Self::from_beef_subject).
    pub fn from_beef_subject_with_budget(
        beef: &[u8],
        txid: Option<Txid>,
        budget: &BeefParseBudget,
    ) -> Result<Self> {
        let mut meter = budget.meter();
        charge_frame(beef, &mut meter)?;
        Self::from_beef_subject(beef, txid)
    }
}

impl MerklePath {
    /// As [`from_binary`](Self::from_binary), but with an explicit
    /// [`BeefParseBudget`] on the heap the in-memory reader holds for this one
    /// BUMP (its leaf structs and transient walk), refused before it is built (the
    /// read sibling of the link bound). A trusted source passes
    /// [`BeefParseBudget::unbounded`].
    ///
    /// # Errors
    ///
    /// The budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// BUMP's parse heap would pass `budget`, else a parse error as
    /// [`from_binary`](Self::from_binary).
    pub fn from_binary_with_parse_budget(bin: &[u8], budget: &BeefParseBudget) -> Result<Self> {
        let mut meter = budget.meter();
        charge_one_bump(bin, &mut meter)?;
        Self::from_binary(bin)
    }
}

#[path = "../parse_budget_forms.rs"]
mod forms;

#[cfg(test)]
mod ratio_tests;
// Built with the tests, and with the library on `wasm32`, so the `checks`
// job's wasm32 build (its step `wasm32 (combined)`) proves that column's
// figures by compiling them.
#[cfg(any(test, target_arch = "wasm32"))]
#[cfg_attr(not(test), allow(dead_code, reason = "the tests read it"))]
#[path = "../parse_budget_sizes.rs"]
mod sizes;
#[cfg(test)]
mod tests;
