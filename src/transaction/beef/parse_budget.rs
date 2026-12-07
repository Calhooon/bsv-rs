//! An opt-in budget on the per-element struct overhead the in-memory BEEF and
//! BUMP readers add while they parse ([`BeefParseBudget`]): a child module of
//! `beef` beside [`link`](super::link), the read sibling of the link bound
//! (bsv-rs #1244).
//!
//! The link bound ([`link_limits`](super::link_limits)) caps what LINKING a
//! BEEF's input ancestry re-materializes, after the whole BEEF has been parsed
//! and held; the doors that read one output and link nothing
//! ([`Transaction::from_beef_subject`](crate::transaction::Transaction::from_beef_subject))
//! never reach it. This budget bounds the per-element struct overhead PARSING
//! adds: the in-memory [`MerklePath`] the reader builds for each BUMP (its leaf
//! structs and the transient walk that checks the tree) and the struct it
//! builds per transaction, input and output. From a cheap count-only pre-scan
//! the reader charges that overhead and refuses before the allocation that
//! would cross a budget the caller sets.
//!
//! The budget is on the per-element struct overhead a parse ADDS beyond its
//! input bytes, not the whole heap a parse holds (about twice the budget for a
//! bundle of many small elements on this build; [`BeefParseBudget`] says why).
//!
//! The budget is OFF BY DEFAULT: with no budget set every door reads every valid
//! BEEF of any size, exactly as before this module existed, and the readers do
//! no extra scanning. There is no default figure and no recommended one; the
//! overhead a parse may add is the caller's to size from its own memory ceiling.
//!
//! The per-element weights are the `size_of` of the structures the reader
//! builds on this target, the same quantities the link side charges a cloned
//! node ([`link_weight`](super::link_weight)); a growth in a struct past the
//! bounds those const assertions keep fails the build rather than loosening the
//! accounting.
//!
//! The pre-scan reads every count, length, leaf count, block height and leaf
//! offset at the full varint width the decoder reads it at (`u64`), narrowing
//! to the platform index (`saturating_usize`) only where a byte read needs
//! one (a script's length). The charge arithmetic is `u64` and saturates. So
//! the pre-scan reaches the same frames the decoder reaches on a 64-bit and a
//! 32-bit target alike, and a frame the decoder admits is charged, not read as
//! unreadable because a value sat past the platform index.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::primitives::{saturating_usize, Reader};
use crate::transaction::beef_stream::Leaf;
use crate::transaction::beef_tx::{ATOMIC_BEEF, BEEF_V1, BEEF_V2};
use crate::transaction::merkle_path::{MerkleHash, MerklePath, MerklePathLeaf};
use crate::transaction::txid::Txid;
use crate::transaction::{Beef, Transaction, TransactionInput, TransactionOutput};
use crate::Result;

/// An opt-in budget, in heap bytes, on the per-element struct overhead that an
/// in-memory BEEF or BUMP parse adds beyond its input bytes, in one of four
/// forms (the read sibling of [`BeefLinkBudget`](crate::transaction::BeefLinkBudget)).
///
/// A caller that knows its memory ceiling weighs the per-element struct overhead
/// the parse would add from a count-only pre-scan and refuses, before the
/// allocation that would cross the budget it set, with a resource decline of its
/// own class, never read as an invalid or absent BEEF. The fixed and shared
/// forms, the absolute bounds, refuse with
/// [`Error::BeefResourceLimit`](crate::Error::BeefResourceLimit), the link
/// bound's variant; the proportional form refuses with its own,
/// [`Error::BeefElementResourceLimit`](crate::Error::BeefElementResourceLimit), so a
/// caller tells a proportional refusal from a link or absolute-budget one by the
/// variant. Both are declines ([`Error::is_decline`](crate::Error::is_decline)).
///
/// The budget is on the per-element struct overhead, not on the whole heap the
/// parse holds: a script's own bytes and the transaction bytes the reader
/// retains scale with the input (bounded by a door's input byte cap, not by this
/// budget), and the reader's transient parse holds the elements once more for a
/// moment, so an admitted parse's real peak heap is a small multiple of the
/// budget. It composes with a door's input byte cap rather than standing in for
/// it.
///
/// The budget is OFF BY DEFAULT ([`default`](Self::default) is
/// [`unbounded`](Self::unbounded)): a caller that sets nothing reads every valid
/// BEEF of any size, exactly as before. There is no default figure and no
/// recommended one; the overhead a parse may add is the caller's to size.
///
/// The four forms:
///
/// - [`per_element_overhead_multiple`](Self::per_element_overhead_multiple): a
///   PROPORTIONAL bound. Each element (each BUMP, each transaction entry) is
///   admitted only when its own per-element struct overhead is at most the
///   multiple times its own wire bytes, so an element of honest proportions is
///   admitted at any size while a single element whose struct overhead is
///   disproportionate to its wire size is refused. This form bounds no total
///   (a large honest bundle of well-proportioned elements is admitted); a
///   caller that needs an absolute ceiling composes it with a door's input byte
///   cap or with [`per_parse_bytes`](Self::per_parse_bytes).
/// - [`per_parse_bytes`](Self::per_parse_bytes): each parse gets its own budget
///   of the figure the caller passes (`None` leaves it unbounded).
/// - [`shared`](Self::shared): a pool of a fixed size drawn down by every parse
///   given the SAME handle (clone it into each concurrent task), so a caller
///   that reads several answers at once bounds their total peak heap against one
///   pool. A parse's reservation is returned to the pool when the parse returns.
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
    /// No bound, as a plain reader applies: the caller reads every valid BEEF of
    /// any size, exactly as before this type existed.
    fn default() -> Self {
        Self::unbounded()
    }
}

impl BeefParseBudget {
    /// Each parse gets its own budget of `max_parse_overhead_bytes`: the
    /// per-element struct overhead a parse adds beyond its input may reach that
    /// many bytes before it is refused (`None` leaves the parse unbounded).
    /// The budget counts the per-element struct overhead, not the input's own
    /// bytes (a script is held with its input, bounded by a door's input cap).
    #[must_use]
    pub fn per_parse_bytes(max_parse_overhead_bytes: Option<u64>) -> Self {
        Self(ParseBudgetRepr::PerParse(max_parse_overhead_bytes))
    }

    /// A PROPORTIONAL bound: each element (each BUMP, each transaction entry)
    /// the parse reads is admitted only when its own per-element struct overhead
    /// is at most `max_overhead_per_wire_byte` times that element's own wire
    /// bytes. An element whose struct overhead is large against its own wire
    /// bytes is refused before it is built; an element of honest proportions (a
    /// BUMP of hash leaves, a transaction of ordinary outputs) is admitted at any
    /// size.
    ///
    /// This form bounds NO total: a bundle of many well-proportioned elements is
    /// admitted whatever its sum, so it never refuses a valid input for its size
    /// or count. It is the per-element shape alone. A caller that must also cap
    /// the absolute heap a parse may hold composes this with a door's input byte
    /// cap (which sets the ceiling the whole input, scripts and all, is read
    /// under) or passes [`per_parse_bytes`](Self::per_parse_bytes) /
    /// [`shared`](Self::shared) instead.
    ///
    /// `max_overhead_per_wire_byte` is the caller's to size; there is no default
    /// figure. A multiple admits an element when the element's overhead is at
    /// most the multiple times its wire bytes, so the least multiple that admits
    /// a kind of element is its overhead over its wire bytes, rounded up. For
    /// the worst valid shape of each kind (one an honest writer emits) the
    /// figures, computed from the types' sizes, are (each column held `run`,
    /// its doors tested on that target, or `proved at compile time`):
    ///
    /// | Element (its worst valid shape) | 64-bit | `wasm32` | 32-bit x86 |
    /// |---|---|---|---|
    /// | How the column is held | run | proved at compile time | proved at compile time |
    /// | A txid-only BEEF entry (a transaction struct for 33 wire bytes) | 8 | 5 | 5 |
    /// | A raw transaction of many outputs of an empty locking script (an output struct for 9 wire bytes) | 14 | 8 | 8 |
    /// | A BUMP proving a block's last transaction, every sibling below the top a duplicate, by its level count | 4 at 1 level, 18 or more at 16 to 35, 19 at 30 to 32, 15 at 64 | as 64-bit | 4 at 1 level, 17 or more at 16 to 35, 18 at 32, 14 at 64 |
    ///
    /// (Many empty-script inputs: 8, 5 and 5, under the outputs'. Every figure
    /// is a `const` assertion of the library, proved by any build; a build for
    /// a target holds its table to its own `size_of`; a `u64` aligns to 8 on
    /// `wasm32`, to 4 on 32-bit x86.) So 19, the greatest figure over the
    /// three targets, is the multiple at or above which every valid element of
    /// these kinds is admitted on any of them, and a smaller multiple REFUSES
    /// VALID INPUT: under 19 a BUMP of 30 to 32 levels (on 64-bit and `wasm32`),
    /// under 18 one of 16 to 35 levels on those and one of 32 on 32-bit x86, and
    /// more below that, under 14 (8 on `wasm32` and 32-bit x86) a transaction of
    /// many empty-script outputs, under 8 (5) a txid-only entry. A caller
    /// chooses the multiple knowing which of these it refuses. A multiple of
    /// zero refuses any element that adds overhead (an empty one is admitted).
    #[must_use]
    pub fn per_element_overhead_multiple(max_overhead_per_wire_byte: u64) -> Self {
        Self(ParseBudgetRepr::PerElementMultiple(
            max_overhead_per_wire_byte,
        ))
    }

    /// A pool of `total_bytes` shared by every parse given THIS handle or a
    /// clone of it. The sum of the per-element struct overhead all the parses
    /// sharing the pool charge at their peak cannot exceed `total_bytes`; the
    /// parse that would overdraw it is refused before it allocates, and a
    /// parse's reservation is returned to the pool when it returns.
    ///
    /// Clone this value (or the whole handle) into each concurrent task: a clone
    /// shares the same pool, so the pool alone bounds the total peak heap of
    /// every parse drawing on it.
    #[must_use]
    pub fn shared(total_bytes: u64) -> Self {
        Self(ParseBudgetRepr::Shared {
            pool: Arc::new(AtomicU64::new(total_bytes)),
            capacity: total_bytes,
        })
    }

    /// No bound: hold whatever the bytes build, the same reader as before this
    /// type existed. This is what [`default`](Self::default) returns.
    #[must_use]
    pub fn unbounded() -> Self {
        Self(ParseBudgetRepr::PerParse(None))
    }

    /// The overhead bytes still available in a shared pool, or `None` for a
    /// per-parse, proportional or unbounded budget. For tests and observability; a concurrent
    /// parse may change it at any moment.
    #[must_use]
    pub fn remaining(&self) -> Option<u64> {
        match &self.0 {
            ParseBudgetRepr::Shared { pool, .. } => Some(pool.load(Ordering::Acquire)),
            ParseBudgetRepr::PerParse(_) | ParseBudgetRepr::PerElementMultiple(_) => None,
        }
    }

    /// The meter one parse charges against: a local budget, or a reservation on
    /// the shared pool.
    pub(crate) fn meter(&self) -> ParseMeter {
        let kind = match &self.0 {
            ParseBudgetRepr::PerParse(budget) => MeterKind::Local(*budget),
            ParseBudgetRepr::Shared { pool, capacity } => MeterKind::Shared {
                reservation: SharedReservation {
                    pool: Arc::clone(pool),
                    capacity: *capacity,
                    reserved: 0,
                },
            },
            ParseBudgetRepr::PerElementMultiple(k) => MeterKind::PerElement(*k),
        };
        ParseMeter {
            committed: 0,
            in_bump: 0,
            kind,
        }
    }
}

/// The heap the reader retains per BUMP leaf once the BUMP is read: the leaf
/// struct in its level's `Vec`. The same weight the link side charges a cloned
/// path leaf ([`bump_heap`](super::link_weight)), committed when a BUMP is read
/// so a later BUMP is charged against what the earlier ones still hold.
fn retained_heap_per_leaf() -> u64 {
    core::mem::size_of::<MerklePathLeaf>() as u64
}

/// The heap the reader holds per BUMP leaf at its PEAK while the one BUMP is
/// read: the streaming decoder's leaf and the path leaf it is read into at
/// once, with a hash node for the walk that checks the tree. Derived from the
/// struct sizes so the charge tracks the types; an upper bound on the measured
/// per-leaf peak is pinned by the heap test.
fn peak_heap_per_leaf() -> u64 {
    use core::mem::size_of;
    (size_of::<Leaf>() as u64)
        .saturating_add(size_of::<MerklePathLeaf>() as u64)
        .saturating_add(size_of::<MerkleHash>() as u64)
}

/// The per-element struct overhead a parsed transaction entry retains beyond
/// its own bytes, from its input and output counts: the transaction struct,
/// each input's whole struct and each output's struct. The input `Vec` backing
/// holds each input's inline source-output slot at its full size even when it
/// is unset, so the whole [`TransactionInput`] struct is charged (the link side
/// leaves the slot out to keep its published default onsets steady, a reason
/// that does not apply to a budget with no default figure). The script bytes
/// are held with the input and bounded by it, not charged here.
fn tx_entry_heap(n_in: u64, n_out: u64) -> u64 {
    use core::mem::size_of;
    (size_of::<Transaction>() as u64)
        .saturating_add(n_in.saturating_mul(size_of::<TransactionInput>() as u64))
        .saturating_add(n_out.saturating_mul(size_of::<TransactionOutput>() as u64))
}

// The per-element weights are target-sized: `size_of` is evaluated for the
// build target, so on wasm32 (pointers and `usize` of 4 bytes where native's
// are 8) the charge already uses the smaller wasm32 structs, and a caller
// sizing a budget from the native numbers over-weighs the wasm32 parse. These
// assertions recompile on every target the crate builds (the wasm32 slice among
// them), so a struct grown past these bounds, which would make the accounting
// above stale, fails the build.
const _: () = assert!(core::mem::size_of::<Leaf>() <= 256);
const _: () = assert!(core::mem::size_of::<MerkleHash>() <= 64);
const _: () = assert!(core::mem::size_of::<MerklePathLeaf>() <= 256);
const _: () = assert!(core::mem::size_of::<Transaction>() <= 1024);
const _: () = assert!(core::mem::size_of::<TransactionInput>() <= 512);
const _: () = assert!(core::mem::size_of::<TransactionOutput>() <= 512);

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

/// How one parse meters the per-element struct overhead its BUMPs and
/// transactions add: against a per-parse budget, or against a shared pool.
enum MeterKind {
    /// A budget local to this one parse; `None` is unbounded.
    Local(Option<u64>),
    /// A shared pool bounding the total peak per-element struct overhead of
    /// every concurrent parse drawing on it.
    Shared { reservation: SharedReservation },
    /// A proportional per-element bound: the multiple each element's own struct
    /// overhead may reach of that element's own wire bytes. Each element is
    /// judged alone, so this meter accumulates nothing across elements.
    PerElement(u64),
}

/// The per-element struct overhead a parse adds: `committed` is the overhead the
/// BUMPs and transactions already read still retain, `in_bump` the peak the BUMP
/// being read adds (its leaves and the transient walk), released when that BUMP
/// is read. The parse's peak overhead at any moment is `committed + in_bump`,
/// bounded by the budget; a BUMP or transaction is refused before the allocation
/// that would cross it.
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

    /// Charge the peak of reading a BUMP of `leaves` leaves, read from `wire_span`
    /// bytes of wire, and refuse before the reader builds it if it would cross
    /// the budget. The leaf count and wire span come from the count-only
    /// pre-scan, so a large BUMP is refused before any in-memory structure is
    /// allocated. A proportional budget judges this one BUMP's overhead against
    /// its own wire span; the fixed and shared budgets accumulate its peak.
    pub(crate) fn charge_bump(&mut self, leaves: u64, wire_span: u64) -> Result<()> {
        let peak = leaves.saturating_mul(peak_heap_per_leaf());
        if let MeterKind::PerElement(k) = &self.kind {
            return check_proportional(peak, wire_span, *k);
        }
        self.in_bump = self.in_bump.saturating_add(peak);
        self.enforce()
    }

    /// Commit a read BUMP's retained heap (`leaves` leaves) and release its
    /// transient walk, so a later BUMP is charged against what this one still
    /// holds, not its freed walk. A proportional budget never reads the total
    /// (`enforce` admits it), so the commit is inert for it.
    pub(crate) fn commit_bump_leaves(&mut self, leaves: u64) {
        self.committed = self
            .committed
            .saturating_add(leaves.saturating_mul(retained_heap_per_leaf()));
        self.in_bump = 0;
    }

    /// Charge the heap a whole transaction entry retains beyond its own input
    /// bytes (its struct and the per-element overhead of its inputs and
    /// outputs, not their script bytes), the entry read from `wire_span` bytes of
    /// wire, and refuse before the reader builds it if it would cross the budget.
    /// A transaction is read and then held, so its heap is committed directly (it
    /// has no transient walk to release). A proportional budget judges this one
    /// entry's overhead against its own wire span.
    pub(crate) fn charge_tx(&mut self, tx_heap: u64, wire_span: u64) -> Result<()> {
        if let MeterKind::PerElement(k) = &self.kind {
            return check_proportional(tx_heap, wire_span, *k);
        }
        self.committed = self.committed.saturating_add(tx_heap);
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

/// Pre-scan a whole BEEF frame and charge the per-element struct overhead its
/// in-memory reading will add against `meter`, refusing before the decoder
/// builds and validates it.
///
/// The decoder is never refused for a size or a count (its contract), so a
/// BEEF's per-element struct overhead is bounded HERE, at the in-memory door, by
/// reading only the frame's leaf counts and element counts (no allocation, every
/// read bounded by the bytes) and charging the overhead the reader will add,
/// before the decoder runs. A frame whose bytes this scan cannot read is left to
/// the decoder's own refusal: the scan charges only what it could count, never a
/// count the bytes cannot honour.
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
        let heap = if version == BEEF_V2 {
            let Ok(format) = r.read_u8() else {
                return Ok(());
            };
            match format {
                // TxidOnly (BRC-96): a 32-byte txid, a small fixed record.
                2 => {
                    if r.read_bytes(32).is_err() {
                        return Ok(());
                    }
                    tx_entry_heap(0, 0)
                }
                // RawTxAndBumpIndex: a bump index varint, then the raw tx.
                1 => {
                    if r.read_var_int().is_err() {
                        return Ok(());
                    }
                    match scan_one_tx(r) {
                        Some(heap) => heap,
                        None => return Ok(()),
                    }
                }
                // RawTx (0) or an unknown byte the reader reads as RawTx.
                _ => match scan_one_tx(r) {
                    Some(heap) => heap,
                    None => return Ok(()),
                },
            }
        } else {
            // V1: the raw tx, then a has-bump byte and an optional index.
            let Some(heap) = scan_one_tx(r) else {
                return Ok(());
            };
            let Ok(has_bump) = r.read_u8() else {
                return Ok(());
            };
            if has_bump != 0 && r.read_var_int().is_err() {
                return Ok(());
            }
            heap
        };
        let wire_span = (r.position() - entry_start) as u64;
        meter.charge_tx(heap, wire_span)?;
    }
    Ok(())
}

/// Scan one BUMP at `r` and charge its leaves' overhead against `meter`, judged
/// by the BUMP's own wire span and committed after its transient walk. `Ok(true)`
/// when a BUMP was read and charged, `Ok(false)` when the bytes ran short (the
/// streaming decoder refuses them), `Err` when the budget refused it. The one
/// place a BUMP is scanned and charged, shared by the frame scan and the
/// standalone [`MerklePath`] scan.
fn scan_and_charge_bump(r: &mut Reader, meter: &mut ParseMeter) -> Result<bool> {
    let start = r.position();
    let Some(leaves) = scan_one_bump(r) else {
        return Ok(false);
    };
    let wire_span = (r.position() - start) as u64;
    meter.charge_bump(leaves, wire_span)?;
    meter.commit_bump_leaves(leaves);
    Ok(true)
}

/// The heap one raw transaction at `r` retains in memory, advancing the reader
/// past it; `None` when the bytes run short of the structure the transaction
/// declares (the decoder refuses them). Reads the transaction wire shape,
/// counting the per-input and per-output struct cost (not the script bytes,
/// which are held with the input and bounded by it) and skipping past each
/// script, every read bounded by the bytes.
fn scan_one_tx(r: &mut Reader) -> Option<u64> {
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
    Some(tx_entry_heap(n_in, n_out))
}

/// The leaf count of the one BUMP at `r`, advancing the reader past it; `None`
/// when the bytes run short of the structure the BUMP declares (the decoder
/// refuses them). Reads the BRC-74 BUMP shape (block height, tree height, then
/// per level a leaf count and each leaf's offset, flag and, unless the flag is a
/// duplicate, a 32-byte hash), counting leaves without building anything, every
/// read bounded by the bytes.
fn scan_one_bump(r: &mut Reader) -> Option<u64> {
    let _block_height = r.read_var_int().ok()?;
    let tree_height = r.read_u8().ok()? as usize;
    let mut leaves: u64 = 0;
    for _ in 0..tree_height {
        let n_leaves = r.read_var_int().ok()?;
        for _ in 0..n_leaves {
            let _offset = r.read_var_int().ok()?;
            match r.read_u8().ok()? {
                // A duplicate leaf carries no hash (flag `01`).
                1 => {}
                // A hash follows (flag `00` or `02`); any other flag the
                // decoder refuses, so stop and leave it to the decoder.
                0 | 2 => {
                    r.read_bytes(32).ok()?;
                }
                _ => return None,
            }
            leaves = leaves.saturating_add(1);
        }
    }
    Some(leaves)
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
    if let Some(heap) = scan_one_tx(&mut r) {
        let wire_span = r.position() as u64;
        meter.charge_tx(heap, wire_span)?;
    }
    Ok(())
}

fn parse_limit_error(budget: u64) -> crate::Error {
    crate::Error::BeefResourceLimit(format!(
        "reading this BEEF in memory would add more than {budget} bytes of per-element struct \
         overhead at once (bsv-rs #1244, the parse sibling of the link bound). Raise or disable \
         the budget with Beef::from_binary_with_parse_budget / \
         MerklePath::from_binary_with_parse_budget / BeefParseBudget::unbounded."
    ))
}

fn shared_limit_error(available: u64, capacity: u64) -> crate::Error {
    crate::Error::BeefResourceLimit(format!(
        "reading this BEEF in memory would add more per-element struct overhead than the shared \
         parse budget's remaining bytes ({available} of {capacity}) at once (bsv-rs #1244, the \
         parse sibling of the link bound). Let an in-flight parse return, raise the pool, or read \
         a trusted source unbounded."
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
    /// [`BeefParseBudget`] on the per-element struct overhead the in-memory
    /// reader adds for this BEEF's BUMPs and transaction entries: a frame whose
    /// per-element struct overhead would pass the budget is refused before it is
    /// built (the read sibling of the link bound). A caller reading a BEEF whose
    /// source it trusts passes [`BeefParseBudget::unbounded`].
    ///
    /// # Errors
    ///
    /// Returns the budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// BEEF's per-element struct overhead would pass `budget`, or a parse error
    /// as [`from_binary`](Self::from_binary) does.
    pub fn from_binary_with_parse_budget(bin: &[u8], budget: &BeefParseBudget) -> Result<Self> {
        let mut meter = budget.meter();
        charge_frame(bin, &mut meter)?;
        Self::from_binary(bin)
    }
}

impl Transaction {
    /// As [`from_binary`](Self::from_binary), but with an explicit
    /// [`BeefParseBudget`] on the per-element struct overhead the in-memory
    /// reader adds for this one raw transaction (its inputs' and outputs'
    /// structs). Mainly for a caller reading several raw transactions under one
    /// shared pool; a plain transaction's heap scales with its own bytes.
    ///
    /// # Errors
    ///
    /// Returns the budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// transaction's per-element struct overhead would pass `budget`, or a parse
    /// error as [`from_binary`](Self::from_binary) does.
    pub fn from_binary_with_parse_budget(bin: &[u8], budget: &BeefParseBudget) -> Result<Self> {
        let mut meter = budget.meter();
        charge_one_tx(bin, &mut meter)?;
        Self::from_binary(bin)
    }

    /// As [`from_beef`](Self::from_beef), but with an explicit
    /// [`BeefParseBudget`] on the per-element struct overhead the in-memory
    /// parse of the whole BEEF adds, refused before the frame is built. The
    /// default link bound applies besides, as [`from_beef`](Self::from_beef)
    /// applies it; a caller sizing the link re-materialization uses
    /// [`from_beef_with_limits`](Self::from_beef_with_limits). With no txid the
    /// last entry of a non-Atomic BEEF is not guaranteed to be the dependency
    /// sink (bsv-rs#240, see [`from_beef`](Self::from_beef)).
    ///
    /// # Errors
    ///
    /// Returns the budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// parse's per-element struct overhead would pass `budget`, or an error as
    /// [`from_beef`](Self::from_beef) does.
    pub fn from_beef_with_parse_budget(
        beef: &[u8],
        txid: Option<Txid>,
        budget: &BeefParseBudget,
    ) -> Result<Self> {
        let mut meter = budget.meter();
        charge_frame(beef, &mut meter)?;
        Self::from_beef(beef, txid)
    }

    /// As [`from_atomic_beef`](Self::from_atomic_beef), but with an explicit
    /// [`BeefParseBudget`] on the per-element struct overhead the in-memory
    /// parse adds, refused before the frame is built; see
    /// [`from_beef_with_parse_budget`](Self::from_beef_with_parse_budget).
    ///
    /// # Errors
    ///
    /// Returns the budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// parse's per-element struct overhead would pass `budget`, or an error as
    /// [`from_atomic_beef`](Self::from_atomic_beef) does.
    pub fn from_atomic_beef_with_parse_budget(
        beef: &[u8],
        budget: &BeefParseBudget,
    ) -> Result<Self> {
        let mut meter = budget.meter();
        charge_frame(beef, &mut meter)?;
        Self::from_atomic_beef(beef)
    }

    /// As [`from_beef_subject`](Self::from_beef_subject), but with an explicit
    /// [`BeefParseBudget`] on the per-element struct overhead the in-memory
    /// parse adds, refused before the frame is built. The subject door links
    /// nothing, so this is the parse budget alone. With no txid the last entry
    /// of a non-Atomic BEEF is not guaranteed to be the dependency sink
    /// (bsv-rs#240, see [`from_beef`](Self::from_beef)).
    ///
    /// # Errors
    ///
    /// Returns the budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// parse's per-element struct overhead would pass `budget`, or an error as
    /// [`from_beef_subject`](Self::from_beef_subject) does.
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
    /// [`BeefParseBudget`] on the per-element struct overhead the in-memory
    /// reader adds for this one BUMP: a BUMP whose leaf structs and transient
    /// walk would pass the budget is refused before it is built (the read
    /// sibling of the link bound). A caller reading a BUMP whose source it trusts
    /// passes [`BeefParseBudget::unbounded`].
    ///
    /// # Errors
    ///
    /// Returns the budget's refusal ([`BeefParseBudget`] names each form's) when the
    /// BUMP's per-element struct overhead would pass `budget`, or a parse error
    /// as [`from_binary`](Self::from_binary) does.
    pub fn from_binary_with_parse_budget(bin: &[u8], budget: &BeefParseBudget) -> Result<Self> {
        let mut meter = budget.meter();
        charge_one_bump(bin, &mut meter)?;
        Self::from_binary(bin)
    }
}

#[cfg(test)]
mod ratio_tests;
#[cfg(test)]
#[path = "../parse_budget_sizes.rs"]
mod sizes;
#[cfg(test)]
mod tests;
