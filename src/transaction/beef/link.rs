//! Linking a BEEF's input ancestry, and the #749 bound on how far it may
//! re-materialize a shared parent (bsv-rs #749): a child module of `beef`, so
//! the linker and its bound live outside `beef.rs`.
//!
//! The bound charges the bytes each repeat re-materializes AND the proof
//! (`MerklePath`) cloned into every proven transaction and every stub (bsv-rs
//! #749 fold): a transaction's `to_binary` leaves the attached path out, so a
//! BEEF of K parents sharing one K-leaf BUMP would otherwise hold ~2K deep
//! copies of that O(K) path, uncounted — the DoS sibling of the shared-parent
//! output amplification. See [`bump_heap`].
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::borrow::Cow;
use std::ops::Deref;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use crate::transaction::beef_tx::BeefTx;
use crate::transaction::merkle_path::{MerkleHash, MerklePath};
use crate::transaction::proof_ambiguity::is_ambiguous_merkle_leaf;
use crate::transaction::{Transaction, Txid};
use crate::Result;

use super::link_budget::{LinkMeter, SharedReservation};
use super::link_limits::BeefLinkLimits;
use super::link_weight::{bump_heap, node_form_heap, stub_struct_heap};
use super::Beef;
use crate::primitives::SeededHashMap;

/// A link budget in one of three forms, for a caller that links a BEEF through
/// [`Transaction::from_beef_with_budget`](crate::transaction::Transaction::from_beef_with_budget)
/// or [`Beef::find_atomic_transaction_with_budget`] (bsv-rs #749 fold2,
/// point 2).
///
/// [`BeefLinkLimits`] bounds ONE link in isolation; a service that links k
/// untrusted answers AT THE SAME TIME (k concurrent calls) under that default
/// gets k independent budgets, so its peak heap grows with k and two
/// near-budget concurrent links can exceed a 128 MB Worker. A shared budget
/// caps the TOTAL bytes every link sharing the same handle may re-materialize
/// at once, against one pool, so the peak is bounded no matter how many links
/// run concurrently.
///
/// The three forms:
///
/// - [`per_link`](Self::per_link) — the default: each link gets its own
///   [`BeefLinkLimits::DEFAULT_MAX_LINK_BYTES`] budget, exactly as a plain
///   [`Transaction::from_beef`](crate::transaction::Transaction::from_beef).
/// - [`shared`](Self::shared) — a pool of a fixed size, drawn down by every
///   link given the SAME handle (clone it into each concurrent task), and
///   handed back when the [`LinkedTransaction`] it produced is dropped (its
///   re-materialized bytes are freed then). Each link is additionally capped at
///   the per-link default, so a single answer cannot be larger than one
///   isolated link. The first link whose reservation would overdraw the pool is
///   refused with [`Error::BeefResourceLimit`](crate::Error::BeefResourceLimit)
///   BEFORE it allocates; once an earlier link is dropped, the next is
///   admitted.
/// - [`unbounded`](Self::unbounded) — no bound, for a source the caller trusts.
///
/// Size a shared pool so its worst-case peak, `≈ 2 × pool + baseline`, fits the
/// host: on a 128 MB Worker (~30 MiB baseline) a 32 MiB pool peaks at ~94 MiB
/// regardless of concurrency, where k independent per-link budgets instead grow
/// with the number of concurrent links (measured k = 2/3/5 retained links at
/// 41/59/95 MiB on the test harness, versus 41/57/57 MiB flat under a 24 MiB
/// shared pool).
///
/// A form ceiling set with [`with_max_linked_form_heap_bytes`](Self::with_max_linked_form_heap_bytes)
/// is counted for EACH link on its own, not drawn from the shared pool, so k
/// links sharing one handle can each reach the ceiling at once: with a ceiling
/// `form` the worst-case peak is `≈ 2 × pool + k × form + baseline`. Size the
/// ceiling with that in mind when several links share one pool concurrently.
#[derive(Debug, Clone)]
pub struct BeefLinkBudget(BudgetRepr);

#[derive(Debug, Clone)]
enum BudgetRepr {
    /// Each link independent; `wire` `None` disables the wire bound (unbounded).
    /// `form` is the opt-in whole-form heap ceiling, `None` by default so a
    /// per-link budget bounds the form only when the caller sets it (bsv-rs
    /// #749).
    PerLink {
        wire: Option<u64>,
        form: Option<u64>,
    },
    /// A pool shared by every clone of the handle: `pool` is the bytes still
    /// available, `capacity` the size it was built with (for the error text).
    /// `form` is the opt-in whole-form heap ceiling applied per link beside the
    /// pool, `None` by default (bsv-rs #749).
    Shared {
        pool: Arc<AtomicU64>,
        capacity: u64,
        form: Option<u64>,
    },
}

impl Default for BeefLinkBudget {
    fn default() -> Self {
        Self::per_link()
    }
}

impl BeefLinkBudget {
    /// Each link gets its own [`BeefLinkLimits::DEFAULT_MAX_LINK_BYTES`] budget
    /// (16 MiB) — the same bound a plain
    /// [`Transaction::from_beef`](crate::transaction::Transaction::from_beef)
    /// applies, and the form a caller gets by passing nothing.
    #[must_use]
    pub fn per_link() -> Self {
        Self(BudgetRepr::PerLink {
            wire: Some(BeefLinkLimits::DEFAULT_MAX_LINK_BYTES),
            form: None,
        })
    }

    /// Each link gets its own budget of `max_link_bytes` (`None` disables the
    /// bound for every link).
    #[must_use]
    pub fn per_link_bytes(max_link_bytes: Option<u64>) -> Self {
        Self(BudgetRepr::PerLink {
            wire: max_link_bytes,
            form: None,
        })
    }

    /// A pool of `total_bytes` shared by every link given THIS handle or a
    /// clone of it. The sum of the bytes all the links sharing the pool
    /// re-materialize at once cannot exceed `total_bytes`; the link that would
    /// overdraw it is refused before it allocates, and a link's share is
    /// returned to the pool when its [`LinkedTransaction`] is dropped.
    ///
    /// Clone this value (or the whole handle) into each concurrent task: a
    /// clone shares the same pool. Each individual link is also capped at
    /// [`BeefLinkLimits::DEFAULT_MAX_LINK_BYTES`], so one answer can be at most
    /// one isolated link's worth however large the pool.
    #[must_use]
    pub fn shared(total_bytes: u64) -> Self {
        Self(BudgetRepr::Shared {
            pool: Arc::new(AtomicU64::new(total_bytes)),
            capacity: total_bytes,
            form: None,
        })
    }

    /// No bound: link whatever the bytes hold. Only for a BEEF whose source the
    /// caller trusts.
    #[must_use]
    pub fn unbounded() -> Self {
        Self(BudgetRepr::PerLink {
            wire: None,
            form: None,
        })
    }

    /// Sets the opt-in whole-form heap ceiling
    /// ([`BeefLinkLimits::max_linked_form_heap_bytes`]) on this budget, so a
    /// link through [`Transaction::from_beef_with_budget`](crate::transaction::Transaction::from_beef_with_budget)
    /// or [`Beef::find_atomic_transaction_with_budget`] is also refused if the
    /// heap the WHOLE linked form holds (every link counted, a distinct
    /// parent's full link included) would pass `max`, which the per-link wire
    /// and shared-pool bounds leave uncounted (bsv-rs #749). `None` (the
    /// default) disables it, leaving the budget exactly as before. On a
    /// [`shared`](Self::shared) pool it is a per-link ceiling beside the pool,
    /// as the per-link wire and heap caps are.
    #[must_use]
    pub fn with_max_linked_form_heap_bytes(mut self, max: Option<u64>) -> Self {
        match &mut self.0 {
            BudgetRepr::PerLink { form, .. } | BudgetRepr::Shared { form, .. } => *form = max,
        }
        self
    }

    /// The bytes still available in a shared pool, or `None` for a per-link or
    /// unbounded budget. For tests and observability; a concurrent link may
    /// change it at any moment.
    #[must_use]
    pub fn remaining(&self) -> Option<u64> {
        match &self.0 {
            BudgetRepr::Shared { pool, .. } => Some(pool.load(Ordering::Acquire)),
            BudgetRepr::PerLink { .. } => None,
        }
    }
}

/// A transaction linked under a [`BeefLinkBudget`], holding its claim on the
/// budget's shared pool (when it has one) until it is dropped.
///
/// It derefs to the [`Transaction`], so a caller reads it as one. When the
/// budget was [`BeefLinkBudget::shared`], the re-materialized bytes this link
/// accounts for are returned to the pool the moment this value is dropped — so
/// keep it alive for as long as the linked ancestry is in use, and the pool
/// then bounds the total heap of every concurrent link, not each one alone.
///
/// [`into_transaction`](Self::into_transaction) hands back the bare
/// [`Transaction`] and releases the pool claim early; the linked bytes are
/// still alive, so the pool then undercounts until the transaction is dropped —
/// use it only when the budget is no longer shared with other in-flight links.
#[derive(Debug)]
pub struct LinkedTransaction {
    tx: Transaction,
    _reservation: Option<SharedReservation>,
}

impl LinkedTransaction {
    /// The linked transaction.
    #[must_use]
    pub fn transaction(&self) -> &Transaction {
        &self.tx
    }

    /// Takes the linked [`Transaction`], releasing any shared-pool claim early
    /// (see the type's note).
    #[must_use]
    pub fn into_transaction(self) -> Transaction {
        self.tx
    }
}

impl Deref for LinkedTransaction {
    type Target = Transaction;

    fn deref(&self) -> &Transaction {
        &self.tx
    }
}

/// One transaction being linked, and the next input to link.
struct Frame {
    tx: Transaction,
    next_input: usize,
}

/// The level-0 bump that proves `tx`, or `None`: the last bump whose leaf level
/// carries `txid`'s hash (the BEEF's `level0_bumps`), unless
/// `tx` serializes to 64 bytes, which is never taken as proven (CVE-2017-12842).
/// The transaction's id is the known `txid` and its length is summed from its
/// fields (`wire_len`), neither rebuilt from a serialization the entry no longer
/// caches (#1607).
fn proven_bump<'a>(
    bumps: &SeededHashMap<MerkleHash, &'a MerklePath>,
    txid: Txid,
    tx: &Transaction,
) -> Option<&'a MerklePath> {
    match bumps.get(&MerkleHash::of_txid(txid)).copied() {
        Some(mp) if !is_ambiguous_merkle_leaf(tx.wire_len()) => Some(mp),
        _ => None,
    }
}

/// The frame of a transaction entering the walk of
/// [`add_input_proof`](Beef::add_input_proof), `proven` the BUMP of this BEEF
/// that proves it, if any: the BUMP is attached and its inputs are not
/// descended; an unproven transaction keeps its own path and is descended from
/// input 0.
fn enter_proven(
    mut tx: Transaction,
    meter: &mut LinkMeter<'_>,
    proven: Option<&MerklePath>,
) -> Result<Frame> {
    // This node (the subject, or a distinct parent linked in full) joins
    // the linked form, so its whole-node heap is charged to the opt-in
    // form dimension: the full links the wire and heap bounds leave
    // uncounted. Computed only when that bound is set, so the default path
    // does no extra work (bsv-rs #749). The proof it carries (this BEEF's
    // BUMP when proven, else its own path) is part of that heap.
    let form_heap = if meter.form_bounded() {
        let proof_heap = proven
            .map(bump_heap)
            .or_else(|| tx.merkle_path.as_ref().map(bump_heap))
            .unwrap_or(0);
        node_form_heap(&tx, proof_heap)
    } else {
        0
    };
    let next_input = if let Some(mp) = proven {
        // The BUMP is cloned into this proven transaction, one deep
        // copy per distinct proven txid. One copy is in the BEEF's
        // own bytes, so it does not count toward the wire bound (the
        // first full link is free); but a BEEF of K parents sharing
        // one K-leaf BUMP holds K heap copies of that O(K) path, the
        // shared-proof amplification, which the heap bound must see
        // (bsv-rs #749 fold / fold-c).
        meter.charge(0, bump_heap(mp), form_heap)?;
        tx.merkle_path = Some(mp.clone());
        tx.inputs().len()
    } else {
        // Unproven: nothing to the wire or shared-parent heap bounds
        // (unchanged), its whole-node heap to the form dimension.
        meter.charge(0, 0, form_heap)?;
        0
    };
    Ok(Frame { tx, next_input })
}

/// Hand `done`, a transaction whose every input is linked, to the input of
/// its parent on `stack` that it sources, or back to the caller through `tx`.
/// Every link goes through the linking door, which keeps the caches where the
/// input names its txid (#869's second fold: `inputs_mut` emptied them, and
/// `verify` re-serialized).
fn hand_back(stack: &mut [Frame], tx: &mut Transaction, done: Transaction) {
    match stack.last_mut() {
        Some(parent) => {
            parent
                .tx
                .replace_source(parent.next_input - 1, Some(Box::new(done)));
        }
        None => *tx = done,
    }
}

impl Beef {
    /// The subject a BEEF door reads: `txid` when given, else the Atomic
    /// header's txid, else the last entry's (the reference's
    /// `txid ?? beef.atomicTxid ?? lastTx.txid`, `Transaction.fromAnyBeef`).
    ///
    /// # Errors
    ///
    /// `Error::TransactionError("No transactions in BEEF")` when no txid is
    /// given and the BEEF has neither an Atomic header nor an entry.
    pub(crate) fn subject_txid(&self, txid: Option<Txid>) -> Result<Txid> {
        match txid {
            Some(id) => Ok(id),
            None => match self.atomic_txid {
                Some(atomic) => Ok(atomic),
                None => self.txs().last().map(BeefTx::txid).ok_or_else(|| {
                    crate::Error::TransactionError("No transactions in BEEF".to_string())
                }),
            },
        }
    }

    /// The refusal of a BEEF door whose subject `target` the BEEF does not
    /// hold as a transaction.
    pub(crate) fn subject_not_found(target: Txid) -> crate::Error {
        crate::Error::TransactionError(format!("Transaction {target} not found in BEEF"))
    }

    /// An owned copy of the transaction held for `txid`, or `None` when no
    /// entry holds it or the entry is txid-only: where a link starts, the
    /// source a link reaches, and the signing door's subject.
    pub(super) fn held_transaction(&self, txid: Txid) -> Option<Transaction> {
        self.find_txid(txid)?.parsed().map(Cow::into_owned)
    }

    /// Builds the proof tree rooted at a specific transaction, under the
    /// [default](BeefLinkLimits::default) link bound: `Ok(None)` when this
    /// BEEF holds no transaction for `txid` (absent, or a txid-only entry),
    /// <code>Err([BeefResourceLimit](crate::Error::BeefResourceLimit))</code> when
    /// linking would re-materialize a shared parent far beyond the BEEF's own
    /// size (bsv-rs #749), and `Ok(Some(_))` with the linked transaction
    /// otherwise. A refusal by the bound is never read as absence (#101).
    /// [`find_atomic_transaction_limited`](Self::find_atomic_transaction_limited)
    /// takes the caller's [`BeefLinkLimits`] in place of the default; a caller
    /// that reads only the subject's own outputs needs no link at all
    /// ([`find_txid`](Self::find_txid), or
    /// [`Transaction::from_beef_subject`](crate::transaction::Transaction::from_beef_subject)
    /// on bytes).
    ///
    /// An entry held as raw bytes (a proven transaction merged by
    /// [`Beef::merge_raw_tx`] with a BUMP index) is parsed for the call, as is
    /// a source it links; the entry keeps no parse (#817).
    ///
    /// ```
    /// use bsv_rs::transaction::{Beef, Txid};
    /// # fn main() -> bsv_rs::Result<()> {
    /// let beef = Beef::new();
    /// let txid = Txid::from_hex(&"00".repeat(32))?;
    /// // Absence is `Ok(None)`; a refusal by the link bound is an `Err`.
    /// assert!(beef.find_atomic_transaction(txid)?.is_none());
    /// // The 0.8 form, which reads a refusal as absence:
    /// assert!(beef.find_atomic_transaction(txid).ok().flatten().is_none());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`BeefResourceLimit`](crate::Error::BeefResourceLimit) when
    /// linking `txid`'s ancestry would re-materialize more than the
    /// [default](BeefLinkLimits::default) limits allow (bsv-rs #749).
    pub fn find_atomic_transaction(&self, txid: Txid) -> Result<Option<Transaction>> {
        self.find_atomic_transaction_limited(txid, &BeefLinkLimits::default())
    }

    /// As [`find_atomic_transaction`](Self::find_atomic_transaction), but with
    /// the caller's [`BeefLinkLimits`]: `Ok(None)` when this BEEF holds no
    /// transaction for `txid` (the same two cases), <code>Err([BeefResourceLimit](crate::Error::BeefResourceLimit))</code>
    /// when linking would re-materialize more bytes than the limits allow
    /// (bsv-rs #749) — a resource decline of its own class, told apart from an
    /// absent txid and from a malformed BEEF — and `Ok(Some(_))` with the
    /// linked transaction otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`BeefResourceLimit`](crate::Error::BeefResourceLimit) when
    /// linking `txid`'s ancestry would re-materialize more bytes than `limits`
    /// allow (bsv-rs #749).
    pub fn find_atomic_transaction_limited(
        &self,
        txid: Txid,
        limits: &BeefLinkLimits,
    ) -> Result<Option<Transaction>> {
        let Some(mut tx) = self.held_transaction(txid) else {
            return Ok(None);
        };
        let mut meter = LinkMeter::per_link(
            limits.max_link_bytes,
            limits.max_link_heap_bytes,
            limits.max_linked_form_heap_bytes,
        );
        self.add_input_proof(&mut tx, txid, &mut meter)?;
        Ok(Some(tx))
    }

    /// As [`find_atomic_transaction_limited`](Self::find_atomic_transaction_limited),
    /// but under a [`BeefLinkBudget`], which can be a budget SHARED across every
    /// link given the same handle (bsv-rs #749). Returns `Ok(None)` when this
    /// BEEF holds no transaction for `txid` (the same two cases as
    /// [`find_atomic_transaction`](Self::find_atomic_transaction)), <code>Err([BeefResourceLimit](crate::Error::BeefResourceLimit))</code>
    /// when linking would overdraw the budget, and otherwise a
    /// [`LinkedTransaction`] that holds its share of a shared pool until it is
    /// dropped.
    ///
    /// # Errors
    ///
    /// Returns [`BeefResourceLimit`](crate::Error::BeefResourceLimit) when
    /// linking `txid`'s ancestry would re-materialize more bytes than `budget`
    /// (per link, or across the shared pool) allows (bsv-rs #749).
    pub fn find_atomic_transaction_with_budget(
        &self,
        txid: Txid,
        budget: &BeefLinkBudget,
    ) -> Result<Option<LinkedTransaction>> {
        let Some(mut tx) = self.held_transaction(txid) else {
            return Ok(None);
        };
        match &budget.0 {
            BudgetRepr::PerLink { wire, form } => {
                // A per-link budget caps the wire dimension at the caller's
                // number (`None` unbounded); the heap dimension takes the default
                // heap bound when the budget is bounded, and is lifted with it.
                let heap = wire.map(|_| BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES);
                // The opt-in whole-form ceiling the caller set on the budget
                // (`None` unless set), so a deep distinct-parent chain is bounded
                // through this door too (bsv-rs #749).
                let mut meter = LinkMeter::per_link(*wire, heap, *form);
                self.add_input_proof(&mut tx, txid, &mut meter)?;
                Ok(Some(LinkedTransaction {
                    tx,
                    _reservation: None,
                }))
            }
            BudgetRepr::Shared {
                pool,
                capacity,
                form,
            } => {
                let mut reservation = SharedReservation {
                    pool: Arc::clone(pool),
                    capacity: *capacity,
                    reserved: 0,
                };
                // Meter in a block so the `&mut reservation` borrow ends before
                // the reservation moves into the result. On the `?` error path
                // the reservation drops here, returning the heap it had taken.
                {
                    let mut meter = LinkMeter::Shared {
                        per_link_wire: Some(BeefLinkLimits::DEFAULT_MAX_LINK_BYTES),
                        per_link_heap: Some(BeefLinkLimits::DEFAULT_MAX_LINK_HEAP_BYTES),
                        per_link_form: *form,
                        wire_used: 0,
                        heap_used: 0,
                        form_used: 0,
                        reservation: &mut reservation,
                    };
                    self.add_input_proof(&mut tx, txid, &mut meter)?;
                }
                Ok(Some(LinkedTransaction {
                    tx,
                    _reservation: Some(reservation),
                }))
            }
        }
    }

    /// Attach merkle paths and source transactions to `tx` and its whole
    /// input ancestry, LINEARLY: every distinct unproven parent is linked in
    /// full exactly once (memoized by txid), and every later input that
    /// sources the same txid gets a BARE STUB of it: the parent transaction
    /// itself (its outputs are what the input spends), carrying its BUMP when
    /// this BEEF proves it, with every one of ITS inputs' `source_transaction`
    /// left `None`.
    ///
    /// Port of the TypeScript `Beef.addInputProof` (`@bsv/sdk`
    /// `transaction/Beef.ts`): a transaction with a BUMP in this BEEF gets it
    /// as its `merkle_path` and is not descended (a proven transaction needs
    /// no ancestry); an unproven one has each input's `source_transaction`
    /// linked from this BEEF and is descended in turn.
    ///
    /// The TS walk keeps one `Transaction` object per txid and assigns it to
    /// every input by reference, so linking it once links it everywhere.
    /// Rust stores `source_transaction` as an owned `Box`, one copy per input,
    /// so the reference structure cannot be reproduced exactly and the two
    /// naive answers are both wrong:
    ///
    /// - link only the first occurrence and hand later inputs a bare clone
    ///   (0.3.20): the structure stays linear, but the old object-graph
    ///   `Transaction::verify` reached the bare clone and refused a complete
    ///   BEEF with "Input N has no source transaction", and two inputs
    ///   sourcing the same unproven parent (a covenant output plus that
    ///   transaction's own change) is the ordinary shape of a wallet's
    ///   second spend;
    /// - link every input in full by cloning the memoized parent (0.3.21):
    ///   correct for that walk, but EXPONENTIAL. On a diamond chain, where
    ///   each level spends both outputs of the previous unproven level (a
    ///   wallet's ordinary change chain), every level then carries two full
    ///   copies of the level below it: 24 levels = 2^24 subtrees, and
    ///   `from_beef` died on memory before verification even started.
    ///
    /// So the structure stays linear as in 0.3.20 (one full link per txid plus
    /// one cheap stub per repeat), and [`Transaction::verify`] no longer cares
    /// which copy it reaches: it gathers the reachable transactions by txid and
    /// looks every input's source up in that map.
    ///
    /// The walk is ITERATIVE (0.3.35, bsv-stack-lean #57): an explicit stack of
    /// frames replaces the call that recursed once per unproven link, so a
    /// stranger's chain of unproven transactions costs heap, not stack (a
    /// 1 MiB stack, the order of a WASM stack in a Worker, overflowed at a few
    /// hundred links and the abort took every request in flight with it). The
    /// frames are visited in the recursion's order (depth first, inputs in
    /// order), so which input gets the full link and which a stub, and the
    /// resulting `source_transaction` shape, are exactly the recursive walk's.
    /// The reference walks iteratively too (`@bsv/sdk` `Beef.#addInputProof`).
    /// Bumps are looked up through an index built once, so the walk is linear
    /// in the BEEF rather than in transactions times bumps.
    ///
    /// The walk's stretches that stand in this function, by the names they bind:
    ///
    /// - Entering a transaction (`enter`). This BEEF's proof replaces any path
    ///   the transaction carries, and a transaction it proves is not
    ///   descended; one it does not prove is, a caller's path kept
    ///   (`Beef.ts:658-666` at `ts-stack@edf6e03`; until #757 a caller's path
    ///   was kept and ended the walk).
    /// - A transaction of the ambiguous length (CVE-2017-12842,
    ///   `is_ambiguous_merkle_leaf`) is never linked as proven: no BUMP is
    ///   attached and its inputs are descended.
    /// - The stub map (`stubs`). Keyed by txid, the value being the stub handed
    ///   to later inputs and its (wire, heap, form) weight (computed once, the
    ///   cost each repeat clone adds): the wire bytes the published
    ///   `max_link_bytes` meters, the heap the clone holds that
    ///   `max_link_heap_bytes` meters, and the whole-node heap the opt-in
    ///   `max_linked_form_heap_bytes` meters (zero when that bound is unset).
    ///   Presence also means "this txid has been linked in full once".
    /// - An input's key (`src_txid`). Keyed by what the input links, its own
    ///   source's id, named or not (#869's fourth fold), else its
    ///   `source_txid` (`Beef.ts:649-679` at `ts-stack@edf6e03`).
    /// - A repeat input. Already linked in full once: this input gets the
    ///   stub, which carries the output being spent (and the proof when there
    ///   is one) without repeating the ancestry underneath it. This stub clone
    ///   joins the linked form, so its wire weight (the published bound), the
    ///   heap it holds, and its whole-node heap (the opt-in form bound) are
    ///   metered, and the link refused BEFORE the clone that would allocate
    ///   past any bound (per link, or across a shared heap pool).
    /// - An input's source (`own`, `src`). Take the caller's own source when
    ///   it carries one, else this BEEF's.
    /// - The source's proof (`bump`). CVE-2017-12842: a 64-byte source is
    ///   never linked as proven: no BUMP goes on its stub and its inputs are
    ///   descended, as for any unproven entry (honest bundles never fire the
    ///   guard; `path_weight` unchanged).
    ///
    /// The bytes the repeat inputs re-materialize are metered against `meter`
    /// (the #749 bound; an unbounded budget lifts it), and a BEEF that would
    /// cross the budget — per link, or across a shared pool — is refused with
    /// [`Error::BeefResourceLimit`](crate::Error::BeefResourceLimit) BEFORE the
    /// clone that would allocate past it.
    fn add_input_proof(
        &self,
        tx: &mut Transaction,
        txid: Txid,
        meter: &mut LinkMeter<'_>,
    ) -> Result<()> {
        let bump_by_txid = self.level0_bumps();
        let enter = |tx: Transaction, txid: Txid, meter: &mut LinkMeter<'_>| -> Result<Frame> {
            let proven = proven_bump(&bump_by_txid, txid, &tx);
            enter_proven(tx, meter, proven)
        };
        let mut stubs: SeededHashMap<Txid, (Transaction, u64, u64, u64)> = SeededHashMap::default();
        let mut stack: Vec<Frame> = vec![enter(std::mem::take(tx), txid, meter)?];
        while let Some(top) = stack.last_mut() {
            let i = top.next_input;
            let Some(input) = top.tx.inputs().get(i) else {
                let Some(Frame { tx: done, .. }) = stack.pop() else {
                    break;
                };
                hand_back(&mut stack, tx, done);
                continue;
            };
            top.next_input += 1;
            let (src_txid, linked) = match (&input.source_transaction, input.source_txid) {
                (Some(own), _) => (own.txid(), true),
                (None, Some(txid)) => (txid, false),
                (None, None) => continue, // links and names nothing: left as it is
            };
            if let Some((stub, stub_wire, stub_heap, stub_form)) = stubs.get(&src_txid) {
                meter.charge(*stub_wire, *stub_heap, *stub_form)?;
                top.tx.replace_source(i, Some(Box::new(stub.clone())));
                continue;
            }
            let own = if linked {
                top.tx.replace_source(i, None)
            } else {
                None
            };
            let src = match own {
                Some(own) => *own,
                None => match self.held_transaction(src_txid) {
                    Some(found) => found,
                    None => continue, // not in this BEEF: left unlinked, as before
                },
            };
            let bump = proven_bump(&bump_by_txid, src_txid, &src);
            let path_weight = Self::stub_proof_weight(bump, &src, meter)?;
            let stub = Self::bare_stub(&src, bump);
            Self::keep_stub(stub, path_weight, meter, &mut stubs, src_txid);
            stack.push(enter(src, src_txid, meter)?);
        }
        Ok(())
    }

    /// The level-0 bump for every hash at level 0 in
    /// [`add_input_proof`](Self::add_input_proof): the LAST bump whose leaf
    /// level carries it, as the reference's index keeps it (`Beef.ts:576-585`
    /// at `ts-stack@edf6e03`, `Map.set` over the bumps in order; the earliest
    /// until #732).
    fn level0_bumps(&self) -> SeededHashMap<MerkleHash, &MerklePath> {
        let mut bump_by_txid: SeededHashMap<MerkleHash, &MerklePath> = SeededHashMap::default();
        for bump in self.bumps() {
            for leaf in bump.path.first().into_iter().flatten() {
                if let Some(hash) = leaf.hash() {
                    bump_by_txid.insert(hash, bump);
                }
            }
        }
        bump_by_txid
    }

    /// The heap of the proof a stub of `src` carries in
    /// [`add_input_proof`](Self::add_input_proof), charged to `meter` for the
    /// map-held stub before it is cloned.
    ///
    /// The stub carries a proof (this BEEF's BUMP when it proves the parent,
    /// else the source's own path), which `to_binary` leaves out. That path is
    /// cloned into the map-held stub and again into every repeat input that
    /// spends it, re-materialized heap the #749 bound must see. It is charged
    /// once for the map-held copy (refused BEFORE the clone) and its bytes are
    /// folded into the stub's heap weight, so each later repeat is charged the
    /// proof too (bsv-rs #749 fold). One copy is the BEEF's own bytes, so
    /// it is heap-only (wire 0), as the per-parent BUMP in `enter_proven` is.
    /// The map-held stub is a template, not a node of the output form, so its
    /// proof heap goes to the shared-parent heap bound and nothing to the form
    /// dimension (form 0); the form dimension counts the full link entered after
    /// it and each repeat clone, not this template.
    fn stub_proof_weight(
        bump: Option<&MerklePath>,
        src: &Transaction,
        meter: &mut LinkMeter<'_>,
    ) -> Result<u64> {
        let path_weight = bump
            .map(bump_heap)
            .or_else(|| src.merkle_path.as_ref().map(bump_heap))
            .unwrap_or(0);
        meter.charge(0, path_weight, 0)?;
        Ok(path_weight)
    }

    /// Keep `stub` under `src_txid` with its (wire, heap, form) weight, the
    /// cost each repeat clone of it adds in
    /// [`add_input_proof`](Self::add_input_proof): each repeat input
    /// re-materializes this stub in full. The stub is kept BEFORE the
    /// walk descends its transaction: a BEEF whose source links form a cycle
    /// then terminates instead of walking forever, and for the honest DAG case
    /// the order makes no difference (a transaction is never reachable from
    /// inside its own ancestry).
    ///
    /// Its WIRE weight (the published `max_link_bytes`) is its serialized
    /// length (`wire_len`, summed from its fields), exactly the byte count
    /// 0.8.11 metered, so no honest onset moves. Its HEAP
    /// weight (`max_link_heap_bytes`) is that wire plus the proof it carries
    /// plus the struct backings of its inputs and outputs the wire count does
    /// not see: a one-byte-locked output is ~10 wire bytes but holds ~150 heap
    /// bytes (bsv-rs #749 fold-c). Its FORM weight (the opt-in
    /// `max_linked_form_heap_bytes`, computed only when that bound is set) is
    /// the whole-node heap each repeat clone of it holds in the form.
    fn keep_stub(
        stub: Transaction,
        path_weight: u64,
        meter: &LinkMeter<'_>,
        stubs: &mut SeededHashMap<Txid, (Transaction, u64, u64, u64)>,
        src_txid: Txid,
    ) {
        let stub_wire = stub.wire_len() as u64;
        let stub_heap = stub_wire
            .saturating_add(path_weight)
            .saturating_add(stub_struct_heap(&stub));
        let stub_form = if meter.form_bounded() {
            node_form_heap(&stub, path_weight)
        } else {
            0
        };
        stubs.insert(src_txid, (stub, stub_wire, stub_heap, stub_form));
    }

    /// A bare copy of `tx`: the transaction with this BEEF's BUMP in place of
    /// its own path when the BEEF proves it (#757), and with every input's `source_transaction` dropped, so no ancestry
    /// is duplicated; building a stub never copies a subtree.
    pub(super) fn bare_stub(tx: &Transaction, bump: Option<&MerklePath>) -> Transaction {
        // `clone_for_beef` copies the transaction without its sources, each
        // unnamed source's txid written in its place, so the stub's bytes and
        // id are the transaction's (#843: until then the stub's inputs held
        // neither, and a copied cache stood in for what its fields wrote).
        let mut stub = tx.clone_for_beef();
        if let Some(mp) = bump {
            stub.merkle_path = Some(mp.clone());
        }
        stub
    }
}

impl Transaction {
    /// As [`from_beef`](Transaction::from_beef), but under a [`BeefLinkBudget`]
    /// — which can be a budget SHARED across every link given the same handle,
    /// so a service linking several untrusted answers at once caps its TOTAL
    /// re-materialized heap against one pool instead of paying an independent
    /// budget per link (bsv-rs #749 fold2, point 2). Returns a
    /// [`LinkedTransaction`] (derefs to the [`Transaction`]); when the budget is
    /// [`BeefLinkBudget::shared`] keep it alive while the linked ancestry is in
    /// use, as its share of the pool is returned when it is dropped.
    ///
    /// With no txid the last entry of a non-Atomic BEEF is not guaranteed to be
    /// the dependency sink (bsv-rs#240); name the txid or use Atomic BEEF, and
    /// see [`from_beef`](Transaction::from_beef) and
    /// [`Beef::last_entry_spend`](crate::transaction::Beef::last_entry_spend).
    ///
    /// # Errors
    ///
    /// Returns [`BeefResourceLimit`](crate::Error::BeefResourceLimit) when
    /// linking would overdraw the budget, or a parse/lookup error as
    /// [`from_beef`](Transaction::from_beef) does.
    pub fn from_beef_with_budget(
        beef: &[u8],
        txid: Option<Txid>,
        budget: &BeefLinkBudget,
    ) -> Result<LinkedTransaction> {
        let parsed = Beef::from_binary(beef)?;
        let target = parsed.subject_txid(txid)?;
        parsed
            .find_atomic_transaction_with_budget(target, budget)?
            .ok_or_else(|| Beef::subject_not_found(target))
    }
}
