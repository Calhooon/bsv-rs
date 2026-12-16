//! The link meter and its shared-pool reservation (bsv-rs #749): the accounting
//! the linker in [`link`](super::link) charges a BEEF's re-materialization
//! against, kept in their own child module of `beef` so `link.rs` stays within
//! its size. The public budget handle [`BeefLinkBudget`](super::link::BeefLinkBudget)
//! and the linked-transaction holder live with the doors in `link.rs`; the
//! metering they drive lives here, and the shared-pool reservation is also the
//! one a parse claims on a shared [`BeefParseBudget`](super::BeefParseBudget)
//! (`parse_budget.rs`).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use super::link_weight::{form_limit_error, heap_limit_error, wire_limit_error};
use crate::Result;

/// A claim on a shared pool of heap bytes, a link's on a
/// [`BeefLinkBudget`](super::link::BeefLinkBudget) or a parse's on a
/// [`BeefParseBudget`](super::BeefParseBudget): the bytes it reserved,
/// returned to the pool when this is dropped. Reserving is atomic, so
/// concurrent claims on clones of one handle cannot together overdraw the
/// pool; dropping always returns exactly what was reserved, once, so a pool
/// can neither leak nor double-count across any sequence of claims and
/// releases.
#[derive(Debug)]
pub(super) struct SharedReservation {
    pub(super) pool: Arc<AtomicU64>,
    pub(super) capacity: u64,
    pub(super) reserved: u64,
}

impl SharedReservation {
    /// Atomically take `bytes` from the pool, or refuse before any allocation
    /// with `refusal(available, capacity)` if the pool cannot cover it.
    pub(super) fn take(&mut self, bytes: u64, refusal: fn(u64, u64) -> crate::Error) -> Result<()> {
        let mut available = self.pool.load(Ordering::Acquire);
        loop {
            let Some(remaining) = available.checked_sub(bytes) else {
                return Err(refusal(available, self.capacity));
            };
            match self.pool.compare_exchange_weak(
                available,
                remaining,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.reserved = self.reserved.saturating_add(bytes);
                    return Ok(());
                }
                Err(actual) => available = actual,
            }
        }
    }

    /// Raise this reservation to `want` bytes, taking the delta from the pool,
    /// or refuse as [`take`](Self::take). A reservation only grows (its peak),
    /// never shrinks until it is dropped.
    pub(super) fn reserve_up_to(
        &mut self,
        want: u64,
        refusal: fn(u64, u64) -> crate::Error,
    ) -> Result<()> {
        let extra = want.saturating_sub(self.reserved);
        if extra == 0 {
            return Ok(());
        }
        self.take(extra, refusal)
    }
}

/// The shared link pool's refusal: `available` of `capacity` bytes left.
fn shared_link_limit_error(available: u64, capacity: u64) -> crate::Error {
    crate::Error::BeefResourceLimit(format!(
        "linking would hold more than the shared link budget's remaining heap bytes \
         ({available} of {capacity}) in re-materialized shared-parent stubs and proofs \
         (bsv-rs #749). Drop a linked transaction to return its share, raise the pool, \
         or link the source you trust unbounded."
    ))
}

impl Drop for SharedReservation {
    fn drop(&mut self) {
        // Return exactly the bytes this claim reserved. Runs on both the error
        // path (a refused link or parse returns the partial reservation it had
        // taken) and the success path (when the LinkedTransaction is dropped,
        // or the parse returns, freeing the bytes this reservation accounted
        // for).
        self.pool.fetch_add(self.reserved, Ordering::Release);
    }
}

/// How one `add_input_proof` walk meters the bytes its repeat inputs
/// re-materialize: against a per-link budget, or against a shared pool (plus
/// the per-link cap).
pub(super) enum LinkMeter<'r> {
    /// A budget local to this one link; `None` on a dimension is unbounded.
    /// `wire` is the published `max_link_bytes` (the stub wire bytes each repeat
    /// re-materializes); `heap` is `max_link_heap_bytes` (the heap each clone
    /// holds, the struct backings and proof leaves the wire count does not see);
    /// `form` is the opt-in `max_linked_form_heap_bytes` (the heap the whole
    /// linked form holds: every link counted, a distinct parent's full link
    /// included, which the other two leave uncounted). `form_budget` is `None` by
    /// default, so the form dimension refuses nothing unless the caller sets it.
    PerLink {
        wire_budget: Option<u64>,
        heap_budget: Option<u64>,
        form_budget: Option<u64>,
        wire_used: u64,
        heap_used: u64,
        form_used: u64,
    },
    /// A shared pool bounding the TOTAL heap of every concurrent link, with
    /// per-link wire, heap and opt-in whole-form caps on this one link besides.
    /// `per_link_form` is the opt-in `max_linked_form_heap_bytes`, `None` unless
    /// the caller set it on the budget, so the pool's default charge is
    /// unchanged (bsv-rs #749).
    Shared {
        per_link_wire: Option<u64>,
        per_link_heap: Option<u64>,
        per_link_form: Option<u64>,
        wire_used: u64,
        heap_used: u64,
        form_used: u64,
        reservation: &'r mut SharedReservation,
    },
}

impl LinkMeter<'_> {
    pub(super) fn per_link(
        wire_budget: Option<u64>,
        heap_budget: Option<u64>,
        form_budget: Option<u64>,
    ) -> Self {
        LinkMeter::PerLink {
            wire_budget,
            heap_budget,
            form_budget,
            wire_used: 0,
            heap_used: 0,
            form_used: 0,
        }
    }

    /// Whether the opt-in whole-form heap bound is set on this link. The per-node
    /// form heap is computed only when it is, so the default path (where the
    /// form bound is unset) does no extra work (bsv-rs #749).
    pub(super) fn form_bounded(&self) -> bool {
        matches!(
            self,
            LinkMeter::PerLink {
                form_budget: Some(_),
                ..
            } | LinkMeter::Shared {
                per_link_form: Some(_),
                ..
            }
        )
    }

    /// Charge one clone's `wire` bytes (the stub's `to_binary` length), `heap`
    /// bytes (the heap a repeat clone holds), and `form` bytes (the heap this node
    /// holds in the whole linked form) to this meter, refusing BEFORE the clone
    /// that would allocate past any bound (or overdraw the shared heap pool). The
    /// dimensions accumulate independently; a link is refused the moment ANY
    /// crosses its bound. The wire dimension keeps the published `max_link_bytes`
    /// meaning (so no honest onset moves); the heap dimension bounds the memory a
    /// repeat clone holds, the shape the wire count alone did not catch (bsv-rs
    /// #749 fold-c); the form dimension is the opt-in `max_linked_form_heap_bytes`
    /// (every link counted, a distinct parent included), `form` zero and unchecked
    /// unless the caller set that bound.
    ///
    /// On a shared pool the opt-in whole-form ceiling is a per-link cap beside
    /// the pool (`form` is zero unless the caller set it on the budget), so a
    /// deep chain of distinct parents is bounded through the budget door too
    /// (bsv-rs #749); the pool bounds the TOTAL heap of every link sharing it,
    /// so a service linking many untrusted answers at once caps its peak heap
    /// against one handle, not each link alone.
    pub(super) fn charge(&mut self, wire: u64, heap: u64, form: u64) -> Result<()> {
        match self {
            LinkMeter::PerLink {
                wire_budget,
                heap_budget,
                form_budget,
                wire_used,
                heap_used,
                form_used,
            } => {
                charge_wire(wire_budget, wire_used, wire)?;
                charge_heap(heap_budget, heap_used, heap)?;
                charge_form(form_budget, form_used, form)?;
                Ok(())
            }
            LinkMeter::Shared {
                per_link_wire,
                per_link_heap,
                per_link_form,
                wire_used,
                heap_used,
                form_used,
                reservation,
            } => {
                charge_wire(per_link_wire, wire_used, wire)?;
                charge_heap(per_link_heap, heap_used, heap)?;
                charge_form(per_link_form, form_used, form)?;
                reservation.take(heap, shared_link_limit_error)
            }
        }
    }
}

/// A link's wire dimension in [`LinkMeter::charge`]: its use grows
/// by `wire` and is refused the moment it passes `wire_budget`.
fn charge_wire(wire_budget: &mut Option<u64>, wire_used: &mut u64, wire: u64) -> Result<()> {
    *wire_used = wire_used.saturating_add(wire);
    if let Some(b) = wire_budget {
        if *wire_used > *b {
            return Err(wire_limit_error(*b));
        }
    }
    Ok(())
}

/// A link's heap dimension in [`LinkMeter::charge`]: its use grows
/// by `heap` and is refused the moment it passes `heap_budget`.
fn charge_heap(heap_budget: &mut Option<u64>, heap_used: &mut u64, heap: u64) -> Result<()> {
    *heap_used = heap_used.saturating_add(heap);
    if let Some(b) = heap_budget {
        if *heap_used > *b {
            return Err(heap_limit_error(*b));
        }
    }
    Ok(())
}

/// A link's opt-in form dimension in [`LinkMeter::charge`]: its use
/// grows by `form` and is refused the moment it passes `form_budget`.
fn charge_form(form_budget: &mut Option<u64>, form_used: &mut u64, form: u64) -> Result<()> {
    *form_used = form_used.saturating_add(form);
    if let Some(b) = form_budget {
        if *form_used > *b {
            return Err(form_limit_error(*b));
        }
    }
    Ok(())
}
