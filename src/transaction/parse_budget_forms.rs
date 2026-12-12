//! The parse budget's public forms and its meter (bsv-rs #1244, #1293): the
//! constructors a caller picks (`per_parse_bytes`, `shared`,
//! `per_element_overhead_multiple`, `unbounded`), `remaining`, and the
//! crate-private `meter` that turns a form into a [`ParseMeter`]. Moved here by
//! moves alone from `parse_budget.rs` so that file stays under the code-health
//! ratchet's per-file ceiling; a `#[path]` child of the `parse_budget` module,
//! as its sibling `sizes` is. Every method is as it was.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
use super::{BeefParseBudget, MeterKind, ParseBudgetRepr, ParseMeter, SharedReservation};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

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
    /// an element is its overhead over its wire bytes, rounded up, and the least
    /// that admits every element of a kind the reader admits is the kind's
    /// per-unit struct bytes over the fewest wire bytes a unit of it carries,
    /// rounded up. For a BUMP the unit is a leaf: the reader's peak struct bytes
    /// for one leaf (its decoder's leaf, its path leaf and its walk's hash node)
    /// over the two wire bytes a duplicate leaf of a one-byte offset carries. For
    /// a transaction it is the greatest of the transaction struct over the ten
    /// wire bytes of a transaction with no input and no output (which the reader
    /// parses; the rule that a transaction has an input and an output is judged
    /// after the parse), an input struct over an input's 41 and an output struct
    /// over an output's 9. A planner sizes a budget for a shape the table does
    /// not list by the same rule. Computed from the types' sizes, each column
    /// proven by a build for its target (the row below names it), the figures
    /// are:
    ///
    /// | Element (the worst shape the reader admits) | 64-bit | `wasm32` | 32-bit x86 |
    /// |---|---|---|---|
    /// | How the column is proven | run on every pull request (the Test Suite job, its doors tested) | built on every pull request (the `checks` job's `cargo build --lib --target wasm32-unknown-unknown`) | run by the job `tests-32-bit` of `features.yml` (a dispatch, once a week and before every tag) |
    /// | A txid-only BEEF entry (a transaction struct for 33 wire bytes) | 8 | 5 | 5 |
    /// | A raw transaction with no input and no output (a transaction struct for 10 wire bytes) | 25 | 16 | 16 |
    /// | A BUMP holding a duplicate leaf at every one-byte offset of every level (a leaf's peak struct bytes for 2 wire bytes) | 68 | 68 | 64 |
    ///
    /// (A transaction with an input and an output, many empty-script outputs
    /// its worst: 14, 8 and 8. A BUMP proving a block's leftmost transaction at
    /// block height 0 with every sibling a duplicate, at 64 levels: 39, 39 and
    /// 37; proving a block's last transaction with every sibling below the top
    /// a duplicate, at 30 to 32 levels (32 on 32-bit x86): 19, 19 and 18. Every
    /// figure is a `const` assertion over each target's recorded sizes, and a
    /// build for a target holds its table to its own `size_of`, the build the
    /// row above names for each column; a `u64` aligns to 8 on `wasm32`, to 4
    /// on 32-bit x86.)
    /// So 68, the greatest figure over the three targets, is the multiple at or
    /// above which every element the reader admits is admitted on any of them,
    /// and a smaller
    /// multiple REFUSES INPUT THE READER ADMITS: under 68 (64 on 32-bit x86) a
    /// BUMP dense in duplicate leaves, under 39 (37 on 32-bit x86) a proof of a
    /// block's leftmost transaction of 64 levels whose siblings are duplicates,
    /// under 25 (16 on `wasm32` and 32-bit x86) a transaction with no input and
    /// no output, under 14 (8 on `wasm32` and 32-bit x86) one of many
    /// empty-script outputs, under 8 (5 on `wasm32` and 32-bit x86) a txid-only
    /// entry. A caller chooses the
    /// multiple knowing which of these it refuses. A multiple of zero refuses
    /// any element that adds overhead (an empty one is admitted).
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
