//! The rows of an A/B that a timing cannot resolve and the counts judge (#1346).
//!
//! A row over `+MARGIN` in both attempts whose change is not over [`FLOOR_NS`] in both is one
//! the two bars of the rule disagree on. That can happen only to a short row: 5% of a row of
//! [`TIME_FLOOR_NS`] or more is already over the floor of change. Six A against A runs of
//! `bench.yml` (two trees of one code, `docs/SPEED-LOOP.md`, "The timing record, A against
//! A") left such rows in four of them, on three processor models, whatever the link layout:
//! a shared runner does not time a row this short to one part in twenty. Its instructions and
//! its heap blocks and bytes are exact on every runner (`speed-stage1.yml`), so they judge it,
//! and the A/B says so with the row's figures in place of calling it unresolved.
//!
//! Two limits bound what is left to the counts. A row over `+MARGIN` and over the floor of
//! change in both attempts is a regression whatever its time: equal counts never clear a
//! timing two attempts agree on, since a cache or a layout effect moves no count. And a row
//! of a bench the counts read no row of ([`NOT_COUNTED`]) has nothing else to judge it, so it
//! stays unresolved.

use crate::{of_bench, Change, FLOOR_NS, HOSTED_SKIP, MARGIN};

/// The time, in nanoseconds, under which a row over `+MARGIN` need not be over [`FLOOR_NS`]:
/// the floor of change over the share, 1000 ns, derived from the rule's two bars and never
/// set beside them. A row is under it when its base's and its head's median are under it in
/// both attempts. Of the six A against A runs on record no row named over in both attempts
/// held a median above 676.09 ns, and that row's greatest median on any of the six runners
/// was 994.80 ns.
pub(crate) const TIME_FLOOR_NS: f64 = FLOOR_NS / MARGIN;

/// The benches of this tool's inventory that the counts read no row of: `speed_stage1.py`'s
/// `EXCLUDED` among `BENCHES` (`tests/arch_bench_ab_1107.rs` holds the two lists together on
/// their text, `test_speed_stage1.py`'s `TimingToolNotCounted` on the mapping's value).
/// Each one's ids carry its name as their prefix.
pub(crate) const NOT_COUNTED: [&str; 1] = [HOSTED_SKIP];

/// Whether the counts hold a row of this id: every row of the inventory but those of
/// [`NOT_COUNTED`], under the id Criterion gives it, which both instruments read.
pub(crate) fn counted(id: &str) -> bool {
    !NOT_COUNTED.iter().any(|bench| of_bench(id, bench))
}

/// Whether a row over `+MARGIN` in both attempts and not over [`FLOOR_NS`] in both is read
/// by its counts: it is under [`TIME_FLOOR_NS`] on both sides of both attempts and the counts
/// hold a row of it. The caller has already taken out the rows over the floor in both.
pub(crate) fn judges(id: &str, one: &Change, two: &Change) -> bool {
    counted(id) && one.greatest < TIME_FLOOR_NS && two.greatest < TIME_FLOOR_NS
}

/// The line that names such a row after its figures.
pub(crate) fn line(id: &str, figures: &str) -> String {
    format!(
        "READ BY ITS COUNTS {id}: {figures}; over +{:.0}% in both attempts, not over {FLOOR_NS:.0} ns in both, \
         and under {TIME_FLOOR_NS:.0} ns on both sides of both: a timing on a shared runner does not resolve \
         a row this short, whatever its layout; its instructions and heap counts judge it \
         (speed-stage1.yml), exact on every runner",
        MARGIN * 100.0
    )
}
