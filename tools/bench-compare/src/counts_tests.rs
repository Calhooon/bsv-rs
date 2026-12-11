//! The rows a timing cannot resolve and the counts judge (#1346): which rows they are, the
//! rows that stay unresolved beside them, and the regression no count clears.
#![allow(clippy::unwrap_used)] // checked fixtures for the gate itself
use super::tests::{row_ab, UNCOUNTED};
use super::*;

/// The time floor is the floor of change over the share, 1000 ns to the bit, so it moves with
/// the rule's two bars and is set nowhere else.
#[test]
fn the_time_floor_is_the_floor_of_change_over_the_share_1346() {
    assert_eq!(counts::TIME_FLOOR_NS.to_bits(), 1000.0_f64.to_bits());
    assert_eq!(
        counts::TIME_FLOOR_NS.to_bits(),
        (FLOOR_NS / MARGIN).to_bits()
    );
}

/// The counts hold every row but those of the bench they read no row of; `numbers` is no
/// prefix of a `numbers_large` id, nor the other way.
#[test]
fn the_counts_hold_every_row_but_those_of_the_large_number_bench_1346() {
    assert_eq!(counts::NOT_COUNTED, [HOSTED_SKIP]);
    for id in required_ids().into_iter().chain(number_ids("numbers")) {
        assert!(counts::counted(&id), "{id}");
    }
    for id in number_ids(HOSTED_SKIP) {
        assert!(!counts::counted(&id), "{id}");
    }
}

/// The two rows run 48725985010 left unresolved, at its medians: each over +5% in both
/// attempts, under 50 ns in both and under 1000 ns on every side, each a row the counts
/// hold. Read by its counts: the run passes. RED before: `Unresolved`.
#[test]
fn a_short_row_the_counts_hold_is_read_by_its_counts_not_unresolved_1346() {
    assert_eq!(
        row_ab(
            "wire_codec/encrypt/request_encode",
            [(209.32, 222.02), (210.89, 223.58)]
        ),
        Outcome::Pass
    );
    assert_eq!(
        row_ab(
            "wire_codec/revealCounterpartyKeyLinkage/request_encode",
            [(123.29, 132.39), (123.92, 132.17)]
        ),
        Outcome::Pass
    );
    // Over the floor of change in one attempt alone, as run 48507668136's largest such row.
    assert_eq!(
        row_ab(
            "wire_codec/proveCertificate/request_decode",
            [(641.77, 676.09), (598.48, 665.14)]
        ),
        Outcome::Pass
    );
}

/// The same medians on a row the counts do not hold: nothing but the timing judges it, so it
/// stays unresolved, exit 5.
#[test]
fn a_short_row_the_counts_do_not_hold_stays_unresolved_1346() {
    let outcome = row_ab(UNCOUNTED, [(209.32, 222.02), (210.89, 223.58)]);
    assert_eq!(outcome, Outcome::Unresolved);
    assert_eq!(outcome.code(), 5);
}

/// A row with a median at or over the time floor on any side of either attempt is judged by
/// its timing as before, though the counts hold it: unresolved where the two bars disagree.
/// At exactly 1000 ns a median is not under the floor; a hair under, it is.
#[test]
fn a_row_at_or_over_the_time_floor_on_any_side_stays_unresolved_1346() {
    // The head over 1000 ns in both attempts: +5.05%, +50.0 ns.
    assert_eq!(
        row_ab("sha256", [(990.0, 1040.0), (990.0, 1040.0)]),
        Outcome::Unresolved
    );
    // The head over 1000 ns in one attempt alone.
    assert_eq!(
        row_ab("sha256", [(990.0, 1040.0), (940.0, 990.0)]),
        Outcome::Unresolved
    );
    assert_eq!(
        row_ab("sha256", [(940.0, 990.0), (990.0, 1040.0)]),
        Outcome::Unresolved
    );
    // The boundary: +5.04%, +48 ns, the head at 1000 ns exactly, then just under it.
    assert_eq!(
        row_ab("sha256", [(952.0, 1000.0), (952.0, 1000.0)]),
        Outcome::Unresolved
    );
    // The boundary in one attempt alone, either one: still not under the floor.
    assert_eq!(
        row_ab("sha256", [(952.0, 1000.0), (952.0, 999.99)]),
        Outcome::Unresolved
    );
    assert_eq!(
        row_ab("sha256", [(952.0, 999.99), (952.0, 1000.0)]),
        Outcome::Unresolved
    );
    assert_eq!(
        row_ab("sha256", [(952.0, 999.99), (952.0, 999.99)]),
        Outcome::Pass
    );
}

/// The guard: a short row the counts hold that is over +5% and over 50 ns in both attempts is
/// a regression, as before the counts' rule. Equal counts never clear a timing two attempts
/// agree on between two trees: a cache or a layout effect moves no count.
#[test]
fn a_short_row_over_both_bars_in_both_attempts_is_a_regression_whatever_its_counts_1346() {
    for (base, head) in [
        (123.29, 180.0),
        (209.32, 260.0),
        (500.0, 550.5),
        (940.0, 995.0),
    ] {
        let outcome = row_ab(
            "wire_codec/encrypt/request_encode",
            [(base, head), (base, head)],
        );
        assert_eq!(outcome, Outcome::Regression, "{base} to {head}");
        assert_eq!(outcome.code(), 1);
    }
}

/// The line names the row, its figures, the three facts that put it in the class and the
/// instrument that judges it.
#[test]
fn the_line_names_the_row_its_figures_and_the_counts_1346() {
    assert_eq!(
        counts::line("sha256", "+6.07% (+12.7 ns) then +6.02% (+12.7 ns)"),
        "READ BY ITS COUNTS sha256: +6.07% (+12.7 ns) then +6.02% (+12.7 ns); over +5% in both \
         attempts, not over 50 ns in both, and under 1000 ns on both sides of both: a timing on \
         a shared runner does not resolve a row this short, whatever its layout; its \
         instructions and heap counts judge it (speed-stage1.yml), exact on every runner"
    );
}
