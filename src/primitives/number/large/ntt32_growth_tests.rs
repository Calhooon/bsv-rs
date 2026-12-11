//! `ntt32.rs`'s unit tests of how its tables grow and of its planner's
//! edges, beside `ntt32_tests.rs`: a table past its buffer is built again
//! from empty, its old buffer freed before the new one is reserved, so a
//! refused growth leaves that table empty and never the old buffer beside
//! the new; and the plans at the lengths each of the planner's comparisons
//! turns on, written out by hand.

#![cfg(test)]
use super::super::with_engine_grants;
use super::*;

/// The bytes the thread's tables hold.
fn table_bytes() -> usize {
    TABLES.with(|kept| {
        let held = kept
            .borrow()
            .iter()
            .flatten()
            .map(Vec::capacity)
            .sum::<usize>();
        held * std::mem::size_of::<Twiddle>()
    })
}

#[test]
fn a_refused_32_bit_growth_keeps_no_old_buffer_514() {
    std::thread::spawn(|| {
        lengthen_tables(16).unwrap();
        assert_eq!(table_bytes(), 6 * 16 * 8);
        assert!(with_engine_grants(0, || lengthen_tables(32)).is_err());
        assert_eq!(table_bytes(), 5 * 16 * 8);
        lengthen_tables(32).unwrap();
        assert_eq!(table_bytes(), 6 * 32 * 8);
    })
    .join()
    .unwrap();
}

/// The plans at the lengths each of the planner's comparisons turns on,
/// written out by hand: a plan's work (22 by 10 words whole at 2^5, 22 by 4
/// in blocks at 2^4; 45 by 11 in eight blocks of 6 at 2^4, a work of 1088,
/// where three blocks of 22 at 2^5 would be 1120) and the block form's bound by
/// the longer operand (22 by 1 in blocks of 16).
#[test]
fn the_32_bit_plans_at_the_planners_edges_are_written_ones_514() {
    for (la, lb, want) in [
        (
            22,
            10,
            Plan::Whole {
                log: 5,
                bits: 32,
                peel: 0,
            },
        ),
        (
            22,
            4,
            Plan::Blocks {
                log: 4,
                bits: 32,
                block: 13,
            },
        ),
        (
            22,
            1,
            Plan::Blocks {
                log: 4,
                bits: 32,
                block: 16,
            },
        ),
        (
            45,
            11,
            Plan::Blocks {
                log: 4,
                bits: 32,
                block: 6,
            },
        ),
    ] {
        assert_eq!(
            plan(la, lb, false, NTT_MAX_LOG, budget(la + lb)),
            want,
            "{la} x {lb}"
        );
    }
}

/// The words of buffer each plan holds, written out: a whole product's three
/// residues and the other operand's transform, less that one for a square,
/// and three words a peeled coefficient; the block form's six transforms;
/// none for the split.
#[test]
fn the_words_of_buffer_each_plan_holds_are_written_ones_514() {
    let whole = |peel| Plan::Whole {
        log: 4,
        bits: 32,
        peel,
    };
    assert_eq!(whole(0).buffer_words(false), 64);
    assert_eq!(whole(5).buffer_words(false), 64 + 15);
    assert_eq!(whole(5).buffer_words(true), 48 + 15);
    let blocks = Plan::Blocks {
        log: 5,
        bits: 32,
        block: 7,
    };
    assert_eq!(blocks.buffer_words(false), 192);
    assert_eq!(Plan::Split.buffer_words(false), 0);
}
