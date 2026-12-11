//! The two number benches of #514 in the tool: the rows a run holds of each (all or none), the
//! ten samples of the large rows, the one skip an entry may carry and `--extra-features`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use super::tests::fixture;
use super::*;

/// `run` with the rows of `numbers`, and of the large bench too where `large`, each at 90 ns.
pub(super) fn with_numbers(mut run: Run, large: bool) -> Run {
    let benches: &[&str] = if large { &NUMBER_BENCHES } else { &["numbers"] };
    for bench in benches {
        for id in number_ids(bench) {
            let samples = min_samples(&id);
            run.benchmarks.insert(
                id,
                Measurement {
                    p50_ns: 90.0,
                    p99_ns: 100.0,
                    samples,
                },
            );
        }
    }
    run
}

#[test]
fn the_number_benches_name_the_rows_the_design_lists_514() {
    assert_eq!(number_ids("numbers").len(), 36);
    assert_eq!(number_ids(HOSTED_SKIP).len(), 17);
    for bench in NUMBER_BENCHES {
        assert!(BENCHES.contains(&bench) && SKIPPABLE.contains(&bench));
        assert!(number_ids(bench).iter().all(|id| of_bench(id, bench)));
    }
    // The one bench's name is a prefix of the other's text, never of its ids.
    assert!(!number_ids(HOSTED_SKIP)
        .iter()
        .any(|id| of_bench(id, "numbers")));
    assert_eq!(
        min_samples("numbers_large/mul/oracle/1048576"),
        LARGE_SAMPLES
    );
    assert_eq!(min_samples("numbers/mul/oracle/1024"), SAMPLES);
}

#[test]
fn a_run_holds_every_row_of_a_number_bench_or_none_514() {
    // An entry recorded before the benches: valid, both named as not in the run.
    let old = fixture();
    validate_run(&old).unwrap();
    assert_eq!(absent_benches(&old), NUMBER_BENCHES.to_vec());
    assert!(require_number_rows(&old).is_err());
    // A whole run of this tree.
    let whole = with_numbers(fixture(), true);
    validate_run(&whole).unwrap();
    require_number_rows(&whole).unwrap();
    assert!(absent_benches(&whole).is_empty());
    assert!(summary(true, &whole).contains("11 of 11 benches measured"));
    // A row lost is refused, whichever bench.
    for id in ["numbers/small/add/4", "numbers_large/op_mul_step/16777216"] {
        let mut lost = whole.clone();
        lost.benchmarks.remove(id);
        assert!(validate_run(&lost).is_err(), "{id}");
    }
    // A large row of ten samples is sound; a row of the other bench needs a hundred.
    let mut few = whole.clone();
    few.benchmarks
        .get_mut("numbers/small/add/4")
        .unwrap()
        .samples = 10;
    assert!(validate_run(&few).is_err());
}

#[test]
fn an_entry_may_leave_out_the_large_bench_by_name_alone_514() {
    let mut entry = with_numbers(fixture(), false);
    entry.skipped = vec![HOSTED_SKIP.into()];
    validate_run(&entry).unwrap();
    require_number_rows(&entry).unwrap();
    // Compared with a run that skips it too, and with one that measured it.
    assert!(compare(&entry, &entry.clone()).unwrap());
    assert!(compare(&entry, &with_numbers(fixture(), true)).unwrap());
    // Any other skip in an entry is refused, as before.
    let mut other = with_numbers(fixture(), true);
    other.benchmarks.retain(|id, _| !of_bench(id, "numbers"));
    other.skipped = vec!["numbers".into()];
    assert!(compare(&other, &with_numbers(fixture(), true)).is_err());
    // A run with the number rows against an entry without them: the inventory changed.
    assert!(compare(&fixture(), &with_numbers(fixture(), true)).is_err());
}

#[test]
fn an_extra_feature_is_one_side_of_an_ab_and_never_a_record_514() {
    assert!(valid_feature("a8-numbers"));
    for bad in ["", "wallet", "a,b", "A8", "a b"] {
        assert!(!valid_feature(bad), "{bad:?}");
    }
    let base = fixture();
    let mut head = base.clone();
    head.settings.extra_features = "a8-numbers".into();
    assert_eq!(head.settings.cargo_features(), "wallet,a8-numbers");
    validate_measured(&head).unwrap();
    // The A/B judges the rows; the settings differ in that field alone.
    assert!(ab_compare(1, &base, &head).unwrap().is_empty());
    let mut other = head.clone();
    other.settings.sample_size = 50;
    assert!(ab_compare(1, &base, &other).is_err());
    let mut bad = head.clone();
    bad.settings.extra_features = "a,b".into();
    assert!(validate_measured(&bad).is_err());
    // A run without it serializes as before: no member.
    let text = serde_json::to_string(&base.settings).unwrap();
    assert!(!text.contains("extra_features"));
    assert!(serde_json::to_string(&head.settings)
        .unwrap()
        .contains("\"extra_features\":\"a8-numbers\""));
    // The cargo line carries it.
    let args = only::bench_args(&["numbers"], &head.settings, &[]);
    assert_eq!(args[3], "wallet,a8-numbers");
}
