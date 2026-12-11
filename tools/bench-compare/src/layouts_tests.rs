#![allow(clippy::unwrap_used)] // checked fixtures for the gate itself
//! The A/B over link layouts (#1346) on fixture runs: a tree's runs in three layouts, one of
//! them slow on every row (the slow tail one layout of five showed on the quiet host).
use super::layouts;
use super::tests::fixture;
use super::*;

/// One tree's run in layout `k`, every row at `ns` times `factor`.
fn at(k: u32, ns: f64, factor: f64, commit: &str) -> Run {
    let mut run = fixture();
    run.source_commit = commit.into();
    run.settings.layout = Some(k);
    for m in run.benchmarks.values_mut() {
        m.p50_ns = ns * factor;
        m.p99_ns = ns * factor * 1.1;
    }
    run
}

/// A side in three layouts at `ns`, each layout's factor given.
fn side(ns: f64, factors: [f64; 3], commit: &str) -> Vec<Run> {
    (0u32..3)
        .zip(factors)
        .map(|(k, f)| at(k, ns, f, commit))
        .collect()
}

/// The `--ab` pairs of two attempts, three layouts a side: pair k holds layout k of each.
fn pairs(attempts: &[(Vec<Run>, Vec<Run>)]) -> Vec<(Run, Run)> {
    attempts
        .iter()
        .flat_map(|(base, head)| base.iter().cloned().zip(head.iter().cloned()))
        .collect()
}

fn judged(pairs: &[(Run, Run)]) -> Outcome {
    ab_gate(&layouts::attempts(pairs, 3).unwrap()).unwrap()
}

/// One tree against itself, its layouts slow at random places on either side, as five
/// layouts of one tree read: the least of three names nothing, where one build a side, the
/// slow layout drawn on the head's side, names every row.
#[test]
fn an_unchanged_trees_layouts_name_no_row_1346() {
    let attempts = [
        (
            side(2000.0, [1.0, 1.0, 1.06], "a"),
            side(2000.0, [1.0, 1.07, 1.0], "a"),
        ),
        (
            side(2000.0, [1.06, 1.0, 1.0], "a"),
            side(2000.0, [1.0, 1.0, 1.07], "a"),
        ),
    ];
    assert_eq!(judged(&pairs(&attempts)), Outcome::Pass);
    // The same runs one build a side, layout 2 of the base against layout 1 of the head and
    // layout 1 against layout 2: the plain rule reads the head's slow layout as a regression.
    let one = (attempts[0].0[0].clone(), attempts[0].1[1].clone());
    let two = (attempts[1].0[1].clone(), attempts[1].1[2].clone());
    let mut one = one;
    let mut two = two;
    for run in [&mut one.0, &mut one.1, &mut two.0, &mut two.1] {
        run.settings.layout = None;
    }
    assert_eq!(ab_gate(&[one, two]).unwrap(), Outcome::Regression);
}

/// A slowdown planted in the code is in every layout of the head: named.
#[test]
fn a_planted_slowdown_in_every_layout_is_named_1346() {
    let attempts = [
        (
            side(2000.0, [1.0, 1.0, 1.06], "a"),
            side(2000.0, [1.08, 1.08, 1.12], "b"),
        ),
        (
            side(2000.0, [1.0, 1.06, 1.0], "a"),
            side(2000.0, [1.12, 1.08, 1.08], "b"),
        ),
    ];
    assert_eq!(judged(&pairs(&attempts)), Outcome::Regression);
    // One attempt alone over the threshold asks for a second, as with one build a side.
    let one = pairs(&attempts[..1]);
    assert_eq!(
        ab_gate(&layouts::attempts(&one, 3).unwrap()).unwrap(),
        Outcome::Again
    );
}

/// A slowdown in one layout alone of the head, in both attempts, is the layout's and not the
/// code's: not named.
#[test]
fn a_slowdown_in_one_layout_alone_is_not_named_1346() {
    let attempts = [
        (
            side(2000.0, [1.0, 1.0, 1.0], "a"),
            side(2000.0, [1.0, 1.20, 1.0], "b"),
        ),
        (
            side(2000.0, [1.0, 1.0, 1.0], "a"),
            side(2000.0, [1.0, 1.20, 1.0], "b"),
        ),
    ];
    assert_eq!(judged(&pairs(&attempts)), Outcome::Pass);
}

/// A row whose change in every layout is over +5% and under 50 ns is unresolved, as with
/// one build a side: the floor reads the least of each side. The rows are of 990 ns, whose
/// head's least is over 1000 ns, where a timing alone judges; the same shape on rows of 90 ns,
/// which the counts hold, is read by their counts and passes (#1346, `counts_tests.rs`).
#[test]
fn a_row_under_the_floor_is_unresolved_as_before_1346() {
    let attempts = |ns: f64| {
        [
            (
                side(ns, [1.0, 1.0, 1.2], "a"),
                side(ns, [1.0504, 1.25, 1.0504], "b"),
            ),
            (
                side(ns, [1.0, 1.1, 1.0], "a"),
                side(ns, [1.0504, 1.0504, 1.3], "b"),
            ),
        ]
    };
    assert_eq!(judged(&pairs(&attempts(990.0))), Outcome::Unresolved);
    assert_eq!(judged(&pairs(&attempts(90.0))), Outcome::Pass);
}

/// The least is taken row by row: a row slow in one layout and another row slow in another
/// are each read at their fast layout.
#[test]
fn the_least_is_taken_row_by_row_1346() {
    let base = side(2000.0, [1.0, 1.0, 1.0], "a");
    let mut head = side(2000.0, [1.0, 1.0, 1.0], "b");
    let ids: Vec<String> = head[0].benchmarks.keys().cloned().collect();
    for (n, id) in ids.iter().enumerate() {
        let slow = n % 3;
        let m = head[slow].benchmarks.get_mut(id).unwrap();
        m.p50_ns *= 1.5;
    }
    let attempts = [(base.clone(), head.clone()), (base, head)];
    assert_eq!(judged(&pairs(&attempts)), Outcome::Pass);
}

/// A field of one layout's run changed by hand, named.
type Plant = (&'static str, fn(&mut Run));

fn refused(pairs: &[(Run, Run)]) -> String {
    layouts::attempts(pairs, 3).unwrap_err().to_string()
}

/// A side whose layouts are not the same three as the other's, or not one tree measured
/// alike, is refused before any row is read.
#[test]
fn mixed_layout_counts_are_refused_1346() {
    let attempt = (side(2000.0, [1.0; 3], "a"), side(2000.0, [1.0; 3], "b"));
    let whole = pairs(&[attempt.clone(), attempt.clone()]);
    // Five pairs: an attempt of three layouts and one of two.
    let text = refused(&whole[..5]);
    assert!(
        text.contains("takes 3 --ab pairs for one attempt or 6 for two, not 5"),
        "{text}"
    );
    // Four pairs: two attempts of two layouts each, under --layouts 3.
    let text = refused(&whole[..4]);
    assert!(text.contains("not 4"), "{text}");
    // A head of layouts 0, 1, 1: one layout twice.
    let mut twice = whole.clone();
    twice[2].1.settings.layout = Some(1);
    let text = refused(&twice);
    assert!(
        text.contains("attempt 1's head: layout 1 is given twice"),
        "{text}"
    );
    // A base of layouts 0, 1, 3.
    let mut other = whole.clone();
    other[5].0.settings.layout = Some(3);
    let text = refused(&other);
    assert!(
        text.contains("attempt 2's base: the layouts given are {0, 1, 3}"),
        "{text}"
    );
    // A run measured without --layout.
    let mut plain = whole.clone();
    plain[0].0.settings.layout = None;
    let text = refused(&plain);
    assert!(text.contains("a run names no layout"), "{text}");
    // A side whose layouts are two trees.
    let mut trees = whole.clone();
    trees[1].1.source_commit = "c".into();
    let text = refused(&trees);
    assert!(text.contains("not one tree measured alike"), "{text}");
    // Every other field of one tree measured alike, planted on one layout of a side.
    let plants: [Plant; 7] = [
        ("platform", |r| r.platform = "other".into()),
        ("rustc", |r| r.rustc = "other".into()),
        ("extra features", |r| {
            r.settings.extra_features = "tracing".into()
        }),
        ("skips", |r| r.skipped.push("numbers_large".into())),
        ("corpus", |r| r.corpus = serde_json::json!({"other": 1})),
        ("rows narrowed", |r| r.only = vec!["sha256".into()]),
        ("machine", |r| r.machine.cores += 1),
    ];
    for (field, plant) in plants {
        let mut p = whole.clone();
        plant(&mut p[1].1);
        let text = refused(&p);
        assert!(
            text.contains("not one tree measured alike"),
            "{field}: {text}"
        );
    }
    // A side whose layouts measured other rows.
    let mut rows = whole;
    rows[2].0.benchmarks.remove("sha256");
    let text = refused(&rows);
    assert!(text.contains("measured other rows"), "{text}");
}

/// `--layouts` counts from two: one layout a side is the plain `--ab`.
#[test]
fn layouts_counts_from_two_1346() {
    assert_eq!(layouts::parse("3").unwrap(), 3);
    assert_eq!(layouts::parse("2").unwrap(), 2);
    for text in ["1", "0", "-3", "three", ""] {
        assert!(layouts::parse(text).is_err(), "{text}");
    }
}

/// A plain `--ab` refuses a base and a head of other layouts: their settings differ.
#[test]
fn a_plain_ab_refuses_runs_of_other_layouts_1346() {
    let base = at(0, 2000.0, 1.0, "a");
    let head = at(1, 2000.0, 1.0, "b");
    let text = ab_gate(&[(base, head)]).unwrap_err().to_string();
    assert!(text.contains("other settings"), "{text}");
}

/// Pair k holds layout k of the base and of the head: a base and a head of other layouts in
/// one pair are refused, though each side holds its layouts 0 to N - 1 once.
#[test]
fn a_pair_of_other_layouts_is_refused_1346() {
    let attempt = (side(2000.0, [1.0; 3], "a"), side(2000.0, [1.0; 3], "b"));
    let mut whole = pairs(&[attempt.clone(), attempt]);
    whole[3].1.settings.layout = Some(1);
    whole[4].1.settings.layout = Some(0);
    let text = refused(&whole);
    assert!(
        text.contains("attempt 2: pair 0 holds layout 0 of the base and layout 1 of the head"),
        "{text}"
    );
}

/// A side's folded run carries layout 0's memory line and other fields, and names no layout,
/// whatever order its layouts are given in.
#[test]
fn the_folded_side_carries_layout_zero_and_names_no_layout_1346() {
    let mut base = side(2000.0, [1.0; 3], "a");
    let mut head = side(2000.0, [1.0; 3], "b");
    base.rotate_left(1);
    head.rotate_left(1);
    let zero_memory = vec![serde_json::json!({"layout zero": true})];
    base[2].memory = zero_memory.clone();
    head[2].memory = zero_memory.clone();
    head[0].memory = vec![serde_json::json!({"layout one": true})];
    let folded = layouts::attempts(&pairs(&[(base, head)]), 3).unwrap();
    for run in [&folded[0].0, &folded[0].1] {
        assert_eq!(run.memory, zero_memory);
        assert_eq!(run.settings.layout, None);
    }
}

/// A `--measure` run records the layout it timed in its settings, and a run measured without
/// one records none (the settings `fresh_run` writes into `run.json`).
#[test]
fn a_measure_run_records_its_layout_1346() {
    assert_eq!(measured_settings(None, Some(2)).layout, Some(2));
    assert_eq!(measured_settings(None, None).layout, None);
    assert_eq!(
        measured_settings(Some("tracing"), None).extra_features,
        "tracing"
    );
    let text = serde_json::to_string(&measured_settings(None, Some(2))).unwrap();
    assert!(text.contains("\"layout\":2"), "{text}");
    let plain = serde_json::to_string(&measured_settings(None, None)).unwrap();
    assert!(!plain.contains("layout"), "{plain}");
}

/// A whole run of this checkout proposes its baseline entry for the scoreboard; a run of a
/// relinked layout proposes none, as an A/B's base and a narrowed run propose none.
#[test]
fn a_run_of_a_layout_proposes_no_baseline_entry_1346() {
    assert!(proposes_baseline(true, &[], None));
    assert!(!proposes_baseline(true, &[], Some(0)));
    assert!(!proposes_baseline(true, &[], Some(2)));
    assert!(!proposes_baseline(false, &[], None));
    assert!(!proposes_baseline(true, &["sha256".to_string()], None));
}
