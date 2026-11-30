#![allow(clippy::unwrap_used)] // checked fixtures for the gate itself
use super::*;

#[test]
fn percentiles_normalize_iterations_before_ranking() {
    let iters: Vec<_> = (1..=100).map(f64::from).collect();
    let times = iters.iter().map(|n| n * 7.0).collect();
    assert_eq!(
        measure(Sample { iters, times }).unwrap(),
        Measurement {
            p50_ns: 7.0,
            p99_ns: 7.0,
            samples: 100
        }
    );
    let sample = Sample {
        iters: vec![1.0; 100],
        times: (1..=100).map(f64::from).collect(),
    };
    let m = measure(sample).unwrap();
    assert_eq!(m.p50_ns, 50.5);
    assert!((m.p99_ns - 99.01).abs() < 1e-10);
}

#[test]
fn refuses_partial_or_invalid_samples() {
    for sample in [
        Sample {
            iters: vec![1.0; 99],
            times: vec![7.0; 99],
        },
        Sample {
            iters: vec![0.0; 100],
            times: vec![7.0; 100],
        },
        Sample {
            iters: vec![1.0; 100],
            times: vec![f64::NAN; 100],
        },
        Sample {
            iters: vec![1.0; 100],
            times: vec![7.0; 101],
        },
    ] {
        assert!(measure(sample).is_err());
    }
}

fn fixture() -> Run {
    let mut benchmarks = BTreeMap::new();
    for id in required_ids() {
        benchmarks.insert(
            id,
            Measurement {
                p50_ns: 90.0,
                p99_ns: 100.0,
                samples: 100,
            },
        );
    }
    Run {
            platform: "test-platform".into(),
            machine: Machine {
                model: "test cpu".into(),
                cores: 2,
            },
            rustc: "test".into(),
            source_commit: "test".into(),
            recorded_unix_seconds: 1,
            settings: Settings::default(),
            corpus: serde_json::json!({"sha256": "a".repeat(64), "rows": 1}),
            memory: ["structure", "scripts"].into_iter().flat_map(|mode| [1_000_000, 10_000_000].map(|bytes| serde_json::json!({
                "mode": mode, "bytes": bytes, "start_rss_bytes": 100, "peak_rss_bytes": 200, "delta_rss_bytes": 100,
            }))).collect(),
            benchmarks,
            skipped: Vec::new(),
        }
}

#[test]
fn threshold_is_inclusive_at_five_percent_and_rejects_above_it() {
    let base = fixture();
    let mut actual = base.clone();
    actual
        .benchmarks
        .get_mut("beef_stream/scripts/1000000")
        .unwrap()
        .p99_ns = 105.0;
    assert!(compare(&base, &actual).unwrap());
    actual
        .benchmarks
        .get_mut("beef_stream/scripts/1000000")
        .unwrap()
        .p99_ns = 105.00001;
    assert!(!compare(&base, &actual).unwrap());
}

#[test]
fn a_missing_bench_changed_corpus_or_machine_never_passes() {
    let base = fixture();
    let mut actual = base.clone();
    actual
        .benchmarks
        .remove("wire_codec/getVersion/result_decode");
    assert!(compare(&base, &actual).is_err());
    actual = base.clone();
    actual.corpus["rows"] = 2.into();
    assert!(compare(&base, &actual).is_err());
    actual = base.clone();
    actual.machine.cores = 4;
    assert!(compare(&base, &actual).is_err());
    actual = base.clone();
    actual.benchmarks.clear();
    assert!(validate_run(&actual).is_err());
}

#[test]
fn each_runner_cpu_is_its_own_baseline_entry() {
    let base = fixture();
    let mut other = base.clone();
    other.machine.model = "another cpu".into();
    assert_ne!(machine_key(&base), machine_key(&other));
    let mut more_cores = base.clone();
    more_cores.machine.cores = 4;
    assert_ne!(machine_key(&base), machine_key(&more_cores));
    assert_eq!(machine_key(&base), machine_key(&base.clone()));
}

fn skipping(bench: &str) -> Run {
    let mut run = fixture();
    run.benchmarks
        .retain(|id, _| !id.starts_with(&format!("{bench}/")));
    run.skipped = vec![bench.into()];
    run
}

#[test]
fn a_skipped_bench_is_absent_from_the_comparison_and_named_in_the_summary() {
    let base = fixture();
    let mut run = skipping("script_spend");
    run.corpus = Value::Null;
    assert!(!run.benchmarks.contains_key("script_spend/seed_block"));
    assert!(compare(&base, &run).unwrap());
    let text = summary(true, &run);
    assert!(text.contains("8 of 9 benches measured"));
    assert!(text.contains("SKIPPED script_spend: not measured, neither a pass nor a regression"));
    // The skip excuses only its own rows: another bench missing still fails.
    run.benchmarks.remove("merkle_path/verify_depth20_10000");
    assert!(compare(&base, &run).is_err());
    // A measured row of a skipped bench, or a skipped baseline, never passes.
    let mut measured = skipping("script_spend");
    measured.benchmarks.insert(
        "script_spend/seed_block".into(),
        base.benchmarks["script_spend/seed_block"].clone(),
    );
    assert!(validate_run(&measured).is_err());
    assert!(compare(&skipping("script_spend"), &fixture()).is_err());
    // An unskippable bench name is refused.
    let mut unknown = fixture();
    unknown.skipped = vec!["hash_bench".into()];
    assert!(validate_run(&unknown).is_err());
}

#[test]
fn skipping_beef_stream_drops_its_rss_rows_too() {
    let base = fixture();
    let mut run = skipping("beef_stream");
    assert!(validate_run(&run).is_err());
    run.memory.clear();
    assert!(compare(&base, &run).unwrap());
}

#[test]
fn a_platform_with_no_baseline_entry_exits_three() {
    let run = fixture();
    let mut baseline = Baseline {
        schema_version: 1,
        ..Baseline::default()
    };
    let outcome = gate(&baseline, &run).unwrap();
    assert_eq!(outcome, Outcome::NoBaseline);
    assert_eq!(outcome.code(), 3);
    baseline.platforms.insert(machine_key(&run), run.clone());
    assert_eq!(gate(&baseline, &run).unwrap().code(), 0);
    let mut slower = run.clone();
    slower.benchmarks.get_mut("sha256").unwrap().p99_ns = 200.0;
    assert_eq!(gate(&baseline, &slower).unwrap().code(), 1);
}

/// Every row's median and p99 multiplied by `factor` (a runner slower or faster as a whole).
fn scaled(run: &Run, factor: f64) -> Run {
    let mut out = run.clone();
    for m in out.benchmarks.values_mut() {
        m.p50_ns *= factor;
        m.p99_ns *= factor;
    }
    out
}

fn slow_row(run: &Run, id: &str, factor: f64) -> Run {
    let mut out = run.clone();
    let m = out.benchmarks.get_mut(id).unwrap();
    m.p50_ns *= factor;
    m.p99_ns *= factor;
    out
}

#[test]
fn an_ab_whose_base_and_head_are_slowed_by_one_factor_passes_1107() {
    let base = fixture();
    // The runner's load or CPU model slows both sides alike: the A/B cancels it.
    for factor in [0.5, 1.3, 2.0, 7.0] {
        let attempt = (scaled(&base, factor), scaled(&base, factor));
        assert_eq!(
            ab_gate(&[attempt]).unwrap(),
            Outcome::Pass,
            "factor {factor}"
        );
    }
    // One factor per attempt, each attempt's sides alike.
    let attempts = [
        (scaled(&base, 1.5), scaled(&base, 1.5)),
        (scaled(&base, 0.8), scaled(&base, 0.8)),
    ];
    assert_eq!(ab_gate(&attempts).unwrap(), Outcome::Pass);
}

#[test]
fn an_ab_whose_head_alone_is_slowed_fails_in_two_attempts_1107() {
    let base = fixture();
    let head = scaled(&base, 1.2);
    assert_eq!(
        ab_gate(&[(base.clone(), head.clone())]).unwrap(),
        Outcome::Again
    );
    let attempts = [
        (base.clone(), head.clone()),
        (scaled(&base, 1.4), scaled(&head, 1.4)),
    ];
    let outcome = ab_gate(&attempts).unwrap();
    assert_eq!(outcome, Outcome::Regression);
    assert_eq!(outcome.code(), 1);
    // One row alone slowed in both attempts fails as well.
    let attempts = [
        (base.clone(), slow_row(&base, "sha256", 1.06)),
        (base.clone(), slow_row(&base, "sha256", 1.10)),
    ];
    assert_eq!(ab_gate(&attempts).unwrap(), Outcome::Regression);
}

#[test]
fn a_row_over_in_one_attempt_alone_is_noise_not_a_regression_1107() {
    let base = fixture();
    let attempts = [
        (base.clone(), slow_row(&base, "sha256", 1.30)),
        (base.clone(), slow_row(&base, "sha512", 1.30)),
    ];
    assert_eq!(ab_gate(&attempts).unwrap(), Outcome::Pass);
}

#[test]
fn a_first_attempt_over_the_threshold_asks_for_a_second_1107() {
    let base = fixture();
    let outcome = ab_gate(&[(base.clone(), slow_row(&base, "sha256", 1.06))]).unwrap();
    assert_eq!(outcome, Outcome::Again);
    assert_eq!(outcome.code(), 4);
    // At exactly +5% the row passes; just above it is over.
    assert!(ab_compare(1, &base, &slow_row(&base, "sha256", 1.05))
        .unwrap()
        .is_empty());
    assert_eq!(
        ab_compare(1, &base, &slow_row(&base, "sha256", 1.0500001))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn the_ab_reads_the_median_not_the_p99_1107() {
    let base = fixture();
    // A head whose tails move and whose medians do not passes.
    let mut head = base.clone();
    for m in head.benchmarks.values_mut() {
        m.p99_ns *= 3.0;
    }
    assert_eq!(ab_gate(&[(base.clone(), head)]).unwrap(), Outcome::Pass);
    // A head whose medians move past the threshold under unchanged tails does not.
    let mut head = base.clone();
    for m in head.benchmarks.values_mut() {
        m.p50_ns = m.p99_ns;
    }
    assert_eq!(ab_gate(&[(base, head)]).unwrap(), Outcome::Again);
}

#[test]
fn an_ab_across_two_runners_or_corpora_is_refused_1107() {
    let base = fixture();
    let mut other = base.clone();
    other.machine.model = "another cpu".into();
    assert!(ab_gate(&[(base.clone(), other.clone())]).is_err());
    assert!(ab_gate(&[(base.clone(), base.clone()), (other.clone(), other)]).is_err());
    let mut corpus = base.clone();
    corpus.corpus["rows"] = 2.into();
    assert!(ab_gate(&[(base.clone(), corpus)]).is_err());
    // The head is held to the whole inventory; the base to sound rows alone.
    let mut short = base.clone();
    short.benchmarks.remove("sha256");
    assert!(ab_gate(&[(base.clone(), short.clone())]).is_err());
    assert_eq!(ab_gate(&[(short, base)]).unwrap(), Outcome::Pass);
    assert!(ab_gate(&[]).is_err());
}

#[test]
fn a_row_on_one_side_alone_is_named_and_not_compared_1107() {
    let base = fixture();
    let mut older = base.clone();
    older.benchmarks.remove("merkle_path/verify_depth20_10000");
    older.benchmarks.insert(
        "a_bench_the_change_removed".into(),
        base.benchmarks["sha256"].clone(),
    );
    let over = ab_compare(1, &older, &base).unwrap();
    assert!(over.is_empty());
    let mut invalid = older.clone();
    invalid.benchmarks.get_mut("sha256").unwrap().p50_ns = f64::NAN;
    assert!(ab_compare(1, &invalid, &base).is_err());
}

/// A base tree older than a bench the head carries is measured without it: `cargo bench
/// --bench` refuses a target the manifest does not declare, so the bench is named absent and
/// not handed to cargo; the head (`full`) is handed every bench not skipped, as before.
#[test]
fn a_base_tree_lacking_a_bench_is_measured_without_it_1107() {
    let tree = std::env::temp_dir().join(format!("bench-compare-targets-{}", std::process::id()));
    let benches = tree.join("benches");
    fs::create_dir_all(&benches).unwrap();
    for bench in BENCHES.iter().filter(|b| **b != "wire_codec") {
        fs::write(benches.join(format!("{bench}.rs")), "").unwrap();
    }
    let base = bench_targets(&tree, &[], false).unwrap();
    assert_eq!(base.len(), BENCHES.len() - 1);
    assert!(!base.contains(&"wire_codec"));
    let skipped = bench_targets(&tree, &["script_spend".to_string()], false).unwrap();
    assert!(!skipped.contains(&"script_spend") && !skipped.contains(&"wire_codec"));
    assert_eq!(bench_targets(&tree, &[], true).unwrap(), BENCHES.to_vec());
    fs::remove_dir_all(&benches).unwrap();
    fs::create_dir_all(&benches).unwrap();
    assert!(bench_targets(&tree, &[], false).is_err());
    fs::remove_dir_all(&tree).unwrap();
}
