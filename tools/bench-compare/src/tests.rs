#![allow(clippy::unwrap_used)] // checked fixtures for the gate itself
use super::*;

#[test]
fn percentiles_normalize_iterations_before_ranking() {
    let iters: Vec<_> = (1..=100).map(f64::from).collect();
    let times = iters.iter().map(|n| n * 7.0).collect();
    assert_eq!(
        measure("sha256", Sample { iters, times }).unwrap(),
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
    let m = measure("sha256", sample).unwrap();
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
        assert!(measure("sha256", sample).is_err());
    }
}

pub(super) fn fixture() -> Run {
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
            only: Vec::new(),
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
    // The fixture is an entry recorded before the number benches (#514): neither is counted.
    assert!(text.contains("8 of 11 benches measured"));
    assert!(text.contains("NOT IN THE RUN numbers: recorded before the bench"));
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

/// A run's sampled rows are the four of before #91 whether or not the families' rows stand
/// beside them: a baseline entry recorded before the families is still a valid run.
#[test]
fn the_families_rows_stand_beside_the_four_sampled_rows_91() {
    let mut run = fixture();
    let rows: Vec<Value> = serde_json::from_str(include_str!(
        "../tests/fixtures/memory_line_lent_scripts.json"
    ))
    .unwrap();
    run.memory.extend(rows);
    assert!(validate_run(&run).is_ok());
    assert!(compare(&fixture(), &run).unwrap());
    // A sampled row gone, or a family's row gone, is refused.
    let mut short = run.clone();
    short.memory.remove(0);
    assert!(validate_run(&short).is_err());
    run.memory.pop();
    assert!(validate_run(&run).is_err());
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
    // Rows of 9 us, where +5% passes the floor of absolute change (the floor's own tests are
    // below).
    let base = scaled(&fixture(), 100.0);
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
fn an_ab_across_two_runners_is_refused_1107() {
    let base = fixture();
    let mut other = base.clone();
    other.machine.model = "another cpu".into();
    assert!(ab_gate(&[(base.clone(), other.clone())]).is_err());
    assert!(ab_gate(&[(base.clone(), base.clone()), (other.clone(), other)]).is_err());
    // Two corpora are no longer a refusal of the whole A/B (#1247): the `_1247` tests below.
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
    // The memory bench runs with `beef_stream` (#91): the head is handed it after the nine,
    // a base tree only where it has the file, and no tree where `beef_stream` is skipped.
    assert!(!base.contains(&MEMORY_BENCH));
    // The 1 MiB number rows' bench runs with `numbers` the same way: the head is handed it
    // after the eleven, a base tree only where it has the file (one without holds those rows
    // in `numbers` itself), and no tree where `numbers` is skipped.
    assert!(!base.contains(&NUMBERS_MIB_BENCH));
    let mut head = BENCHES.to_vec();
    head.push(NUMBERS_MIB_BENCH);
    head.push(MEMORY_BENCH);
    assert_eq!(bench_targets(&tree, &[], true).unwrap(), head);
    let no_numbers = bench_targets(&tree, &["numbers".to_string()], true).unwrap();
    assert!(!no_numbers.contains(&NUMBERS_MIB_BENCH) && !no_numbers.contains(&"numbers"));
    assert!(no_numbers.contains(&HOSTED_SKIP));
    fs::write(benches.join(format!("{NUMBERS_MIB_BENCH}.rs")), "").unwrap();
    assert!(bench_targets(&tree, &[], false)
        .unwrap()
        .contains(&NUMBERS_MIB_BENCH));
    assert!(!bench_targets(&tree, &["numbers".to_string()], false)
        .unwrap()
        .contains(&NUMBERS_MIB_BENCH));
    let without = bench_targets(&tree, &["beef_stream".to_string()], true).unwrap();
    assert!(!without.contains(&MEMORY_BENCH) && !without.contains(&"beef_stream"));
    fs::write(benches.join(format!("{MEMORY_BENCH}.rs")), "").unwrap();
    assert!(bench_targets(&tree, &[], false)
        .unwrap()
        .contains(&MEMORY_BENCH));
    fs::remove_dir_all(&benches).unwrap();
    fs::create_dir_all(&benches).unwrap();
    assert!(bench_targets(&tree, &[], false).is_err());
    fs::remove_dir_all(&tree).unwrap();
}

/// The two A/B tables of run 46375297132 (2026-11-30, `c827d3ac` against `v0.9.0-beta.12`, a
/// hosted Intel Xeon 6975P-C, 4 cores), as `tests/fixtures/ab_tables_from_log.py` read them
/// from the job's log: each attempt's (base, head) medians of 212 rows, as saved runs.
fn red_run() -> Vec<(Run, Run)> {
    let tables: Value =
        serde_json::from_str(include_str!("../tests/fixtures/run_46375297132_ab.json")).unwrap();
    let side = |table: &Value| {
        let mut run = fixture();
        run.benchmarks = table
            .as_object()
            .unwrap()
            .iter()
            .map(|(id, p50)| {
                let p50 = p50.as_f64().unwrap();
                (
                    id.clone(),
                    Measurement {
                        p50_ns: p50,
                        p99_ns: p50,
                        samples: 100,
                    },
                )
            })
            .collect();
        run
    };
    tables["attempts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (side(&a["base"]), side(&a["head"])))
        .collect()
}

/// `attempts` with the head's median of `id` set to its base's times `factor` in each attempt.
fn planted(attempts: &[(Run, Run)], id: &str, factor: f64) -> Vec<(Run, Run)> {
    attempts
        .iter()
        .map(|(base, head)| {
            let mut head = head.clone();
            let m = head.benchmarks.get_mut(id).unwrap();
            m.p50_ns = base.benchmarks[id].p50_ns * factor;
            m.p99_ns = m.p50_ns;
            (base.clone(), head)
        })
        .collect()
}

/// The red run without a regression: its one row over +5% in both attempts
/// (`wire_codec/proveCertificate/request_decode`, 550 ns, +29.2 then +35.4 ns) is under the
/// floor in both, so it is no regression, never FAIL; a row under 1000 ns that the counts hold,
/// it is read by its counts and the run passes, exit 0 (#1346). RED before the floor: the run
/// answered `Regression`; before the counts' rule it answered `Unresolved`, exit 5.
#[test]
fn the_red_run_without_a_regression_is_read_by_its_counts_never_failed_1107() {
    let attempts = red_run();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].1.benchmarks.len(), 212);
    let outcome = ab_gate(&attempts).unwrap();
    assert_eq!(outcome, Outcome::Pass);
    assert_eq!(outcome.code(), 0);
    let over_one = ab_compare(1, &attempts[0].0, &attempts[0].1).unwrap();
    let over_two = ab_compare(2, &attempts[1].0, &attempts[1].1).unwrap();
    assert_eq!((over_one.len(), over_two.len()), (8, 13));
    let both: Vec<_> = over_one
        .keys()
        .filter(|id| over_two.contains_key(*id))
        .collect();
    assert_eq!(both, ["wire_codec/proveCertificate/request_decode"]);
    // Over the threshold and the floor at once: two rows over a microsecond in attempt 2
    // alone (noise of one measurement), none in attempt 1.
    let resolved = |over: &BTreeMap<String, Change>| -> Vec<String> {
        over.iter()
            .filter(|(_, c)| c.over_floor())
            .map(|(id, _)| id.clone())
            .collect()
    };
    assert!(resolved(&over_one).is_empty());
    assert_eq!(
        resolved(&over_two),
        [
            "Key Derivation/PublicKey::derive_child",
            "Memory/KeyDerivation/ecdh_shared_secret"
        ]
    );
}

/// Planted slowdowns on the red run's own tables stay red, one for each regime of the rule:
/// a row under a microsecond whose change passes the floor (the unresolved row itself at +20%,
/// 110 ns; a 78 ns row at +80%, 63 ns), and rows over a microsecond at +6%, where the floor is
/// under 5% of them (a 1.6 us hash, a 37 us derivation, a BEEF stream row past 1 ms). RED before: none;
/// each was red before the floor too, and these pin that the floor did not open them.
#[test]
fn a_planted_slowdown_on_the_red_run_stays_red_1107() {
    let attempts = red_run();
    for (id, factor) in [
        ("wire_codec/proveCertificate/request_decode", 1.20),
        ("wire_codec/discoverByIdentityKey/request_encode", 1.80),
        ("Hashing/sha512 (1KB)", 1.06),
        ("Memory/KeyDerivation/ecdh_shared_secret", 1.06),
    ] {
        let base_ns = attempts[0].0.benchmarks[id].p50_ns;
        let outcome = ab_gate(&planted(&attempts, id, factor)).unwrap();
        assert_eq!(
            outcome,
            Outcome::Regression,
            "{id} ({base_ns} ns) at {factor}"
        );
    }
    let stream = attempts[0]
        .0
        .benchmarks
        .iter()
        .find(|(id, m)| id.starts_with("beef_stream/") && m.p50_ns > 1e6)
        .map(|(id, _)| id.clone())
        .unwrap();
    assert_eq!(
        ab_gate(&planted(&attempts, &stream, 1.06)).unwrap(),
        Outcome::Regression,
        "{stream}"
    );
}

/// `run` with the median and p99 of `id` set to `ns`.
fn with_row(run: &Run, id: &str, ns: f64) -> Run {
    let mut out = run.clone();
    let m = out.benchmarks.get_mut(id).unwrap();
    m.p50_ns = ns;
    m.p99_ns = ns;
    out
}

/// A row of the one bench the counts read no row of ([`counts::NOT_COUNTED`]), so a timing
/// alone judges it.
pub(super) const UNCOUNTED: &str = "numbers_large/op_mul_step/16777216";

/// Two attempts of `id`, each a (base, head) pair of medians, on the fixture with both number
/// benches' rows.
pub(super) fn row_ab(id: &str, attempts: [(f64, f64); 2]) -> Outcome {
    let run = numbers_tests::with_numbers(fixture(), true);
    let attempts = attempts.map(|(b, h)| (with_row(&run, id, b), with_row(&run, id, h)));
    ab_gate(&attempts).unwrap()
}

/// Two attempts of a base whose `id` median is `base_ns` against a head's `heads`.
fn one_base_ab(id: &str, base_ns: f64, heads: [f64; 2]) -> Outcome {
    row_ab(id, heads.map(|h| (base_ns, h)))
}

/// The floor's boundary on both sides, on a row of 500 ns (where 50 ns, not 5%, binds) and
/// one of 2 us (where 5% binds): over +5% by exactly 50 ns is unresolved, by 50.5 ns a
/// regression; over the floor in one attempt alone is unresolved; the 2 us row at exactly +5%
/// passes and just over it fails. RED before the floor: the 500 ns row at +30, +50 and the
/// mixed attempts answered `Regression`. The 500 ns row is one the counts do not hold, which
/// a timing alone judges; the same medians on a row the counts hold are read by its counts,
/// and its regression is a regression still (#1346, `counts_tests.rs`).
#[test]
fn the_floor_holds_its_boundary_on_both_sides_1107() {
    for (id, under_the_floor) in [(UNCOUNTED, Outcome::Unresolved), ("sha256", Outcome::Pass)] {
        assert_eq!(one_base_ab(id, 500.0, [530.0, 530.0]), under_the_floor);
        assert_eq!(one_base_ab(id, 500.0, [550.0, 550.0]), under_the_floor);
        assert_eq!(one_base_ab(id, 500.0, [550.5, 550.5]), Outcome::Regression);
        assert_eq!(one_base_ab(id, 500.0, [530.0, 600.0]), under_the_floor);
        assert_eq!(one_base_ab(id, 500.0, [525.0, 525.0]), Outcome::Pass);
        assert_eq!(one_base_ab(id, 2000.0, [2100.0, 2100.0]), Outcome::Pass);
        assert_eq!(
            one_base_ab(id, 2000.0, [2100.5, 2100.5]),
            Outcome::Regression
        );
    }
    // A regression beside an unresolved row: the run fails.
    let run = numbers_tests::with_numbers(fixture(), true);
    let base = with_row(&with_row(&run, UNCOUNTED, 500.0), "sha512", 2000.0);
    let head = with_row(&with_row(&base, UNCOUNTED, 530.0), "sha512", 2200.0);
    let attempts = [(base.clone(), head.clone()), (base, head)];
    assert_eq!(ab_gate(&attempts).unwrap(), Outcome::Regression);
}

/// `run` with another script corpus than the fixture's (another row count in its provenance).
fn other_corpus(run: &Run) -> Run {
    let mut out = run.clone();
    out.corpus["rows"] = 2.into();
    out
}

/// Two trees whose script corpus differs are judged on every row that does not read it: the
/// `script_spend` rows are set apart, whatever their medians, and the others keep the threshold
/// and the two-attempt rule. RED before #1247: every case here was the refusal `an A/B's base
/// and head read other script corpora`, exit 2, with no row judged.
#[test]
fn trees_whose_script_corpus_differs_are_judged_on_the_other_rows_1247() {
    let base = scaled(&fixture(), 100.0);
    let head = other_corpus(&base);
    assert_eq!(
        ab_gate(&[(base.clone(), head.clone())]).unwrap(),
        Outcome::Pass
    );
    // The corpus row itself is not judged: tripled, it is neither over nor a regression.
    let tripled = slow_row(&head, "script_spend/seed_block", 3.0);
    assert!(ab_compare(1, &base, &tripled).unwrap().is_empty());
    assert_eq!(
        ab_gate(&[(base.clone(), tripled.clone()), (base.clone(), tripled)]).unwrap(),
        Outcome::Pass
    );
    // A row that reads no corpus is judged as before: over in attempt 1 asks for a second,
    // over +5% and 50 ns in both fails, over in one alone is noise.
    let slowed = slow_row(&head, "sha256", 1.2);
    assert_eq!(
        ab_gate(&[(base.clone(), slowed.clone())]).unwrap(),
        Outcome::Again
    );
    let outcome = ab_gate(&[
        (base.clone(), slowed.clone()),
        (base.clone(), slowed.clone()),
    ]);
    assert_eq!(outcome.unwrap(), Outcome::Regression);
    assert_eq!(
        ab_gate(&[(base.clone(), slowed), (base.clone(), head)]).unwrap(),
        Outcome::Pass
    );
}

/// The weekly run of 2026-12-04 (47413033109): the base, `v0.8.17`, has four of the nine
/// benches and no `script_spend`, so it read no corpus and reports none, where the head reports
/// its own. The rows both trees measured are judged; the head's others are new. RED before
/// #1247: the refusal, exit 2.
#[test]
fn a_base_tree_without_the_corpus_bench_is_judged_on_the_rows_it_has_1247() {
    let head = scaled(&fixture(), 100.0);
    let mut base = head.clone();
    base.corpus = Value::Null;
    base.memory.clear();
    base.benchmarks.retain(|id, _| !id.contains('/'));
    assert!(base.benchmarks.len() >= 5 && base.benchmarks.len() < head.benchmarks.len());
    assert_eq!(
        ab_gate(&[(base.clone(), head.clone())]).unwrap(),
        Outcome::Pass
    );
    // A row the base did not measure is new, never set apart: nothing here is not comparable.
    assert!(input_differs(&base, &head).is_empty());
    let slowed = slow_row(&head, "sha512", 1.2);
    let outcome = ab_gate(&[(base.clone(), slowed.clone()), (base, slowed)]);
    assert_eq!(outcome.unwrap(), Outcome::Regression);
}

/// An A/B in which no row is comparable is a tooling failure (exit 2), never a pass: the two
/// trees share no row, or the one row they share reads a corpus that differs. RED before #1247
/// for the trees that share no row, which answered `Pass` with nothing compared.
#[test]
fn an_ab_with_no_row_to_compare_is_a_tooling_failure_1247() {
    let head = fixture();
    let mut apart = head.clone();
    apart.benchmarks.clear();
    apart.benchmarks.insert(
        "a_bench_the_head_lacks".into(),
        head.benchmarks["sha256"].clone(),
    );
    assert!(ab_gate(&[(apart.clone(), head.clone())]).is_err());
    assert!(ab_gate(&[(head.clone(), head.clone()), (apart, head.clone())]).is_err());
    let mut corpus_alone = other_corpus(&head);
    corpus_alone
        .benchmarks
        .retain(|id, _| id.starts_with("script_spend/"));
    assert_eq!(corpus_alone.benchmarks.len(), 1);
    assert!(ab_gate(&[(corpus_alone, head.clone())]).is_err());
    // One comparable row is enough for a verdict.
    let mut one = head.clone();
    one.benchmarks.retain(|id, _| id == "sha256");
    assert_eq!(ab_gate(&[(one, head)]).unwrap(), Outcome::Pass);
}

/// Only the corpus bench's own rows are set apart (#1247): a row whose name merely begins with
/// the bench's name reads no corpus and is judged, and two runs of one corpus set nothing apart.
#[test]
fn only_the_own_rows_of_the_corpus_bench_are_set_apart_1247() {
    let mut base = fixture();
    let row = base.benchmarks["sha256"].clone();
    base.benchmarks
        .insert("script_spend_other/row".into(), row.clone());
    base.benchmarks.insert("script_spend".into(), row);
    let head = other_corpus(&base);
    assert_eq!(input_differs(&base, &head), ["script_spend/seed_block"]);
    assert!(input_differs(&base, &base).is_empty());
}

fn memory_rows() -> Vec<Value> {
    serde_json::from_str(include_str!(
        "../tests/fixtures/memory_line_lent_scripts.json"
    ))
    .unwrap()
}

/// A run whose memory line is not flat is never written as a baseline entry (#91): `--record`
/// fails and leaves the file and the entries as they were; a flat one is written.
#[test]
fn a_run_whose_memory_line_is_not_flat_is_not_recorded_91() {
    let dir = std::env::temp_dir().join(format!("bench-compare-record-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("baseline.json");
    let mut baseline = Baseline {
        schema_version: 1,
        ..Baseline::default()
    };
    let run = fixture();
    let key = machine_key(&run);
    let outcome = record(&mut baseline, key.clone(), run.clone(), &path, true).unwrap();
    assert_eq!(outcome, Outcome::Regression);
    assert!(!path.exists());
    assert!(baseline.platforms.is_empty());
    let outcome = record(&mut baseline, key.clone(), run, &path, false).unwrap();
    assert_eq!(outcome, Outcome::Pass);
    assert!(path.is_file());
    assert!(baseline.platforms.contains_key(&key));
    fs::remove_dir_all(&dir).unwrap();
}

/// A whole run that measured `beef_stream` and holds no memory row is refused (#91); with the
/// rows, or with `beef_stream` skipped, it is accepted.
#[test]
fn a_whole_run_without_the_memory_rows_is_refused_91() {
    let run = fixture();
    let error = require_memory_rows(&run).unwrap_err().to_string();
    assert_eq!(error, format!("{MEMORY_BENCH} printed no memory row"));
    let mut with = run.clone();
    with.memory.extend(memory_rows());
    assert!(require_memory_rows(&with).is_ok());
    let mut skipped = run;
    skipped.skipped = vec!["beef_stream".to_string()];
    assert!(require_memory_rows(&skipped).is_ok());
}

/// A whole fresh run whose memory rows carry no count of retained outputs is refused (#91):
/// a run that is not judged by its factors is a saved one, never one a job has just measured.
#[test]
fn a_whole_run_whose_memory_rows_carry_no_count_is_refused_91() {
    let mut run = fixture();
    run.memory.extend(memory_rows());
    assert!(require_memory_rows(&run).is_ok());
    for row in &mut run.memory {
        row.as_object_mut().unwrap().remove(memory::RETAINED);
    }
    let error = require_memory_rows(&run).unwrap_err().to_string();
    assert_eq!(
        error,
        format!("{MEMORY_BENCH} printed no retained_output_script_bytes on any memory row")
    );
    run.skipped = vec!["beef_stream".to_string()];
    assert!(require_memory_rows(&run).is_ok());
}
