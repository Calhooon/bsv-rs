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
    assert_eq!(number_ids("numbers").len(), 94);
    assert_eq!(count_ids().len(), 58);
    assert!(count_ids()
        .iter()
        .all(|id| number_ids("numbers").contains(id)));
    assert_eq!(number_ids(HOSTED_SKIP).len(), 17);
    for bench in NUMBER_BENCHES {
        assert!(BENCHES.contains(&bench) && SKIPPABLE.contains(&bench));
        assert!(number_ids(bench).iter().all(|id| of_bench(id, bench)));
    }
    // The bench of the 1 MiB rows is no bench of the inventory: its rows are rows of `numbers`.
    assert!(!BENCHES.contains(&NUMBERS_MIB_BENCH) && !SKIPPABLE.contains(&NUMBERS_MIB_BENCH));
    assert!(!number_ids("numbers")
        .iter()
        .any(|id| of_bench(id, NUMBERS_MIB_BENCH)));
    // The one bench's name is a prefix of the other's text, never of its ids.
    assert!(!number_ids(HOSTED_SKIP)
        .iter()
        .any(|id| of_bench(id, "numbers")));
    assert_eq!(
        min_samples("numbers_large/mul/oracle/1048576"),
        LARGE_SAMPLES
    );
    assert_eq!(min_samples("numbers/mul/oracle/1024"), SAMPLES);
    // Of the rows `numbers` gained, the 1 MiB ones hold ten samples and no other.
    for id in count_ids() {
        let ten = id.ends_with("/1048576");
        assert_eq!(
            min_samples(&id),
            if ten { LARGE_SAMPLES } else { SAMPLES },
            "{id}"
        );
    }
    assert_eq!(
        count_ids()
            .iter()
            .filter(|id| min_samples(id) == LARGE_SAMPLES)
            .count(),
        6
    );
}

/// The two benches' own texts name what [`count_ids`] lists: a group for each operation in
/// each, the sizes below 1 MiB in `numbers`, and 1 MiB with its ten samples in the bench of
/// its own. A fresh run holds them together row by row ([`require_number_rows`]); this holds
/// them where no bench is run.
#[test]
fn the_bench_names_the_groups_sizes_and_samples_the_tool_lists_514() {
    let bench = include_str!("../../../benches/numbers.rs");
    let mib = include_str!("../../../benches/numbers_mib.rs");
    let once = |text: &str| assert_eq!(bench.matches(text).count(), 1, "{text}");
    let once_mib = |text: &str| assert_eq!(mib.matches(text).count(), 1, "{text}");
    let mut ops: Vec<String> = count_ids()
        .iter()
        .map(|id| id.split('/').nth(1).unwrap().to_owned())
        .collect();
    ops.sort_unstable();
    ops.dedup();
    assert_eq!(ops, ["add", "divrem", "mul", "sqr"]);
    for op in ops {
        once(&format!("flat(c, \"numbers/{op}\");"));
        // the sum is read at the short sizes alone, none of them 1 MiB
        let in_mib = usize::from(op != "add");
        assert_eq!(
            mib.matches(&format!("flat(c, \"numbers/{op}\");")).count(),
            in_mib,
            "{op}"
        );
    }
    // The bench of the 1 MiB rows holds those three groups and no other.
    assert_eq!(mib.matches("flat(c, \"").count(), 3);
    assert_eq!(COUNT_SIZES, [4096, 65_536, 1 << 20]);
    // `numbers` reads the two sizes below 1 MiB at the tool's samples: it names no 1 MiB and
    // sets no sample count.
    once("const COUNTED: [usize; 2] = [4096, 65_536];");
    assert_eq!(SHORT_SIZES, [32, 64, 128, 256, 512]);
    once("const SHORT: [usize; 5] = [32, 64, 128, 256, 512];");
    assert!(!bench.contains("1 << 20") && !bench.contains("sample_size"));
    // The bench of its own reads 1 MiB alone, ten samples a row, set in each group.
    once_mib("const MIB: usize = 1 << 20;");
    once_mib(&format!("const MIB_SAMPLES: usize = {LARGE_SAMPLES};"));
    once_mib("    group.sample_size(MIB_SAMPLES);");
    once_mib("    let n = MIB;");
    // The sum reads the short sizes alone; the square those and the counts' sizes; the
    // product and the quotient those and the medium ones.
    once("    for n in SHORT {\n");
    once("    for n in SHORT.into_iter().chain(COUNTED) {\n");
    assert_eq!(bench.matches("    for n in pair_sizes() {\n").count(), 2);
    once("    let mut sizes = [&SHORT[..], &MEDIUM[..], &COUNTED[..]].concat();");
    once("const MEDIUM: [usize; 3] = [1024, 16_384, 262_144];");
    // Each of the four groups names an `oracle` and an `engine` row, and so does `mod`.
    for side in ["oracle", "engine"] {
        assert_eq!(
            bench
                .matches(&format!("BenchmarkId::new(\"{side}\", n)"))
                .count(),
            5,
            "{side}"
        );
        assert_eq!(
            mib.matches(&format!("BenchmarkId::new(\"{side}\", n)"))
                .count(),
            3,
            "{side}"
        );
    }
}

/// The `sqr` group of the bench, exactly as it stands: each side's two operands are one seed's
/// value built twice in the row's own closure, outside the timing, two buffers, and each timed
/// closure takes `&a` and `&b`, the shape `OP_DUP OP_MUL` leaves on the stack. An edit that
/// takes one operand twice, hands one allocation as both, or copies an operand inside the timing
/// changes what the row measures, and fails here.
const SQUARE_GROUP: &str = r#"    let mut group = flat(c, "numbers/sqr");
    for n in SHORT.into_iter().chain(COUNTED) {
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[0], n));
            bench.iter(|| black_box(black_box(&a) * black_box(&b)));
        });
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[0], n));
            bench.iter(|| black_box(black_box(&a).mul(black_box(&b))));
        });
    }
    group.finish();
"#;

/// The same group of the bench of the 1 MiB rows, exactly as it stands: the same shape at the
/// one size.
const SQUARE_GROUP_MIB: &str = r#"    let mut group = flat(c, "numbers/sqr");
    group.bench_function(BenchmarkId::new("oracle", n), |bench| {
        let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[0], n));
        bench.iter(|| black_box(black_box(&a) * black_box(&b)));
    });
    group.bench_function(BenchmarkId::new("engine", n), |bench| {
        let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[0], n));
        bench.iter(|| black_box(black_box(&a).mul(black_box(&b))));
    });
    group.finish();
"#;

/// The square row times two buffers that hold one value: [`SQUARE_GROUP`] is the `sqr` group
/// of `numbers`, from its opening line to its `group.finish();`, and [`SQUARE_GROUP_MIB`] that
/// of the bench of the 1 MiB rows.
#[test]
fn the_square_row_times_two_buffers_of_one_value_514() {
    for (bench, group) in [
        (include_str!("../../../benches/numbers.rs"), SQUARE_GROUP),
        (
            include_str!("../../../benches/numbers_mib.rs"),
            SQUARE_GROUP_MIB,
        ),
    ] {
        let open = "    let mut group = flat(c, \"numbers/sqr\");\n";
        assert_eq!(bench.matches(open).count(), 1);
        let start = bench.find(open).unwrap();
        let close = "    group.finish();\n";
        let end = start + bench[start..].find(close).unwrap() + close.len();
        assert_eq!(&bench[start..end], group);
    }
}

/// The `add` group of the bench, exactly as it stands: at each short size, each side's
/// operands are the two seeds' values of that size, built in the row's own closure, outside the
/// timing, and each timed closure adds `&a` and `&b`. An edit that times another operation,
/// takes another seed or size, or copies an operand inside the timing changes what the row
/// measures, and fails here.
const SUM_GROUP: &str = r#"    let mut group = flat(c, "numbers/add");
    for n in SHORT {
        group.bench_function(BenchmarkId::new("oracle", n), |bench| {
            let (a, b) = (oracle(SEEDS[0], n), oracle(SEEDS[1], n));
            bench.iter(|| black_box(black_box(&a) + black_box(&b)));
        });
        group.bench_function(BenchmarkId::new("engine", n), |bench| {
            let (a, b) = (engine(SEEDS[0], n), engine(SEEDS[1], n));
            bench.iter(|| black_box(black_box(&a).add(black_box(&b))));
        });
    }
    group.finish();
"#;

/// The sum row times a sum of two operands of the size it names: [`SUM_GROUP`] is the `add`
/// group of `numbers`, from its opening line to its `group.finish();`, its function is one the
/// bench registers, and the tool lists its rows at each short size for both sides.
#[test]
fn the_sum_row_times_a_sum_of_two_operands_of_its_size_514() {
    let bench = include_str!("../../../benches/numbers.rs");
    let open = "    let mut group = flat(c, \"numbers/add\");\n";
    assert_eq!(bench.matches(open).count(), 1);
    let start = bench.find(open).unwrap();
    let close = "    group.finish();\n";
    let end = start + bench[start..].find(close).unwrap() + close.len();
    assert_eq!(&bench[start..end], SUM_GROUP);
    // The group is the body of `sums`, and `sums` is registered with the bench's other groups.
    assert!(bench[..start].ends_with("fn sums(c: &mut Criterion) {\n"));
    assert_eq!(
        bench.matches("criterion_group!(").count(),
        1,
        "one registration"
    );
    let registered = bench
        .split("criterion_group!(")
        .nth(1)
        .and_then(|rest| rest.split(')').next())
        .unwrap();
    assert_eq!(
        registered.split(", ").collect::<Vec<_>>(),
        ["benches", "small", "spend_loop", "sums", "pairs"]
    );
    // Its rows, by size, for both sides: the short sizes, and no other.
    let mut got: Vec<String> = number_ids("numbers")
        .into_iter()
        .filter(|id| id.starts_with("numbers/add/"))
        .collect();
    let mut want: Vec<String> = SHORT_SIZES
        .iter()
        .flat_map(|n| ["oracle", "engine"].map(|side| format!("numbers/add/{side}/{n}")))
        .collect();
    want.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, want);
}

/// `run` less the rows `numbers` gained after its opening rows: an entry recorded before them.
pub(super) fn before_count(mut run: Run) -> Run {
    let later = count_ids();
    run.benchmarks.retain(|id, _| !later.contains(id));
    run
}

#[test]
fn an_entry_recorded_before_the_rows_of_the_counts_holds_none_of_them_514() {
    let whole = with_numbers(fixture(), true);
    let before = before_count(whole.clone());
    assert_eq!(before.benchmarks.len() + 58, whole.benchmarks.len());
    // Such an entry is a sound run, named in the summary; a fresh run of this tree is not.
    validate_run(&before).unwrap();
    assert!(before_count_rows(&before) && !before_count_rows(&whole));
    assert!(!before_count_rows(&fixture()));
    assert!(require_number_rows(&before).is_err());
    let named = format!("NOT IN THE RUN {COUNT_ROWS}: recorded before the rows");
    assert!(summary(true, &before).contains(&named));
    assert!(summary(true, &before).contains("11 of 11 benches measured"));
    assert!(!summary(true, &whole).contains(&named));
    assert!(!summary(true, &fixture()).contains(&named));
    // It compares with itself, and not with a run that holds the rows: the inventory changed.
    assert!(compare(&before, &before.clone()).unwrap());
    assert!(compare(&before, &whole).is_err());
    assert!(compare(&whole, &before).is_err());
    // Some of the rows and not all of them is refused, whichever is lost or held.
    for id in count_ids() {
        let mut lost = whole.clone();
        lost.benchmarks.remove(&id);
        assert!(validate_run(&lost).is_err(), "{id}");
        let mut one = before.clone();
        one.benchmarks
            .insert(id.clone(), whole.benchmarks[&id].clone());
        assert!(validate_run(&one).is_err(), "{id}");
    }
    // An opening row lost is refused beside the later rows and without them.
    for run in [&whole, &before] {
        let mut lost = run.clone();
        lost.benchmarks.remove("numbers/mod/engine/16384");
        assert!(validate_run(&lost).is_err());
    }
    // The later rows alone are no run of the bench.
    let mut alone = whole.clone();
    let later = count_ids();
    alone
        .benchmarks
        .retain(|id, _| !of_bench(id, "numbers") || later.contains(id));
    assert!(validate_run(&alone).is_err());
    // A row of 64 KiB needs a hundred samples.
    let mut few = whole.clone();
    few.benchmarks
        .get_mut("numbers/sqr/engine/65536")
        .unwrap()
        .samples = 10;
    assert!(validate_run(&few).is_err());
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
    assert!(valid_feature("a8-read-in-place"));
    for bad in ["", "wallet", "a,b", "A8", "a b"] {
        assert!(!valid_feature(bad), "{bad:?}");
    }
    let base = fixture();
    let mut head = base.clone();
    head.settings.extra_features = "a8-read-in-place".into();
    assert_eq!(head.settings.cargo_features(), "wallet,a8-read-in-place");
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
        .contains("\"extra_features\":\"a8-read-in-place\""));
    // The cargo line carries it.
    let args = only::bench_args(&["numbers"], &head.settings, &[]);
    assert_eq!(args[3], "wallet,a8-read-in-place");
}

/// Every row of the two number benches builds what it measures inside its own closure: in each
/// group of `numbers` and `numbers_mib`, each call of an operand builder (the names the bench
/// takes from `support/number_operands.rs`), each `Script::new()` and each `spend(` of a built
/// script stands inside a `bench_function` closure, and every group holds at least one. A build
/// moved back above its row runs in every process whichever row the hosted counts run alone,
/// and fails here.
#[test]
fn every_number_row_builds_its_operands_in_its_own_closure_514() {
    for (file, bench, groups) in [
        (
            "numbers.rs",
            include_str!("../../../benches/numbers.rs"),
            &["small", "spend_loop", "add", "mul", "sqr", "divrem", "mod"][..],
        ),
        (
            "numbers_mib.rs",
            include_str!("../../../benches/numbers_mib.rs"),
            &["mul", "sqr", "divrem"][..],
        ),
    ] {
        let imported = bench
            .lines()
            .find_map(|line| line.strip_prefix("use number_operands::{"))
            .and_then(|rest| rest.strip_suffix("};"))
            .unwrap_or_else(|| panic!("{file}: no builders named"));
        let mut builds: Vec<String> = imported
            .split(", ")
            .filter(|name| *name != "SEEDS")
            .map(|name| format!("{name}("))
            .collect();
        assert!(!builds.is_empty(), "{file}: no builders named");
        builds.extend(["Script::new()".to_owned(), "spend(&".to_owned()]);
        let mut group: Option<&str> = None;
        let mut row_end: Option<String> = None;
        let mut inside: Vec<&str> = Vec::new();
        for (i, line) in bench.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") || code.starts_with("use ") {
                continue;
            }
            if let Some(name) = ["benchmark_group(\"numbers/", "flat(c, \"numbers/"]
                .iter()
                .find_map(|open| line.split_once(open))
                .and_then(|(_, rest)| rest.split('"').next())
            {
                group = Some(name);
                continue;
            }
            if row_end.as_deref() == Some(line) {
                row_end = None;
                continue;
            }
            if line.contains(".bench_function(") {
                let indent = line.len() - code.len();
                row_end = Some(format!("{}}});", " ".repeat(indent)));
                continue;
            }
            if builds.iter().any(|build| line.contains(build.as_str())) {
                assert!(
                    row_end.is_some(),
                    "{file}:{}: built outside a row's closure: {code}",
                    i + 1
                );
                inside.push(group.unwrap_or_else(|| panic!("{file}:{}: no group", i + 1)));
            }
        }
        for name in groups {
            assert!(inside.contains(name), "{file}: group {name} builds nothing");
        }
    }
}
