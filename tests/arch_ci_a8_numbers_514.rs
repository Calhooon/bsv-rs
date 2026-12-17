//! #514: the unstable `a8-numbers` feature is off by default and outside
//! `full`, and the workflows build and run it: a pull request's guard (Clippy
//! on `full,a8-numbers`, the combined wasm32 slice with the feature, the
//! engines' differential under `--all-features`), `features.yml`'s whole suite
//! and two wasm32 slices with it (the corpus and the node's fixtures at ci.yml's
//! commits), its 32-bit job the number type's unit tests with it, the 32-bit
//! transform's long rows and the multiply's memory, and the
//! nightly's differential fuzz target under the fuzz crate's `numbers` feature
//! alone.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The value of a `[features]` line of `Cargo.toml`.
fn feature(manifest: &str, name: &str) -> String {
    let prefix = format!("{name} = ");
    manifest
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("no feature `{name}`"))
        .to_string()
}

/// The `ref:` of the checkout of `repository` in `text`.
fn checkout_ref<'a>(text: &'a str, repository: &str) -> &'a str {
    let rest = text
        .split(&format!("          repository: {repository}\n"))
        .nth(1)
        .unwrap_or_else(|| panic!("no checkout of `{repository}`"));
    rest.lines()
        .find_map(|l| l.trim().strip_prefix("ref: "))
        .unwrap_or_else(|| panic!("the checkout of `{repository}` names no ref"))
}

/// The one text of the flag's two commands, run by both workflows (#1183).
const SCRIPT: &str = ".github/scripts/number_flag.sh";
const UNIT_32: &str = "cargo test --target \"$2\" --no-default-features --features \"transaction,a8-numbers,internal-test-doors\" --lib --no-fail-fast -- primitives::number:: primitives::bignum script::spend::num_int::";
const SUITE: &str = "cargo test --features \"full,http,websocket,a8-numbers,internal-test-doors\" --lib --tests --no-fail-fast \"$@\"";

#[test]
fn the_32_bit_job_runs_the_number_type_s_unit_tests_with_the_flag_514() {
    let features = read(".github/workflows/features.yml");
    let job = features
        .split("\n  tests-32-bit:\n")
        .nth(1)
        .expect("features.yml has the `tests-32-bit` job");
    let job = job.split("\n  tests-").next().unwrap_or(job);
    let line = "run: .github/scripts/number_flag.sh unit-32 \"$TARGET_32\"";
    assert!(job.contains(line), "the 32-bit job lacks `{line}`");
    assert!(read(SCRIPT).contains(UNIT_32), "{SCRIPT} lacks `{UNIT_32}`");
    assert!(
        job.find("pointers are 32 bits wide") < job.find(line),
        "the width is asserted before the number type's tests run"
    );
}

/// The 32-bit transform's long rows and the divide's top rung on long operands
/// are ignored in a plain run, so the hosted 32-bit job names them, with the
/// memory of the multiply and of the divide there (the divide's long classes
/// ignored too, and named); each name is a test of the tree.
#[test]
fn the_32_bit_job_runs_the_transform_s_long_rows_and_its_memory_514() {
    let features = read(".github/workflows/features.yml");
    let job = features
        .split("\n  tests-32-bit:\n")
        .nth(1)
        .expect("features.yml has the `tests-32-bit` job");
    let job = job.split("\n  tests-").next().unwrap_or(job);
    let build = "cargo test --release --target \"$TARGET_32\" --no-default-features --features \"transaction,a8-numbers,internal-test-doors\"";
    // (the ignored unit test, the file that holds it)
    let rows = [
        (
            "the_32_bit_residue_rows_from_2_17_to_2_23_agree_514",
            "src/primitives/number/large/ntt32_tests.rs",
        ),
        (
            "the_products_at_the_split_above_2_23_agree_514",
            "src/primitives/number/large/ntt32_tests.rs",
        ),
        (
            "the_top_rung_to_a_quarter_mebibyte_is_num_bigints_514",
            "src/primitives/number/large/div/newton_tests.rs",
        ),
    ];
    let binaries = [
        "number_mul_peak_514",
        "number_mul_peak_ntt_514",
        "number_div_peak_514",
        "script_budget_before_allocation_348",
    ];
    let names: Vec<&str> = rows.iter().map(|(name, _)| *name).collect();
    let long = format!(
        "{build} --lib --no-fail-fast -- --ignored {}\n",
        names.join(" ")
    );
    let memory = format!(
        "{build} --test {} --no-fail-fast\n",
        binaries.join(" --test ")
    );
    let long_divide = "a_long_divide_holds_at_most_step_peak_div_514";
    let divide =
        format!("{build} --test number_div_peak_514 --no-fail-fast -- --ignored {long_divide}\n");
    assert!(job.contains(&long), "the 32-bit job lacks `{long}`");
    assert!(job.contains(&memory), "the 32-bit job lacks `{memory}`");
    assert!(job.contains(&divide), "the 32-bit job lacks `{divide}`");
    for (name, file) in rows {
        let tests = read(file);
        let at = tests.find(&format!("fn {name}()"));
        assert!(at.is_some(), "no test `{name}` in {file}");
        let before = &tests[..at.unwrap_or(0)];
        let attributes = before.rsplit("\n\n").next().unwrap_or("");
        assert!(attributes.contains("#[ignore"), "`{name}` is not ignored");
    }
    let peak = read("tests/number_div_peak_514.rs");
    assert!(
        peak.contains(&format!("fn {long_divide}()")),
        "no test `{long_divide}`"
    );
}

#[test]
fn the_flag_is_off_by_default_outside_full_and_needs_script_alone_514() {
    let manifest = read("Cargo.toml");
    assert_eq!(feature(&manifest, "a8-numbers"), "[\"script\"]");
    for set in ["default", "full"] {
        assert!(
            !feature(&manifest, set).contains("a8-numbers"),
            "`{set}` turns the unstable feature on"
        );
    }
}

#[test]
fn a_pull_request_lints_builds_and_runs_the_flag_514() {
    let ci = read(".github/workflows/ci.yml");
    for line in [
        "cargo clippy --no-default-features --features \"full,a8-numbers\" -- -D warnings",
        "cargo build --lib --target wasm32-unknown-unknown --no-default-features --features \"$SLICE_FEATURES,a8-numbers\"",
        "run: cargo nextest run --lib --all-features --no-fail-fast --cargo-verbose",
    ] {
        assert!(ci.contains(line), "ci.yml lacks `{line}`");
    }
}

#[test]
fn features_yml_runs_the_whole_suite_and_the_wasm32_slices_with_the_flag_514() {
    let features = read(".github/workflows/features.yml");
    let job = features
        .split("\n  tests-a8-numbers:\n")
        .nth(1)
        .expect("features.yml has the `tests-a8-numbers` job");
    let job = job.split("\n  tests-").next().unwrap_or(job);
    for line in [
        "run: .github/scripts/number_flag.sh suite\n",
        "test -f \"$BSV_CONFORMANCE_DIR/META.json\"",
        "test -f \"$BSV_NODE_DIR/src/test/data/script_tests.json\"",
        "--features \"auth,wallet,transaction,overlay,socketio,wasm,a8-numbers\"",
        "--features \"full,wasm,a8-numbers\"",
    ] {
        assert!(job.contains(line), "the job lacks `{line}`");
    }
    assert!(!job.contains("continue-on-error"));
    assert!(read(SCRIPT).contains(SUITE), "{SCRIPT} lacks `{SUITE}`");
    // The corpus and the node's fixtures are read at the commits ci.yml reads them at.
    let ci = read(".github/workflows/ci.yml");
    for repository in ["bsv-blockchain/ts-stack", "bitcoin-sv/bitcoin-sv"] {
        assert_eq!(
            checkout_ref(job, repository),
            checkout_ref(&ci, repository),
            "the with-flag job reads `{repository}` at another commit than ci.yml's"
        );
    }
    assert!(
        features.contains("\"full,a8-read-in-place\" \"full,a8-numbers\"; do"),
        "the slice loop checks every test, bench and example under the flag"
    );
}

#[test]
fn the_nightly_fuzzes_the_engines_under_the_numbers_feature_alone_514() {
    let fuzz = read("fuzz/Cargo.toml");
    assert!(fuzz.contains("\nnumbers = [\"bsv-rs/a8-numbers\"]\n"));
    assert!(fuzz.contains(
        "name = \"fuzz_script_numbers\"\npath = \"fuzz_targets/fuzz_script_numbers.rs\"\nrequired-features = [\"numbers\"]\n"
    ));
    let nightly = read(".github/workflows/nightly.yml");
    assert!(nightly.contains("          - fuzz_script_numbers\n"));
    assert!(nightly
        .contains("          - target: fuzz_script_numbers\n            features: numbers\n"));
    assert!(fuzz.contains(
        "name = \"fuzz_script_numbers_long\"\npath = \"fuzz_targets/fuzz_script_numbers_long.rs\"\nrequired-features = [\"numbers\"]\n"
    ));
    assert!(nightly.contains("          - fuzz_script_numbers_long\n"));
    assert!(nightly
        .contains("          - target: fuzz_script_numbers_long\n            features: numbers\n"));
    assert!(fuzz.contains(
        "name = \"fuzz_bignumber_readers\"\npath = \"fuzz_targets/fuzz_bignumber_readers.rs\"\nrequired-features = [\"numbers\"]\n"
    ));
    assert!(nightly.contains("          - fuzz_bignumber_readers\n"));
    assert!(nightly
        .contains("          - target: fuzz_bignumber_readers\n            features: numbers\n"));
    assert!(fuzz.contains(
        "name = \"fuzz_number_engine\"\npath = \"fuzz_targets/fuzz_number_engine.rs\"\nrequired-features = [\"numbers\"]\n"
    ));
    assert!(nightly.contains("          - fuzz_number_engine\n"));
    assert!(
        nightly.contains("          - target: fuzz_number_engine\n            features: numbers\n")
    );
}

/// A pull request whose change the number flag's builds can see (the plan's
/// `numbers`: any Rust source under `src/`, a test, bench or example naming
/// the flag) runs `features.yml`'s two commands of the flag in the 32-bit
/// shards (the suite's build in the first, the unit tests in the third), by the
/// one script both workflows run, so the two cannot drift: neither workflow
/// writes either command itself (#1183).
#[test]
fn a_pull_request_reaching_the_engine_runs_the_flag_s_commands_by_the_one_script_1183() {
    let ci = read(".github/workflows/ci.yml");
    let job = ci
        .split("\n  tests-32-bit-shards:\n")
        .nth(1)
        .expect("ci.yml has the `tests-32-bit-shards` job");
    let job = job.split("\n\n  # ").next().unwrap_or(job);
    let step = job
        .split("\n      - name: Run the number flag's 32-bit unit tests or build its suite\n")
        .nth(1)
        .expect("the shards' step of the number flag");
    let step = step.split("\n      - ").next().unwrap_or(step);
    for line in [
        "NUMBERS: ${{ steps.reach.outputs.numbers }}",
        "SHARD: ${{ matrix.shard }}",
        "if [ \"$NUMBERS\" = true ] && [ \"$SHARD\" = 1 ]; then\n            .github/scripts/number_flag.sh suite --no-run\n",
        "elif [ \"$NUMBERS\" = true ] && [ \"$SHARD\" = 3 ]; then\n            .github/scripts/number_flag.sh unit-32 \"$TARGET_32\"\n",
    ] {
        assert!(step.contains(line), "the step lacks `{line}`");
    }
    let features = read(".github/workflows/features.yml");
    for workflow in [&ci, &features] {
        for command in [
            "--lib --no-fail-fast -- primitives::number::",
            "full,http,websocket,a8-numbers",
        ] {
            assert!(
                !workflow.contains(command),
                "a workflow writes `{command}` itself, beside {SCRIPT}"
            );
        }
    }
}
