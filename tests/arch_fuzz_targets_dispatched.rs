//! The nightly fuzzes every target `fuzz/Cargo.toml` builds (bsv-rs#398).
//!
//! The nightly's `fuzz` job names its targets in a matrix by hand, so a new
//! `[[bin]]` that is not added there is built by nobody and run by nobody.
//! This guard reads `fuzz/Cargo.toml`, `.github/workflows/nightly.yml` and
//! the `fuzz/corpus/` directories (nothing else; no network, no environment)
//! and refuses, naming it, a target the matrix does not dispatch, a matrix
//! entry no `[[bin]]` builds, and a target without a checked-in seed corpus;
//! and it pins the three targets built without a sanitizer
//! (`fuzz_script_spend_default`, whose legitimate runs under a 128 MiB budget
//! `AddressSanitizer` takes past libFuzzer's RSS limit,
//! `fuzz_script_read_in_place`, two evaluations per mode under the node's
//! 100 MB policy figure, #601 step 3, and `fuzz_number_engine`, whose
//! operands to three times Newton's threshold `AddressSanitizer`'s accounting
//! takes past the same limit, #514 step L5).
//! It also holds that the fuzz job builds from source: no step of it restores
//! or saves a build cache, since the job needs no saved state between runs.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/grown_909.rs"]
mod grown;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    let text = fs::read_to_string(root().join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
    // A text `grown::growing` put in the file's place on this thread is read for it (#909).
    grown::or_grown(path, text)
}

/// Every `[[bin]]`'s `name` in `fuzz/Cargo.toml`.
fn built() -> BTreeSet<String> {
    let manifest = read("fuzz/Cargo.toml");
    let mut names = BTreeSet::new();
    let mut in_bin = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_bin = line == "[[bin]]";
        } else if in_bin {
            if let Some(value) = line.strip_prefix("name") {
                let value = value.trim_start().trim_start_matches('=').trim();
                names.insert(value.trim_matches('"').to_string());
            }
        }
    }
    names
}

/// The `fuzz` job's `matrix.target` list in the nightly workflow.
fn dispatched() -> BTreeSet<String> {
    let workflow = read(".github/workflows/nightly.yml");
    let mut lines = workflow.lines();
    lines
        .by_ref()
        .find(|line| *line == "  fuzz:")
        .expect("nightly.yml has a `fuzz` job");
    lines
        .by_ref()
        .take_while(|line| !line.starts_with("  ") || line.starts_with("   "))
        .find(|line| line.trim() == "target:")
        .expect("the fuzz job's matrix has a `target` list");
    lines
        .map(str::trim)
        .map_while(|line| line.strip_prefix("- "))
        .map(|name| name.trim().to_string())
        .collect()
}

#[test]
fn every_fuzz_target_is_dispatched_by_the_nightly() {
    let built = built();
    let dispatched = dispatched();
    assert!(
        built.contains("fuzz_script_spend_default"),
        "the default-mode script target (#398) is built: {built:?}"
    );
    let undispatched: Vec<_> = built.difference(&dispatched).collect();
    assert!(
        undispatched.is_empty(),
        "fuzz/Cargo.toml builds targets the nightly's fuzz matrix does not run: {undispatched:?}"
    );
    let unbuilt: Vec<_> = dispatched.difference(&built).collect();
    assert!(
        unbuilt.is_empty(),
        "the nightly's fuzz matrix names targets fuzz/Cargo.toml does not build: {unbuilt:?}"
    );
}

/// The `fuzz` job's text, from its key to the next job's.
fn fuzz_job() -> String {
    let workflow = read(".github/workflows/nightly.yml");
    workflow
        .lines()
        .skip_while(|line| *line != "  fuzz:")
        .enumerate()
        .take_while(|(i, line)| *i == 0 || !line.starts_with("  ") || line.starts_with("   "))
        .fold(String::new(), |mut out, (_, line)| {
            let _ = writeln!(out, "{line}");
            out
        })
}

#[test]
fn the_default_mode_spend_target_is_fuzzed_without_a_sanitizer() {
    let job = fuzz_job();
    assert!(
        job.contains(
            "        include:\n          - target: fuzz_script_spend_default\n            sanitizer: none\n"
        ),
        "the nightly's fuzz matrix builds fuzz_script_spend_default with `sanitizer: none` \
         (#398: ASan's resident set passes libFuzzer's RSS limit on a legitimate run)"
    );
    assert!(
        job.contains(
            "          - target: fuzz_script_read_in_place\n            features: a8\n            sanitizer: none\n"
        ),
        "the nightly's fuzz matrix builds fuzz_script_read_in_place with `sanitizer: none` \
         (#601 step 3: two evaluations per mode under the node's 100 MB policy figure)"
    );
    assert!(
        job.contains("          - target: fuzz_number_engine\n            sanitizer: none\n"),
        "the nightly's fuzz matrix builds fuzz_number_engine with `sanitizer: none` \
         (#514 step L5: ASan's accounting passes libFuzzer's RSS limit on a legitimate run)"
    );
    assert_eq!(
        job.matches("sanitizer: none\n").count(),
        3,
        "three targets alone are built without a sanitizer"
    );
    assert!(
        job.contains("      FUZZ_SANITIZER: ${{ matrix.sanitizer || 'address' }}\n"),
        "the fuzz job reads the matrix's sanitizer, AddressSanitizer by default"
    );
    for command in ["cargo fuzz build -O", "cargo fuzz run -O"] {
        // Every line of the job that runs the command, a comment's aside, passes the matrix's
        // sanitizer, and at least one runs it (#909: a count of one line naming the command
        // failed when the job gained a second run or a comment naming it).
        let lines: Vec<_> = job
            .lines()
            .filter(|line| !line.trim_start().starts_with('#') && line.contains(command))
            .collect();
        assert!(!lines.is_empty(), "no `{command}` in the fuzz job");
        for line in lines {
            assert!(
                line.contains(&format!("{command} -s \"$FUZZ_SANITIZER\" ")),
                "`{command}` passes the matrix's sanitizer: {line}"
            );
        }
    }
}

#[test]
fn every_fuzz_target_has_a_seed_corpus() {
    for name in built() {
        let dir = root().join("fuzz/corpus").join(&name);
        let seeds = fs::read_dir(&dir).map_or(0, Iterator::count);
        assert!(seeds > 0, "{name} has no seeds under fuzz/corpus/{name}/");
    }
}

/// The guard's tests hold on a nightly whose fuzz job gained what the rule allows (#909): a
/// second step that builds and runs the target again, each command under the matrix's
/// sanitizer, and a comment that names both commands. Until #909 the test asked for one line
/// naming each command in the job, a comment's line counted.
#[test]
fn the_guards_tests_hold_on_a_fuzz_job_that_gained_a_second_run_909() {
    let step = "      - name: A second run the rule allows (#909)
        run: |
          # a second `cargo fuzz build -O` and `cargo fuzz run -O`, over the corpus alone
          cargo fuzz build -O -s \"$FUZZ_SANITIZER\" --features \"$FUZZ_FEATURES\" \"${{ matrix.target }}\"
          cargo fuzz run -O -s \"$FUZZ_SANITIZER\" --features \"$FUZZ_FEATURES\" \"${{ matrix.target }}\" \"fuzz/corpus/${{ matrix.target }}\" -- -runs=0
";
    let nightly = grown::in_job_by(&read(".github/workflows/nightly.yml"), "fuzz", |job| {
        format!("{}\n\n{step}\n", job.trim_end())
    });
    grown::growing(vec![("nightly.yml", nightly)], || {
        assert_eq!(fuzz_job().matches("cargo fuzz run -O").count(), 3);
        grown::holding(&[
            (
                "every_fuzz_target_is_dispatched_by_the_nightly",
                every_fuzz_target_is_dispatched_by_the_nightly,
            ),
            (
                "the_default_mode_spend_target_is_fuzzed_without_a_sanitizer",
                the_default_mode_spend_target_is_fuzzed_without_a_sanitizer,
            ),
            (
                "every_fuzz_target_has_a_seed_corpus",
                every_fuzz_target_has_a_seed_corpus,
            ),
            (
                "the_shipped_targets_fuzz_the_crate_as_a_consumer_builds_it_601",
                the_shipped_targets_fuzz_the_crate_as_a_consumer_builds_it_601,
            ),
        ]);
    });
}

/// The targets that require the fuzz crate's `a8` feature (`required-features`
/// in `fuzz/Cargo.toml`), in the manifest's order.
fn a8_targets() -> Vec<String> {
    let manifest = read("fuzz/Cargo.toml");
    let mut out = Vec::new();
    let mut name = None;
    for line in manifest.lines() {
        if line == "[[bin]]" {
            name = None;
        } else if let Some(rest) = line.strip_prefix("name = ") {
            name = Some(rest.trim_matches('"').to_string());
        } else if line == "required-features = [\"a8\"]" {
            out.push(name.clone().expect("required-features follows a name"));
        }
    }
    out
}

#[test]
fn the_shipped_targets_fuzz_the_crate_as_a_consumer_builds_it_601() {
    // The fuzz crate turns `a8-read-in-place` on only through its `a8`
    // feature, so every interpreter target fuzzes the crate a consumer builds
    // (#601: a script given as bytes runs the Bytes program in every build,
    // and the feature turns nothing on beyond `script`).
    let manifest = read("fuzz/Cargo.toml");
    let dependency = manifest
        .split("[dependencies.bsv-rs]")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .expect("fuzz/Cargo.toml has a [dependencies.bsv-rs] table");
    let features: Vec<&str> = dependency
        .lines()
        .filter(|line| line.starts_with("features"))
        .collect();
    assert_eq!(
        features,
        ["features = [\"full\", \"http\", \"websocket\", \"internal-test-doors\"]"],
        "the fuzz crate's bsv-rs dependency names its features once, without the unstable feature"
    );
    assert!(
        manifest.contains("\nshipped = []\n"),
        "the fuzz crate has a `shipped` feature that turns nothing on"
    );
    assert!(
        manifest.contains("a8 = [\"bsv-rs/a8-read-in-place\"]\n"),
        "the fuzz crate's `a8` feature is the unstable feature alone"
    );
    let a8 = a8_targets();
    assert_eq!(
        a8,
        [
            "fuzz_script_cursor",
            "fuzz_script_into_source_bytes",
            "fuzz_script_read_in_place"
        ],
        "the targets of the unstable feature, and no interpreter target of the shipped path"
    );
    // The nightly builds and runs each `a8` target under the feature, every
    // other target under `shipped`.
    let job = fuzz_job();
    for target in &a8 {
        assert!(
            job.contains(&format!(
                "          - target: {target}\n            features: a8\n"
            )),
            "the nightly's matrix builds {target} with `features: a8`"
        );
    }
    assert!(
        job.contains("      FUZZ_FEATURES: ${{ matrix.features || 'shipped' }}\n"),
        "the fuzz job reads the matrix's features, `shipped` by default"
    );
    for command in ["cargo fuzz build -O", "cargo fuzz run -O"] {
        // Every command line (a comment naming it aside) passes the
        // matrix's features, however many runs the job holds (#909).
        let lines: Vec<_> = job
            .lines()
            .filter(|line| line.contains(command) && !line.trim_start().starts_with('#'))
            .collect();
        assert!(!lines.is_empty(), "the fuzz job runs `{command}`");
        for line in lines {
            assert!(
                line.contains("--features \"$FUZZ_FEATURES\" "),
                "`{command}` passes the matrix's features: {line}"
            );
        }
    }
}

#[test]
fn a_second_run_without_the_matrix_features_is_refused_601() {
    let step = "      - name: A second run without the features\n        run: |\n          cargo fuzz build -O -s \"$FUZZ_SANITIZER\" \"${{ matrix.target }}\"\n          cargo fuzz run -O -s \"$FUZZ_SANITIZER\" \"${{ matrix.target }}\" \"fuzz/corpus/${{ matrix.target }}\" -- -runs=0\n";
    let nightly = grown::in_job_by(&read(".github/workflows/nightly.yml"), "fuzz", |job| {
        format!("{}\n\n{step}\n", job.trim_end())
    });
    grown::growing(vec![("nightly.yml", nightly)], || {
        let refused = std::panic::catch_unwind(
            the_shipped_targets_fuzz_the_crate_as_a_consumer_builds_it_601,
        );
        assert!(
            refused.is_err(),
            "a `cargo fuzz` line without `--features \"$FUZZ_FEATURES\"` is refused"
        );
    });
}

/// The `uses:` prefixes of the actions that restore or save a build cache.
const CACHE_ACTIONS: [&str; 2] = ["actions/cache", "swatinem/rust-cache"];

/// The fuzz job builds every target from source: no step of it restores or saves a cache,
/// since the job needs no saved state between runs.
#[test]
fn the_fuzz_job_builds_from_source_without_a_saved_cache() {
    let job = fuzz_job();
    assert!(
        job.contains("cargo fuzz build -O"),
        "the fuzz job builds its target"
    );
    for line in job.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        let used = line
            .strip_prefix("- uses:")
            .or_else(|| line.strip_prefix("uses:"))
            .map(|value| {
                value
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_ascii_lowercase()
            });
        if let Some(action) = used {
            assert!(
                !CACHE_ACTIONS.iter().any(|cache| action.starts_with(cache)),
                "the nightly's fuzz job uses a cache action: {line}"
            );
        }
        assert!(
            !line.starts_with("cache:"),
            "the nightly's fuzz job asks an action for a cache: {line}"
        );
    }
}

#[test]
fn a_cache_step_in_the_fuzz_job_is_refused() {
    let steps = [
        "      - name: Cache\n        uses: actions/cache@0000000000000000000000000000000000000000 # v4\n        with:\n          path: fuzz/target\n          key: fuzz\n",
        "      - name: Restore\n        uses: actions/cache/restore@0000000000000000000000000000000000000000 # v4\n        with:\n          path: fuzz/target\n          key: fuzz\n",
        "      - uses: Swatinem/rust-cache@0000000000000000000000000000000000000000 # v2\n",
        "      - uses: \"Actions/Cache@0000000000000000000000000000000000000000\" # v4\n",
    ];
    for step in steps {
        let nightly = grown::in_job_by(&read(".github/workflows/nightly.yml"), "fuzz", |job| {
            format!("{}\n\n{step}\n", job.trim_end())
        });
        grown::growing(vec![("nightly.yml", nightly)], || {
            let refused =
                std::panic::catch_unwind(the_fuzz_job_builds_from_source_without_a_saved_cache);
            assert!(
                refused.is_err(),
                "a cache step in the fuzz job is refused: {step}"
            );
        });
    }
}
