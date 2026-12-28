//! The unit and doc tests of the Test Suite run in three parts side by side, and the three
//! together run every test command the one job ran.
//!
//! A test step of the job `test` names its part beside the plan's flag, so it runs in one cell of
//! the matrix alone (macOS, five jobs at once for the account, has one cell that runs them all).
//! [`refusals`] holds each command to its part and flag, each part to the
//! matrix, and each feature set's cache to one part that saves it.
//! `tests/arch_ci_runs_every_test.rs` holds the rest of the job (its commands, its plan and the
//! verdict that needs it).
//! Not held: the workflow's top-level `env:` and `defaults:`, and the steps that are actions
//! (`uses:`) with their inputs.
#![allow(clippy::expect_used)] // Source reads are test assertions.

#[path = "support/sharded_check.rs"]
mod sharded_check;

use sharded_check::{job, job_head, job_steps, planted_after_the_steps};

const UNIT: &str = "unit tests";
const SHIPPED: &str = "unit tests of the shipped features";
const REST: &str = "memory, tracing and doc tests";

/// The job's own keys, whole: its name and its matrix's parts (the release notes find the parts'
/// logs by these names, `.github/scripts/front_pages.py`), less the two cells macOS has not, whose
/// one cell runs every part's steps.
const HEAD: &str = r#"  test:
    name: Test Suite (${{ matrix.os }}, ${{ matrix.rust }}; ${{ matrix.os == 'macos-15-intel' && 'unit and doc tests' || matrix.part }})
    runs-on: ${{ matrix.os }}
    permissions:
      contents: read # the checkout
      pull-requests: read # the label read below
    env:
      CARGO_INCREMENTAL: "0"
      CARGO_PROFILE_DEV_DEBUG: "0"
      CARGO_PROFILE_TEST_DEBUG: "0"
      CARGO_DEPENDENCIES_TEST_OPT_LEVEL: "1"
    strategy:
      fail-fast: false
      max-parallel: 14
      matrix:
        os: ${{ fromJSON((github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')) && '["ubuntu-latest", "macos-15-intel", "windows-latest"]' || '["ubuntu-latest"]') }}
        rust: ${{ fromJSON((github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')) && '["stable", "beta"]' || '["stable"]') }}
        part: [unit tests, unit tests of the shipped features, "memory, tracing and doc tests"]
        exclude:
          - { os: macos-15-intel, part: unit tests of the shipped features }
          - { os: macos-15-intel, part: "memory, tracing and doc tests" }
"#;

/// Every test command of the job: its part, the plan's flag it runs under and its first words.
const COMMANDS: [(&str, &str, &str); 5] = [
    (UNIT, "lib", "cargo nextest run --lib --all-features "),
    (
        SHIPPED,
        "lib",
        "cargo nextest run --lib --features \"full,http,websocket\" ",
    ),
    (REST, "memory", "cargo nextest run --test memory_profiling "),
    (
        REST,
        "tracing",
        "cargo nextest run --all-features --test wire_tracing_sink ",
    ),
    (REST, "doc", "cargo test --doc --all-features"),
];

/// The cache's key, one a feature set, and the parts that save it.
const KEY: &str = "          shared-key: ${{ matrix.part == 'unit tests of the shipped features' && 'test-suite' || 'test-suite-all-features' }}\n";
const SAVES: &str = "          save-if: ${{ matrix.part != 'memory, tracing and doc tests' && (";

/// The one line that names a profile: the unit tests on every feature at opt-level 1, which keeps
/// the debug assertions and the overflow checks. The shipped features' stay at 0.
const LEVEL: &str = "\n        env:\n          CARGO_PROFILE_TEST_OPT_LEVEL: \"1\"\n        run: cargo nextest run --lib --all-features ";

const NO_JOB: &str = "ci.yml: no job `test`";
const CUT: &str =
    "ci.yml: the own keys of `test` are not its three parts', each cell named by its part";
const EXCLUDED: &str = "ci.yml: the matrix of `test` drops or adds a cell";
const STEP: &str = "ci.yml: a test command of `test` does not run in its one part under its flag";
const OTHER: &str = "ci.yml: a step of `test` that is no test command reads the part";
const PROFILE: &str = "ci.yml: a part of `test` is built under a profile that is not its own";
const CACHE: &str = "ci.yml: the parts of `test` do not save one cache a feature set";

/// Each way a test command of the job could run in no cell, or in a part that is not its own.
fn refusals(ci: &str) -> Vec<&'static str> {
    let Some(text) = job(ci, "test") else {
        return vec![NO_JOB];
    };
    let mut errors = Vec::new();
    if job_head(text) != HEAD {
        errors.push(CUT);
    }
    if text.matches("exclude:").count() != 1 || text.contains("include:") {
        errors.push(EXCLUDED);
    }
    let steps = job_steps(text);
    let tests: Vec<&String> = steps
        .iter()
        .filter(|step| {
            step.contains("\n        run: cargo test ")
                || step.contains("\n        run: cargo nextest run ")
        })
        .collect();
    let held = tests.len() == COMMANDS.len()
        && tests.iter().zip(COMMANDS).all(|(step, (part, flag, run))| {
            step.contains(&format!("\n        run: {run}"))
                && step.contains(&format!(
                    "\n        if: steps.plan.outputs.{flag} == 'true' && (matrix.part == '{part}' || matrix.os == 'macos-15-intel')\n"
                ))
        });
    if !held {
        errors.push(STEP);
    }
    let reads: Vec<&str> = steps
        .iter()
        .filter(|step| !tests.contains(step))
        .flat_map(|step| step.lines())
        .filter(|line| line.contains("matrix.part"))
        .collect();
    if reads.len() != 2 {
        errors.push(OTHER);
    }
    let levels = [
        "OPT_LEVEL:",
        "DEBUG_ASSERTIONS",
        "OVERFLOW_CHECKS",
        "--release",
    ]
    .iter()
    .map(|word| text.matches(word).count())
    .sum::<usize>();
    // the job's own level for its dependencies, and the one step's
    if levels != 2 || !text.contains(LEVEL) {
        errors.push(PROFILE);
    }
    if !text.contains(KEY) || !text.contains(SAVES) {
        errors.push(CACHE);
    }
    errors
}

/// The tree's job passes, and each fault planted in the tree's own workflow is refused by the
/// refusal that names it.
#[test]
fn every_unit_and_doc_test_command_runs_in_its_one_part() {
    let ci = include_str!("../.github/workflows/ci.yml").replace("\r\n", "\n");
    assert_eq!(refusals(&ci), Vec::<&str>::new());
    let shipped =
        "steps.plan.outputs.lib == 'true' && (matrix.part == 'unit tests of the shipped features'";
    let doc = "steps.plan.outputs.doc == 'true' && (matrix.part == 'memory, tracing and doc tests'";
    let plants: [(&str, &str, &str, &str); 15] = [
        ("the shipped library optimized too", "        run: cargo nextest run --lib --features", "        env:\n          CARGO_PROFILE_TEST_OPT_LEVEL: \"1\"\n        run: cargo nextest run --lib --features", PROFILE),
        ("the overflow checks off", "          CARGO_PROFILE_TEST_OPT_LEVEL: \"1\"\n", "          CARGO_PROFILE_TEST_OPT_LEVEL: \"1\"\n          CARGO_PROFILE_TEST_OVERFLOW_CHECKS: \"false\"\n", PROFILE),
        ("a part left out of the matrix", "part: [unit tests, unit tests of the shipped features, ", "part: [unit tests, ", CUT),
        ("a part renamed in the matrix alone", "part: [unit tests, unit tests of the shipped features, ", "part: [unit tests, shipped, ", CUT),
        ("two cells under one name", "; ${{ matrix.os == 'macos-15-intel' && 'unit and doc tests' || matrix.part }})\n", "; unit and doc tests)\n", CUT),
        ("a part excluded everywhere", "- { os: macos-15-intel, part: unit tests of", "- { part: unit tests of", CUT),
        ("a cell added", "        exclude:\n", "        include: [{ part: more }]\n        exclude:\n", EXCLUDED),
        ("a command macOS does not run", "== 'memory, tracing and doc tests' || matrix.os == 'macos-15-intel')\n        run: cargo test --doc", "== 'memory, tracing and doc tests')\n        run: cargo test --doc", STEP),
        ("a step of a part no cell runs", shipped, "steps.plan.outputs.lib == 'true' && (matrix.part == 'shipped'", STEP),
        ("a step taken on another flag", doc, "steps.plan.outputs.docs_only == 'true' && (matrix.part == 'memory, tracing and doc tests'", STEP),
        ("a step off a pull request", doc, "steps.plan.outputs.doc == 'true' && github.event_name != 'pull_request' && (matrix.part == 'memory, tracing and doc tests'", STEP),
        ("a test step removed", "        run: cargo test --doc --all-features\n", "        run: true\n", STEP),
        ("the toolchain left out of a part", "          toolchain: ${{ matrix.rust }}\n", "          toolchain: ${{ matrix.part == 'unit tests' && matrix.rust }}\n", OTHER),
        ("one key for both feature sets", KEY, "          shared-key: test-suite\n", CACHE),
        ("two parts saving one key", SAVES, "          save-if: ${{ (", CACHE),
    ];
    for (what, from, to, refusal) in plants {
        let text = job(&ci, "test").expect("the job");
        assert_eq!(
            text.matches(from).count(),
            1,
            "{what}: planted in one place"
        );
        let planted = ci.replacen(text, &text.replace(from, to), 1);
        let errors = refusals(&planted);
        assert!(errors.contains(&refusal), "{what}: {errors:?}");
    }
    for (what, planted) in planted_after_the_steps(&ci, "test") {
        assert_eq!(refusals(&planted), [CUT], "{what}");
    }
}
