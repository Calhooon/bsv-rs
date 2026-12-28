//! The integration tests of the Test Suite run in four shards side by side, and the four together
//! run every integration binary.
//!
//! The job `test-integration` has a cell a shard, but for macOS, whose one cell runs them all: the
//! account runs five macOS jobs at once. One step asks
//! `.github/scripts/affected_tests.py shard` for the cell's share of the integration targets
//! `cargo metadata` lists, and the two test steps run that share, whole or as far as the change
//! reaches it. The script refuses shares that are not the whole list with each name once
//! (`ShardTests` of `test_affected_tests.py`); [`refusals`] holds the workflow to asking for each
//! share and running what it is given. `tests/arch_ci_runs_every_test.rs` holds the rest of the
//! job and the verdict that needs it.
//! Not held: the workflow's top-level `env:` and `defaults:`, and the steps that are actions
//! (`uses:`) with their inputs.
#![allow(clippy::expect_used)] // Source reads are test assertions.

#[path = "support/sharded_check.rs"]
mod sharded_check;

use sharded_check::{job, job_head, job_steps, planted_after_the_steps};

/// The job's own keys, whole: its name, a cell's own by its shard (the release notes find the
/// shards' logs by these names, `.github/scripts/front_pages.py`), and its matrix, the four shards
/// less the three cells macOS has not, whose one cell runs one shard of one.
const HEAD: &str = r#"  test-integration:
    name: Test Suite (${{ matrix.os }}, ${{ matrix.rust }}; integration tests ${{ matrix.shard }} of ${{ matrix.os == 'macos-15-intel' && 1 || 4 }})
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
      max-parallel: 18
      matrix:
        os: ${{ fromJSON((github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')) && '["ubuntu-latest", "macos-15-intel", "windows-latest"]' || '["ubuntu-latest"]') }}
        rust: ${{ fromJSON((github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/')) && '["stable", "beta"]' || '["stable"]') }}
        shard: [1, 2, 3, 4]
        exclude:
          - { os: macos-15-intel, shard: 2 }
          - { os: macos-15-intel, shard: 3 }
          - { os: macos-15-intel, shard: 4 }
"#;

/// The step that shares the binaries out, whole.
const SHARE: &str = r#"      - name: Choose this shard's binaries
        id: shard
        if: steps.plan.outputs.build == 'true'
        shell: bash
        env:
          WHOLE: ${{ steps.plan.outputs.whole }}
          PLAN_FILE: ${{ steps.plan.outputs.file }}
          SHARD: ${{ matrix.shard }}
          SHARDS: ${{ matrix.os == 'macos-15-intel' && 1 || 4 }}
        run: |
          set -euo pipefail
          cargo metadata --no-deps --format-version 1 > "$RUNNER_TEMP/metadata.json"
          reached=()
          if [ "$WHOLE" != true ]; then reached=(--plan "$PLAN_FILE"); fi
          python3 -B .github/scripts/affected_tests.py shard "$SHARD" "$SHARDS" --metadata "$RUNNER_TEMP/metadata.json" ${reached[@]+"${reached[@]}"}
"#;

/// The two steps that run the share, whole.
const RUNS: [&str; 2] = [
    r#"      - name: Run every integration test
        if: steps.plan.outputs.whole == 'true'
        env:
          SHARD_TESTS: ${{ steps.shard.outputs.tests }}
        shell: bash
        run: |
          # shellcheck disable=SC2086 # the `--test <name>` words split on purpose
          cargo nextest run --features "full,http,websocket" $SHARD_TESTS --no-fail-fast --cargo-verbose
"#,
    r#"      - name: Run the integration tests the change reaches
        if: steps.plan.outputs.whole != 'true' && steps.shard.outputs.count != '0'
        env:
          REACHED_TESTS: ${{ steps.shard.outputs.tests }}
        run: |
          # shellcheck disable=SC2086 # the `--test <name>` words split on purpose
          cargo nextest run --features "full,http,websocket" $REACHED_TESTS --no-fail-fast --cargo-verbose
"#,
];

const NO_JOB: &str = "ci.yml: no job `test-integration`";
const CUT: &str =
    "ci.yml: the own keys of `test-integration` are not its four shards', each cell named by its shard";
const EXCLUDED: &str = "ci.yml: the matrix of `test-integration` drops or adds a cell";
const SHARED_OUT: &str =
    "ci.yml: the step that shares the integration binaries out is not its pinned text";
const RUN: &str = "ci.yml: a step that runs a shard's integration tests is not its pinned text";
const OTHER: &str = "ci.yml: a step of `test-integration` beside the share's reads the shard";

/// Each way an integration binary could be in no cell's share, or in one and not run.
fn refusals(ci: &str) -> Vec<&'static str> {
    let Some(text) = job(ci, "test-integration") else {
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
    let held = |step: &str| steps.iter().filter(|found| *found == step).count() == 1;
    if !held(SHARE) {
        errors.push(SHARED_OUT);
    }
    if !RUNS.iter().all(|step| held(step)) {
        errors.push(RUN);
    }
    if text.matches("matrix.shard").count() != 2 {
        errors.push(OTHER);
    }
    errors
}

/// The tree's job passes, and each fault planted in the tree's own workflow is refused by the
/// refusal that names it.
#[test]
fn the_four_shards_run_every_integration_binary() {
    let ci = include_str!("../.github/workflows/ci.yml").replace("\r\n", "\n");
    assert_eq!(refusals(&ci), Vec::<&str>::new());
    let share = "affected_tests.py shard \"$SHARD\" \"$SHARDS\" --metadata";
    let whole = "$SHARD_TESTS --no-fail-fast --cargo-verbose\n";
    let plants: [(&str, &str, &str, &str); 16] = [
        ("a shard no cell runs", "shard: [1, 2, 3, 4]\n", "shard: [1, 2, 3]\n", CUT),
        ("a shard run twice for another", "shard: [1, 2, 3, 4]\n", "shard: [1, 2, 3, 3]\n", CUT),
        ("four cells under one name", "; integration tests ${{ matrix.shard }} of ${{ matrix.os == 'macos-15-intel' && 1 || 4 }})\n", "; integration tests)\n", CUT),
        ("a shard excluded everywhere", "- { os: macos-15-intel, shard: 4 }", "- { shard: 4 }", CUT),
        ("a cell added", "        exclude:\n", "        include: [{ shard: 5 }]\n        exclude:\n", EXCLUDED),
        ("macOS given a quarter", "          SHARDS: ${{ matrix.os == 'macos-15-intel' && 1 || 4 }}\n", "          SHARDS: 4\n", SHARED_OUT),
        ("shares of five in four cells", share, "affected_tests.py shard \"$SHARD\" 5 --metadata", SHARED_OUT),
        ("every cell the same share", share, "affected_tests.py shard 1 4 --metadata", SHARED_OUT),
        ("a whole run cut to a plan", "if [ \"$WHOLE\" != true ]; then reached=", "if [ \"$WHOLE\" != false ]; then reached=", SHARED_OUT),
        ("a share not worked out let through", "${reached[@]+\"${reached[@]}\"}\n", "${reached[@]+\"${reached[@]}\"} || true\n", SHARED_OUT),
        ("a share emptied after it", "${reached[@]+\"${reached[@]}\"}\n", "${reached[@]+\"${reached[@]}\"}\n          echo count=0 >> \"$GITHUB_OUTPUT\"\n", SHARED_OUT),
        ("a whole run given no share", "SHARD_TESTS: ${{ steps.shard.outputs.tests }}", "SHARD_TESTS: --test arch_no_env", RUN),
        ("a filter on the share", whole, "$SHARD_TESTS -E 'test(a)' --no-fail-fast --cargo-verbose\n", RUN),
        ("a failure let through", whole, "$SHARD_TESTS --no-fail-fast --cargo-verbose || true\n", RUN),
        ("a reached share skipped", "steps.shard.outputs.count != '0'", "steps.shard.outputs.count == '0'", RUN),
        ("a step off one shard", "        if: steps.plan.outputs.build == 'true'\n        run: test -f Cargo.lock", "        if: steps.plan.outputs.build == 'true' && matrix.shard != 1\n        run: test -f Cargo.lock", OTHER),
    ];
    for (what, from, to, refusal) in plants {
        let text = job(&ci, "test-integration").expect("the job");
        assert_eq!(
            text.matches(from).count(),
            1,
            "{what}: planted in one place"
        );
        let planted = ci.replacen(text, &text.replace(from, to), 1);
        let errors = refusals(&planted);
        assert!(errors.contains(&refusal), "{what}: {errors:?}");
    }
    for (what, planted) in planted_after_the_steps(&ci, "test-integration") {
        assert_eq!(refusals(&planted), [CUT], "{what}");
    }
}
