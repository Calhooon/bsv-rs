//! `lint` runs in two parts side by side behind its one required context, and the two together
//! run every command the one job ran.
//!
//! The matrix job `lint` has a cell a part. Every step runs in both; of the Clippy step's
//! commands each names the part that runs it (`targets` or `slices`), and a cell leaves out
//! only what names the other. `lint-verdict` reports the context `lint`, green only when both
//! cells ended green. [`refusals`] holds that shape in `.github/workflows/ci.yml`, so no command
//! is left to a part no cell runs and no red or skipped cell reads as green.
#![allow(clippy::expect_used)] // Source reads are test assertions.

#[path = "support/sharded_check.rs"]
mod sharded_check;

use sharded_check::{job, job_steps};

/// The matrix: both parts, neither cut short by the other's red.
const STRATEGY: &str = "    strategy:
      fail-fast: false
      matrix:
        part: [targets, slices]
    steps:
";

/// The doors every command of the Clippy step goes through: `targets` runs in the cell
/// `targets`, `slices` in the cell `slices`, and both where PART names neither.
const DOORS: &str = r#"          sets() { python3 -B .github/scripts/feature_sets.py run --record "$record" -- "$@"; }
          # Every command names its part: `targets`, the builds of every target and of wasm32,
          # which the document record at the end reads together, or `slices`, the library's. A
          # cell leaves out the other part's alone, so any other PART (the local gate's) runs both
          targets() { [ "$PART" = slices ] || sets "$@"; }
          slices() { [ "$PART" = targets ] || sets "$@"; }
"#;

/// The one line of the step that runs outside the doors: the verdict over the cell's commands.
const VERDICT_LINE: &str =
    "python3 -B .github/scripts/feature_sets.py verdict --record \"$record\"";

/// Every line of the job that reads the part: the cell's name, its cache and the Clippy step's
/// PART. A fourth would be a step or a command one cell leaves out unseen.
const PART_LINES: [&str; 3] = [
    "name: lint (${{ matrix.part }})",
    "shared-key: lint-${{ matrix.part }}",
    "PART: ${{ matrix.part }}",
];

/// The job that reports the required context `lint`, whole.
const VERDICT: &str = r#"  lint-verdict:
    name: lint
    needs: [lint]
    if: always()
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions: {}
    steps:
      - name: Both parts of lint passed
        env:
          PARTS: ${{ needs.lint.result }}
        run: |
          echo "the two parts: $PARTS"
          if [ "$PARTS" != success ]; then
            echo "::error::a part of lint did not pass: $PARTS"
            exit 1
          fi"#;

const NO_JOB: &str = "ci.yml: no job `lint`";
const CUT: &str = "ci.yml: `lint` is not the two parts written out, fail-fast off";
const CONDITION: &str = "ci.yml: `lint` carries a condition, a need or an absorbed failure";
const READS: &str = "ci.yml: `lint` reads its part in other than its name, its cache and PART";
const ONE_STEP: &str = "ci.yml: `lint` has not one step `Clippy`";
const DOOR: &str = "ci.yml: the doors of the Clippy step's two parts are not their pinned text";
const NO_PART: &str = "ci.yml: a command of the Clippy step names no part";
const GATE: &str = "ci.yml: the job reporting `lint` is not the pinned verdict of its two parts";

/// Each way the context `lint` could stay green past a command that failed or did not run.
fn refusals(ci: &str) -> Vec<&'static str> {
    let Some(lint) = job(ci, "lint") else {
        return vec![NO_JOB];
    };
    let mut errors = Vec::new();
    if !lint.contains(STRATEGY) || lint.matches("    strategy:").count() != 1 {
        errors.push(CUT);
    }
    if ["    if:", "    needs:"]
        .iter()
        .any(|key| lint.lines().any(|line| line.starts_with(key)))
        || ["continue-on-error", "|| true", "set +e"]
            .iter()
            .any(|needle| lint.contains(needle))
    {
        errors.push(CONDITION);
    }
    let reads: Vec<&str> = lint
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("matrix.") || line.contains("strategy."))
        .collect();
    if reads != PART_LINES {
        errors.push(READS);
    }
    let steps = job_steps(lint);
    let clippy: Vec<&String> = steps
        .iter()
        .filter(|step| step.contains("        id: clippy\n"))
        .collect();
    let [clippy] = clippy[..] else {
        errors.push(ONE_STEP);
        return errors;
    };
    if !clippy.contains(DOORS) || clippy.matches("$PART").count() != 2 {
        errors.push(DOOR);
    }
    let body = clippy.replace(DOORS, "");
    if body
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#') && *line != VERDICT_LINE)
        .filter(|line| {
            ["cargo ", "python3 ", "sets "]
                .iter()
                .any(|c| line.contains(c))
        })
        .any(|line| !(line.starts_with("targets ") || line.starts_with("slices ")))
        || !body.contains(VERDICT_LINE)
    {
        errors.push(NO_PART);
    }
    if job(ci, "lint-verdict") != Some(VERDICT) {
        errors.push(GATE);
    }
    errors
}

/// The tree's `lint` passes, and each fault planted in the tree's own workflow is refused by the
/// refusal that names it.
#[test]
fn lint_runs_in_two_parts_behind_one_pinned_verdict() {
    let ci = include_str!("../.github/workflows/ci.yml").replace("\r\n", "\n");
    assert_eq!(refusals(&ci), Vec::<&str>::new());
    let plants: [(&str, &str, &str, &str); 20] = [
        ("a part left out", "part: [targets, slices]", "part: [targets]", CUT),
        ("a part no cell names", "part: [targets, slices]", "part: [targets, slice]", CUT),
        ("a cell excluded", "        part: [targets, slices]\n", "        part: [targets, slices]\n        exclude: [{part: slices}]\n", CUT),
        ("one red cell cancels the other", "      fail-fast: false\n      matrix:\n        part:", "      matrix:\n        part:", CUT),
        ("the job skipped on an event", "    name: lint (${{ matrix.part }})\n", "    name: lint (${{ matrix.part }})\n    if: github.event_name != 'merge_group'\n", CONDITION),
        ("the job's failure let through", "    name: lint (${{ matrix.part }})\n", "    name: lint (${{ matrix.part }})\n    continue-on-error: true\n", CONDITION),
        ("a command's failure let through", "targets cargo clippy --all-targets --all-features -- -D warnings", "targets cargo clippy --all-targets --all-features -- -D warnings || true", CONDITION),
        ("a step one cell skips", "        id: deny\n", "        id: deny\n        # matrix.part\n", READS),
        ("PART given the other name", "PART: ${{ matrix.part }}", "PART: targets", READS),
        ("`targets` runs in no cell", "targets() { [ \"$PART\" = slices ] ||", "targets() { [ \"$PART\" != all ] ||", DOOR),
        ("`slices` runs nothing", "slices() { [ \"$PART\" = targets ] || sets \"$@\"; }", "slices() { :; }", DOOR),
        ("the step ends early for a part", "          slices python3 -B .github/scripts/indexing_allowed.py --check\n", "          [ \"$PART\" = slices ] && exit 0\n          slices python3 -B .github/scripts/indexing_allowed.py --check\n", DOOR),
        ("a command that names no part", "slices cargo clippy --no-default-features --features \"wallet,http\"", "sets cargo clippy --no-default-features --features \"wallet,http\"", NO_PART),
        ("a command run bare", "slices cargo clippy --no-default-features --features \"$slice\"", "cargo clippy --no-default-features --features \"$slice\"", NO_PART),
        ("the cell's own verdict gone",
            "          python3 -B .github/scripts/feature_sets.py verdict --record \"$record\"\n\n      # all features",
            "\n      # all features",
            NO_PART),
        ("the verdict skipped on a red part", "    needs: [lint]\n    if: always()\n", "    needs: [lint]\n", GATE),
        ("the verdict needs nothing", "    needs: [lint]\n", "", GATE),
        ("a skipped part read as green", "[ \"$PARTS\" != success ]; then\n            echo \"::error::a part of lint", "[ \"$PARTS\" = failure ]; then\n            echo \"::error::a part of lint", GATE),
        ("the verdict's failure an `exit 0`", "a part of lint did not pass: $PARTS\"\n            exit 1", "a part of lint did not pass: $PARTS\"\n            exit 0", GATE),
        ("the verdict's failure let through", "    needs: [lint]\n", "    needs: [lint]\n    continue-on-error: true\n", GATE),
    ];
    for (what, from, to, refusal) in plants {
        assert_eq!(ci.matches(from).count(), 1, "{what}: planted in one place");
        let errors = refusals(&ci.replace(from, to));
        assert!(errors.contains(&refusal), "{what}: {errors:?}");
    }
}
