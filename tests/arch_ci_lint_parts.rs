//! `lint` runs in two parts side by side behind its one required context, and the two together
//! run every command the one job ran.
//!
//! The matrix job `lint` has a cell a part. Rustfmt and deny run once, in `targets`; of the
//! Clippy step's commands each names the part that runs it (`targets` or `slices`), and a cell
//! leaves out only what names the other. `lint-verdict` reports the context `lint`, green only when both
//! cells ended green. [`refusals`] holds each step that runs a command, and the verdict, to its
//! pinned text, comments aside: a command added, moved or dropped is a change of both files.
//! Not held: the workflow's top-level `env:` and `defaults:`, and the steps that are actions
//! (`uses:`) with their inputs.
#![allow(clippy::expect_used)] // Source reads are test assertions.

#[path = "support/sharded_check.rs"]
mod sharded_check;

use sharded_check::{
    every_gate_passed, job, job_head, planted, planted_after_the_steps, run_steps,
};

/// The job's own keys: both parts, neither cut short by the other's red, no condition.
const HEAD: &str = r#"  lint:
    name: lint (${{ matrix.part }})
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        part: [targets, slices]
"#;

/// The steps before the last that run a command, in order: the plan, the lockfile and the gates.
const STEPS: [&str; 5] = [
    r#"      - name: Plan whether the change is docs only
        id: plan
        shell: bash
        env:
          EVENT: ${{ github.event_name }}
          GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          GROUP_HEAD: ${{ github.event.merge_group.head_sha }}
        run: |
          set -euo pipefail
          runs=$(grep -o -- '--test [a-z0-9_]*' .github/workflows/ci.yml | awk '{print $2}' | sort -u | paste -sd, -)
          if [ "$EVENT" = merge_group ]; then
            python3 -B .github/scripts/affected_tests.py plan --group "$GROUP_BASE" "$GROUP_HEAD" --runs "$runs" --output "$RUNNER_TEMP/affected.json"
            exit 0
          fi
          if [ "$EVENT" != pull_request ]; then
            echo "docs_only=false" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          python3 -B .github/scripts/affected_tests.py plan --range HEAD^1..HEAD --runs "$runs" --output "$RUNNER_TEMP/affected.json"
"#,
    r#"      - name: Resolve the lockfile
        id: ready
        if: steps.plan.outputs.docs_only != 'true'
        run: cargo generate-lockfile
"#,
    r#"      - name: Rustfmt
        id: fmt
        if: ${{ !cancelled() && matrix.part == 'targets' && steps.ready.outcome == 'success' }}
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS Rustfmt"; else echo "FAIL Rustfmt"; fi' EXIT
          cargo fmt --all -- --check
          cargo fmt --manifest-path fuzz/Cargo.toml -- --check
          cargo fmt --manifest-path fuzz/corpus-gen/Cargo.toml -- --check
"#,
    r#"      - name: Clippy
        id: clippy
        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}
        env:
          PART: ${{ matrix.part }}
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS Clippy"; else echo "FAIL Clippy"; fi' EXIT
          record="$RUNNER_TEMP/clippy-sets.jsonl"
          rm -f "$record"
          sets() { python3 -B .github/scripts/feature_sets.py run --record "$record" -- "$@"; }
          targets() { [ "$PART" = slices ] || sets "$@"; }
          slices() { [ "$PART" = targets ] || sets "$@"; }
          targets cargo clippy --all-targets --all-features -- -D warnings
          slices python3 -B .github/scripts/indexing_allowed.py --check
          for slice in primitives block compat totp script transaction wallet full \
                       "auth,wallet,transaction,overlay,socketio,wasm" "wallet,auth,transaction,wasm" \
                       "transaction,wasm" "overlay,wasm" "auth,socketio,wasm" \
                       "auth,wallet,transaction,overlay,wasm" overlay; do
            echo "::group::$slice"
            slices cargo clippy --no-default-features --features "$slice" -- -D warnings
            echo "::endgroup::"
          done
          slices cargo clippy --no-default-features --features "transaction,http" -- -D warnings
          slices cargo clippy --no-default-features --features "wallet,http" -- -D warnings
          slices cargo clippy --no-default-features --features "overlay,http" -- -D warnings
          slices cargo clippy --no-default-features --features "storage,http" -- -D warnings
          slices cargo clippy --no-default-features --features "registry,http" -- -D warnings
          slices cargo clippy --no-default-features --features "kvstore,http" -- -D warnings
          targets cargo clippy --all-targets --features "full,http,websocket" -- -D warnings
          targets cargo check --lib --target wasm32-unknown-unknown --no-default-features --features "auth,wallet,transaction,overlay,socketio,wasm"
          targets cargo check --lib --target wasm32-unknown-unknown --no-default-features --features "full,wasm"
          targets cargo clippy --lib --target wasm32-unknown-unknown --no-default-features --features "full,wasm" -- -D warnings
          targets python3 -B .github/scripts/affected_tests.py documents --dep-info "${CARGO_TARGET_DIR:-target}"
          python3 -B .github/scripts/feature_sets.py verdict --record "$record"
"#,
    r#"      - name: deny
        id: deny
        if: ${{ !cancelled() && matrix.part == 'targets' && steps.ready.outcome == 'success' }}
        run: |
          trap 'if [ $? -eq 0 ]; then echo "PASS deny"; else echo "FAIL deny"; fi' EXIT
          result=0
          cargo-deny --locked --all-features check bans licenses sources || result=1
          cargo-deny --locked --no-default-features --features "auth,wallet,transaction,overlay,socketio,wasm" --target wasm32-unknown-unknown check bans licenses sources || result=1
          cargo-deny --locked check bans licenses sources || result=1
          exit "$result"
"#,
];

/// The gates the last step reads: each step's id and the gate's name.
const GATES: [(&str, &str); 3] = [("fmt", "Rustfmt"), ("clippy", "Clippy"), ("deny", "deny")];

/// The last step: [`every_gate_passed`], but that the part `slices` takes the two gates it leaves
/// to `targets` as skipped, and no other outcome of theirs.
fn last_step() -> String {
    let docs = "          DOCS_ONLY: ${{ steps.plan.outputs.docs_only }}\n";
    let other = "            else\n              echo \"FAIL $gate (gate $pos";
    every_gate_passed("lint", &GATES, None)
        .replace(
            docs,
            &format!("{docs}          PART: ${{{{ matrix.part }}}}\n"),
        )
        .replace(other, &format!("{ONCE}{other}"))
}

const ONCE: &str = r#"            elif [ "$outcome" = skipped ] && [ "$PART" = slices ] && [ "$gate" != Clippy ]; then
              echo "SKIP $gate (run once, by the part targets)"
"#;

/// The one cache of the two parts, which one of them saves.
const CACHE_LINES: &str =
    "          shared-key: lint\n          save-if: ${{ matrix.part == 'targets' && (";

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
const CUT: &str = "ci.yml: `lint` is not its two parts under no condition";
const STEP: &str = "ci.yml: a step of `lint` that runs a command is not its pinned text";
const LAST: &str = "ci.yml: the last step of `lint` is not the pinned verdict of its gates";
const CACHE: &str = "ci.yml: the parts of `lint` do not share one cache that one part saves";
const GATE: &str = "ci.yml: the job reporting `lint` is not the pinned verdict of its two parts";

/// Each way the context `lint` could stay green past a command that failed or did not run.
fn refusals(ci: &str) -> Vec<&'static str> {
    let Some(lint) = job(ci, "lint") else {
        return vec![NO_JOB];
    };
    let mut steps = run_steps(lint);
    let last = steps.pop();
    [
        (job_head(lint) == HEAD, CUT),
        (steps == STEPS, STEP),
        (last == Some(last_step()), LAST),
        (lint.contains(CACHE_LINES), CACHE),
        (job(ci, "lint-verdict") == Some(VERDICT), GATE),
    ]
    .into_iter()
    .filter_map(|(held, refusal)| (!held).then_some(refusal))
    .collect()
}

/// The tree's `lint` passes, and each fault planted in the tree's own workflow is refused by the
/// refusal that names it.
#[test]
fn lint_runs_in_two_parts_behind_one_pinned_verdict() {
    let ci = include_str!("../.github/workflows/ci.yml").replace("\r\n", "\n");
    assert_eq!(refusals(&ci), Vec::<&str>::new());
    let (one, verdict) = ("lint", "lint-verdict");
    let name = "    name: lint (${{ matrix.part }})\n";
    let parts = "        part: [targets, slices]\n";
    let needs = "    needs: [lint]\n";
    let whole = "targets cargo clippy --all-targets --all-features -- -D warnings\n";
    let slice = "slices cargo clippy --no-default-features --features \"$slice\"";
    let index = "          slices python3 -B .github/scripts/indexing_allowed.py --check\n";
    let doors = "          slices() { [ \"$PART\" = targets ] || sets \"$@\"; }\n";
    let trap = "echo \"FAIL Clippy\"; fi' EXIT\n";
    let start = "          failed=()\n";
    let part_of_clippy = "          PART: ${{ matrix.part }}\n        run: |\n          trap";
    let part_of_last = "          PART: ${{ matrix.part }}\n          VERDICTS";
    let [fmt, deny] = ["fmt", "deny"].map(|id| {
        format!("        id: {id}\n        if: ${{{{ !cancelled() && matrix.part == 'targets'")
    });
    let plants: [(&str, &str, &str, &str, &str); 42] = [
        ("a part left out", one, parts, "        part: [targets]\n", CUT),
        ("a part no cell names", one, parts, "        part: [targets, slice]\n", CUT),
        ("a cell excluded", one, parts, "        part: [targets, slices]\n        exclude: [{part: slices}]\n", CUT),
        ("one red cell cancels the other", one, "      fail-fast: false\n", "", CUT),
        ("the job skipped on an event", one, name, "    name: lint (${{ matrix.part }})\n    if: github.event_name != 'merge_group'\n", CUT),
        ("the job's failure let through", one, name, "    name: lint (${{ matrix.part }})\n    continue-on-error: true\n", CUT),
        ("another shell for every step", one, name, "    name: lint (${{ matrix.part }})\n    defaults: { run: { shell: 'true {0}' } }\n", CUT),
        ("the step ends before its first command", one, trap, "echo \"FAIL Clippy\"; fi' EXIT\n          exit 0\n", STEP),
        ("the step ends early for a part", one, index, "          [ \"${PART}\" = slices ] && exit 0\n", STEP),
        ("a door emptied after it is made", one, doors, "          slices() { [ \"$PART\" = targets ] || sets \"$@\"; }\n          slices() { :; }\n", STEP),
        ("a door that runs in no cell", one, "targets() { [ \"$PART\" = slices ] ||", "targets() { [ \"$PART\" != all ] ||", STEP),
        ("a failure let through by `|| :`", one, whole, "targets cargo clippy --all-targets --all-features -- -D warnings || :\n", STEP),
        ("a failure let through by `|| exit 0`", one, whole, "targets cargo clippy --all-targets --all-features -- -D warnings || exit 0\n", STEP),
        ("the cell's verdict let through", one, "verdict --record \"$record\"\n", "verdict --record \"$record\" || :\n", STEP),
        ("a command deleted", one, index, "", STEP),
        ("a slice deleted", one, "\"auth,socketio,wasm\" ", "", STEP),
        ("the slices cut short by a comment", one, "\"wallet,auth,transaction,wasm\" \\\n", "\"wallet,auth,transaction,wasm\" \\\n                       # the rest\n", STEP),
        ("the slices cut short by a blank line", one, "\"wallet,auth,transaction,wasm\" \\\n", "\"wallet,auth,transaction,wasm\" \\\n\n", STEP),
        ("a comment the runner writes a command from", one, index, "          # ${{ github.event.head_commit.message }}\n          slices python3 -B .github/scripts/indexing_allowed.py --check\n", STEP),
        ("a command that names no part", one, slice, "sets cargo clippy --no-default-features --features \"$slice\"", STEP),
        ("PART given one name", one, part_of_clippy, "          PART: targets\n        run: |\n          trap", STEP),
        ("Rustfmt run in no cell", one, &fmt, "        id: fmt\n        if: ${{ !cancelled() && matrix.part == 'target'", STEP),
        ("deny run in no cell", one, &deny, "        id: deny\n        if: ${{ !cancelled() && matrix.part == 'target'", STEP),
        ("a step more, its dash alone on a line", one, "      - name: Rustfmt\n", "      -\n        run: echo > .github/scripts/feature_sets.py\n      - name: Rustfmt\n", STEP),
        ("the Clippy step one cell skips", one, "        id: clippy\n        if: ${{ !cancelled()", "        id: clippy\n        if: ${{ matrix.part == 'targets' && !cancelled()", STEP),
        ("the plan's step says documents alone", one, "docs_only=false", "docs_only=true", STEP),
        ("deny run as nothing", one, "          exit \"$result\"\n", "          exit 0\n", STEP),
        ("a step more", one, "      - name: Rustfmt\n", "      - run: echo > .github/scripts/feature_sets.py\n      - name: Rustfmt\n", STEP),
        ("a cell read as the other", one, part_of_last, "          PART: slices\n          VERDICTS", LAST),
        ("a gate skipped in either cell", one, " && [ \"$PART\" = slices ]", "", LAST),
        ("a skipped Clippy read as passed", one, " && [ \"$gate\" != Clippy ]", "", LAST),
        ("a red deny let through in one cell", one, "[ \"$outcome\" = skipped ] && [ \"$PART\"", "[ \"$PART\"", LAST),
        ("the last step ends at once", one, start, "          exit 0\n          failed=()\n", LAST),
        ("every change read as documents alone", one, "          DOCS_ONLY: ${{ steps.plan.outputs.docs_only }}\n", "          DOCS_ONLY: true\n", LAST),
        ("a gate's row dropped", one, "            ${{ steps.clippy.outcome }} Clippy\n", "", LAST),
        ("the last step's failure an `exit 0`", one, "sed 's/, $//')\"\n            exit 1\n", "sed 's/, $//')\"\n            exit 0\n", LAST),
        ("a cache a part", one, "          shared-key: lint\n", "          shared-key: lint-${{ matrix.part }}\n", CACHE),
        ("the verdict skipped on a red part", verdict, "    if: always()\n", "", GATE),
        ("the verdict needs nothing", verdict, needs, "", GATE),
        ("a skipped part read as green", verdict, "[ \"$PARTS\" != success ]", "[ \"$PARTS\" = failure ]", GATE),
        ("the verdict's failure an `exit 0`", verdict, "            exit 1\n", "            exit 0\n", GATE),
        ("the verdict's failure let through", verdict, needs, "    needs: [lint]\n    continue-on-error: true\n", GATE),
    ];
    for (what, id, from, to, refusal) in plants {
        let errors = refusals(&planted(&ci, id, from, to));
        assert_eq!(errors, [refusal], "{what}");
    }
    for (what, planted) in planted_after_the_steps(&ci, "lint") {
        assert_eq!(refusals(&planted), [CUT], "{what}");
    }
}
