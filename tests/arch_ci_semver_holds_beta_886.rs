//! On `beta` the `semver` check holds a pull request to a minor change unless it carries the
//! `api-break` label (#886).
//!
//! Every version on `beta` until its release commit is a prerelease, and cargo-semver-checks 0.51.0 reads any prerelease
//! step as a major one: with the release type inferred the required `semver` check ran 0 checks
//! and passed whatever a pull request removed. The step now names `--release-type minor` for a
//! pull request into `beta` (an addition passes; a break the tool has a lint for fails, and one
//! it has no lint for, a changed parameter or return type among them, passes it), against the
//! commit the pull request is tested on (`HEAD^1` of the merge ref), and lets a lint failure through only when
//! the pull request carries `api-break`, read live through the API before the check.
//!
//! This guard reads `.github/workflows/ci.yml` alone (no network, no environment) and names no
//! crate module. The step that runs the tool is [`SEMVER_STEP`] byte for byte (its name, its
//! condition, its `env:` and its whole `run:` text, the beta branch among them), as `SIBLING_JOB`
//! is pinned in `arch_ci_pr_runs_the_required_set.rs`: the named rules below read lines and their
//! order, and a line INSERTED between them (`labels=api-break` after the read, a second
//! `baseline=`, `status="0"` after the check, `BASE_REF=main` before the branch) passed every one
//! of them (#886's fold, the three reads of #898). The named rules stay, since each says why a
//! change would matter; the pin says that nothing else changed.
//!
//! The job around the step is pinned as text too (#898's re-read of the fold: a rule that read
//! `ref:` by its line's prefix let a quoted key, a space before the colon and a flow mapping
//! through; a line reader taught one more spelling would miss the next). Three pins, comments and
//! blank lines aside, each failure naming ci.yml's line, the line found and the line pinned:
//! [`JOB_HEAD`], the job's id and every key beside `steps:` with its value (`name`, `if`,
//! `runs-on`, `permissions` and its two entries), so a job-level `env:`, `defaults:`,
//! `container:` or a third permission is refused in any spelling; [`STEP_HEADS`], every line after
//! `steps:` indented six spaces or fewer, that is each step's opening line in order and any job
//! key written after the steps, so a step inserted, removed, renamed or moved is refused; and
//! [`CHECKOUT_STEP`], the checkout from its `- uses:` line to the line before the next step,
//! so a `ref:`, `repository:`, `path:` or `token:` in any spelling is refused (`HEAD^1` is the
//! commit the pull request is tested on only at the event's merge ref). Each refusal is shown on a
//! planted copy of the file's own text.
//!
//! Since #843's checks the step holds two more things, each with its named rules
//! (`refusals_843`) beside the pin. The label is bound to the line that may break: it excuses
//! a lint failure only while the manifest of the commit the pull request is tested on carries
//! a prerelease of the step's one constant, `BREAKING_LINE` (`0.9.0`); at the release itself
//! and on every line after it the label excuses nothing, until that constant is changed here
//! and in the workflow by a change a reviewer reads. And the tool runs twice on either base, on
//! the host target with every feature and on wasm32 with the slice a Worker builds, the worse
//! of the two exits the step's.
//!
//! What it cannot see, stated: whether the shell does what its lines say (the step's own text
//! was run under stubs for the table in `docs/lanes/cut-843k.md`; no test here runs a shell);
//! another workflow file, a reusable workflow's inputs, and the
//! workflow's own keys (a workflow-level `env:` or `defaults:`; the step's `env:` wins over them for
//! the four names it sets); and within the job, the bodies of the six steps it pins by their
//! opening line alone (the plan, the scratch directory, the toolchain, the cache, the install,
//! the docs-only report, read in part by `arch_ci_docs_only_exit.rs` and
//! `arch_ci_semver_tool_seed.rs`).
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/action_pins.rs"]
mod action_pins;

use std::fs;
use std::path::PathBuf;

/// The live label read, as the Test Suite's plan step reads it. Whole line: a failed read
/// fails the step under `set -euo pipefail`.
const LABEL_READ: &str =
    r#"labels=$(gh api "repos/$REPOSITORY/pulls/$PR" --jq '[.labels[].name] | join(",")')"#;
/// The wasm32 target for the second run (#843), added to the pinned toolchain before either branch.
const TARGET: &str = "rustup target add wasm32-unknown-unknown";
/// The branch the label rule takes: a pull request into `beta`, or onto a base whose manifest
/// reads a prerelease (`.github/scripts/semver_rule.sh`).
const BETA_BRANCH: &str = r#"if [ "$rule" = label ]; then"#;
/// The rule's file, sourced before the branches.
const RULE_SOURCE: &str = ". .github/scripts/semver_rule.sh";
/// The rule, chosen by the base branch and the base commit's manifest.
const RULE: &str = r#"rule="$(semver_rule "$BASE_REF" "$(git rev-parse HEAD^1)")""#;
/// The commit the pull request is tested on: the merge ref's base parent.
const BASELINE: &str = r#"baseline="$(git rev-parse HEAD^1)""#;
/// The tool's run on the host target on `beta`, its exit kept for the label's reading.
const CHECK: &str = r#""$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --all-features --release-type minor || status=$?"#;
/// The tool's run on wasm32 on `beta` (#843), its exit kept beside the host run's.
const WASM_CHECK: &str = r#"RUSTFLAGS=--cap-lints=warn "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --target wasm32-unknown-unknown --only-explicit-features --features "$WASM_FEATURES" --release-type minor || wasm=$?"#;
/// The label's reading: a lint failure (the tool's exit 100) and the label, matched whole.
const LABEL_MATCH: &str = r#"if [ "$status" = 100 ] && [[ ",$labels," == *",api-break,"* ]]; then"#;
/// The lines the stable rule keeps: the newest stable tag behind the base, a version of its
/// major.minor held to a patch.
const TAG_BASELINE: &str = r#"baseline="$(stable_baseline "$(git rev-parse HEAD^1)")""#;
const PATCH_ASKED: &str = r#"if [ "$(stable_release_type "$version" "$baseline")" = patch ]; then"#;
const PATCH_HOLD: &str = "release_type=(--release-type patch)";
const TAG_CHECK: &str = r#""$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --all-features ${release_type[@]+"${release_type[@]}"}"#;
const PERMISSIONS: &str =
    "    permissions:\n      contents: read # the checkout\n      pull-requests: read # the label read below\n";
/// The step that runs the tool, whole: from its `name:` to the last line of its `run:` block,
/// as it stands in `ci.yml` after the step's `      - `. A change to the step is a change here,
/// read by whoever reviews it.
const SEMVER_STEP: &str = r#"name: Check the public API against the base line's baseline
        if: steps.plan.outputs.docs_only != 'true'
        env:
          GH_TOKEN: ${{ github.token }}
          BASE_REV: ${{ github.event.pull_request.base.sha }}
          BASE_REF: ${{ github.base_ref }}
          GROUP_BASE: ${{ github.event.merge_group.base_sha }}
          PR: ${{ github.event.pull_request.number }}
          REPOSITORY: ${{ github.repository }}
          BREAKING_LINE: 0.9.0
          WASM_FEATURES: auth,wallet,transaction,overlay,socketio,wasm
        run: |
          set -euo pipefail
          rustup target add wasm32-unknown-unknown
          # shellcheck source=/dev/null
          . .github/scripts/semver_rule.sh
          if [ -n "$GROUP_BASE" ]; then
            # a group of main's merge queue: its head is the line's tip with the queued pull
            # requests rebased onto it, so HEAD^1 is a pull request queued ahead. A merge of the
            # head onto the group's base (the event's) gives HEAD^1 the base and HEAD the group's
            # tree, as a pull request's merge ref has them. A group runs for main alone
            # (`merge_group`'s branches), where the base branch is no `beta`; a base whose
            # manifest reads a prerelease would take the label rule, which reads one pull
            # request's label and cannot judge a group, so it is refused here.
            case "$(manifest_version "$GROUP_BASE")" in
              *-*)
                echo "::error::A group of the merge queue on a prerelease base: the api-break label is read from one pull request and cannot judge a group; land a change of a line that may break outside the queue."
                exit 1
                ;;
            esac
            head="$(git rev-parse HEAD)"
            git checkout --quiet --detach "$GROUP_BASE"
            git -c user.name=semver -c user.email=semver@users.noreply.github.com merge --quiet --no-ff --no-edit "$head"
          fi
          rule="$(semver_rule "$BASE_REF" "$(git rev-parse HEAD^1)")"
          echo "rule: $rule (base branch $BASE_REF)"
          if [ "$rule" = label ]; then
            # read live before the check; a failed read fails the job, never a waived check
            labels=$(gh api "repos/$REPOSITORY/pulls/$PR" --jq '[.labels[].name] | join(",")')
            echo "labels: ${labels:-none}"
            baseline="$(git rev-parse HEAD^1)"
            # the base's own manifest, read whole; no version read is no line that may break
            version="$(git show "$baseline:Cargo.toml" | awk -F'"' '/^version = "/ && !seen { print $2; seen = 1 }')"
            echo "Checking the PR against $baseline, the commit it is tested on (base $BASE_REV, version ${version:-unread}), as a minor change"
            git clone --quiet --shared "$GITHUB_WORKSPACE" "$RUNNER_TEMP/semver-source"
            cd "$RUNNER_TEMP/semver-source"
            status=0
            "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --all-features --release-type minor || status=$?
            wasm=0
            RUSTFLAGS=--cap-lints=warn "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --target wasm32-unknown-unknown --only-explicit-features --features "$WASM_FEATURES" --release-type minor || wasm=$?
            # the step's exit is the worse of the two: an exit that is neither 0 nor 100 (a build,
            # a bad baseline) before a failed lint, a failed lint before a pass
            if [ "$status" = 0 ] || { [ "$status" = 100 ] && [ "$wasm" != 0 ] && [ "$wasm" != 100 ]; }; then
              status="$wasm"
            fi
            # the tool's exit for a failed lint is 100; any other failure stays red with or
            # without the label, and so does a failed lint off the line that may break
            if [ "$status" = 100 ] && [[ "$version" != "$BREAKING_LINE"-* ]]; then
              echo "::error::The public API breaks above are not allowed: the api-break label excuses a break only while the base's version is a $BREAKING_LINE prerelease, and it is ${version:-unread} (#843)."
              exit "$status"
            fi
            if [ "$status" = 100 ] && [[ ",$labels," == *",api-break,"* ]]; then
              echo "::notice::The public API breaks above are allowed by the api-break label on this pull request (#886)."
              exit 0
            fi
            exit "$status"
          fi
          baseline="$(stable_baseline "$(git rev-parse HEAD^1)")"
          echo "Checking the PR against $baseline (base $BASE_REV)"
          git clone --quiet --shared "$GITHUB_WORKSPACE" "$RUNNER_TEMP/semver-source"
          cd "$RUNNER_TEMP/semver-source"
          # The tool reads a 0.x patch (0.8.3 to 0.8.4) and an unchanged version as minor, which
          # lets a minor-level change through: a version whose major.minor is the baseline's is
          # held to a patch; any other move is inferred by the tool from the version (a 0.x
          # minor bump is semver's major).
          version="$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[] | select(.name == "bsv-rs") | .version')"
          release_type=()
          if [ "$(stable_release_type "$version" "$baseline")" = patch ]; then
            release_type=(--release-type patch)
          fi
          echo "Cargo.toml $version, baseline $baseline: ${release_type[*]:-release type inferred from the version}"
          "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --all-features ${release_type[@]+"${release_type[@]}"}
          RUSTFLAGS=--cap-lints=warn "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --target wasm32-unknown-unknown --only-explicit-features --features "$WASM_FEATURES" ${release_type[@]+"${release_type[@]}"}"#;
const STEP_PINNED: &str = "the step that runs the tool is not SEMVER_STEP byte for byte";
/// The job's id and its keys beside `steps:`, whole, comments aside.
const JOB_HEAD: &str = "  semver:
    name: semver
    if: github.event_name == 'pull_request' || github.event_name == 'merge_group'
    runs-on: ubuntu-latest
    permissions:
      contents: read # the checkout
      pull-requests: read # the label read below
    steps:";
/// The opening line of each of the job's steps, in order.
const STEP_HEADS: &[&str] = &[
    "      - uses: actions/checkout@PINNED_COMMIT",
    "      - name: Plan whether the change is docs only",
    "      - name: Keep build output in runner scratch",
    "      - name: Install the Rust version supported by the pinned semver tool # zizmor: ignore[superfluous-actions] the one pinned action that installs Rust, its toolchain input read by the tests",
    "      - name: Cache the pinned semver tool",
    "      - name: Install cargo-semver-checks 0.51.0",
    "      - name: Check the public API against the base line's baseline",
    "      - name: No API to check",
];
/// The job's checkout, whole: `HEAD^1` is the commit the pull request is tested on only at the
/// event's merge ref, which a checkout naming no `ref:` and no `repository:` takes.
const CHECKOUT_STEP: &str = "      - uses: actions/checkout@PINNED_COMMIT
        with:
          fetch-depth: 0
          persist-credentials: false";
const HEAD_PINNED: &str = "the job's head and keys are not JOB_HEAD line for line";
const STEPS_PINNED: &str =
    "the job's steps are not STEP_HEADS in order (a step added, removed or renamed, or a key after the steps)";
const CHECKOUT_PINNED: &str = "the job's checkout is not CHECKOUT_STEP line for line";

fn ci() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/workflows/ci.yml");
    // An action's commit id and version are the workflow's alone (`support/action_pins.rs`).
    action_pins::masked(
        &fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .replace("\r\n", "\n"),
    )
}

/// The byte range of a top-level job's text: from its `  <id>:` line to the next line at that
/// indentation that is no comment.
fn job_range(ci: &str, id: &str) -> Option<(usize, usize)> {
    let head = format!("\n  {id}:\n");
    let start = ci.find(&head)? + 1;
    let mut end = ci.len();
    let mut at = start + head.len() - 1;
    for line in ci[at..].split_inclusive('\n') {
        let is_key = line.starts_with("  ")
            && !line.starts_with("   ")
            && !line.trim_start().starts_with('#')
            && !line.trim().is_empty();
        if is_key {
            end = at;
            break;
        }
        at += line.len();
    }
    Some((start, end))
}

/// The lines of the `run: |` block of the step that runs the tool, each without the block's
/// ten columns, with the step's own text.
fn check_step(job: &str) -> Option<(&str, Vec<&str>)> {
    let step = job
        .split("\n      - ")
        .find(|step| step.contains("check-release"))?;
    let (_, run) = step.split_once("        run: |\n")?;
    let lines = run
        .lines()
        .map(|line| line.strip_prefix("          ").unwrap_or(line))
        .collect();
    Some((step, lines))
}

/// Where the step's text parts from [`SEMVER_STEP`], naming ci.yml's line, the line found and
/// the line pinned; empty when the two are equal byte for byte.
fn pin_refusals(ci: &str, job: &str, step: &str) -> Vec<String> {
    let found = step.trim_end_matches('\n');
    if found == SEMVER_STEP {
        return Vec::new();
    }
    // the step's opening line in ci.yml, 1-based: the lines before the job and before the step
    let before_job = ci.find(job).map_or(0, |at| ci[..at].lines().count());
    let before_step = job.find(step).map_or(0, |at| job[..at].lines().count());
    let opening = before_job + before_step;
    let (mut found_lines, mut pinned_lines) = (found.lines(), SEMVER_STEP.lines());
    let mut n = 0;
    loop {
        let (f, p) = (found_lines.next(), pinned_lines.next());
        if f != p || f.is_none() {
            return vec![format!(
                "semver: {STEP_PINNED}: ci.yml line {}: found `{}`, pinned `{}`: a line inserted, removed or changed in the step can waive the check (a second `labels=`, `baseline=` or `status=`), so the step is pinned whole",
                opening + n,
                f.unwrap_or("<the step ends>").trim(),
                p.unwrap_or("<the pin ends>").trim()
            )];
        }
        n += 1;
    }
}

/// The job's text as ci.yml's lines, each with its 1-based line number.
fn job_lines<'a>(ci: &'a str, job: &'a str) -> Vec<(usize, &'a str)> {
    // `job` is a slice of `ci`: its offset in it, never a search that could match earlier text
    let at = (job.as_ptr() as usize).saturating_sub(ci.as_ptr() as usize);
    let first = ci.get(..at).map_or(0, |before| before.lines().count()) + 1;
    job.lines()
        .enumerate()
        .map(|(n, l)| (first + n, l))
        .collect()
}

/// A blank line or a comment: YAML reads nothing from it.
fn ignorable(line: &str) -> bool {
    let text = line.trim();
    text.is_empty() || text.starts_with('#')
}

/// The spaces before a line's text (a tab is not a space, so a tab-led line reads as 0).
fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// The first line where `found` parts from `pinned`, as a refusal naming ci.yml's line, the
/// line found and the line pinned, each between backticks with its leading spaces; `None` when
/// the two are equal line for line.
fn first_difference(
    what: &str,
    found: &[(usize, &str)],
    pinned: &[&str],
    end: usize,
) -> Option<String> {
    let at = (0..found.len().max(pinned.len()))
        .find(|&n| found.get(n).map(|(_, l)| *l) != pinned.get(n).copied())?;
    let line = found.get(at).map_or(end, |(n, _)| *n);
    Some(format!(
        "semver: {what}: ci.yml line {line}: found `{}`, pinned `{}`",
        found.get(at).map_or("<the job ends>", |(_, l)| l),
        pinned.get(at).copied().unwrap_or("<the pin ends>")
    ))
}

/// The job's head, its id and every key beside `steps:` with their values, is [`JOB_HEAD`]
/// line for line (comments and blank lines aside), so a job-level `env:`, `defaults:`,
/// `container:`, `continue-on-error`, a wider permission, another `if:` or runner is refused,
/// in any spelling, by the line it adds or changes.
fn head_refusals(lines: &[(usize, &str)]) -> Vec<String> {
    let text: Vec<(usize, &str)> = lines
        .iter()
        .copied()
        .filter(|(_, l)| !ignorable(l))
        .collect();
    let head = text
        .iter()
        .position(|(_, l)| *l == "    steps:")
        .map_or(&text[..], |at| &text[..=at]);
    let end = lines.last().map_or(0, |(n, _)| *n);
    let pinned: Vec<&str> = JOB_HEAD.lines().collect();
    first_difference(HEAD_PINNED, head, &pinned, end)
        .into_iter()
        .collect()
}

/// The lines after `    steps:` that YAML reads at the steps' level or above (indented six
/// spaces or fewer, comments and blank lines aside): each step's opening line, and a job key
/// written after the steps. They are [`STEP_HEADS`] in order, so a step inserted, removed,
/// renamed or moved, a lone `-`, a flow-mapped step and a key after the steps are refused by the
/// line they add or change.
fn step_list_refusals(lines: &[(usize, &str)]) -> Vec<String> {
    let Some(open) = lines.iter().position(|(_, l)| *l == "    steps:") else {
        return vec![format!(
            "semver: {STEPS_PINNED}: the job has no `    steps:` line"
        )];
    };
    let heads: Vec<(usize, &str)> = lines[open + 1..]
        .iter()
        .copied()
        .filter(|(_, l)| !ignorable(l) && indent(l) <= 6)
        .collect();
    let end = lines.last().map_or(0, |(n, _)| *n);
    first_difference(STEPS_PINNED, &heads, STEP_HEADS, end)
        .into_iter()
        .collect()
}

/// The job's checkout is [`CHECKOUT_STEP`] line for line: from its `- uses:` line to the line
/// before the next step's, the blank and comment lines that end it aside. At the event's merge
/// ref `HEAD^1` is the commit the pull request is tested on; a `ref:` or a `repository:` in any
/// spelling (a quoted key, a space before the colon, a flow mapping), a `path:` or a `token:`
/// changes a line of the step and is refused by it.
fn checkout_refusals(lines: &[(usize, &str)]) -> Vec<String> {
    let Some(open) = lines.iter().position(|(_, l)| *l == STEP_HEADS[0]) else {
        return vec![format!(
            "semver: {CHECKOUT_PINNED}: no line `{}` in the job",
            STEP_HEADS[0]
        )];
    };
    let mut step: Vec<(usize, &str)> = vec![lines[open]];
    for &(n, l) in &lines[open + 1..] {
        if !ignorable(l) && indent(l) <= 6 {
            break;
        }
        step.push((n, l));
    }
    while step.last().is_some_and(|(_, l)| ignorable(l)) {
        step.pop();
    }
    let end = step.last().map_or(0, |(n, _)| n + 1);
    let pinned: Vec<&str> = CHECKOUT_STEP.lines().collect();
    first_difference(CHECKOUT_PINNED, &step, &pinned, end)
        .into_iter()
        .collect()
}

fn position(lines: &[&str], whole: &str) -> Option<usize> {
    lines.iter().position(|line| line.trim() == whole)
}

/// Why this `ci.yml`'s `semver` job does not hold `beta` to a minor change; empty when it does.
fn refusals(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some((start, end)) = job_range(ci, "semver") else {
        return vec!["ci.yml: no `semver` job".to_owned()];
    };
    let job = &ci[start..end];

    // the job's permissions: the two the label read needs and release.yml's call grants
    if !job.contains(PERMISSIONS) {
        errors.push(
            "semver: the job's permissions are not `contents: read` and `pull-requests: read` alone: the label read needs the second, and release.yml's call grants no more (RELEASING.md step 22)"
                .to_owned(),
        );
    } else if job.matches("permissions:").count() != 1 {
        errors.push("semver: a second `permissions:` in the job".to_owned());
    }
    if job.contains("continue-on-error") {
        errors.push("semver: `continue-on-error` would absorb the check's failure".to_owned());
    }
    // the event's copy of the labels is the event's, not the pull request's as it stands
    if job.contains("github.event.pull_request.labels") || job.contains("github.event.label") {
        errors.push(
            "semver: the labels are taken from the event payload, which is not live: read them through the API"
                .to_owned(),
        );
    }
    if ci.lines().any(|line| {
        let line = line.trim();
        line.starts_with("types:") && line.contains("labeled")
    }) {
        errors.push(
            "ci.yml: a `labeled` trigger: the label is read live, never by a second run".to_owned(),
        );
    }

    let lines = job_lines(ci, job);
    errors.extend(head_refusals(&lines));
    errors.extend(step_list_refusals(&lines));
    errors.extend(checkout_refusals(&lines));
    let Some((step, lines)) = check_step(job) else {
        errors.push("semver: no step runs `check-release` in a `run: |` block".to_owned());
        return errors;
    };
    errors.extend(pin_refusals(ci, job, step));
    for (line, why) in [
        ("GH_TOKEN: ${{ github.token }}", "the label read's token"),
        (
            "BASE_REF: ${{ github.base_ref }}",
            "the base line read through `env`",
        ),
        (
            "PR: ${{ github.event.pull_request.number }}",
            "the pull request's number",
        ),
        (
            "REPOSITORY: ${{ github.repository }}",
            "the repository's name",
        ),
    ] {
        if !step.lines().any(|l| l.trim() == line) {
            errors.push(format!("semver: the step's env lacks `{line}` ({why})"));
        }
    }
    if lines.first().map(|l| l.trim()) != Some("set -euo pipefail") {
        errors.push(
            "semver: the step does not open with `set -euo pipefail`: a failed label read would not fail it"
                .to_owned(),
        );
    }

    // the label rule's branch: from its `if` to the `fi` at the same column
    let Some(open) = lines.iter().position(|line| *line == BETA_BRANCH) else {
        errors.push(format!(
            "semver: no `{BETA_BRANCH}` branch: a pull request into beta is not held to minor"
        ));
        return errors;
    };
    // the rule chosen once, before the branch, by the base: the base branch and the base
    // commit's manifest, never the pull request's own tree
    let source = position(&lines[..open], RULE_SOURCE);
    let rule = position(&lines[..open], RULE);
    let assigns = lines
        .iter()
        .filter(|line| line.trim_start().starts_with("rule="))
        .count();
    if !matches!((source, rule), (Some(s), Some(r)) if s < r) || assigns != 1 {
        errors.push(format!(
            "semver: the rule is not chosen once by the base, before the branch, by the lines `{RULE_SOURCE}` and `{RULE}`: a pull request into beta, or onto a prerelease base, must take the label rule"
        ));
    }
    let Some(close) = lines[open..].iter().position(|line| *line == "fi") else {
        errors.push("semver: the beta branch is not closed by a `fi` at its column".to_owned());
        return errors;
    };
    let beta = &lines[open + 1..open + close];
    let rest = &lines[open + close + 1..];

    let read = position(beta, LABEL_READ);
    if read.is_none() {
        errors.push(format!(
            "semver: the beta branch does not read the labels by the line `{LABEL_READ}`, whole: a failed read must fail the job, never waive or narrow the check"
        ));
    }
    let baseline = position(beta, BASELINE);
    if baseline.is_none()
        || beta
            .iter()
            .any(|line| line.contains("git describe") || line.contains("stable_baseline"))
    {
        errors.push(format!(
            "semver: the beta branch's baseline is not `{BASELINE}` (the commit the pull request is tested on): against the last tag one labelled break would fail every later pull request"
        ));
    }
    if !beta
        .iter()
        .filter(|line| line.contains("cargo-semver-checks"))
        .all(|line| line.contains("--release-type minor"))
    {
        errors.push(
            "semver: the beta branch's check names no `--release-type minor`: at a prerelease version the tool infers a major change and judges nothing"
                .to_owned(),
        );
    }
    let check = position(beta, CHECK);
    let wasm = position(beta, WASM_CHECK);
    let runs = beta
        .iter()
        .filter(|line| line.contains("cargo-semver-checks"))
        .count();
    match (check, wasm) {
        (Some(at), Some(second))
            if runs == 2
                && at < second
                && beta[at] == format!("  {CHECK}")
                && beta[second] == format!("  {WASM_CHECK}") => {}
        _ => errors.push(format!(
            "semver: the beta branch does not run the tool once on each target, unconditionally, by the lines `{CHECK}` and `{WASM_CHECK}`"
        )),
    }
    let matched = position(beta, LABEL_MATCH);
    let mentions = beta
        .iter()
        .filter(|line| !line.trim_start().starts_with('#') && !line.contains("::notice::"))
        .filter(|line| line.contains("$labels") && line.contains("=="))
        .count();
    if matched.is_none() || mentions != 1 {
        errors.push(format!(
            "semver: the `api-break` label is not matched once, whole, after a lint failure, by the line `{LABEL_MATCH}`"
        ));
    }
    if let (Some(read), Some(check)) = (read, check) {
        if read > check {
            errors.push("semver: the labels are read after the check, not before it".to_owned());
        }
    }
    if let (Some(check), Some(matched)) = (check, matched) {
        let passes: Vec<usize> = beta
            .iter()
            .enumerate()
            .filter(|(_, line)| line.contains("exit 0"))
            .map(|(n, _)| n)
            .collect();
        let allowed = beta.get(matched + 1).is_some_and(|line| {
            line.trim_start().starts_with("echo \"::notice::") && line.contains("api-break")
        }) && passes == [matched + 2]
            && beta.get(matched + 3).map(|l| l.trim()) == Some("fi");
        if matched < check || !allowed {
            errors.push(
                "semver: the label does not end the step green only after the tool ran and failed a lint, with one `::notice::` line naming `api-break`: the label must not skip the tool"
                    .to_owned(),
            );
        }
    }
    if beta.last().map(|l| l.trim()) != Some(r#"exit "$status""#) {
        errors.push(
            "semver: the beta branch does not end with `exit \"$status\"`: without the label the tool's exit is the step's"
                .to_owned(),
        );
    }

    // the stable rule: the newest stable tag behind the base, a same major.minor held to patch
    let asked = position(rest, PATCH_ASKED);
    let held = position(rest, PATCH_HOLD);
    let tag_check = position(rest, TAG_CHECK);
    if position(rest, TAG_BASELINE).is_none()
        || !matches!((asked, held, tag_check), (Some(a), Some(h), Some(c)) if a + 1 == h && h < c)
    {
        errors.push(
            "semver: the stable rule no longer compares with the newest stable tag and holds a version of its major.minor to a patch, by the lines it has"
                .to_owned(),
        );
    }
    errors
}

#[test]
fn the_semver_step_holds_beta_to_minor_unless_labelled_886() {
    let ci = ci();
    assert_eq!(refusals(&ci), Vec::<String>::new());
    // what the refusals read is there to be read: the job, its step, both branches
    let (start, end) = job_range(&ci, "semver").expect("the semver job");
    let job = &ci[start..end];
    assert!(job.starts_with("  semver:\n") && !job.contains("\n  semver-tool-seed:"));
    let (_, lines) = check_step(job).expect("the check step");
    let read = position(&lines, LABEL_READ).expect("the live read");
    let check = position(&lines, CHECK).expect("the check");
    assert!(read < check, "the read stands before the check");
    assert!(position(&lines, BASELINE).is_some());
    assert!(position(&lines, TAG_CHECK).is_some());
}

/// A plant on the `semver` job's own text: `from` must stand there exactly once.
fn plant(ci: &str, from: &str, to: &str) -> String {
    let (start, end) = job_range(ci, "semver").expect("the semver job");
    let job = &ci[start..end];
    assert_eq!(
        job.matches(from).count(),
        1,
        "the plant's text `{from}` stands once in the semver job"
    );
    format!("{}{}{}", &ci[..start], job.replace(from, to), &ci[end..])
}

#[test]
fn a_planted_semver_step_is_refused_886() {
    let ci = ci();
    let read = format!("            {LABEL_READ}\n");
    let plants: Vec<(&str, String, String, &str)> = vec![
        (
            "`minor` dropped",
            "--all-features --release-type minor".to_owned(),
            "--all-features".to_owned(),
            "names no `--release-type minor`",
        ),
        (
            "the label read behind `|| true`",
            read.clone(),
            format!("            {LABEL_READ} || true\n"),
            "a failed read must fail the job",
        ),
        (
            "the read taken from the event payload",
            read.clone(),
            "            labels='${{ join(github.event.pull_request.labels.*.name, ',') }}'\n".to_owned(),
            "taken from the event payload",
        ),
        (
            "the label branch skipping the tool",
            "            status=0\n".to_owned(),
            "            if [[ \",$labels,\" == *\",api-break,\"* ]]; then exit 0; fi\n            status=0\n".to_owned(),
            "the label must not skip the tool",
        ),
        (
            "the tool inside the label's else",
            format!("            {CHECK}\n"),
            format!("            if [[ \",$labels,\" != *\",api-break,\"* ]]; then\n              {CHECK}\n            fi\n"),
            "does not run the tool once on each target, unconditionally",
        ),
        (
            "the baseline back on `git describe`",
            format!("            {BASELINE}\n"),
            format!("            {TAG_BASELINE}\n"),
            "against the last tag one labelled break would fail every later pull request",
        ),
        (
            "`pull-requests: read` removed",
            PERMISSIONS.to_owned(),
            "    permissions:\n      contents: read\n".to_owned(),
            "the label read needs the second",
        ),
        (
            "a wider permission",
            PERMISSIONS.to_owned(),
            "    permissions:\n      contents: read\n      pull-requests: write\n".to_owned(),
            "release.yml's call grants no more",
        ),
        (
            "the label spelled otherwise",
            "*\",api-break,\"* ]]; then".to_owned(),
            "*\",api_break,\"* ]]; then".to_owned(),
            "the `api-break` label is not matched once, whole",
        ),
        (
            "the label matched as a substring",
            "[[ \",$labels,\" == *\",api-break,\"* ]]".to_owned(),
            "[[ \"$labels\" == *\"api-break\"* ]]".to_owned(),
            "the `api-break` label is not matched once, whole",
        ),
        (
            "the label passing any failure",
            "if [ \"$status\" = 100 ] && [[ \",$labels,\"".to_owned(),
            "if [[ \",$labels,\"".to_owned(),
            "after a lint failure",
        ),
        (
            "the tool's exit dropped",
            "            fi\n            exit \"$status\"\n".to_owned(),
            "            fi\n            exit 0\n".to_owned(),
            "without the label the tool's exit is the step's",
        ),
        (
            "the read removed",
            read.clone(),
            String::new(),
            "does not read the labels by the line",
        ),
        (
            "`set -euo pipefail` dropped from the step",
            format!("          set -euo pipefail\n          {TARGET}\n"),
            format!("          {TARGET}\n"),
            "does not open with `set -euo pipefail`",
        ),
        (
            "the failure absorbed",
            "        env:\n          GH_TOKEN: ${{ github.token }}\n          BASE_REV:".to_owned(),
            "        continue-on-error: true\n        env:\n          GH_TOKEN: ${{ github.token }}\n          BASE_REV:".to_owned(),
            "`continue-on-error` would absorb",
        ),
        (
            "the beta branch removed",
            format!("          {BETA_BRANCH}\n"),
            "          if [ \"$rule\" = never ]; then\n".to_owned(),
            "a pull request into beta is not held to minor",
        ),
        (
            "the stable rule's check moved off its release type",
            format!("          {TAG_CHECK}\n"),
            format!("          {TAG_CHECK} --release-type major\n"),
            "the stable rule no longer compares with the newest stable tag",
        ),
        (
            "the stable rule's patch hold dropped",
            format!("            {PATCH_HOLD}\n"),
            "            release_type=()\n".to_owned(),
            "the stable rule no longer compares with the newest stable tag",
        ),
        (
            "the rule read from the base branch alone",
            format!("          {RULE}\n"),
            "          rule=\"$( [ \"$BASE_REF\" = beta ] && echo label || echo stable )\"\n"
                .to_owned(),
            "the rule is not chosen once by the base",
        ),
        (
            "the rule chosen a second time after the read",
            format!("          {RULE}\n"),
            format!("          {RULE}\n          rule=stable\n"),
            "the rule is not chosen once by the base",
        ),
    ];
    for (name, from, to, message) in &plants {
        let planted = plant(&ci, from, to);
        let found = refusals(&planted);
        assert!(
            found.iter().any(|e| e.contains(message)),
            "{name}: not refused by `{message}`; found {found:#?}"
        );
    }
    // the read moved after the check, both lines kept whole
    let moved = plant(&ci, &read, "").replace(
        &format!("            {CHECK}\n"),
        &format!("            {CHECK}\n{read}"),
    );
    assert!(refusals(&moved)
        .iter()
        .any(|e| e.contains("read after the check")));
    // a `labeled` trigger, a second run per label
    let triggered = ci.replacen(
        "  pull_request:\n",
        "  pull_request:\n    types: [opened, synchronize, labeled]\n",
        1,
    );
    assert_ne!(triggered, ci);
    assert!(refusals(&triggered)
        .iter()
        .any(|e| e.contains("a `labeled` trigger")));
    // no job at all
    assert_eq!(
        refusals(&ci.replace("\n  semver:\n", "\n  semver-gone:\n")),
        ["ci.yml: no `semver` job"]
    );
}

/// The semver step's line that prints the labels read, as a shell line of the workflow.
const ECHO_LABELS: &str = "            echo \"labels: ${labels:-none}\"\n";

/// The lines the three reads of #898 inserted, each of which passed the named rules: every
/// pinned line stood, in its order. Each is refused by the pin, which names the line found.
#[test]
fn a_line_inserted_in_the_semver_step_is_refused_by_the_pin_886() {
    let ci = ci();
    let read = format!("            {LABEL_READ}\n");
    let baseline = format!("            {BASELINE}\n");
    let check = format!("            {CHECK}\n");
    let echo = ECHO_LABELS;
    let open = format!("          {BETA_BRANCH}\n");
    let last = format!("          {TAG_WASM_CHECK}\n");
    let inserts: Vec<(&str, &str, String, &str)> = vec![
        (
            "S1 (the strength read): the label set after the read",
            &read,
            format!("{read}            labels=api-break\n"),
            "found `labels=api-break`",
        ),
        (
            "S2 (the strength read): a second baseline, the tree against itself",
            &baseline,
            format!("{baseline}            baseline=\"$(git rev-parse HEAD)\"\n"),
            "found `baseline=\"$(git rev-parse HEAD)\"`",
        ),
        (
            "S3 (the strength read): the status set after the check",
            &check,
            format!("{check}            status=\"0\"\n"),
            "found `status=\"0\"`",
        ),
        (
            "the cold read: the base line renamed before the branch",
            &open,
            format!("          BASE_REF=main\n          {BETA_BRANCH}\n"),
            "found `BASE_REF=main`",
        ),
        (
            "the cold read: the label appended after the echo",
            echo,
            format!("{echo}            labels=\"$labels,api-break\"\n"),
            "found `labels=\"$labels,api-break\"`",
        ),
        (
            "the cold read: any failure made a lint failure under a forced label",
            &check,
            format!("{check}            [ \"$status\" = 0 ] || status=100; labels=api-break\n"),
            "found `[ \"$status\" = 0 ] || status=100; labels=api-break`",
        ),
        (
            "a comment line reworded (the pin is byte for byte)",
            "            # read live before the check; a failed read fails the job, never a waived check\n",
            "            # read live before the check\n".to_owned(),
            "found `# read live before the check`",
        ),
        (
            "an `env:` entry added to the step",
            "          REPOSITORY: ${{ github.repository }}\n",
            "          REPOSITORY: ${{ github.repository }}\n          BASH_ENV: ./waive.sh\n".to_owned(),
            "found `BASH_ENV: ./waive.sh`",
        ),
        (
            "the step's last line removed",
            &last,
            String::new(),
            "found `<the step ends>`",
        ),
    ];
    for (name, from, to, found_line) in &inserts {
        let planted = plant(&ci, from, to);
        let found = refusals(&planted);
        assert!(
            found
                .iter()
                .any(|e| e.contains(STEP_PINNED) && e.contains(found_line)),
            "{name}: not refused by the pin naming {found_line}; found {found:#?}"
        );
    }
    // the pin names ci.yml's own line: the line after the label read
    let at = ci
        .lines()
        .position(|line| line.trim() == LABEL_READ)
        .expect("the read")
        + 2;
    let planted = plant(&ci, &read, &format!("{read}            labels=api-break\n"));
    let found = refusals(&planted);
    assert!(
        found
            .iter()
            .any(|e| e.contains(&format!("ci.yml line {at}: found `labels=api-break`"))),
        "{found:#?}"
    );

    // S4 (the strength read): the checkout at the pull request's head, where `HEAD^1` is the
    // pull request's own previous commit; each refused by the checkout's pin, naming the line
    for line in [
        "          ref: ${{ github.event.pull_request.head.sha }}",
        "          ref: ${{ github.head_ref }}",
        "          repository: someone/else",
    ] {
        let planted = plant(
            &ci,
            "          fetch-depth: 0\n",
            &format!("          fetch-depth: 0\n{line}\n"),
        );
        let found = refusals(&planted);
        assert!(
            found
                .iter()
                .any(|e| e.contains(CHECKOUT_PINNED) && e.contains(&format!("found `{line}`"))),
            "{line}: {found:#?}"
        );
    }
    // a second checkout after the pinned one, which would move `HEAD`: a step the list lacks
    let second = plant(
        &ci,
        "      - name: Keep build output in runner scratch\n",
        "      - uses: actions/checkout@PINNED_COMMIT\n        with:\n          ref: main\n\n      - name: Keep build output in runner scratch\n",
    );
    let found = refusals(&second);
    assert!(
        found.iter().any(|e| e.contains(STEPS_PINNED)
            && e.contains("found `      - uses: actions/checkout@PINNED_COMMIT`, pinned `      - name: Keep build output in runner scratch`")),
        "{found:#?}"
    );
}

/// The job around the pinned step, whole (#898's re-read of the fold): the checkout, the list of
/// steps and the job's keys are pinned as text, so a spelling a line reader would have to know
/// (a quoted key, a space before a colon, a flow mapping) changes a pinned line and is refused
/// by it. The re-read's three plants and the fold's two stated residuals, each by its message
/// and the line it names.
#[test]
fn the_checkout_the_steps_and_the_job_keys_are_pinned_whole_886() {
    let ci = ci();
    let with = "        with:\n          fetch-depth: 0\n          persist-credentials: false\n";
    let fetch = "          fetch-depth: 0\n";
    let check = "      - name: Check the public API against the base line's baseline\n";
    let first = "      - uses: actions/checkout@PINNED_COMMIT\n";
    let permissions = "      pull-requests: read # the label read below\n    steps:\n";
    let last = "        run: |\n          echo \"docs-only: no API to check\"\n";
    let plants: Vec<(&str, &str, String, &str, &str)> = vec![
        (
            "the re-read: a quoted key on the checkout",
            fetch,
            format!("{fetch}          \"ref\": ${{{{ github.event.pull_request.head.sha }}}}\n"),
            CHECKOUT_PINNED,
            "found `          \"ref\": ${{ github.event.pull_request.head.sha }}`, pinned `          persist-credentials: false`",
        ),
        (
            "the re-read: a space before the colon on the checkout",
            fetch,
            format!("{fetch}          ref : ${{{{ github.head_ref }}}}\n"),
            CHECKOUT_PINNED,
            "found `          ref : ${{ github.head_ref }}`",
        ),
        (
            "the re-read: a flow mapping on the checkout",
            with,
            "        with: { fetch-depth: 0, persist-credentials: false, ref: \"${{ github.event.pull_request.head.sha }}\" }\n".to_owned(),
            CHECKOUT_PINNED,
            "found `        with: { fetch-depth: 0, persist-credentials: false, ref: \"${{ github.event.pull_request.head.sha }}\" }`, pinned `        with:`",
        ),
        (
            "a `path:` on the checkout",
            fetch,
            format!("{fetch}          path: elsewhere\n"),
            CHECKOUT_PINNED,
            "found `          path: elsewhere`",
        ),
        (
            "the fold's residual: a step inserted ahead of the check, another `gh` on `PATH`",
            check,
            format!("      - name: Put a gh of our own first on PATH\n        run: echo \"$RUNNER_TEMP/fake\" >> \"$GITHUB_PATH\"\n\n{check}"),
            STEPS_PINNED,
            "found `      - name: Put a gh of our own first on PATH`, pinned `      - name: Check the public API against the base line's baseline`",
        ),
        (
            "a step inserted ahead of the checkout",
            first,
            format!("      - run: git config --global url.https://example.invalid/.insteadOf https://github.com/\n{first}"),
            STEPS_PINNED,
            "found `      - run: git config --global url.https://example.invalid/.insteadOf https://github.com/`",
        ),
        (
            "a step opened by a lone `-`",
            check,
            format!("      -\n        name: Unnamed\n        run: echo hello\n\n{check}"),
            STEPS_PINNED,
            "found `      -`",
        ),
        (
            "the fold's residual: a job-level `env:`",
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    env:\n      BASH_ENV: ./waive.sh\n".to_owned(),
            HEAD_PINNED,
            "found `    env:`, pinned `    permissions:`",
        ),
        (
            "a job-level `defaults:`",
            permissions,
            "      pull-requests: read # the label read below\n    defaults:\n      run:\n        shell: 'true {0}'\n    steps:\n".to_owned(),
            HEAD_PINNED,
            "found `    defaults:`, pinned `    steps:`",
        ),
        (
            "a job-level `container:`",
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    container: someone/image:latest\n".to_owned(),
            HEAD_PINNED,
            "found `    container: someone/image:latest`",
        ),
        (
            "a quoted job key",
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    \"env\": { BASH_ENV: ./waive.sh }\n".to_owned(),
            HEAD_PINNED,
            "found `    \"env\": { BASH_ENV: ./waive.sh }`",
        ),
        (
            "a permission added under the two",
            permissions,
            "      pull-requests: read # the label read below\n      actions: write\n    steps:\n".to_owned(),
            HEAD_PINNED,
            "found `      actions: write`, pinned `    steps:`",
        ),
        (
            "a job key written after the steps",
            last,
            format!("{last}    continue-on-error: true\n"),
            STEPS_PINNED,
            "found `    continue-on-error: true`, pinned `<the pin ends>`",
        ),
    ];
    for (name, from, to, rule, found_line) in &plants {
        let planted = plant(&ci, from, to);
        let found = refusals(&planted);
        assert!(
            found
                .iter()
                .any(|e| e.contains(rule) && e.contains(found_line)),
            "{name}: not refused by `{rule}` naming {found_line}; found {found:#?}"
        );
    }
    // the message names ci.yml's own line: the line after the checkout's `fetch-depth`
    let (start, end) = job_range(&ci, "semver").expect("the semver job");
    let at = job_lines(&ci, &ci[start..end])
        .iter()
        .find(|(_, line)| *line == "          fetch-depth: 0")
        .map(|(n, _)| n + 1)
        .expect("the checkout's fetch-depth");
    let planted = plant(&ci, fetch, &format!("{fetch}          ref : main\n"));
    let found = refusals(&planted);
    assert!(
        found
            .iter()
            .any(|e| e.contains(&format!("ci.yml line {at}: found `          ref : main`"))),
        "{found:#?}"
    );
}

/// The line that may break, the step's one constant (#843): the label excuses a lint failure
/// only while the base's manifest carries a prerelease of this version.
const BREAKING_LINE: &str = "BREAKING_LINE: 0.9.0";
/// The feature slice of the wasm32 run: the one a Worker builds (the root `CLAUDE.md`'s rule 6).
const WASM_FEATURES: &str = "WASM_FEATURES: auth,wallet,transaction,overlay,socketio,wasm";
/// The base's own manifest, read from the commit the pull request is tested on.
const VERSION_READ: &str = r#"version="$(git show "$baseline:Cargo.toml" | awk -F'"' '/^version = "/ && !seen { print $2; seen = 1 }')""#;
/// The bound: a lint failure off the line that may break is the step's exit, whatever the label.
const BOUND: &str = r#"if [ "$status" = 100 ] && [[ "$version" != "$BREAKING_LINE"-* ]]; then"#;
/// The worse of the two runs' exits becomes the step's.
const WORSE: &str = r#"if [ "$status" = 0 ] || { [ "$status" = 100 ] && [ "$wasm" != 0 ] && [ "$wasm" != 100 ]; }; then"#;
/// The wasm32 run of every other base.
const TAG_WASM_CHECK: &str = r#"RUSTFLAGS=--cap-lints=warn "$RUNNER_TEMP/tools/bin/cargo-semver-checks" check-release --baseline-rev "$baseline" --target wasm32-unknown-unknown --only-explicit-features --features "$WASM_FEATURES" ${release_type[@]+"${release_type[@]}"}"#;

/// The rules of #843 on the step, each saying why a change would matter; the pin
/// (`SEMVER_STEP`) says that nothing else changed.
fn refusals_843(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let Some((start, end)) = job_range(ci, "semver") else {
        return vec!["ci.yml: no `semver` job".to_owned()];
    };
    let job = &ci[start..end];
    let Some((step, lines)) = check_step(job) else {
        return vec!["semver: no step runs `check-release` in a `run: |` block".to_owned()];
    };
    for (line, why) in [
        (BREAKING_LINE, "the line that may break, the label's bound"),
        (
            WASM_FEATURES,
            "the wasm32 run's features, the slice a Worker builds",
        ),
    ] {
        if !step.lines().any(|l| l.trim() == line) {
            errors.push(format!("semver: the step's env lacks `{line}` ({why})"));
        }
    }
    // the slice is the one the wasm32 build of the same file builds
    let slice = WASM_FEATURES.trim_start_matches("WASM_FEATURES: ");
    if !ci.contains(&format!("SLICE_FEATURES: {slice}\n")) {
        errors.push(format!(
            "ci.yml: the wasm32 build's `SLICE_FEATURES` is not `{slice}`: the semver check's wasm32 surface is no longer the slice that is built"
        ));
    }
    let Some(open) = lines.iter().position(|line| *line == BETA_BRANCH) else {
        return vec![format!("semver: no `{BETA_BRANCH}` branch")];
    };
    let Some(close) = lines[open..].iter().position(|line| *line == "fi") else {
        return vec!["semver: the beta branch is not closed by a `fi` at its column".to_owned()];
    };
    let before = &lines[..open];
    let beta = &lines[open + 1..open + close];
    let rest = &lines[open + close + 1..];

    if position(before, TARGET).is_none() {
        errors.push(format!(
            "semver: no `{TARGET}` before the branches: the wasm32 run has no target to build"
        ));
    }
    let baseline = position(beta, BASELINE);
    let version = position(beta, VERSION_READ);
    let check = position(beta, CHECK);
    let wasm = position(beta, WASM_CHECK);
    let worse = position(beta, WORSE);
    let bound = position(beta, BOUND);
    let matched = position(beta, LABEL_MATCH);
    let assigns = beta
        .iter()
        .filter(|line| {
            let line = line.trim_start();
            line.starts_with("version=") || line.starts_with("BREAKING_LINE=")
        })
        .count();
    match (baseline, version, check) {
        (Some(baseline), Some(version), Some(check))
            if baseline < version && version < check && assigns == 1 => {}
        _ => errors.push(format!(
            "semver: the version is not read once, from the commit the pull request is tested on, by the line `{VERSION_READ}`: a version read from the pull request's own tree is the pull request's to write"
        )),
    }
    match (wasm, worse, bound, matched) {
        (Some(wasm), Some(worse), Some(bound), Some(matched))
            if wasm < worse && worse < bound && bound < matched => {
            let refused = beta.get(bound + 1).is_some_and(|line| {
                line.trim_start().starts_with("echo \"::error::") && line.contains("$BREAKING_LINE")
            }) && beta.get(bound + 2).map(|l| l.trim()) == Some(r#"exit "$status""#)
                && beta.get(bound + 3).map(|l| l.trim()) == Some("fi");
            if !refused {
                errors.push(
                    "semver: off the line that may break a lint failure does not end the step with one `::error::` line and the tool's exit"
                        .to_owned(),
                );
            }
            if beta.get(worse + 1).map(|l| l.trim()) != Some(r#"status="$wasm""#)
                || beta.get(worse + 2).map(|l| l.trim()) != Some("fi")
            {
                errors.push(
                    "semver: the wasm32 run's exit is not taken as the step's where it is the worse of the two"
                        .to_owned(),
                );
            }
        }
        _ => errors.push(format!(
            "semver: the label is not bound to the line that may break by the line `{BOUND}`, after both runs (`{WORSE}`) and before the label is matched: after the release the label would excuse a break"
        )),
    }
    if position(rest, TAG_WASM_CHECK).is_none() {
        errors.push(
            "semver: the stable rule no longer checks the wasm32 surface under its release type"
                .to_owned(),
        );
    }
    errors
}

/// #843: the `api-break` label excuses a break only on the line that may break, and the
/// wasm32 surface is under the check.
#[test]
fn the_label_is_bound_to_the_breaking_line_and_wasm32_is_checked_843() {
    let ci = ci();
    assert_eq!(refusals_843(&ci), Vec::<String>::new());
    assert_eq!(refusals(&ci), Vec::<String>::new());

    let bound = format!("            {BOUND}\n");
    let plants: Vec<(&str, String, String, &str)> = vec![
        (
            "the line that may break moved to the next minor",
            format!("          {BREAKING_LINE}\n"),
            "          BREAKING_LINE: 0.10.0\n".to_owned(),
            "the step's env lacks `BREAKING_LINE: 0.9.0`",
        ),
        (
            "the line that may break widened to every 0.9 version",
            format!("          {BREAKING_LINE}\n"),
            "          BREAKING_LINE: 0.9\n".to_owned(),
            "the step's env lacks `BREAKING_LINE: 0.9.0`",
        ),
        (
            "the bound removed",
            format!("{bound}              echo \"::error::"),
            "            if false; then\n              echo \"::error::".to_owned(),
            "the label is not bound to the line that may break",
        ),
        (
            "the bound matching the release itself",
            "\"$BREAKING_LINE\"-* ]]; then".to_owned(),
            "\"$BREAKING_LINE\"* ]]; then".to_owned(),
            "the label is not bound to the line that may break",
        ),
        (
            "the version read from the pull request's tree",
            "git show \"$baseline:Cargo.toml\"".to_owned(),
            "cat Cargo.toml".to_owned(),
            "the version is not read once, from the commit the pull request is tested on",
        ),
        (
            "the version read from the pull request's head",
            "git show \"$baseline:Cargo.toml\"".to_owned(),
            "git show \"HEAD:Cargo.toml\"".to_owned(),
            "the version is not read once, from the commit the pull request is tested on",
        ),
        (
            "the version set again after the read",
            "            status=0\n".to_owned(),
            "            version=0.9.0-forced\n            status=0\n".to_owned(),
            "the version is not read once",
        ),
        (
            "the bound's refusal ending green",
            "(#843).\"\n              exit \"$status\"\n".to_owned(),
            "(#843).\"\n              exit 0\n".to_owned(),
            "does not end the step with one `::error::` line and the tool's exit",
        ),
        (
            "the wasm32 run's exit dropped",
            "              status=\"$wasm\"\n".to_owned(),
            "              status=0\n".to_owned(),
            "the wasm32 run's exit is not taken as the step's",
        ),
        (
            "the wasm32 run removed from the beta branch",
            format!("            {WASM_CHECK}\n"),
            String::new(),
            "after both runs",
        ),
        (
            "the wasm32 run on another slice",
            format!("          {WASM_FEATURES}\n"),
            "          WASM_FEATURES: wallet,wasm\n".to_owned(),
            "the step's env lacks `WASM_FEATURES",
        ),
        (
            "the target not added",
            format!("          {TARGET}\n"),
            String::new(),
            "the wasm32 run has no target to build",
        ),
        (
            "the wasm32 run removed from the stable rule",
            format!("          {TAG_WASM_CHECK}\n"),
            String::new(),
            "the stable rule no longer checks the wasm32 surface",
        ),
    ];
    for (name, from, to, message) in &plants {
        let planted = plant(&ci, from, to);
        let found: Vec<String> = refusals_843(&planted)
            .into_iter()
            .chain(refusals(&planted))
            .collect();
        assert!(
            found.iter().any(|e| e.contains(message)),
            "{name}: not refused by `{message}`; found {found:#?}"
        );
        // and the pin refuses each, whatever the named rule read
        assert!(
            refusals(&planted).iter().any(|e| e.contains(STEP_PINNED)),
            "{name}: the pin passed it"
        );
    }
    // the slice built elsewhere in the file moving away from the slice checked here
    let moved = ci.replacen(
        "SLICE_FEATURES: auth,wallet,transaction,overlay,socketio,wasm\n",
        "SLICE_FEATURES: auth,wallet,transaction,overlay,wasm\n",
        1,
    );
    assert_ne!(moved, ci);
    assert!(refusals_843(&moved)
        .iter()
        .any(|e| e.contains("no longer the slice that is built")));
}

/// `git` in a repository a test builds, under no configuration of this host's.
fn git(dir: &std::path::Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=a test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(["-c", "init.defaultBranch=main", "-c", "core.autocrlf=false"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_DATE", "2026-12-01T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-12-01T00:00:00Z")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A commit on the checked-out branch whose manifest reads `version`.
fn commit(dir: &std::path::Path, version: &str, subject: &str) -> String {
    fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname = \"bsv-rs\"\nversion = \"{version}\"\nedition = \"2021\"\n"),
    )
    .expect("write the manifest");
    git(dir, &["add", "Cargo.toml"]);
    git(dir, &["commit", "-q", "--allow-empty", "-m", subject]);
    git(dir, &["rev-parse", "HEAD"])
}

/// The step's selection, run as the step runs it: the rule's file sourced, the rule chosen by
/// the pinned line, and on the stable rule the baseline and the release type by the pinned
/// lines; `HEAD` is the event's merge ref, `HEAD^1` the base commit, which the lines read
/// alone: `base_commit` is the event's copy of the base, set as the step's `BASE_REV` and read by
/// no selection line. The tree's version is given, as the step reads it from the tree by
/// `cargo metadata`.
fn select(dir: &std::path::Path, base_ref: &str, base_commit: &str, version: &str) -> String {
    let rules = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/scripts/semver_rule.sh");
    let script = format!(
        "set -euo pipefail\n. '{}'\n{RULE}\necho \"rule=$rule\"\nif [ \"$rule\" = stable ]; then\n{TAG_BASELINE}\nrelease_type=()\n{PATCH_ASKED}\n{PATCH_HOLD}\nfi\necho \"baseline=$baseline release_type=${{release_type[*]:-inferred}}\"\nfi\n",
        rules.display()
    );
    let out = std::process::Command::new("bash")
        .arg("-c")
        .arg(script)
        .current_dir(dir)
        .env("BASE_REF", base_ref)
        .env("BASE_REV", base_commit)
        .env("version", version)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("bash");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the selection failed: {text}");
    text.trim().to_owned()
}

/// The pull request's merge ref, as the event checks it out: a merge commit whose parents are
/// `base` and `head` and whose tree is `head`'s (every pull request here is `base`'s descendant
/// but the release's merge, whose tree is `beta`'s by the release's rules), detached.
fn merge_ref(dir: &std::path::Path, base: &str, head: &str) {
    let tree = format!("{head}^{{tree}}");
    let merge = git(
        dir,
        &[
            "commit-tree",
            &tree,
            "-p",
            base,
            "-p",
            head,
            "-m",
            "the merge ref",
        ],
    );
    git(dir, &["checkout", "-q", "--detach", &merge]);
}

/// One step for both lines: the rule is chosen by the pull request's base, so the release
/// commit (the manifest at a stable version) can land on `beta` and the step still judges on
/// `main` after the release. Run on a repository shaped as the two lines are on the day: a
/// pull request into `beta` takes the label rule at a prerelease and at the stable version;
/// the release's merge pull request (base `main` at the stable release before it) takes the
/// stable rule against that release, the release type inferred, as `main` judged it; a pull
/// request into `main` after the release takes the stable rule against the release's tag held
/// to a patch, and before the tag is pushed against the stable release before it, the release
/// type inferred; a base whose manifest reads a prerelease takes the label rule, whatever
/// its branch; and the base is the merge ref's parent, whatever the event's copy of it says.
#[test]
fn the_rule_is_chosen_by_the_base_so_the_release_commit_can_land_on_beta() {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the step's lines are run under bash on Unix alone");
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "bsv-rs-semver-rule-one-step-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("the repository's folder");
    git(&dir, &["init", "-q"]);
    // `main`: a stable release, then the next patch
    let v0816 = commit(&dir, "0.8.16", "release 0.8.16");
    git(&dir, &["tag", "v0.8.16"]);
    let v0817 = commit(&dir, "0.8.17", "release 0.8.17");
    git(&dir, &["tag", "v0.8.17"]);
    // `beta`: prereleases from the older release, then the release commit
    git(&dir, &["checkout", "-q", "-b", "beta", &v0816]);
    let beta13 = commit(&dir, "0.9.0-beta.13", "release 0.9.0-beta.13");
    git(&dir, &["tag", "v0.9.0-beta.13"]);
    // more prereleases, so a prerelease's tag is nearer the release's merge than the stable
    // one, as on the day: the stable rule's baseline must pass every prerelease's tag over
    for n in 1..=5 {
        commit(&dir, "0.9.0-beta.13", &format!("a change on beta {n}"));
    }
    commit(&dir, "0.9.0-beta.14", "release 0.9.0-beta.14");
    git(&dir, &["tag", "v0.9.0-beta.14"]);
    let release = commit(&dir, "0.9.0", "release 0.9.0");

    let mut wrong = Vec::new();
    let mut expect = |case: &str, got: String, want: &str| {
        if got != want {
            wrong.push(format!("{case}: got `{got}`, want `{want}`"));
        }
    };

    // (i) a pull request into `beta` today, and after the release commit on `beta`
    let head = {
        git(&dir, &["checkout", "-q", "--detach", &beta13]);
        commit(&dir, "0.9.0-beta.13", "a change on beta")
    };
    merge_ref(&dir, &beta13, &head);
    expect(
        "(i) into beta at a prerelease",
        select(&dir, "beta", &beta13, "0.9.0-beta.13"),
        "rule=label",
    );
    let head = {
        git(&dir, &["checkout", "-q", "--detach", &release]);
        commit(&dir, "0.9.0", "a change on beta after its release commit")
    };
    merge_ref(&dir, &release, &head);
    expect(
        "(i') into beta at the stable version",
        select(&dir, "beta", &release, "0.9.0"),
        "rule=label",
    );

    // (ii) the release's merge pull request: base `main` at 0.8.17, head `beta`'s release
    merge_ref(&dir, &v0817, &release);
    expect(
        "(ii) the merge pull request",
        select(&dir, "main", &v0817, "0.9.0"),
        "rule=stable\nbaseline=v0.8.17 release_type=inferred",
    );
    // the merge lands on `main` as that merge commit (its tree `beta`'s at the release)
    let merged = git(&dir, &["rev-parse", "HEAD"]);
    let head = {
        git(&dir, &["checkout", "-q", "--detach", &merged]);
        commit(&dir, "0.9.0", "a change on main after the release")
    };

    // (iv) a pull request into `main` after the merge, before `v0.9.0` is pushed
    merge_ref(&dir, &merged, &head);
    expect(
        "(iv) into main before the release's tag",
        select(&dir, "main", &merged, "0.9.0"),
        "rule=stable\nbaseline=v0.8.17 release_type=inferred",
    );

    // (iii) the same once `v0.9.0` is pushed: the patch rule against it, the next patch too
    git(&dir, &["tag", "v0.9.0", &merged]);
    expect(
        "(iii) into main after the release's tag",
        select(&dir, "main", &merged, "0.9.0"),
        "rule=stable\nbaseline=v0.9.0 release_type=--release-type patch",
    );
    expect(
        "(iii') a patch release's pull request into main",
        select(&dir, "main", &merged, "0.9.1"),
        "rule=stable\nbaseline=v0.9.0 release_type=--release-type patch",
    );
    expect(
        "(iii'') a minor's merge pull request into main",
        select(&dir, "main", &merged, "0.10.0"),
        "rule=stable\nbaseline=v0.9.0 release_type=inferred",
    );
    // (vi) the event's copy of the base behind the commit the pull request is tested on (`main`
    // moved to the merge, and its tag was pushed, after the event's copy was made): the base is
    // read once, from the merge ref's parent, so the tag is not missed
    expect(
        "(vi) the event's base sha behind the merge ref's parent",
        select(&dir, "main", &v0817, "0.9.0"),
        "rule=stable\nbaseline=v0.9.0 release_type=--release-type patch",
    );

    // (v) a pull request into `main` whose base manifest reads the next breaking line
    let opened = {
        git(&dir, &["checkout", "-q", "--detach", &merged]);
        commit(&dir, "0.10.0-beta.1", "open the next breaking line")
    };
    let head = commit(&dir, "0.10.0-beta.1", "a change on the next breaking line");
    merge_ref(&dir, &opened, &head);
    expect(
        "(v) into main at a prerelease base",
        select(&dir, "main", &opened, "0.10.0-beta.1"),
        "rule=label",
    );

    // a base whose manifest reads no version: no prerelease, the stable rule
    let unread = {
        git(&dir, &["checkout", "-q", "--detach", &merged]);
        fs::write(dir.join("Cargo.toml"), "[workspace]\n").expect("write the manifest");
        git(&dir, &["commit", "-q", "-am", "no package version"]);
        git(&dir, &["rev-parse", "HEAD"])
    };
    let head = commit(&dir, "0.9.0", "a change over it");
    merge_ref(&dir, &unread, &head);
    expect(
        "a base with no version read",
        select(&dir, "main", &unread, "0.9.0"),
        "rule=stable\nbaseline=v0.9.0 release_type=--release-type patch",
    );

    let _ = fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The step's lines for a group of main's merge queue, read from `ci.yml`: from the group's test
/// to its `fi`, whole.
fn group_block(ci: &str) -> String {
    let start = ci
        .find("          if [ -n \"$GROUP_BASE\" ]; then\n")
        .expect("the semver step's group block");
    let end = start
        + ci[start..]
            .find("\n          fi\n")
            .expect("the group block's end")
        + "\n          fi\n".len();
    ci[start..end].to_owned()
}

/// A group of main's merge queue, run as the step runs it: the group's head is the base's tip
/// with two queued pull requests rebased onto it, so its `HEAD^1` is the one queued ahead. The
/// step's group lines, then its pinned selection, give `HEAD^1` the group's base (the event's
/// `merge_group.base_sha`) and the group's tree, so the rule, the baseline tag and the release
/// type are read as on a pull request into that base; on a prerelease base the group is refused
/// before any of them. On a pull request (`GROUP_BASE` empty) the lines do nothing.
#[test]
fn a_group_of_the_merge_queue_is_checked_against_its_base() {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the step's lines are run under bash on Unix alone");
        return;
    }
    let block = group_block(&ci());
    let dir = std::env::temp_dir().join(format!("bsv-rs-semver-group-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("the repository's folder");
    git(&dir, &["init", "-q"]);
    commit(&dir, "0.9.0", "release 0.9.0");
    git(&dir, &["tag", "v0.9.0"]);
    let base = commit(&dir, "0.9.1", "release 0.9.1");
    git(&dir, &["tag", "v0.9.1"]);
    commit(&dir, "0.9.1", "the pull request queued ahead");
    let head = commit(&dir, "0.9.1", "the pull request the group is built for");
    let run = |group_base: &str| {
        let rules =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".github/scripts/semver_rule.sh");
        let script = format!(
            "set -euo pipefail\n. '{}'\n{block}{RULE}\necho \"rule=$rule parent=$(git rev-parse HEAD^1) tree=$(git rev-parse 'HEAD^{{tree}}')\"\nif [ \"$rule\" = stable ]; then\n{TAG_BASELINE}\necho \"baseline=$baseline\"\nfi\n",
            rules.display()
        );
        std::process::Command::new("bash")
            .arg("-c")
            .arg(script)
            .current_dir(&dir)
            .env("BASE_REF", "")
            .env("GROUP_BASE", group_base)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .expect("bash")
    };
    let tree = git(&dir, &["rev-parse", &format!("{head}^{{tree}}")]);
    let out = run(&base);
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        text,
        format!("rule=stable parent={base} tree={tree}\nbaseline=v0.9.1")
    );
    // a pull request: no group base, the checkout left as it is (HEAD^1 the commit queued ahead)
    git(&dir, &["checkout", "-q", "--detach", &head]);
    let ahead = git(&dir, &["rev-parse", "HEAD^1"]);
    let out = run("");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains(&format!("parent={ahead} ")));
    // a prerelease base: refused before the rule
    git(&dir, &["checkout", "-q", "--detach", &head]);
    let pre = commit(&dir, "0.10.0-beta.1", "open a line that may break");
    let out = run(&pre);
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{said}");
    assert!(said.contains("cannot judge a group"), "{said}");
    assert!(!said.contains("rule="), "{said}");
    let _ = fs::remove_dir_all(&dir);
}
