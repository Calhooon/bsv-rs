//! Everything a tag's run calls runs on the line once a week (#1025): on `main`, the only line
//! since the 0.9.0 release (#1357).
//!
//! `release.yml` calls `ci.yml` (whose whole test matrix runs on a call and a dispatch alone)
//! and six workflows of its own (`docs.yml`, `msrv.yml`, `features.yml`, `machete.yml`,
//! `bench.yml` and, since #99, `release-checks.yml`), none of which a push runs. Between two prerelease tags beta's line once went
//! 198 commits without them, and the next tag's run was the one that found five faults only
//! they could show. `weekly.yml` dispatches each of them on `main` every week. This file pins:
//!
//! - its triggers: a `schedule` of one weekly cron (minute and hour literal, a day of the week,
//!   every day of the month and every month) and a `workflow_dispatch`, nothing else;
//! - what it dispatches: workflows `release.yml` calls alone, read from `release.yml`'s
//!   `uses: ./.github/workflows/<file>` lines, and every one of them covered: dispatched, or
//!   called by a dispatched workflow on its dispatch path (a job of it whose `if:` is absent
//!   or names `workflow_dispatch`, in a workflow whose `on:` carries `workflow_dispatch`:
//!   `docs.yml`'s `release-checks` job reaching `release-checks.yml`, #99), so a call added to
//!   the tag's run and reached by no week is refused; each with `--ref "$LINE_REF"`, and each
//!   job's wait listing that workflow on `--branch "$LINE_REF"`, `LINE_REF` the line, `main`,
//!   in the step's own `env:`; no job reads a line of its own (#1357);
//! - its order: one chain, each dispatch job needing the one before it, every job under
//!   `!cancelled()` (a red run does not stop the next), and the issue's job needing all six;
//! - the benchmark leg (#1247): `bench.yml` dispatched with `-f bench_build_only=true` and no
//!   other input, the input `bench.yml` declares off by default and its gate's `if:` reads, so
//!   the week runs what a tag's call runs (the benches' build, the scoreboard) and no
//!   comparison; no other leg passes an input, and no job reads an A/B job of the run;
//! - the issue: one job holding `issues: write`, titled `weekly: <line>`, opened or rewritten on
//!   a red week and closed on a green one;
//! - `RELEASING.md` step 14 (its numbered line and the paragraphs under it) naming the six as
//!   a prerelease's witness, and `weekly.yml`;
//! - the arm64 macOS leg beside the six (#792): `macos-arm64.yml` is the one workflow the week
//!   dispatches that no tag's run calls, dispatched last of the chain, and `release.yml` does not
//!   call it; the issue's job counts the six red and never the leg, writes the leg's line into the
//!   run's summary and the issue's body in words that say it gates nothing, and step 14 says the
//!   same. The leg's own file is `arch_ci_macos_arm64_leg_792.rs`';
//! - the re-read (#1787): a run whose wait gave up (its job's conclusion `in progress`) is
//!   asked again by the issue's job, one GET of the run, and counted by what it finds: green
//!   on `success` alone, red when it completed any other way, red and said `still in progress
//!   at the report` with its minutes since the dispatch when unfinished, red when the read
//!   fails; the leg's line read again the same way and never counted. The function and the
//!   lines that count it are pinned byte for byte, and the job's permissions are
//!   `actions: read` and `issues: write` alone;
//! - each wait sized from what the runs take (#1787): the budget of each of the six at least
//!   the longest of its workflow's last twenty dispatched runs on `main` (`bench.yml`'s of its
//!   build-only runs, the only form the week dispatches) and a fifth more (`LONGEST`, each
//!   figure with the run it was read from).
//!
//! The wait's own rules (its budget under its timeout, its watch bounded, its list equal to its
//! dispatch) are `support/nightly_cap_rules.rs`' over every workflow, with `weekly.yml`'s six
//! starts in its `STATED`; the keys that reach the token are `arch_workflow_pinned_sets_1034.rs`'.
//! Read at the string level; no network, no environment. Each refusal is shown on a planted text.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/nightly_cap_rules.rs"]
mod nightly_cap_rules;

use nightly_cap_rules::*;
use std::fs;

const ISSUE_JOB: &str = "report";
/// The line every dispatch names (#1357).
const LINE_ENV: &str = "          LINE_REF: main";
/// The line reader's path, which the week no longer sources (#1357).
const LINE_READER: &str = concat!(".github/scripts/line", ".sh");
const TITLE: &str = "title=\"weekly: ${LINE_REF}\"";
/// Every job: run unless the run is cancelled.
const NOT_CANCELLED: &str = "${{ !cancelled() }}";
/// The benchmark leg's one input (#1247): the build and the scoreboard, no comparison.
const BUILD_ONLY: &str = "bench_build_only";
/// The arm64 macOS leg (#792): the one workflow the week dispatches that no tag's run calls.
const BESIDE: &str = "macos-arm64.yml";
/// The words the leg's line carries wherever it is written.
const LEG_LINE: &str = "(the arm64 macOS leg, gates nothing)";
/// The re-read of a run whose wait gave up (#1787), byte for byte: one GET of the run; its
/// line and its exit, 0 on `success` alone.
const REREAD: &str = r#"          reread() {
            local state status concluded minutes
            if ! state="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$1" \
              --jq '[.status, (.conclusion // "none"), ((now - (.created_at | fromdateiso8601)) / 60 | floor | tostring)] | join(" ")')"; then
              echo "in progress at its wait's end, and its state could not be read at the report"
              return 1
            fi
            read -r status concluded minutes <<<"$state"
            if [ "$status" != "completed" ]; then
              echo "still in progress at the report, ${minutes} minutes after it was dispatched"
              return 1
            fi
            echo "${concluded}, after its wait gave up"
            [ "$concluded" = "success" ]
          }
"#;
/// The count of each of the six: green on its job's success, or on a re-read that says green.
const COUNTED: &str = r#"            green="$result"
            if [ "$result" != "success" ] && [ -n "$run" ] && [ "$conclusion" = "in progress" ]; then
              if conclusion="$(reread "$run")"; then green=success; fi
            fi
            [ "$green" = "success" ] || red=1
"#;
/// The leg's line, read again the same way and never counted.
const LEG_REREAD: &str = r#"          if [ "$result" != "success" ] && [ -n "$run" ] && [ "$conclusion" = "in progress" ]; then
            conclusion="$(reread "$run")" || :
          fi
"#;
/// The issue's job's permissions: the re-read's and the issue's, no other.
const REPORT_GRANTS: [&str; 2] = ["actions: read", "issues: write"];
/// The longest of each workflow's last twenty dispatched runs on `main`, in seconds from the
/// run's creation to its last update, read on 2026-12-20 (#1787), with that run. `bench.yml`'s
/// figure is of its build-only runs (the comparison skipped), the only form the week dispatches:
/// nine of the last hundred dispatches, the others comparisons it never starts.
const LONGEST: [(&str, u32, u64); 6] = [
    ("docs", 200, 50_451_852_354),
    ("machete", 136, 43_314_244_829),
    ("msrv", 154, 43_314_234_648),
    ("features", 3741, 50_613_667_974),
    ("ci", 3928, 48_405_085_896),
    ("bench", 301, 50_622_272_649),
];

fn releasing() -> String {
    fs::read_to_string(root().join("RELEASING.md")).expect("RELEASING.md")
}

/// The workflows `release.yml` calls, in its order.
fn release_calls(release: &str) -> Vec<String> {
    block(release, "jobs")
        .iter()
        .filter_map(|(_, lines)| field(lines, "uses"))
        // the call's comment (a zizmor suppression with its reason, #1340) set aside, as YAML does
        .map(|uses| uses.split_once(" #").map_or(uses, |(value, _)| value))
        .filter_map(|uses| uses.strip_prefix("./.github/workflows/"))
        .map(str::to_owned)
        .collect()
}

/// The workflows a workflow's `workflow_dispatch` run calls: its jobs whose `uses:` names a
/// workflow of this repository and whose `if:` is absent or names the dispatch, when its `on:`
/// carries `workflow_dispatch` at all.
fn dispatch_calls(text: &str) -> Vec<String> {
    if !block(text, "on")
        .iter()
        .any(|(k, _)| k == "workflow_dispatch")
    {
        return Vec::new();
    }
    block(text, "jobs")
        .iter()
        .filter(|(_, lines)| {
            field(lines, "if").is_none_or(|cond| {
                cond.trim_start_matches("${{").trim_end_matches("}}").trim()
                    == "github.event_name == 'workflow_dispatch'"
            })
        })
        .filter_map(|(_, lines)| field(lines, "uses"))
        // the call's comment (a zizmor suppression with its reason, #1340) set aside, as YAML does
        .map(|uses| uses.split_once(" #").map_or(uses, |(value, _)| value))
        .filter_map(|uses| uses.strip_prefix("./.github/workflows/"))
        .map(str::to_owned)
        .collect()
}

/// A cron of five fields that fires once a week.
fn weekly_cron(line: &str) -> bool {
    let Some(spec) = line.trim().strip_prefix("- cron:") else {
        return false;
    };
    let fields: Vec<&str> = spec
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .split(' ')
        .collect();
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    matches!(fields.as_slice(), [m, h, "*", "*", d]
        if digits(m) && digits(h) && d.len() == 1 && ("0".."7").contains(d))
}

fn weekly_errors(
    weekly: &str,
    release: &str,
    releasing: &str,
    others: &[(String, String)],
) -> Vec<String> {
    let mut errors = Vec::new();

    // the triggers
    let on = block(weekly, "on");
    let events: Vec<&str> = on.iter().map(|(k, _)| k.as_str()).collect();
    if events != ["schedule", "workflow_dispatch"] {
        errors.push(format!(
            "weekly.yml: its events are {events:?}, not a schedule and a dispatch alone"
        ));
    }
    let crons: Vec<&&str> = on
        .iter()
        .filter(|(k, _)| k == "schedule")
        .flat_map(|(_, lines)| lines)
        .collect();
    if crons.len() != 1 || !weekly_cron(crons[0]) {
        errors.push(format!(
            "weekly.yml: its schedule is {crons:?}, not one cron that fires once a week"
        ));
    }

    // what it dispatches, and the chain
    let calls = release_calls(release);
    if calls.is_empty() {
        errors.push("release.yml: no call of a workflow found, so the reader read nothing".into());
    }
    let jobs = block(weekly, "jobs");
    let dispatchers: Vec<&(String, Vec<&str>)> = jobs
        .iter()
        .filter(|(_, lines)| !dispatches(lines).is_empty())
        .collect();
    let mut started: Vec<String> = Vec::new();
    for (i, (job, lines)) in dispatchers.iter().enumerate() {
        let targets = dispatches(lines);
        if targets.len() != 1 {
            errors.push(format!(
                "weekly.yml {job}: starts {targets:?}, not one workflow"
            ));
        }
        for line in code(lines)
            .iter()
            .filter(|l| invoked(l, "gh workflow run").is_some())
        {
            if !line
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|w| w == ["--ref", "\"$LINE_REF\""])
            {
                errors.push(format!(
                    "weekly.yml {job}: `{line}` does not name `--ref \"$LINE_REF\"`"
                ));
            }
            // the inputs a dispatch passes (#1247): bench.yml's the build alone, the others none
            let words: Vec<&str> = line.split_whitespace().collect();
            let passed: Vec<&str> = words
                .windows(2)
                .filter(|w| ["-f", "-F", "--field", "--raw-field"].contains(&w[0]))
                .map(|w| w[1])
                .chain(words.iter().copied().filter(|w| {
                    w.starts_with("--field=") || w.starts_with("--raw-field=") || *w == "--json"
                }))
                .collect();
            let build_only = format!("{BUILD_ONLY}=true");
            let expected: &[&str] = if targets == ["bench.yml"] {
                &[build_only.as_str()]
            } else {
                &[]
            };
            if passed != expected {
                errors.push(format!(
                    "weekly.yml {job}: its dispatch passes the inputs {passed:?}, not {expected:?}; bench.yml is dispatched as a tag's run calls it, with no comparison"
                ));
            }
        }
        if ["A/B every row resolved", "Benchmark Regression Check"]
            .iter()
            .any(|name| code(lines).iter().any(|l| l.contains(name)))
        {
            errors.push(format!(
                "weekly.yml {job}: reads a job of the comparison, which the week's dispatch never runs"
            ));
        }
        let waits: Vec<String> = code(lines)
            .into_iter()
            .filter(|l| l.contains("gh run list"))
            .collect();
        if waits.is_empty()
            || waits.iter().any(|l| {
                !l.split_whitespace()
                    .collect::<Vec<_>>()
                    .windows(2)
                    .any(|w| w == ["--branch", "\"$LINE_REF\""])
            })
        {
            errors.push(format!(
                "weekly.yml {job}: its wait does not list the dispatched run on `--branch \"$LINE_REF\"`"
            ));
        }
        if !lines.contains(&LINE_ENV) {
            errors.push(format!(
                "weekly.yml {job}: its step's `env:` does not hold `{}`",
                LINE_ENV.trim()
            ));
        }
        if field(lines, "if") != Some(NOT_CANCELLED) {
            errors.push(format!(
                "weekly.yml {job}: its `if:` is {:?}, not `{NOT_CANCELLED}`, so a red run before it stops it",
                field(lines, "if")
            ));
        }
        let expected: Vec<String> = match i {
            0 => vec![],
            _ => vec![dispatchers[i - 1].0.clone()],
        };
        if needs_of(lines) != expected {
            errors.push(format!(
                "weekly.yml {job}: needs {:?}, not {expected:?}, so two of its runs can overlap",
                needs_of(lines)
            ));
        }
        // the wait sized from what the runs take (#1787): the longest and a fifth more
        if let Some((_, longest, run)) = LONGEST.iter().find(|(name, _, _)| name == job) {
            match figures(lines).budget {
                Some(budget) if u64::from(budget) * 60 * 5 >= u64::from(*longest) * 6 => {}
                budget => errors.push(format!(
                    "weekly.yml {job}: its wait gives up at {budget:?} minutes, under the longest of its last twenty runs ({longest} s, run {run}) and a fifth more"
                )),
            }
        }
        started.extend(targets);
    }
    let sized: Vec<&str> = dispatchers
        .iter()
        .map(|(n, _)| n.as_str())
        .filter(|n| *n != "macos-arm64")
        .collect();
    let measured: Vec<&str> = LONGEST.iter().map(|(n, _, _)| *n).collect();
    if sized != measured {
        errors.push(format!(
            "weekly.yml: the waits measured are {measured:?}, not the six it dispatches {sized:?}"
        ));
    }
    // covered: dispatched, or called on the dispatch path of a dispatched workflow
    let mut covered = started.clone();
    for target in &started {
        if let Some((_, text)) = others.iter().find(|(name, _)| name == target) {
            covered.extend(dispatch_calls(text));
        }
    }
    let stray = started.iter().any(|s| !calls.contains(s) && s != BESIDE);
    let missed = calls.iter().any(|c| !covered.contains(c));
    if stray || missed {
        errors.push(format!(
            "weekly.yml: dispatches {started:?} on the line, reaching {covered:?}, where a tag's run calls {calls:?}"
        ));
    }

    // the arm64 macOS leg (#792): beside the six, after them, and called by no tag's run
    if calls.iter().any(|c| c == BESIDE) {
        errors.push(format!(
            "release.yml: a tag's run calls {BESIDE}, the arm64 leg, which gates nothing"
        ));
    }
    if started.iter().filter(|s| *s == BESIDE).count() != 1
        || started.last().map(String::as_str) != Some(BESIDE)
    {
        errors.push(format!(
            "weekly.yml: does not dispatch {BESIDE}, the arm64 leg, once and last of the chain ({started:?})"
        ));
    }

    // the input the benchmark leg sets is bench.yml's own: declared off by default, and read by
    // its gate's condition, so the dispatch above turns the comparison off and nothing else
    let bench = others
        .iter()
        .find(|(name, _)| name == "bench.yml")
        .map_or("", |(_, text)| text.as_str());
    let declared = bench
        .split_once(&format!("\n      {BUILD_ONLY}:\n"))
        .is_some_and(|(_, rest)| {
            rest.lines().skip(1).take(2).collect::<Vec<_>>()
                == ["        type: boolean", "        default: false"]
        });
    let gated = block(bench, "jobs")
        .iter()
        .find(|(name, _)| name == "benchmarks")
        .and_then(|(_, lines)| field(lines, "if"))
        .is_some_and(|cond| cond.contains(&format!("&& inputs.{BUILD_ONLY} != true")));
    if !declared || !gated {
        errors.push(format!(
            "bench.yml: `{BUILD_ONLY}` is not a dispatch input off by default that its comparison's `if:` reads, so the week's dispatch does not run what a tag's call runs"
        ));
    }

    // the issue
    match jobs.iter().find(|(name, _)| name == ISSUE_JOB) {
        None => errors.push(format!("weekly.yml: no job `{ISSUE_JOB}` opens the issue")),
        Some((_, lines)) => {
            let mut need = needs_of(lines);
            need.sort();
            let mut all: Vec<String> = dispatchers.iter().map(|(n, _)| n.clone()).collect();
            all.sort();
            if need != all {
                errors.push(format!(
                    "weekly.yml {ISSUE_JOB}: needs {need:?}, not the six {all:?}"
                ));
            }
            if field(lines, "if") != Some(NOT_CANCELLED) {
                errors.push(format!(
                    "weekly.yml {ISSUE_JOB}: its `if:` is not `{NOT_CANCELLED}`, so a red week opens no issue"
                ));
            }
            if !lines.contains(&LINE_ENV) {
                errors.push(format!(
                    "weekly.yml {ISSUE_JOB}: its step's `env:` does not hold `{}`",
                    LINE_ENV.trim()
                ));
            }
            let text = lines.join("\n");
            // the leg (#792): the red count walks the jobs of the six by name and no other, and
            // the leg's line reaches the run's summary and the issue's body
            let six: Vec<&str> = dispatchers
                .iter()
                .filter(|(_, l)| dispatches(l) != [BESIDE])
                .map(|(n, _)| n.as_str())
                .collect();
            let counted = format!("          for job in {}; do", six.join(" "));
            if lines.iter().filter(|l| l.contains("for job in ")).count() != 1
                || !lines.contains(&counted.as_str())
                || text.matches("red=1").count() != 1
            {
                errors.push(format!(
                    "weekly.yml {ISSUE_JOB}: counts the arm64 leg red or leaves one of the six uncounted (its one loop is not `{}`, or `red=1` is set outside it)",
                    counted.trim()
                ));
            }
            for (needle, what) in [
                (
                    "          } >> \"$GITHUB_STEP_SUMMARY\"",
                    "the leg's line in the run's summary",
                ),
                (
                    "            printf '%s\\n' \"$leg\"",
                    "the leg's line in the run's summary",
                ),
                (
                    "            \"$leg\" \\",
                    "the leg's line in the issue's body",
                ),
                (LEG_LINE, "the words that the arm64 leg gates nothing"),
            ] {
                if !text.contains(needle) {
                    errors.push(format!("weekly.yml {ISSUE_JOB}: lacks {what} (`{needle}`)"));
                }
            }
            if !text.contains("      issues: write") {
                errors.push(format!("weekly.yml {ISSUE_JOB}: no `issues: write`"));
            }
            // the re-read (#1787): the function, the count that calls it, the leg's line, each
            // once, and the job's grants the read's and the issue's alone
            for (needle, what) in [
                (REREAD, "the re-read of a run whose wait gave up"),
                (COUNTED, "the count of a re-read run"),
                (LEG_REREAD, "the re-read of the leg's line"),
            ] {
                if text.matches(needle).count() != 1 {
                    errors.push(format!(
                        "weekly.yml {ISSUE_JOB}: lacks {what}, byte for byte once"
                    ));
                }
            }
            if text.matches("reread ").count() != 2
                || text.matches("green=").count() != 2
                || text.matches("red=0").count() != 1
            {
                errors.push(format!(
                    "weekly.yml {ISSUE_JOB}: calls the re-read or sets a count outside the pinned lines"
                ));
            }
            let grants: Vec<&str> = lines
                .iter()
                .skip_while(|l| **l != "    permissions:")
                .skip(1)
                .take_while(|l| l.starts_with("      ") && !l.starts_with("       "))
                .map(|l| l.split_once(" #").map_or(*l, |(v, _)| v).trim())
                .collect();
            if grants != REPORT_GRANTS {
                errors.push(format!(
                    "weekly.yml {ISSUE_JOB}: its permissions are {grants:?}, not {REPORT_GRANTS:?} alone"
                ));
            }
            for (needle, what) in [
                (TITLE, "the title `weekly: <line>`"),
                ("-f state=closed", "the close of a green week"),
                ("-f title=\"$title\"", "the open of a red week"),
                (
                    "PATCH \"repos/$GITHUB_REPOSITORY/issues/$num\"",
                    "the rewrite of an open issue",
                ),
                (
                    "no benchmark is measured and no speed is compared, by a tag's run or by this one",
                    "the word that neither a tag's run nor the week compares a speed (#1247)",
                ),
            ] {
                if !text.contains(needle) {
                    errors.push(format!("weekly.yml {ISSUE_JOB}: lacks {what} (`{needle}`)"));
                }
            }
        }
    }
    // one line (#1357): no job reads a line of its own, and nothing sources the line reader
    // (its path written in two parts, so the issue's search for it finds no line here)
    if jobs.iter().any(|(name, _)| name == "line") || weekly.contains(LINE_READER) {
        errors
            .push("weekly.yml: a job reads a line of its own; `main` is the only line".to_owned());
    }
    let holders: Vec<&String> = jobs
        .iter()
        .filter(|(_, lines)| {
            // a permission's comment (what needs it, #1340) set aside
            lines
                .iter()
                .any(|l| l.split_once(" #").map_or(*l, |(v, _)| v).trim() == "issues: write")
        })
        .map(|(name, _)| name)
        .collect();
    if holders != [ISSUE_JOB] {
        errors.push(format!(
            "weekly.yml: `issues: write` is held by {holders:?}, not `{ISSUE_JOB}` alone"
        ));
    }

    // RELEASING.md step 14: its numbered line and the paragraphs under it, to the next
    // numbered step or heading
    let step = releasing_step(releasing, "14. ");
    for name in calls.iter().map(String::as_str).chain([
        "weekly.yml",
        "witness is all six",
        BESIDE,
        "gates nothing",
    ]) {
        if !step.contains(name) {
            errors.push(format!("RELEASING.md step 14: does not name `{name}`"));
        }
    }
    errors
}

/// A numbered step of `RELEASING.md`: the line opening with `number` and every line after it
/// up to the next line that opens a numbered step or a heading.
fn releasing_step(releasing: &str, number: &str) -> String {
    let mut lines = releasing
        .lines()
        .skip_while(|line| !line.starts_with(number));
    let Some(head) = lines.next() else {
        return String::new();
    };
    let opens_another = |line: &str| {
        line.starts_with('#')
            || line
                .split_once(". ")
                .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    let mut step = head.to_owned();
    for line in lines.take_while(|line| !opens_another(line)) {
        step.push('\n');
        step.push_str(line);
    }
    step
}

fn tree() -> (String, String, String, Vec<(String, String)>) {
    let all = workflows();
    (
        text_of(&all, "weekly.yml").to_owned(),
        text_of(&all, "release.yml").to_owned(),
        releasing(),
        all,
    )
}

fn refused(errors: &[String], needle: &str) {
    assert!(
        errors.iter().any(|e| e.contains(needle)),
        "no `{needle}` in {errors:?}"
    );
}

#[test]
fn everything_a_tags_run_calls_is_dispatched_on_the_line_every_week_1025() {
    let (weekly, release, releasing, all) = tree();
    assert_eq!(
        release_calls(&release),
        [
            "ci.yml",
            "docs.yml",
            "msrv.yml",
            "features.yml",
            "machete.yml",
            "bench.yml",
            "release-checks.yml"
        ]
    );
    // release-checks.yml is not dispatched by the week: docs.yml's dispatch calls it (#99)
    assert_eq!(
        dispatch_calls(text_of(&all, "docs.yml")),
        ["release-checks.yml"]
    );
    let errors = weekly_errors(&weekly, &release, &releasing, &all);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_planted_weekly_or_release_change_is_refused_1025() {
    let (weekly, release, releasing, all) = tree();
    let plants: [(&str, &str, &str, &str); 47] = [
        ("weekly", "  schedule:\n    - cron: \"41 4 * * 0\"\n", "", "not a schedule and a dispatch alone"),
        ("weekly", "\"41 4 * * 0\"", "\"41 4 * * *\"", "not one cron that fires once a week"),
        ("weekly", "  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n    branches: [beta]\n", "not a schedule and a dispatch alone"),
        ("weekly", "gh workflow run bench.yml --repo \"$GITHUB_REPOSITORY\" --ref \"$LINE_REF\"", "echo bench.yml", "where a tag's run calls"),
        ("weekly", "gh workflow run msrv.yml --repo \"$GITHUB_REPOSITORY\" --ref \"$LINE_REF\"", "gh workflow run msrv.yml --repo \"$GITHUB_REPOSITORY\" --ref beta", "does not name `--ref \"$LINE_REF\"`"),
        ("weekly", "--workflow ci.yml --branch \"$LINE_REF\"", "--workflow ci.yml --branch beta", "on `--branch \"$LINE_REF\"`"),
        ("weekly", "    needs: [features]\n", "    needs: [docs]\n", "so two of its runs can overlap"),
        ("weekly", "    needs: [ci]\n    if: ${{ !cancelled() }}\n", "    needs: [ci]\n    if: ${{ success() }}\n", "so a red run before it stops it"),
        ("weekly", "    name: machete.yml on main\n    needs: [docs]\n", "    name: machete.yml on main\n", "so two of its runs can overlap"),
        ("weekly", "    name: docs.yml on main\n", "    name: docs.yml on main\n    needs: [machete]\n", "so two of its runs can overlap"),
        ("weekly", "          LINE_REF: main\n", "          LINE_REF: beta\n", "does not hold `LINE_REF: main`"),
        ("weekly", "    needs: [docs, machete, msrv, features, ci, bench, macos-arm64]\n", "    needs: [docs, machete, msrv, features, ci, macos-arm64]\n", "not the six"),
        ("weekly", "title=\"weekly: ${LINE_REF}\"", "title=\"weekly: beta\"", "the title `weekly: <line>`"),
        ("weekly", "jobs:\n", "jobs:\n  line:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo one\n", "a job reads a line of its own"),
        ("weekly", "    steps:\n", concat!("    steps:\n      - run: . .github/scripts/line", ".sh\n"), "a job reads a line of its own"),
        ("weekly", "      gh api -X PATCH \"repos/$GITHUB_REPOSITORY/issues/$n\" --silent -f state=closed\n", "", "the close of a green week"),
        ("release", "  docs:\n", "  extra:\n    uses: ./.github/workflows/front-pages.yml\n  docs:\n", "where a tag's run calls"),
        // the chain's two links (#99): docs.yml no longer calls release-checks.yml on a
        // dispatch, and weekly.yml no longer dispatches docs.yml
        ("docs", "    if: github.event_name == 'workflow_dispatch'\n    uses: ./.github/workflows/release-checks.yml", "    if: github.event_name == 'workflow_call'\n    uses: ./.github/workflows/release-checks.yml", "where a tag's run calls"),
        ("weekly", "gh workflow run docs.yml --repo \"$GITHUB_REPOSITORY\" --ref \"$LINE_REF\"", "echo docs.yml", "where a tag's run calls"),
        ("releasing", "A prerelease's witness is all six", "A prerelease's witness is", "does not name `witness is all six`"),
        ("releasing", "\n\n   A prerelease's witness is all six", "\n\n15. A step between.\n\n   A prerelease's witness is all six", "does not name `weekly.yml`"),
        // the benchmark leg (#1247): the comparison turned back on by the week (the input gone,
        // set false), an input on another leg, the week reading a job of the comparison, and
        // bench.yml's input on by default or unread by its comparison's condition
        ("weekly", " -f bench_build_only=true", "", "its dispatch passes the inputs []"),
        ("weekly", " -f bench_build_only=true", " -f bench_build_only=false", "its dispatch passes the inputs [\"bench_build_only=false\"]"),
        ("weekly", "gh workflow run ci.yml --repo \"$GITHUB_REPOSITORY\" --ref \"$LINE_REF\"", "gh workflow run ci.yml --repo \"$GITHUB_REPOSITORY\" --ref \"$LINE_REF\" -f bench_build_only=true", "weekly.yml ci: its dispatch passes the inputs"),
        ("weekly", "              # What a tag's run witnesses", "              gh run view \"$run\" --json jobs --jq '.jobs[] | select(.name == \"A/B every row resolved\")'\n              # What a tag's run witnesses", "reads a job of the comparison"),
        ("bench", "        default: false\n  workflow_call:", "        default: true\n  workflow_call:", "is not a dispatch input off by default"),
        ("bench", " && inputs.bench_build_only != true }}", " }}", "is not a dispatch input off by default"),
        ("weekly", ": no benchmark is measured and no speed is compared, by a tag's run or by this one", "", "lacks the word that neither a tag's run nor the week compares a speed"),
        // the arm64 macOS leg (#792): counted red, its line gone from the summary or the body, its
        // words gone, a tag's run calling it, the week no longer dispatching it or dispatching
        // it ahead of one of the six, and the release rules silent on it
        ("weekly", "for job in docs machete msrv features ci bench; do", "for job in docs machete msrv features ci bench macos-arm64; do", "counts the arm64 leg red"),
        ("weekly", "          printf '%s\\n' \"$leg\"\n", "          printf '%s\\n' \"$leg\"\n          [ \"$result\" = \"success\" ] || red=1\n", "counts the arm64 leg red"),
        ("weekly", "          } >> \"$GITHUB_STEP_SUMMARY\"\n", "          } > /dev/null\n", "lacks the leg's line in the run's summary"),
        ("weekly", "            printf '%s\\n' \"$leg\"\n          } >>", "          } >>", "lacks the leg's line in the run's summary"),
        ("weekly", "            \"$leg\" \\\n", "", "lacks the leg's line in the issue's body"),
        ("weekly", " (the arm64 macOS leg, gates nothing)", "", "lacks the words that the arm64 leg gates nothing"),
        ("release", "  docs:\n", "  arm:\n    uses: ./.github/workflows/macos-arm64.yml\n  docs:\n", "a tag's run calls macos-arm64.yml"),
        ("weekly", "gh workflow run macos-arm64.yml --repo \"$GITHUB_REPOSITORY\" --ref \"$LINE_REF\"", "echo macos-arm64.yml", "once and last of the chain"),
        ("releasing", "gates nothing", "gates", "does not name `gates nothing`"),
        // the re-read (#1787): removed, every unfinished run called green, a completed red run
        // never failing, the count made blind to it, a second call, the leg counted, the
        // permission widened or a grant added, and a wait put back under its longest
        ("weekly", "              if conclusion=\"$(reread \"$run\")\"; then green=success; fi\n", "", "lacks the count of a re-read run"),
        ("weekly", "still in progress at the report, ${minutes} minutes after it was dispatched\"\n              return 1", "still in progress at the report, ${minutes} minutes after it was dispatched\"\n              return 0", "lacks the re-read of a run whose wait gave up"),
        ("weekly", "            [ \"$concluded\" = \"success\" ]\n", "            true\n", "lacks the re-read of a run whose wait gave up"),
        ("weekly", "            [ \"$green\" = \"success\" ] || red=1\n", "            [ \"$result\" = \"success\" ] || red=1\n", "lacks the count of a re-read run"),
        ("weekly", "            where=\"${run:+$runs/$run}\"\n", "            reread \"$run\" && green=success\n            where=\"${run:+$runs/$run}\"\n", "outside the pinned lines"),
        ("weekly", "            conclusion=\"$(reread \"$run\")\" || :\n", "            conclusion=\"$(reread \"$run\")\" || red=1\n", "counts the arm64 leg red"),
        ("weekly", "      actions: read # the step reads again a run whose wait gave up\n", "      actions: write # the step reads again a run whose wait gave up\n", "not [\"actions: read\", \"issues: write\"] alone"),
        ("weekly", "      issues: write # the step opens, rewrites or closes the weekly issue\n", "      issues: write # the step opens, rewrites or closes the weekly issue\n      contents: read\n", "not [\"actions: read\", \"issues: write\"] alone"),
        // the earliest `75 * 60` is the features job's (the leg's comes after it)
        ("weekly", "budget=\"$((75 * 60 - SECONDS))\"", "budget=\"$((55 * 60 - SECONDS))\"", "weekly.yml features: its wait gives up at Some(55) minutes"),
        ("weekly", "budget=\"$((25 * 60 - SECONDS))\"", "budget=\"$((3 * 60 - SECONDS))\"", "weekly.yml docs: its wait gives up at Some(3) minutes"),
    ];
    for (file, from, to, needle) in plants {
        let (mut w, mut r, mut s) = (weekly.clone(), release.clone(), releasing.clone());
        let mut others = all.clone();
        let text = match file {
            "weekly" => &mut w,
            "release" => &mut r,
            "docs" | "bench" => others
                .iter_mut()
                .find(|(name, _)| name.strip_suffix(".yml") == Some(file))
                .map(|(_, text)| text)
                .expect("the workflow"),
            _ => &mut s,
        };
        let planted = text.replacen(from, to, 1);
        assert_ne!(&planted, text, "the plant `{from}` found nothing in {file}");
        *text = planted;
        refused(&weekly_errors(&w, &r, &s, &others), needle);
    }
    // a second job holding the issue grant
    let widened = weekly.replacen(
        "    permissions:\n      actions: write # the dispatch of docs.yml and the watch of its run\n",
        "    permissions:\n      actions: write # the dispatch of docs.yml and the watch of its run\n      issues: write\n",
        1,
    );
    assert_ne!(widened, weekly);
    refused(
        &weekly_errors(&widened, &release, &releasing, &all),
        "not `report` alone",
    );
}

#[test]
fn a_cron_that_fires_more_or_less_than_weekly_is_refused_1025() {
    for (line, weekly) in [
        ("- cron: \"41 4 * * 0\"", true),
        ("- cron: '0 0 * * 6'", true),
        ("- cron: \"41 4 * * *\"", false),
        ("- cron: \"41 4 1 * 0\"", false),
        ("- cron: \"*/5 4 * * 0\"", false),
        ("- cron: \"41 4 * * 1-5\"", false),
        ("- cron: \"41 4 * * 7\"", false),
        ("- cron: \"41 4 * 1 0\"", false),
    ] {
        assert_eq!(weekly_cron(line), weekly, "{line}");
    }
}
