//! The test suite runs on a hosted arm64 macOS runner beside the publish gate, and gates
//! nothing (#792).
//!
//! The Test Suite's matrix in `ci.yml` reads the Intel macOS image: the hosted arm64 macOS
//! runners dropped queued jobs when their capacity was short, and a tag's run waits on that
//! matrix. The arm64 cell runs in `macos-arm64.yml` instead, a workflow of its own that
//! `weekly.yml` dispatches after the six a tag's run calls. This file pins what makes it a leg
//! beside the gate and not a part of it:
//!
//! - its trigger: `workflow_dispatch` alone, so no pull request, push, tag, schedule or call
//!   of another workflow starts it, and no check a pull request reports is one of its jobs;
//! - its one job: on the hosted arm64 macOS image, under a `timeout-minutes`, with no
//!   `continue-on-error` anywhere in the file (a red leg reads red);
//! - what it runs: the Test Suite's own `run: cargo ...` lines for a whole-suite run, in
//!   `ci.yml`'s order, under the Test Suite's `CARGO_*` profile and its `RUST_TEST_THREADS`,
//!   read from both files and compared, so the two cannot drift apart;
//! - that it gates nothing: no workflow but `weekly.yml` names it on a line of code (no
//!   `uses:` of `release.yml` or `ci.yml`, no dispatch, no `needs:`), inside `weekly.yml` the
//!   one job that needs its waiting job is the report, and its job's name is no job's of
//!   `ci.yml` and opens with no required context's words;
//! - the weekly's wait: longer than the leg's own bound and inside the waiting job's, so a
//!   run that got its runner is read to its end and a runner that never arrives ends the wait
//!   as a line of the summary;
//! - the pages that list the workflows: `RELEASING.md`, `docs/ARCHITECTURE.md`,
//!   `docs/RULES.md` (what CI runs, which the root guide's rule 7 carried until #1330) and
//!   `docs/LAYOUT.md` each name the file and say it gates nothing.
//!
//! `arch_ci_weekly_1025.rs` holds the weekly's side (the leg dispatched last, never counted
//! red, its line in the summary and the issue's body). Read at the string level; no network,
//! no environment. Each refusal is shown on a planted text.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/nightly_cap_rules.rs"]
mod rules;

use rules::*;
use std::fs;

const LEG: &str = "macos-arm64.yml";
/// The leg's name without its extension: the weekly's waiting job, and the word no other
/// workflow may carry on a line of code.
const LEG_WORD: &str = "macos-arm64";
/// The hosted arm64 macOS image (the Test Suite's macOS cell is `macos-15-intel`).
const IMAGE: &str = "macos-15";
/// The one workflow that may start the leg.
const STARTER: &str = "weekly.yml";
/// The pages that list the workflows: each names the leg and says what it gates.
const PAGES: [&str; 4] = [
    "RELEASING.md",
    "docs/ARCHITECTURE.md",
    "docs/RULES.md",
    "docs/LAYOUT.md",
];

fn pages() -> Vec<(String, String)> {
    PAGES
        .iter()
        .map(|page| {
            let text = fs::read_to_string(root().join(page)).expect("a page");
            ((*page).to_owned(), text)
        })
        .collect()
}

/// A workflow's lines of code: no comment line, no blank line.
fn code_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .collect()
}

/// A job's steps that are one cargo command on the `run:` line, in order.
fn cargo_runs(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| line.trim().strip_prefix("run: "))
        .filter(|run| run.starts_with("cargo nextest run ") || run.starts_with("cargo test "))
        .map(str::to_owned)
        .collect()
}

/// A job's lines that set a `CARGO_*` name or libtest's thread count, trimmed, in order.
fn profile(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| line.starts_with("CARGO_") || line.starts_with("RUST_TEST_THREADS:"))
        .map(str::to_owned)
        .collect()
}

/// A job's own `env:` members (the lines at six spaces under its `    env:`), trimmed, in order.
fn job_env(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in lines {
        if line.starts_with("    ") && !line.starts_with("     ") {
            inside = line.trim_end() == "    env:";
        } else if inside && line.starts_with("      ") && !line.starts_with("       ") {
            out.push(line.trim().to_owned());
        }
    }
    out
}

/// The lines of a shell `case` arm or `if` body: from the line that opens it to the line that
/// closes it (`;;` or `fi`), trimmed. Empty when the opening line is not found.
fn arm<'a>(lines: &[&'a str], opens: &str, closes: &str) -> Vec<&'a str> {
    let Some(start) = lines.iter().position(|line| line.trim() == opens) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in &lines[start + 1..] {
        let line = line.trim();
        out.push(line);
        if line.ends_with(closes) {
            break;
        }
    }
    out
}

fn minutes(lines: &[&str]) -> Option<u32> {
    field(lines, "timeout-minutes")?.parse().ok()
}

/// The minutes of a waiting job's one `budget="$((N * 60 - SECONDS))"`.
fn wait_minutes(lines: &[&str]) -> Option<u32> {
    let found: Vec<u32> = lines
        .iter()
        .filter_map(|line| line.trim().strip_prefix("budget=\"$(("))
        .filter_map(|rest| rest.strip_suffix(" * 60 - SECONDS))\""))
        .filter_map(|n| n.parse().ok())
        .collect();
    match found.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

fn leg_errors(workflows: &[(String, String)], pages: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    let leg = text_of(workflows, LEG);
    let ci = text_of(workflows, "ci.yml");
    let weekly = text_of(workflows, STARTER);

    // the trigger: a dispatch alone
    let events: Vec<String> = block(leg, "on").into_iter().map(|(k, _)| k).collect();
    if events != ["workflow_dispatch"] {
        errors.push(format!(
            "{LEG}: its events are {events:?}, not a dispatch alone, so something other than the week or a hand starts it"
        ));
    }

    // the one job
    let jobs = block(leg, "jobs");
    let names: Vec<&str> = jobs.iter().map(|(name, _)| name.as_str()).collect();
    let empty = Vec::new();
    let suite = if let [(_, lines)] = jobs.as_slice() {
        lines
    } else {
        errors.push(format!("{LEG}: its jobs are {names:?}, not one"));
        &empty
    };
    if field(suite, "runs-on") != Some(IMAGE) {
        errors.push(format!(
            "{LEG}: its job runs on {:?}, not the hosted arm64 macOS image `{IMAGE}`",
            field(suite, "runs-on")
        ));
    }
    if code_lines(leg)
        .iter()
        .any(|line| line.contains("continue-on-error"))
    {
        errors.push(format!(
            "{LEG}: carries `continue-on-error`, so a red leg would read green"
        ));
    }
    for key in ["needs", "uses", "if"] {
        if field(suite, key).is_some() {
            errors.push(format!(
                "{LEG}: its job carries `{key}:`; it runs alone, whole, on every dispatch"
            ));
        }
    }

    // what it runs: the Test Suite's own commands and profile, read from its two parts (the
    // unit and doc tests' `test`, the integration tests' `test-integration`); the leg runs both
    // on one runner, so each command is held by name, the order of the two parts its own
    let ci_jobs = block(ci, "jobs");
    let part = |id: &str| {
        ci_jobs
            .iter()
            .find(|(name, _)| name == id)
            .map(|(_, lines)| lines.clone())
            .unwrap_or_default()
    };
    let (units, integration) = (part("test"), part("test-integration"));
    if units.is_empty() || integration.is_empty() {
        errors.push(
            "ci.yml: the Test Suite's two parts `test` and `test-integration` not both read"
                .to_owned(),
        );
    }
    let test: Vec<&str> = units.iter().chain(&integration).copied().collect();
    let sorted = |mut runs: Vec<String>| {
        runs.sort();
        runs
    };
    let (theirs, ours) = (sorted(cargo_runs(&test)), sorted(cargo_runs(suite)));
    if theirs.len() < 7 {
        errors.push(format!(
            "ci.yml test: {} one-line cargo steps read, fewer than the seven of a whole-suite run, so the reader read too little",
            theirs.len()
        ));
    }
    if ours != theirs {
        errors.push(format!(
            "{LEG}: its cargo steps are not the Test Suite's: {ours:?} against ci.yml's {theirs:?}"
        ));
    }
    // the profile of the part that runs the memory tests (one libtest thread), and one job env
    // in both parts
    if profile(suite) != profile(&units) {
        errors.push(format!(
            "{LEG}: its profile is not the Test Suite's: {:?} against ci.yml's {:?}",
            profile(suite),
            profile(&units)
        ));
    }
    if job_env(&integration) != job_env(&units) {
        errors.push(format!(
            "ci.yml: the Test Suite's two parts differ in their job env: {:?} against {:?}",
            job_env(&integration),
            job_env(&units)
        ));
    }

    // the env at both levels: ci.yml's workflow-level env (RUSTFLAGS denies warnings) and the
    // Test Suite's job env, member for member
    if block(leg, "env") != block(ci, "env") {
        errors.push(format!(
            "{LEG}: its workflow env is not ci.yml's: {:?} against {:?}, so a warning ci.yml refuses passes here",
            block(leg, "env"),
            block(ci, "env")
        ));
    }
    if job_env(suite) != job_env(&units) || job_env(&units).is_empty() {
        errors.push(format!(
            "{LEG}: its job env is not the Test Suite's: {:?} against ci.yml's {:?}",
            job_env(suite),
            job_env(&units)
        ));
    }

    // it gates nothing: named by no workflow but the week's
    for (file, text) in workflows {
        if file == LEG || file == STARTER {
            continue;
        }
        for line in code_lines(text)
            .iter()
            .filter(|line| line.contains(LEG_WORD))
        {
            errors.push(format!(
                "{file}: names the arm64 leg (`{}`); `{STARTER}` alone starts it, and it gates nothing",
                line.trim()
            ));
        }
    }
    // inside the week: the report alone needs the waiting job, and that job calls nothing
    let weekly_jobs = block(weekly, "jobs");
    let needing: Vec<&str> = weekly_jobs
        .iter()
        .filter(|(_, lines)| needs_of(lines).iter().any(|n| n == LEG_WORD))
        .map(|(name, _)| name.as_str())
        .collect();
    if needing != ["report"] {
        errors.push(format!(
            "{STARTER}: the jobs that need `{LEG_WORD}` are {needing:?}, not the report alone, so a job of the week waits on the leg"
        ));
    }
    for (job, lines) in &weekly_jobs {
        if field(lines, "uses").is_some_and(|uses| uses.contains(LEG_WORD)) {
            errors.push(format!(
                "{STARTER} {job}: calls the leg by `uses:`; the week dispatches it and bounds its wait"
            ));
        }
    }
    // no check a line's protection requires is the leg's: its job is named as no job of ci.yml
    let leg_names: Vec<String> = jobs
        .iter()
        .flat_map(|(id, lines)| {
            [
                Some(id.clone()),
                field(lines, "name").map(|n| n.trim_matches('"').to_owned()),
            ]
        })
        .flatten()
        .collect();
    let ci_names: Vec<String> = block(ci, "jobs")
        .iter()
        .flat_map(|(id, lines)| {
            [
                Some(id.clone()),
                field(lines, "name").map(|n| n.trim_matches('"').to_owned()),
            ]
        })
        .flatten()
        .collect();
    for name in &leg_names {
        if ci_names.iter().any(|ci_name| {
            name == ci_name || (ci_name.contains(' ') && name.starts_with(ci_name.as_str()))
        }) {
            errors.push(format!(
                "{LEG}: its job is named `{name}`, a job's name of ci.yml, so its check could stand for a required one"
            ));
        }
    }

    // the wait: past the leg's own bound, inside the waiting job's
    let waiting = weekly_jobs
        .iter()
        .find(|(name, _)| name == LEG_WORD)
        .map(|(_, lines)| lines.clone())
        .unwrap_or_default();
    match (minutes(suite), wait_minutes(&waiting), minutes(&waiting)) {
        (Some(bound), Some(wait), Some(job)) if bound < wait && wait < job => {}
        figures => errors.push(format!(
            "{STARTER} {LEG_WORD}: the leg's bound, the wait and the waiting job's bound are {figures:?} minutes, not three figures rising in that order, so the wait ends before a run that got its runner or never ends"
        )),
    }

    // the wait's two ends that are not the run's own: no run found, and a run still in
    // progress at the bound (cancelled, so it holds no later dispatch); each fails the waiting
    // job, which is red in the week and counted by no one
    let not_started = arm(&waiting, "if [ -z \"$run\" ]; then", "fi");
    if !not_started.contains(&"exit 1")
        || !not_started.contains(&"echo \"conclusion=not started\" >> \"$GITHUB_OUTPUT\"")
    {
        errors.push(format!(
            "{STARTER} {LEG_WORD}: a dispatch that found no run does not write `not started` and `exit 1`: {not_started:?}"
        ));
    }
    let in_progress = arm(&waiting, "\"\")", ";;");
    if in_progress.last() != Some(&"exit 1 ;;")
        || !in_progress
            .iter()
            .any(|line| line.starts_with("gh run cancel \"$run\" "))
    {
        errors.push(format!(
            "{STARTER} {LEG_WORD}: a run still in progress at the wait's bound is not cancelled and failed (`gh run cancel`, `exit 1`): {in_progress:?}"
        ));
    }

    // the pages
    for (page, text) in pages {
        let said = text
            .split("\n\n")
            .flat_map(|paragraph| paragraph.split("\n| "))
            .any(|part| part.contains(LEG) && part.contains("gates nothing"));
        if !said {
            errors.push(format!(
                "{page}: no paragraph or row names `{LEG}` and says it gates nothing"
            ));
        }
    }
    errors
}

fn refused(errors: &[String], needle: &str) {
    assert!(
        errors.iter().any(|e| e.contains(needle)),
        "no `{needle}` in {errors:?}"
    );
}

#[test]
fn the_arm64_macos_leg_runs_the_suite_and_gates_nothing_792() {
    let errors = leg_errors(&workflows(), &pages());
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// The claim by its own words: `release.yml` has no job that calls or needs the leg, and
/// `ci.yml`, whose jobs are the required checks, has no line of it.
#[test]
fn the_leg_is_in_no_needs_chain_of_the_release_and_of_no_required_check_792() {
    let all = workflows();
    let release = text_of(&all, "release.yml");
    let jobs = block(release, "jobs");
    assert!(jobs.len() > 5, "release.yml: its jobs were not read");
    for (job, lines) in &jobs {
        assert!(
            !needs_of(lines).iter().any(|n| n.contains(LEG_WORD)),
            "release.yml {job}: needs the arm64 leg"
        );
        assert!(
            !field(lines, "uses").is_some_and(|uses| uses.contains(LEG_WORD)),
            "release.yml {job}: calls the arm64 leg"
        );
        assert!(
            !lines.iter().any(|line| line.contains(LEG_WORD)),
            "release.yml {job}: names the arm64 leg"
        );
    }
    for file in ["release.yml", "ci.yml", "release-checks.yml"] {
        assert!(
            !code_lines(text_of(&all, file))
                .iter()
                .any(|line| line.contains(LEG_WORD)),
            "{file}: names the arm64 leg"
        );
    }
    // the leg cannot be called: it declares no `workflow_call`
    assert!(!text_of(&all, LEG).contains("workflow_call"));
}

#[test]
fn a_planted_change_that_makes_the_leg_gate_or_drift_is_refused_792() {
    let plants: [(&str, &str, &str, &str); 26] = [
        // started by more than a dispatch
        (LEG, "  workflow_dispatch:\n", "  workflow_dispatch:\n  workflow_call:\n", "not a dispatch alone"),
        (LEG, "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", "not a dispatch alone"),
        (LEG, "  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n    tags: ['v*']\n", "not a dispatch alone"),
        // the job
        (LEG, "    runs-on: macos-15\n", "    runs-on: macos-15-intel\n", "not the hosted arm64 macOS image"),
        (LEG, "    timeout-minutes: 60\n", "    timeout-minutes: 60\n    continue-on-error: true\n", "a red leg would read green"),
        (LEG, "      - name: Run doc tests\n", "      - name: Run doc tests\n        continue-on-error: true\n", "a red leg would read green"),
        (LEG, "    timeout-minutes: 60\n", "    timeout-minutes: 60\n    if: github.ref == 'refs/heads/main'\n", "its job carries `if:`"),
        (LEG, "  suite:\n", "  other:\n    runs-on: ubuntu-latest\n    steps:\n      - run: 'true'\n  suite:\n", "not one"),
        // what it runs
        (LEG, "--test '*' --no-fail-fast", "--test 'arch_*' --no-fail-fast", "its cargo steps are not the Test Suite's"),
        (LEG, "      - name: Run the tracing sink tests\n        run: cargo nextest run --all-features --test wire_tracing_sink --test wire_error_frames --test fixtures_replay --test script_read_in_place_differential_601 --no-fail-fast --cargo-verbose\n", "", "its cargo steps are not the Test Suite's"),
        ("ci.yml", "        run: cargo nextest run --lib --all-features --no-fail-fast --cargo-verbose\n", "        run: cargo nextest run --lib --all-features --no-fail-fast --cargo-verbose\n\n      - name: A step the leg lacks\n        run: cargo test --test front_page\n", "its cargo steps are not the Test Suite's"),
        (LEG, "      CARGO_DEPENDENCIES_TEST_OPT_LEVEL: \"1\"\n", "      CARGO_DEPENDENCIES_TEST_OPT_LEVEL: \"3\"\n", "its profile is not the Test Suite's"),
        (LEG, "          RUST_TEST_THREADS: \"1\"\n", "          RUST_TEST_THREADS: \"4\"\n", "its profile is not the Test Suite's"),
        // the env at both levels
        (LEG, "  RUSTFLAGS: -Dwarnings\n", "", "its workflow env is not ci.yml's"),
        (LEG, "  CARGO_TERM_COLOR: always\n", "  CARGO_TERM_COLOR: never\n", "its workflow env is not ci.yml's"),
        (LEG, "      CARGO_INCREMENTAL: \"0\"\n", "      CARGO_INCREMENTAL: \"0\"\n      RUST_BACKTRACE: \"1\"\n", "its job env is not the Test Suite's"),
        // gating: a call from the release, a job of ci.yml, a job of the week waiting on it
        ("release.yml", "  docs:\n", "  arm:\n    uses: ./.github/workflows/macos-arm64.yml\n  docs:\n", "release.yml: names the arm64 leg"),
        ("ci.yml", "  lint:\n", "  arm:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh workflow run macos-arm64.yml\n  lint:\n", "ci.yml: names the arm64 leg"),
        (STARTER, "    needs: [ci]\n", "    needs: [ci, macos-arm64]\n", "not the report alone"),
        (LEG, "    name: macOS arm64 suite (gates nothing)\n", "    name: Test Suite (macos-15, stable)\n", "a job's name of ci.yml"),
        // the wait
        (LEG, "    timeout-minutes: 60\n", "    timeout-minutes: 90\n", "not three figures rising in that order"),
        // the leg's own budget: since #1787 the features job's wait is 75 minutes too
        (STARTER, "macos-arm64.yml run: $run\"\n          budget=\"$((75 * 60 - SECONDS))\"", "macos-arm64.yml run: $run\"\n          budget=\"$((85 * 60 - SECONDS))\"", "not three figures rising in that order"),
        // the wait's two ends
        (STARTER, "            echo \"conclusion=not started\" >> \"$GITHUB_OUTPUT\"\n            echo \"::error::no new macos-arm64.yml dispatch run on ${LINE_REF} by github-actions[bot] in five minutes since $since\"\n            exit 1\n", "            echo \"conclusion=not started\" >> \"$GITHUB_OUTPUT\"\n            echo \"::error::no new macos-arm64.yml dispatch run on ${LINE_REF} by github-actions[bot] in five minutes since $since\"\n            exit 0\n", "does not write `not started` and `exit 1`"),
        (STARTER, "the leg gates nothing\"\n              exit 1 ;;\n            *)", "the leg gates nothing\"\n              exit 0 ;;\n            *)", "is not cancelled and failed"),
        (STARTER, "              gh run cancel \"$run\" --repo \"$GITHUB_REPOSITORY\" || true\n", "", "is not cancelled and failed"),
        (STARTER, "            \"\")\n              # cancelled", "            \"queued\")\n              # cancelled", "is not cancelled and failed"),
    ];
    for (file, from, to, needle) in plants {
        let planted = with(file, |text| {
            let planted = text.replacen(from, to, 1);
            assert_ne!(planted, text, "the plant `{from}` found nothing in {file}");
            planted
        });
        refused(&leg_errors(&planted, &pages()), needle);
    }
    // a page that stops saying so
    for page in PAGES {
        let silent: Vec<(String, String)> = pages()
            .into_iter()
            .map(|(name, text)| {
                let text = if name == page {
                    text.replace(LEG, "another.yml")
                } else {
                    text
                };
                (name, text)
            })
            .collect();
        refused(
            &leg_errors(&workflows(), &silent),
            &format!("{page}: no paragraph or row names"),
        );
    }
}
