//! Two rules of a release, as decided on 2026-12-02 (#705, #375).
//!
//! The complete mutation run (`nightly.yml` with `mode=complete`) belongs to a release that
//! moves the minor version, dispatched on the line's tip before any public step of that
//! release: never before a patch, never on a schedule, never weekly, and no publish gate. This
//! file pins, at the string level:
//!
//! - `RELEASING.md` step 3 says so, with its date, and no longer dispatches the run at each
//!   prerelease pin; step 14 says `weekly.yml` starts no mutation run;
//! - `docs/NIGHTLY.md`, `docs/ARCHITECTURE.md`, `docs/NORTH-STAR.md` and `nightly.yml`'s header
//!   name the release that moves the minor version as the run's occasion;
//! - `release.yml` (a tag's run) calls no `nightly.yml`, and `weekly.yml` dispatches none and
//!   passes no complete mode (a forward pin: neither did at the base);
//! - `nightly.yml` carries no schedule (a forward pin beside `arch_workflow_pinned_sets_1034.rs`).
//!
//! The gate's clause on the other SDKs: `RELEASING.md` step 16 keeps its earlier words as the
//! history they are and follows them with the clause of 2026-12-02 (every row of the divergence
//! list carries its verdict and the state of its filing; a finding another party can reach is
//! reported in private, and a release of this crate waits for no other project's answer; an open difference with no such reach is filed in
//! public after the release).
//!
//! The merge gate (#101): `RELEASING.md` step 16 names the five conditions the comment of
//! 2026-11-15 on issue #101 decided, each with its source and how a release shows it, the gate of
//! 2026-10-27 kept as one dated sentence of history; step 25 says the judge is a required check on
//! `main` from the minor's merge, not on `beta` (the comment of 2026-12-01 on issue #97).
//!
//! The day of the one line (#97): step 16 states the rule (one line once `main`'s history holds
//! `v0.9.0-beta.13`'s commit) with its one command, the sitting's precondition as three checks,
//! and the day's order, nine sub-steps read in their order (the release commit `beta`'s tip, the
//! precondition, the merge commit and its pull request, its green check, the protection changed
//! after it, the fast-forward, the tag on the merge commit, `beta` locked, the probe); step 25
//! reads the judge's line by that rule. The five sites step 16 names are read from the tree: each
//! holds the constant `.github/scripts/line.sh` holds (every assignment under `.github/` is held
//! equal by `tests/arch_ci_one_line.rs`; this file holds that the five the step names exist).
//!
//! Read from the tree; no network, no environment. Each refusal is shown on a planted text.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::PathBuf;

const MINOR: &str = "a release that moves the minor version";

fn read(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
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

/// Text with its line breaks and comment marks folded to single spaces, so a phrase wrapped
/// across lines (or across `#` comment lines of a workflow) is still found.
fn folded(text: &str) -> String {
    text.lines()
        .map(|line| line.trim().trim_start_matches('#').trim())
        .collect::<Vec<_>>()
        .join(" ")
}

struct Tree {
    releasing: String,
    nightly_doc: String,
    architecture: String,
    north_star: String,
    nightly_yml: String,
    release_yml: String,
    weekly_yml: String,
}

fn tree() -> Tree {
    Tree {
        releasing: read("RELEASING.md"),
        nightly_doc: read("docs/NIGHTLY.md"),
        architecture: read("docs/ARCHITECTURE.md"),
        north_star: read("docs/NORTH-STAR.md"),
        nightly_yml: read(".github/workflows/nightly.yml"),
        release_yml: read(".github/workflows/release.yml"),
        weekly_yml: read(".github/workflows/weekly.yml"),
    }
}

fn complete_run_errors(t: &Tree) -> Vec<String> {
    let mut errors = Vec::new();
    let step3 = folded(&releasing_step(&t.releasing, "3. "));
    for needle in [
        "As decided on 2026-12-02, the complete mutation run belongs to a release that moves the minor version",
        "before any public step of that release",
        "It is not run before a patch of the stable line, not on a schedule and not weekly",
        "it is no publish gate",
        "survivors are read into the release's record",
    ] {
        if !step3.contains(needle) {
            errors.push(format!("RELEASING.md step 3: lacks `{needle}`"));
        }
    }
    if step3.contains("At each prerelease pin and before a minor tag, dispatch") {
        errors.push(
            "RELEASING.md step 3: still dispatches the complete run at each prerelease pin".into(),
        );
    }
    let step14 = folded(&releasing_step(&t.releasing, "14. "));
    if !step14.contains("It dispatches no `nightly.yml`, so it starts no mutation run") {
        errors
            .push("RELEASING.md step 14: does not say `weekly.yml` starts no mutation run".into());
    }
    for (name, text) in [
        ("docs/NIGHTLY.md", &t.nightly_doc),
        ("docs/ARCHITECTURE.md", &t.architecture),
        ("docs/NORTH-STAR.md", &t.north_star),
        ("nightly.yml", &t.nightly_yml),
    ] {
        if !folded(text).contains(MINOR) {
            errors.push(format!(
                "{name}: does not name `{MINOR}` as the complete run's occasion"
            ));
        }
    }
    if t.release_yml.contains("workflows/nightly.yml")
        || t.release_yml.contains("workflow run nightly.yml")
    {
        errors.push("release.yml: a tag's run calls or dispatches nightly.yml".into());
    }
    if t.weekly_yml.contains("workflow run nightly.yml")
        || t.weekly_yml.contains("workflows/nightly.yml")
        || t.weekly_yml.contains("mode=complete")
    {
        errors.push("weekly.yml: starts a nightly.yml run".into());
    }
    if t.nightly_yml
        .lines()
        .any(|line| line.trim_start() == "schedule:")
    {
        errors.push("nightly.yml: carries a schedule".into());
    }
    errors
}

fn sdk_clause_errors(t: &Tree) -> Vec<String> {
    let mut errors = Vec::new();
    let step16 = folded(&releasing_step(&t.releasing, "16. "));
    let history = "all other sdk issues are logged on their repos";
    let clause = "As decided on 2026-12-02, the clause on the other SDKs reads";
    for needle in [
        history,
        clause,
        "carries its verdict and the state of its filing",
        "`tests/arch_divergence_rows_once_375.rs` guards the rows",
        "is reported to that project in private, and a release of this crate waits for no other project's answer",
        "an open difference with no such reach is filed in public after the release",
    ] {
        if !step16.contains(needle) {
            errors.push(format!("RELEASING.md step 16: lacks `{needle}`"));
        }
    }
    if let (Some(h), Some(c)) = (step16.find(history), step16.find(clause)) {
        if c < h {
            errors.push(
                "RELEASING.md step 16: the clause of 2026-12-02 does not follow the earlier words"
                    .into(),
            );
        }
    }
    errors
}

/// The five conditions of the gate of 2026-11-15, each by a phrase of its own sentence and of the
/// sentence that says how a release shows it.
const GATE_CONDITIONS: &[(&str, &str)] = &[
    (
        "(a) The decided breaks: every decided break is on `beta` and the freeze tests are green",
        "the Test Suite of `ci.yml` green on `beta`'s tip, which runs the freeze guards",
    ),
    (
        "(b) The judge: the node oracle's judge is a required check on `main` from the minor's merge, not on `beta`",
        "Shown by the read-back of `main`'s protection in the sitting of the merge",
    ),
    (
        "(c) The canary: the beta lines of the dependents `docs/DEPENDENTS.md` names build and pass",
        "Shown by the suites of those dependents run against the release's tree",
    ),
    (
        "(d) The divergence list: every row says what this crate does and carries either a filing number",
        "Shown by `tests/arch_divergence_filing_form_375.rs`",
    ),
    (
        "(e) The benchmarks: nothing measured got slower",
        "every slower row explained in the release's record",
    ),
];

fn merge_gate_errors(t: &Tree) -> Vec<String> {
    let mut errors = Vec::new();
    let step16 = folded(&releasing_step(&t.releasing, "16. "));
    for needle in [
        "the five conditions of the gate decided on 2026-11-15",
        "the comment of 2026-11-15 on issue #101, which replaces the gate of 2026-10-27",
        "as amended by the comment of 2026-12-01 on issue #97",
        "The gate of 2026-10-27, kept as its history:",
        "the rows' once-only guard, `tests/arch_divergence_rows_once_375.rs`",
    ] {
        if !step16.contains(needle) {
            errors.push(format!("RELEASING.md step 16: lacks `{needle}`"));
        }
    }
    for (condition, shown) in GATE_CONDITIONS {
        if !step16.contains(condition) {
            errors.push(format!(
                "RELEASING.md step 16: lacks the condition `{condition}`"
            ));
        }
        if !step16.contains(shown) {
            errors.push(format!(
                "RELEASING.md step 16: lacks how a release shows it, `{shown}`"
            ));
        }
    }
    if step16.contains("The gate, the standing definition on epic #101") {
        errors.push("RELEASING.md step 16: still states the gate of 2026-10-27 as the gate".into());
    }
    let step25 = folded(&releasing_step(&t.releasing, "25. "));
    for needle in [
        "`sibling-judge` is a required check on `main` from the minor's merge, not on `beta`",
        "the comment of 2026-12-01 on issue #97, which replaces the comment of 2026-11-15 on issue #101",
        "branches/main/protection/required_status_checks",
    ] {
        if !step25.contains(needle) {
            errors.push(format!("RELEASING.md step 25: lacks `{needle}`"));
        }
    }
    for stale in [
        "lifting `sibling-judge` from `beta`'s protection",
        "branches/beta/protection/required_status_checks",
        "a context of no protection until the",
    ] {
        if step25.contains(stale) {
            errors.push(format!("RELEASING.md step 25: still says `{stale}`"));
        }
    }
    errors
}

/// The commit whose presence in `main`'s history makes the line one (`v0.9.0-beta.13`). The same
/// value as `.github/scripts/line.sh`'s `ONE_LINE_COMMIT`: `one_line_day_errors` reads that file
/// and refuses a difference, and `tests/arch_ci_one_line.rs` holds every assignment under
/// `.github/` equal to it.
const ONE_LINE_COMMIT: &str = "d3aec0f0fbb38d6e56d51453aef24835d555f548";

/// The five sites `RELEASING.md` step 16's precondition names, each with how many assignments
/// of `ONE_LINE_COMMIT` it holds: the reader, each of the trampoline's two jobs, stage R and the
/// judge's script.
const ONE_LINE_SITES: &[(&str, usize)] = &[
    (".github/scripts/line.sh", 1),
    (".github/workflows/sibling-judge.yml", 2),
    (".github/workflows/sibling-run.yml", 1),
    (".github/scripts/sibling_judge.py", 1),
];

/// The forty hex digits of every assignment of `ONE_LINE_COMMIT` in a text, in the shell form
/// (`ONE_LINE_COMMIT=<v>`) and the form a Python file writes (`ONE_LINE_COMMIT = "<v>"`), as the
/// precondition's `git grep` reads them. A use (`$ONE_LINE_COMMIT`) is no assignment.
fn one_line_assignments(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (at, name) in text.match_indices("ONE_LINE_COMMIT") {
        let rest = &text[at + name.len()..];
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        let rest = rest.strip_prefix('"').unwrap_or(rest);
        let value: String = rest
            .chars()
            .take_while(|c| matches!(c, '0'..='9' | 'a'..='f'))
            .collect();
        if value.len() == 40 {
            found.push(value);
        }
    }
    found
}

/// The five sites, read from the tree: `line.sh` holds [`ONE_LINE_COMMIT`], and each site holds
/// as many assignments as [`ONE_LINE_SITES`] says, every one that value.
fn one_line_site_errors(read_site: &dyn Fn(&str) -> String) -> Vec<String> {
    let mut errors = Vec::new();
    let mut total = 0;
    for (path, want) in ONE_LINE_SITES {
        let found = one_line_assignments(&read_site(path));
        total += found.len();
        if found.len() != *want {
            errors.push(format!(
                "RELEASING.md step 16: names {path} as holding ONE_LINE_COMMIT at {want} site(s); the tree's holds {}",
                found.len()
            ));
        }
        for value in found {
            if value != ONE_LINE_COMMIT {
                errors.push(format!(
                    "{path}: ONE_LINE_COMMIT is {value}; RELEASING.md step 16 says {ONE_LINE_COMMIT} at all five sites"
                ));
            }
        }
    }
    if errors.is_empty() && total != 5 {
        errors.push(format!(
            "RELEASING.md step 16: says five sites; the tree holds {total}"
        ));
    }
    errors
}

/// The day of the one line (#97): step 16's rule with its one command, the sitting's
/// precondition as three checks, and the day's order, each needle found in that order.
fn one_line_day_errors(t: &Tree) -> Vec<String> {
    let mut errors = one_line_site_errors(&|path| read(path));
    let step16 = folded(&releasing_step(&t.releasing, "16. "));
    let command = format!(
        "`git fetch origin main && git merge-base --is-ancestor {ONE_LINE_COMMIT} origin/main && echo one line`"
    );
    let witness = format!("once `main`'s history contains the commit `{ONE_LINE_COMMIT}`");
    for needle in [
        witness.as_str(),
        command.as_str(),
        "switch by themselves when the minor's merge lands: no file changes on the day or after it for that",
        "`git fetch origin beta main && git grep -n -E 'ONE_LINE_COMMIT ?= ?\"?[0-9a-f]{40}' origin/beta -- .github` shows five lines, all five with the same commit",
        "`.github/scripts/line.sh`, each of the trampoline's two jobs in `.github/workflows/sibling-judge.yml`, stage R in `.github/workflows/sibling-run.yml`, and the script `.github/scripts/sibling_judge.py`",
        "the commit tagged `v0.9.0-beta.13`",
        "recorded in `docs/lanes/fix-line-born.md` and `docs/lanes/fix-line-flows.md` (pull request #1235), `docs/lanes/fix-judge-tramp.md` (#1236) and `docs/lanes/fix-judge-line.md` (#1237)",
        "`git diff origin/main origin/beta -- .github/workflows/sibling-judge.yml` prints nothing",
        "the rehearsal has read GREEN: a draft pull request into `main` whose head is built as the merge commit is",
        "It was witnessed on 2026-12-03 on pull request #1242",
        "It is repeated on the day's own merge pull request, which is the check of sub-step 4",
        "If any of the three is not so, `sibling-judge` is not added to `main`'s protection in the sitting",
    ] {
        if !step16.contains(needle) {
            errors.push(format!("RELEASING.md step 16: lacks `{needle}`"));
        }
    }
    if step16.contains("the last prerelease of the 0.9 line") {
        errors.push(
            "RELEASING.md step 16: still says `the last prerelease`, false at a later tag".into(),
        );
    }
    // The day's order, its nine sub-steps each by its number: the release commit `beta`'s tip,
    // the precondition, the merge commit and its pull request, its green check, then the
    // protection change, the fast-forward, the tag on the merge commit, the lock of `beta`,
    // the probe.
    let order = [
        "1. The release commit is `beta`'s tip when the merge commit is made",
        "2. The precondition's three checks, read on that tip",
        "3. The merge commit is made, a true merge of two parents",
        "its pull request into `main` opened; from here nothing lands on `beta`",
        "4. Its own run and its own check `sibling-judge` read GREEN",
        "Nine of the thirteen contexts `main`'s protection holds that day never report on that head",
        "5. Then, and not before, the repository owner makes the one change of `main`'s required checks",
        "plus `{context: sibling-judge, app_id: 5700082}`, `strict` true",
        "6. The linear-history lift, the fast-forward of `main` to the merge commit",
        "7. The tag `v0.9.0` pushed on the merge commit itself right after the fast-forward (no commit is born on `main` between the merge and the tag), before any other pull request into `main` runs",
        "8. `beta` locked by the repository owner (its protection's lock)",
        "9. One probe pull request into `main` (words only): stage R runs, the judge's line step prints `main`",
        "then the judge's sweep",
    ];
    let mut last = 0;
    for needle in order {
        match step16.find(needle) {
            None => errors.push(format!("RELEASING.md step 16: lacks the day's `{needle}`")),
            Some(at) if at < last => errors.push(format!(
                "RELEASING.md step 16: the day's `{needle}` is out of its order"
            )),
            Some(at) => last = at,
        }
    }
    let step25 = folded(&releasing_step(&t.releasing, "25. "));
    for needle in [
        "step 16's rule of the one line, which the judge reads on `main`'s history",
        "after that pull request's own check `sibling-judge` reads GREEN and only when step 16's precondition holds",
        "Two stages judge a pull request into the judge's line (`beta` until `main`'s history holds `ONE_LINE_COMMIT`, then `main`) against the node's verdicts with that line's files",
        "runs on every pull request into `beta` or `main` and on a dispatch",
        "it runs the judge's line's `sibling_harness.py raw`",
        "checks the judge's line out",
        "A change to the trampoline is one sitting with the queue held: while the judge's line is `beta`, `beta`'s pull request, `main`'s pick",
        "once the history of `main` holds `ONE_LINE_COMMIT`, `main`'s pull request, then the same sweep and re-judges",
        "lifting `sibling-judge` from the judge's line's protection (`beta`'s until `main`'s history holds `ONE_LINE_COMMIT`, then `main`'s) for that one merge",
        "branches/<line>/protection/required_status_checks",
    ] {
        if !step25.contains(needle) {
            errors.push(format!("RELEASING.md step 25: lacks `{needle}`"));
        }
    }
    errors
}

#[test]
fn the_one_line_day_is_a_rule_a_precondition_and_an_order_97() {
    let errors = one_line_day_errors(&tree());
    assert!(errors.is_empty(), "{errors:#?}");
}

#[test]
fn each_one_line_day_refusal_is_shown_on_a_planted_text_97() {
    let t = planted("RELEASING.md", |s| s.replace(ONE_LINE_COMMIT, "d3aec0f0"));
    refused(&one_line_day_errors(&t), "contains the commit");

    let t = planted("RELEASING.md", |s| {
        s.replace(
            "`git diff origin/main origin/beta -- .github/workflows/sibling-judge.yml` prints nothing",
            "",
        )
    });
    refused(
        &one_line_day_errors(&t),
        "sibling-judge.yml` prints nothing",
    );

    // The tag moved ahead of the protection change: out of its order.
    let tag =
        "    7. The tag `v0.9.0` pushed on the merge commit itself right after the fast-forward";
    let t = planted("RELEASING.md", |s| {
        let line = s
            .lines()
            .find(|l| l.starts_with(tag))
            .expect("the tag's sub-step")
            .to_owned();
        s.replacen(&format!("\n{line}"), "", 1).replacen(
            "    5. Then, and not before,",
            &format!("{line}\n    5. Then, and not before,"),
            1,
        )
    });
    refused(&one_line_day_errors(&t), "is out of its order");

    // A site that holds another commit, a site that lost its assignment, and the form a Python
    // file writes read as the shell form is.
    let other = "74826e5604fe3b3359a66473dedbe7e3d48d671a";
    let moved = |path: &str| {
        let text = read(path);
        if path.ends_with("sibling-run.yml") {
            text.replace(ONE_LINE_COMMIT, other)
        } else {
            text
        }
    };
    refused(&one_line_site_errors(&moved), "at all five sites");
    let lost = |path: &str| {
        let text = read(path);
        if path.ends_with("sibling_judge.py") {
            text.replace("ONE_LINE_COMMIT = \"", "ONE_LINE = \"")
        } else {
            text
        }
    };
    refused(&one_line_site_errors(&lost), "the tree's holds 0");
    assert_eq!(
        one_line_assignments(&format!(
            "ONE_LINE_COMMIT={ONE_LINE_COMMIT}\nONE_LINE_COMMIT = \"{ONE_LINE_COMMIT}\"\necho \"$ONE_LINE_COMMIT\"\n"
        )),
        [ONE_LINE_COMMIT, ONE_LINE_COMMIT]
    );
}

#[test]
fn the_merge_gate_names_the_five_conditions_and_the_judge_on_main_101() {
    let errors = merge_gate_errors(&tree());
    assert!(errors.is_empty(), "{errors:#?}");
}

#[test]
fn each_merge_gate_refusal_is_shown_on_a_planted_text_101() {
    let t = planted("RELEASING.md", |s| {
        s.replace(
            "(e) The benchmarks: nothing measured got slower",
            "(e) The scoreboard",
        )
    });
    refused(&merge_gate_errors(&t), "lacks the condition `(e)");

    let t = planted("RELEASING.md", |s| {
        s.replace(
            "Shown by the suites of those dependents run against the release's tree",
            "Shown",
        )
    });
    refused(&merge_gate_errors(&t), "lacks how a release shows it");

    let t = planted("RELEASING.md", |s| {
        s.replace(
            "branches/main/protection/required_status_checks",
            "branches/beta/protection/required_status_checks",
        )
    });
    refused(&merge_gate_errors(&t), "RELEASING.md step 25: still says");
}

#[test]
fn the_complete_mutation_run_belongs_to_a_release_that_moves_the_minor_705() {
    let errors = complete_run_errors(&tree());
    assert!(errors.is_empty(), "{errors:#?}");
}

#[test]
fn the_gate_says_what_is_reported_to_another_sdk_when_375() {
    let errors = sdk_clause_errors(&tree());
    assert!(errors.is_empty(), "{errors:#?}");
}

/// The tree with one file's text replaced by `edit(text)`.
fn planted(file: &str, edit: impl Fn(&str) -> String) -> Tree {
    let mut t = tree();
    let slot = match file {
        "RELEASING.md" => &mut t.releasing,
        "docs/NIGHTLY.md" => &mut t.nightly_doc,
        "nightly.yml" => &mut t.nightly_yml,
        "release.yml" => &mut t.release_yml,
        "weekly.yml" => &mut t.weekly_yml,
        other => panic!("no slot for {other}"),
    };
    *slot = edit(slot);
    t
}

fn refused(errors: &[String], want: &str) {
    assert!(
        errors.iter().any(|e| e.contains(want)),
        "expected a refusal containing `{want}`, got {errors:#?}"
    );
}

#[test]
fn each_refusal_is_shown_on_a_planted_text_705() {
    let t = planted("RELEASING.md", |s| {
        s.replace(
            "belongs to a release that moves the minor version",
            "belongs to every prerelease",
        )
    });
    refused(&complete_run_errors(&t), "RELEASING.md step 3: lacks");

    let t = planted("RELEASING.md", |s| {
        s.replace(
            "The complete mutation run was dispatched",
            "At each prerelease pin and before a minor tag, dispatch the complete mutation run. It was dispatched",
        )
    });
    refused(&complete_run_errors(&t), "at each prerelease pin");

    let t = planted("RELEASING.md", |s| {
        s.replace(
            "It dispatches no `nightly.yml`, so it starts no mutation run",
            "It runs",
        )
    });
    refused(&complete_run_errors(&t), "RELEASING.md step 14");

    let t = planted("docs/NIGHTLY.md", |s| s.replace(MINOR, "a prerelease pin"));
    refused(&complete_run_errors(&t), "docs/NIGHTLY.md");

    let t = planted("release.yml", |s| {
        format!("{s}\n  mutants:\n    uses: ./.github/workflows/nightly.yml\n")
    });
    refused(&complete_run_errors(&t), "release.yml");

    let t = planted("weekly.yml", |s| {
        format!("{s}\n          gh workflow run nightly.yml --ref beta -f mode=complete\n")
    });
    refused(&complete_run_errors(&t), "weekly.yml");

    let t = planted("nightly.yml", |s| {
        s.replacen("on:\n", "on:\n  schedule:\n    - cron: \"0 1 * * *\"\n", 1)
    });
    refused(&complete_run_errors(&t), "nightly.yml: carries a schedule");
}

#[test]
fn each_clause_refusal_is_shown_on_a_planted_text_375() {
    let t = planted("RELEASING.md", |s| {
        s.replace(
            "is reported to that project in private, and a release of this crate waits for no other project's answer",
            "is filed later",
        )
    });
    refused(
        &sdk_clause_errors(&t),
        "in private, and a release of this crate waits",
    );

    let t = planted("RELEASING.md", |s| {
        s.replace(
            "all other sdk issues are logged on their repos",
            "the other SDKs agree",
        )
    });
    refused(&sdk_clause_errors(&t), "logged on their repos");
}
