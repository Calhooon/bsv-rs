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
