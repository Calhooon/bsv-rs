//! The two files of the repository's scanners (#1342): the actions' updates and the Rust
//! analysis.
//!
//! - `.github/dependabot.yml` proposes the pinned actions' updates: one entry, the ecosystem
//!   `github-actions` at the repository's root, once a week, every update in one group, under
//!   the label `area: ci`, the node oracle judge's two workflows left out (`exclude-paths`, the
//!   two names read from `.github/scripts/sibling_judge.py`), so no update's pull request holds a
//!   file of the judge beside the crate's. No other ecosystem is named: the crate's own
//!   dependencies move by the checks a pull request runs, the dependents' builds and the daily
//!   advisories run.
//! - `.github/workflows/codeql-rust.yml` analyses the Rust sources with CodeQL without a build, a
//!   measurement read before it is kept or dropped: started by its weekly schedule or a dispatch
//!   alone (no push, pull request, merge queue group or call), named by no other workflow, so no
//!   check a pull request reports is one of its jobs; the workflow's grant `contents: read`
//!   alone; its results kept as the run's artifact and not uploaded to code scanning (which
//!   refuses an advanced analysis while the default setup is on); every action it uses pinned by
//!   a full commit id with its version.
//!
//! - every workflow names each action of another repository by one full commit id with its
//!   version: the tests that hold a workflow's text read the id and version from the workflow
//!   itself (`support/action_pins.rs`), so the workflows are the one place the id is written. The
//!   one-pin rule is held within each of two sets: the workflows the grouped updates reach (every
//!   workflow but the judge's two, a new file among them) and the judge's two workflows, which
//!   move together in a pull request of the judge's own; within each set an action names one id.
//!   An action is its repository: two steps of one repository (`github/codeql-action/init` and
//!   `/analyze`) name one pin.
//!
//! Read at the string level; no network, no environment. Each refusal is shown on a planted
//! text.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/action_pins.rs"]
mod action_pins;

use std::fs;
use std::path::Path;

const DEPENDABOT: &str = ".github/dependabot.yml";
const CODEQL: &str = ".github/workflows/codeql-rust.yml";

fn read(path: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    fs::read_to_string(&full).unwrap_or_else(|_| panic!("{path}: not found"))
}

/// The lines of a YAML text that are neither blank nor a comment, their indentation kept.
fn code_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.is_empty() && !t.starts_with('#')
        })
        .collect()
}

fn dependabot_errors(text: &str) -> Vec<String> {
    let lines = code_lines(text);
    let mut errors = Vec::new();
    let expected = [
        "version: 2",
        "updates:",
        "  - package-ecosystem: github-actions",
        "    directory: /",
        "    exclude-paths:",
        "      - \".github/workflows/sibling-run.yml\"",
        "      - \".github/workflows/sibling-judge.yml\"",
        "    schedule:",
        "      interval: weekly",
        "    groups:",
        "      actions:",
        "        patterns:",
        "          - \"*\"",
        "    labels:",
        "      - \"area: ci\"",
    ];
    let ecosystems: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.trim_start().strip_prefix("- package-ecosystem:"))
        .map(str::trim)
        .collect();
    if ecosystems != ["github-actions"] {
        errors.push(format!(
            "the ecosystems are {ecosystems:?}, where `github-actions` alone is named"
        ));
    }
    let excluded = excluded_paths(&lines);
    let judge = judge_workflows();
    if excluded != judge {
        errors.push(format!(
            "the paths left out are {excluded:?}, where the judge's two workflows {judge:?} alone \
             are left out"
        ));
    }
    if lines != expected {
        errors.push(format!(
            "the entry is not the pinned one (weekly, one group of every update, the label \
             `area: ci`): {lines:?}"
        ));
    }
    errors
}

/// The items of the entry's `exclude-paths:` list, unquoted.
fn excluded_paths(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .skip_while(|l| l.trim_start() != "exclude-paths:")
        .skip(1)
        .take_while(|l| l.trim_start().starts_with("- "))
        .map(|l| {
            l.trim_start()
                .trim_start_matches("- ")
                .trim_matches('"')
                .to_string()
        })
        .collect()
}

/// The node oracle judge's two workflows, as its script names them (`RUN_WORKFLOW`,
/// `JUDGE_WORKFLOW` of `.github/scripts/sibling_judge.py`): a grouped update leaves them out, so
/// no update's pull request holds a file of the judge beside the crate's.
fn judge_workflows() -> Vec<String> {
    let script = read(".github/scripts/sibling_judge.py");
    ["RUN_WORKFLOW = ", "JUDGE_WORKFLOW = "]
        .iter()
        .map(|key| {
            let line = script
                .lines()
                .find(|l| l.starts_with(key))
                .unwrap_or_else(|| panic!("no `{key}` in the judge's script"));
            line[key.len()..].trim().trim_matches('"').to_string()
        })
        .collect()
}

/// The keys directly under `on:`.
fn triggers(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut inside = false;
    for l in lines {
        if *l == "on:" {
            inside = true;
            continue;
        }
        if inside {
            if !l.starts_with(' ') {
                break;
            }
            if l.starts_with("  ") && !l.starts_with("   ") {
                out.push(l.trim().trim_end_matches(':').to_string());
            }
        }
    }
    out
}

/// Every `uses:` value of a workflow text.
fn uses(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| {
            l.trim_start()
                .trim_start_matches("- ")
                .strip_prefix("uses: ")
        })
        .map(str::to_string)
        .collect()
}

fn pinned(value: &str) -> bool {
    let Some((_, rest)) = value.split_once('@') else {
        return false;
    };
    let Some((sha, version)) = rest.split_once(" # v") else {
        return false;
    };
    sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && !version.is_empty()
}

fn codeql_errors(text: &str) -> Vec<String> {
    let lines = code_lines(text);
    let mut errors = Vec::new();
    let on = triggers(&lines);
    if on != ["schedule", "workflow_dispatch"] {
        errors.push(format!(
            "the triggers are {on:?}, where its weekly schedule and a dispatch alone start it"
        ));
    }
    let top_grant: Vec<&str> = lines
        .iter()
        .skip_while(|l| **l != "permissions:")
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .copied()
        .collect();
    if top_grant != ["  contents: read"] {
        errors.push(format!(
            "the workflow's grant is {top_grant:?}, where `contents: read` alone is pinned"
        ));
    }
    for value in uses(&lines) {
        if !pinned(&value) {
            errors.push(format!(
                "`uses: {value}` is not pinned by a full commit id with its version"
            ));
        }
    }
    for (needle, what) in [
        ("          languages: rust", "the language Rust"),
        ("          build-mode: none", "the analysis without a build"),
        (
            "          upload: never",
            "the results kept off code scanning",
        ),
        ("          retention-days: 30", "the artifact kept 30 days"),
    ] {
        if !lines.contains(&needle) {
            errors.push(format!("no `{}` ({what})", needle.trim()));
        }
    }
    if lines.iter().any(|l| l.contains("continue-on-error")) {
        errors.push("a `continue-on-error`: a red analysis reads red".to_string());
    }
    errors
}

/// The other workflows naming the analysis on a line of code.
fn callers(files: &[(String, String)]) -> Vec<String> {
    files
        .iter()
        .filter(|(name, _)| name != "codeql-rust.yml")
        .filter(|(_, text)| code_lines(text).iter().any(|l| l.contains("codeql-rust")))
        .map(|(name, _)| name.clone())
        .collect()
}

fn workflows() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github/workflows");
    let mut out: Vec<(String, String)> = fs::read_dir(&dir)
        .expect("the workflows folder")
        .map(|e| e.expect("an entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
        .map(|p| {
            let name = p.file_name().expect("a name").to_string_lossy().to_string();
            (name, fs::read_to_string(&p).expect("a workflow"))
        })
        .collect();
    out.sort();
    out
}

fn refused(errors: &[String], needle: &str) {
    assert!(
        errors.iter().any(|e| e.contains(needle)),
        "no `{needle}` in {errors:?}"
    );
}

#[test]
fn dependabot_proposes_the_actions_updates_alone_1342() {
    let text = read(DEPENDABOT);
    assert_eq!(dependabot_errors(&text), Vec::<String>::new());
}

#[test]
fn the_rust_analysis_is_a_measurement_that_gates_nothing_1342() {
    let text = read(CODEQL);
    assert_eq!(codeql_errors(&text), Vec::<String>::new());
    assert_eq!(callers(&workflows()), Vec::<String>::new());
}

#[test]
fn each_change_to_the_dependabot_entry_is_refused_1342() {
    let text = read(DEPENDABOT);
    let cargo = format!(
        "{text}  - package-ecosystem: cargo\n    directory: /\n    schedule:\n      interval: weekly\n"
    );
    refused(&dependabot_errors(&cargo), "the ecosystems are");
    let daily = text.replace("interval: weekly", "interval: daily");
    refused(
        &dependabot_errors(&daily),
        "the entry is not the pinned one",
    );
    let unlabelled = text.replace("      - \"area: ci\"\n", "");
    refused(
        &dependabot_errors(&unlabelled),
        "the entry is not the pinned one",
    );
    refused(&dependabot_errors(""), "the ecosystems are");
}

#[test]
fn the_judges_two_workflows_are_left_out_of_every_update_1342() {
    let text = read(DEPENDABOT);
    let judge = judge_workflows();
    assert_eq!(
        judge,
        [
            ".github/workflows/sibling-run.yml",
            ".github/workflows/sibling-judge.yml"
        ]
    );
    assert_eq!(excluded_paths(&code_lines(&text)), judge);
    for path in &judge {
        assert!(
            Path::new(env!("CARGO_MANIFEST_DIR")).join(path).is_file(),
            "{path}: not found"
        );
    }
    let line = |path: &str| format!("      - \"{path}\"\n");
    for (planted, what) in [
        (
            text.replace(&line(&judge[0]), ""),
            "the run workflow kept in",
        ),
        (
            text.replace(&line(&judge[1]), ""),
            "the judge workflow kept in",
        ),
        (
            text.replace(
                &format!("    exclude-paths:\n{}{}", line(&judge[0]), line(&judge[1])),
                "",
            ),
            "no path left out",
        ),
        (
            text.replace(
                &line(&judge[1]),
                &format!("{}      - \".github/workflows/ci.yml\"\n", line(&judge[1])),
            ),
            "a third path left out",
        ),
    ] {
        assert_ne!(planted, text, "the plant `{what}` changed nothing");
        refused(&dependabot_errors(&planted), "the paths left out are");
    }
}

#[test]
fn each_change_to_the_rust_analysis_is_refused_1342() {
    let text = read(CODEQL);
    // The plants read the analysis step's pin from the text, so a new commit id moves none of
    // them.
    let analyze = uses(&code_lines(&text))
        .into_iter()
        .find(|u| u.starts_with("github/codeql-action/analyze@"))
        .expect("the analyze step");
    let (analyze_by_id, _) = analyze.split_once(" # ").expect("its version");
    for (planted, needle) in [
        (
            text.replace(
                "  workflow_dispatch:\n",
                "  workflow_dispatch:\n  pull_request:\n",
            ),
            "the triggers are",
        ),
        (
            text.replace("  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n"),
            "the triggers are",
        ),
        (
            text.replace(
                "  workflow_dispatch:\n",
                "  workflow_dispatch:\n  workflow_call:\n",
            ),
            "the triggers are",
        ),
        (
            text.replacen(
                "permissions:\n  contents: read\n",
                "permissions:\n  contents: read\n  security-events: write\n",
                1,
            ),
            "the workflow's grant is",
        ),
        (
            text.replace(&analyze, "github/codeql-action/analyze@v4"),
            "is not pinned by a full commit id",
        ),
        (
            text.replace(&analyze, analyze_by_id),
            "is not pinned by a full commit id",
        ),
        (
            text.replace("upload: never", "upload: always"),
            "no `upload: never`",
        ),
        (
            text.replace("build-mode: none", "build-mode: autobuild"),
            "no `build-mode: none`",
        ),
        (
            text.replace(
                "    timeout-minutes: 60\n",
                "    timeout-minutes: 60\n    continue-on-error: true\n",
            ),
            "a `continue-on-error`",
        ),
    ] {
        assert_ne!(planted, text, "the plant for `{needle}` changed nothing");
        refused(&codeql_errors(&planted), needle);
    }
    let mut files = workflows();
    for (name, body) in &mut files {
        if name == "release.yml" {
            body.push_str("  codeql:\n    uses: ./.github/workflows/codeql-rust.yml\n");
        }
    }
    assert_eq!(callers(&files), vec!["release.yml".to_string()]);
}

/// The two sets the one-pin rule is held within: the workflows the grouped updates reach (every
/// workflow but the judge's two, a new file among them) and the judge's two workflows, which the
/// updates leave out and which move together in a pull request of the judge's own. The judge's
/// two are the names `judge_workflows` reads, the same entries the update's `exclude-paths` is
/// held to.
fn pin_sets(files: &[(String, String)]) -> [(&'static str, Vec<(String, String)>); 2] {
    let judge = judge_workflows();
    let (two, one): (Vec<_>, Vec<_>) = files
        .iter()
        .cloned()
        .partition(|(name, _)| judge.contains(&format!(".github/workflows/{name}")));
    [
        ("the workflows the updates reach", one),
        ("the judge's two workflows", two),
    ]
}

/// The one pin (`<id> # <version>`) that `action` is named by within the set of `pin_sets` at
/// `set` (0, the workflows the updates reach; 1, the judge's two). The two sets name an action
/// by one pin each and may name it by two different pins between them, so a test that moves a
/// pin reads it within the set it moves.
fn pin_within(files: &[(String, String)], set: usize, action: &str) -> String {
    let sets = pin_sets(files);
    let (name, members) = &sets[set];
    let (by_action, _) = action_pins::pins(members);
    let pins = by_action
        .get(action)
        .unwrap_or_else(|| panic!("{name} name `{action}`"));
    assert_eq!(pins.len(), 1, "{name} name `{action}` by one pin: {pins:?}");
    pins.iter().next().expect("its pin").clone()
}

/// Each `uses:` value that is no well-formed pin, and each action named by more than one pin
/// within one of the two sets of `pin_sets`.
fn pin_errors(files: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (set, members) in pin_sets(files) {
        let (by_action, malformed) = action_pins::pins(&members);
        errors.extend(
            malformed
                .into_iter()
                .map(|m| format!("{m} is not pinned by a full commit id with its version")),
        );
        for (action, pins) in by_action {
            if pins.len() > 1 {
                errors.push(format!(
                    "`{action}` is named by {} pins within {set}, where each set names an action \
                     by one: {pins:?}",
                    pins.len()
                ));
            }
        }
    }
    errors
}

/// The tests that compare a workflow's text read it with each pin written `@PINNED_COMMIT`
/// (`support/action_pins.rs`), so a move of an action's id and version passes them. What those
/// tests no longer read is held here: every action of another repository pinned by a full commit
/// id with its version, and one pin for each action (its repository, `owner/repo`) within each of
/// the two sets of `pin_sets`.
#[test]
fn every_action_is_pinned_by_one_commit_id_1342() {
    let files = workflows();
    assert_eq!(pin_errors(&files), Vec::<String>::new());
    let (by_action, _) = action_pins::pins(&files);
    let checkout = "actions/checkout";
    let pin = pin_within(&files, 0, checkout);
    let judge_pin = pin_within(&files, 1, checkout);
    let (id, version) = pin.split_once(" # ").expect("a version");
    let old = format!("{checkout}@{pin}");
    let judge_old = format!("{checkout}@{judge_pin}");
    let moved_id: String = id
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    let new = format!("{checkout}@{moved_id} # {version}.1");
    // Every workflow moved together, the judge's with them: one pin, and every test reads the
    // same.
    let bumped: Vec<(String, String)> = files
        .iter()
        .map(|(n, t)| (n.clone(), t.replace(&old, &new).replace(&judge_old, &new)))
        .collect();
    assert_ne!(bumped, files, "the bump changed nothing");
    assert_eq!(pin_errors(&bumped), Vec::<String>::new());
    for ((_, before), (_, after)) in files.iter().zip(&bumped) {
        assert_eq!(action_pins::masked(before), action_pins::masked(after));
    }
    // The grouped update moves an action in the workflows it reaches and leaves the judge's two
    // as they are: each set still names it by one pin.
    let judge: Vec<String> = judge_workflows()
        .iter()
        .map(|p| p.rsplit('/').next().expect("a name").to_string())
        .collect();
    let dependabot = |from: &str, to: &str| -> Vec<(String, String)> {
        files
            .iter()
            .map(|(n, t)| {
                if judge.contains(n) {
                    (n.clone(), t.clone())
                } else {
                    (n.clone(), t.replace(from, to))
                }
            })
            .collect()
    };
    assert!(files
        .iter()
        .any(|(n, t)| judge.contains(n) && t.contains(&judge_old)));
    assert_eq!(pin_errors(&dependabot(&old, &new)), Vec::<String>::new());
    let (codeql, codeql_pins) = by_action
        .iter()
        .find(|(action, _)| action.as_str() == "github/codeql-action")
        .expect("the analysis action");
    let codeql_pin = codeql_pins.iter().next().expect("its pin");
    let (codeql_id, codeql_version) = codeql_pin.split_once(" # ").expect("a version");
    assert!(files
        .iter()
        .all(|(n, t)| !judge.contains(n) || !t.contains(&format!("{codeql}/"))));
    let moved_codeql: String = codeql_id
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    let codeql_bumped: Vec<(String, String)> = files
        .iter()
        .map(|(n, t)| {
            let mut t = t.clone();
            for step in ["init", "analyze"] {
                t = t.replace(
                    &format!("{codeql}/{step}@{codeql_pin}"),
                    &format!("{codeql}/{step}@{moved_codeql} # {codeql_version}.1"),
                );
            }
            (n.clone(), t)
        })
        .collect();
    assert_ne!(codeql_bumped, files, "the analysis bump changed nothing");
    let only_outside: Vec<(String, String)> = codeql_bumped
        .iter()
        .map(|(n, t)| {
            if judge.contains(n) {
                (
                    n.clone(),
                    files
                        .iter()
                        .find(|(m, _)| m == n)
                        .expect("its file")
                        .1
                        .clone(),
                )
            } else {
                (n.clone(), t.clone())
            }
        })
        .collect();
    assert_eq!(only_outside, codeql_bumped);
    assert_eq!(pin_errors(&codeql_bumped), Vec::<String>::new());
    // One workflow the updates reach moved alone: two pins for one action within that set.
    let mut once = files.clone();
    let (_, text) = once
        .iter_mut()
        .find(|(n, t)| !judge.contains(n) && t.contains(&old))
        .expect("a workflow the updates reach naming the checkout");
    *text = text.replacen(&old, &new, 1);
    refused(
        &pin_errors(&once),
        "pins within the workflows the updates reach",
    );
    // Two steps of one action (its repository) moved apart: two pins for one action.
    let mut split = files.clone();
    let (_, text) = split
        .iter_mut()
        .find(|(_, t)| t.contains("github/codeql-action/init@"))
        .expect("a workflow naming the analysis");
    let at = text
        .find("github/codeql-action/init@")
        .expect("the init step")
        + "github/codeql-action/init@".len();
    let init_id = text[at..at + 40].to_string();
    let moved_init: String = init_id
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    text.replace_range(at..at + 40, &moved_init);
    refused(&pin_errors(&split), "is named by 2 pins within");
    // A tag, a short id, an id without its version: refused, and no mark is read for them.
    for form in [
        format!("{checkout}@v4"),
        format!("{checkout}@{}", &id[..7]),
        format!("{checkout}@{id}"),
    ] {
        let mut copy = files.clone();
        let (_, text) = copy
            .iter_mut()
            .find(|(_, t)| t.contains(&old))
            .expect("a workflow naming the checkout");
        *text = text.replacen(&old, &form, 1);
        refused(
            &pin_errors(&copy),
            "is not pinned by a full commit id with its version",
        );
        assert!(!action_pins::masked(&form).contains(action_pins::PIN));
    }
    assert_eq!(
        action_pins::masked(&old),
        format!("{checkout}{}", action_pins::PIN)
    );
}

/// The one-pin rule is held within each of the two sets of `pin_sets`, never across them: an
/// action moved in every workflow the updates reach and not in the judge's two passes; two ids
/// inside the workflows the updates reach, two ids across the judge's two workflows, and a new
/// workflow (in neither list, so among the workflows the updates reach) at another id are each
/// refused.
#[test]
fn the_one_pin_rule_is_held_within_each_of_the_two_sets_1342() {
    let files = workflows();
    let judge: Vec<String> = judge_workflows()
        .iter()
        .map(|p| p.rsplit('/').next().expect("a name").to_string())
        .collect();
    let pin = pin_within(&files, 0, "actions/checkout");
    let judge_pin = pin_within(&files, 1, "actions/checkout");
    let (id, version) = pin.split_once(" # ").expect("a version");
    let old = format!("actions/checkout@{pin}");
    let judge_old = format!("actions/checkout@{judge_pin}");
    let moved: String = id
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    let new = format!("actions/checkout@{moved} # {version}.1");
    for name in &judge {
        assert!(
            files
                .iter()
                .any(|(n, t)| n == name && t.contains(&judge_old)),
            "{name} names the checkout action at its pin"
        );
    }
    // Moved in every workflow the updates reach, not in the judge's two: passes.
    let outside: Vec<(String, String)> = files
        .iter()
        .map(|(n, t)| {
            if judge.contains(n) {
                (n.clone(), t.clone())
            } else {
                (n.clone(), t.replace(&old, &new))
            }
        })
        .collect();
    assert_ne!(outside, files, "the move changed nothing");
    assert_eq!(pin_errors(&outside), Vec::<String>::new());
    // Moved in the judge's two together: passes.
    let judge_moved: Vec<(String, String)> = files
        .iter()
        .map(|(n, t)| {
            if judge.contains(n) {
                (n.clone(), t.replace(&judge_old, &new))
            } else {
                (n.clone(), t.clone())
            }
        })
        .collect();
    assert_ne!(judge_moved, files, "the judge's move changed nothing");
    assert_eq!(pin_errors(&judge_moved), Vec::<String>::new());
    // Two ids inside the workflows the updates reach: refused.
    let mut inside = outside.clone();
    let (_, text) = inside
        .iter_mut()
        .find(|(n, t)| !judge.contains(n) && t.contains(&new))
        .expect("a workflow the updates reach naming the moved checkout");
    *text = text.replacen(&new, &old, 1);
    refused(
        &pin_errors(&inside),
        "`actions/checkout` is named by 2 pins within the workflows the updates reach",
    );
    // Two ids across the judge's two workflows: refused.
    let across: Vec<(String, String)> = files
        .iter()
        .map(|(n, t)| {
            if n == &judge[0] {
                (n.clone(), t.replace(&judge_old, &new))
            } else {
                (n.clone(), t.clone())
            }
        })
        .collect();
    assert_ne!(across, files, "the judge's move changed nothing");
    refused(
        &pin_errors(&across),
        "`actions/checkout` is named by 2 pins within the judge's two workflows",
    );
    // A workflow in neither list is among the workflows the updates reach.
    let new_file = |pin: &str| -> Vec<(String, String)> {
        let mut planted = files.clone();
        planted.push((
            "a-new-workflow.yml".to_string(),
            format!("jobs:\n  a:\n    steps:\n      - uses: {pin}\n"),
        ));
        planted
    };
    assert_eq!(pin_errors(&new_file(&old)), Vec::<String>::new());
    refused(
        &pin_errors(&new_file(&new)),
        "`actions/checkout` is named by 2 pins within the workflows the updates reach",
    );
    let mut new_and_judge = judge_moved.clone();
    new_and_judge.push((
        "a-new-workflow.yml".to_string(),
        format!("jobs:\n  a:\n    steps:\n      - uses: {new}\n"),
    ));
    refused(
        &pin_errors(&new_and_judge),
        "`actions/checkout` is named by 2 pins within the workflows the updates reach",
    );
}
