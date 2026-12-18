//! Beta carries everything main carries, and main nothing beta did not bear,
//! checked by CI (RELEASING.md, "The direction rule").
//!
//! The owner's word of 2026-10-25: every fix is born on `beta`, a main commit
//! is a `git cherry-pick -x` of a beta commit, and main's commits come back to
//! beta by a cherry-pick PR landed by rebase merge (both lines keep linear
//! history). A commit is on a line by sha, by patch (`git cherry`), or by a
//! `(cherry picked from commit <sha>)` link in either direction. This guard
//! reads `.github/workflows/ci.yml` (no network, no environment) at the string
//! level, as `arch_ci_runs_every_test.rs` reads it, and refuses, naming the
//! line it misses: a workflow that is not a workflow's shape or runs an action
//! not pinned by sha. Since 0.9.0 `main` is the only line: the workflow that
//! picked main's commits onto beta, the job that held each commit of a pull
//! request into main to a source on beta and the job that held beta to carry
//! main are removed (#1357).
//!
//! The bundled gates (CI speed round 1, cut 2; `docs/lanes/ci-speed-2.md`): `lint` and
//! `checks` each carry their gates as steps of one runner, one setup each, and are refused
//! when a gate is gone, would stop running after an earlier gate failed, prints no
//! `PASS`/`FAIL` line of its own, or is missing from the last step that names every gate
//! that did not pass; a job with a matrix or a second cache restore is refused too.
//!
//! The Release page (the design reads of 2026-11-11, D7 and D9; RELEASING.md step 5):
//! `release.yml` refuses a tag whose `CHANGELOG.md` has no section before it publishes,
//! makes the page in a `page` job after `Publish to crates.io` (notes from
//! `front_pages.py notes` with this run's id, flags from `front_pages.py flags`), holds
//! `contents: write` in that job alone, and runs the reconciler after it;
//! `front-pages.yml` runs the reconciler on a dispatch and nothing else (no schedule).
//!
//! A version published once (#867; RELEASING.md step 8): the `version` job's last step is
//! `PUBLISHED_ONCE` byte for byte (a version crates.io lists, a tag with a Release page and a tag
//! that ran at another commit refused, an unreadable answer refused too), the job holds
//! `contents: read` and `actions: read`, absorbs no failure, and every other job of
//! `release.yml` waits for it.
//!
//! An advisory's record (#849; RELEASING.md steps 14 and 23 (f)): the ritual publishes an advisory
//! of this crate on this repository's Security tab and files it nowhere else. A `RustSec` file, a
//! pull request to that database or a CVE request written back as a standing duty of a sitting is
//! refused by its words (`STALE_ADVISORY_DUTIES_849`), and the sentences that say what is done are
//! held (`ADVISORY_RECORD_849`). Since the fold of 2026-11-15 those sentences say two things more.
//! The direction rule's class of a security advisory is true of both kinds: an advisory of this
//! crate is one drafted on this repository's Security tab, an advisory against a dependency an
//! entry of the `RustSec` database; the wording that called both a `RustSec` entry is refused beside
//! a security patch's sitting (`STALE_ADVISORY_CLASS_849`). And a CVE is requested from GitHub at
//! an advisory's publication when the project's owner has said so for the release, as it was for
//! each of the six advisories of 0.8.5 to 0.8.9; the sentence that no CVE is requested unless the
//! security page names the advisory, a rule nobody made, is refused (`FORMER_CVE_RULES_849`). The
//! security page's own sentences and its closed table are `tests/front_page.rs`'s.
//! The bound of these pins, as the cold read of the fold found it (2026-11-15): each is a
//! literal, case-sensitive text. A former rule or the class's older wording written back in
//! another spelling or another case (`No CVE is requested`, `a CVE is not requested unless`, `a
//! RustSec entry against the crate`), or a sentence added beside a held one that contradicts it,
//! passes; so does any sentence of step 23 not in `ADVISORY_RECORD_849`, the clause of point (iv)
//! that a sitting owes `SECURITY.md` no edit for its advisory among them. Such a change is
//! visible in its diff and is a reviewer's matter.
//!
//! The combined wasm32 slice's size on every pull request (#1354): the step `wasm32 (combined)`
//! of `checks` ends with the probe built under the compiler the job pins (`PROBE_TOOLCHAIN`)
//! after every build of the step and the `http` refusal, then `wasm_sizes.py check combined` on
//! the probe's own two records, in the same step and last, with no failure absorbed
//! (`combined_size_refusals`; the pin itself is `arch_ci_pr_runs_the_required_set.rs`').
//!
//! Line endings (lane after-tag-hygiene, rows (a) and (b) of the strength read of pull request
//! #1021): `.gitattributes` holds `* text=auto eol=lf` above every `-text` line and a `-text`
//! line for each path of pinned bytes (`gitattributes_holds_the_lf_rule_above_every_byte_path_it_names`).
//! The bound: the two attributes it names, in the root file alone. A later line that gives a
//! listed path `text` again, a line of another pattern for every path (`**`, `/**`) or a narrower
//! one that sets `eol=crlf` or unsets `eol` (`-eol`, `!eol`), and a `.gitattributes` in a
//! directory below the root (git reads it ahead of the root's for the paths under it) pass it:
//! each is visible in its diff and is a reviewer's matter.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/action_pins.rs"]
mod action_pins;
#[path = "support/grown_909.rs"]
mod grown;
#[path = "arch_support/rules.rs"]
mod rules;

use std::fs;
use std::path::PathBuf;

fn read(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    // A Windows checkout made before `.gitattributes`' `* text=auto eol=lf`, or with the
    // rule removed, holds the workflows in CRLF; the needles are written with `\n`.
    let text = fs::read_to_string(root.join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n");
    // A text `grown::growing` put in the file's place on this thread is read for it (#909);
    // an action's commit id and version are the workflow's alone (`support/action_pins.rs`).
    action_pins::masked(&grown::or_grown(path, text))
}

/// The lines of the block opened by `header` at `indent` spaces: every line
/// after it up to the next line at that indent or shallower (blank lines kept).
fn block<'a>(text: &'a str, indent: usize, header: &str) -> Option<Vec<&'a str>> {
    let open = format!("{}{header}", " ".repeat(indent));
    let mut lines = text.lines().skip_while(|l| l.trim_end() != open);
    lines.next()?;
    Some(
        lines
            .take_while(|l| {
                l.trim().is_empty() || l.len() - l.trim_start().len() > indent || l.starts_with('#')
            })
            .collect(),
    )
}

/// A workflow's shape: no tab, the four top-level keys, a `runs-on` in every
/// job (a reusable call aside), and every action pinned by a 40-hex sha.
fn shape(name: &str, text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for line in text.lines() {
        let key = line.trim().trim_start_matches("- ");
        let Some(action) = key.strip_prefix("uses: ") else {
            continue;
        };
        let sha = action
            .split_once('@')
            .map(|(_, rest)| rest.split_whitespace().next().unwrap_or(""));
        // the mark `read` writes for a full commit id with its version (`support/action_pins.rs`)
        let pinned = sha.is_some_and(|s| {
            (s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                || format!("@{s}") == action_pins::PIN
        });
        if !action.starts_with("./") && !pinned {
            errors.push(format!("{name}: `{}` is not pinned by sha", line.trim()));
        }
    }
    if text.contains('\t') {
        errors.push(format!("{name}: a tab; YAML indents with spaces"));
    }
    for key in ["name:", "on:", "permissions:", "jobs:"] {
        if !text.lines().any(|l| l.starts_with(key)) {
            errors.push(format!("{name}: no top-level `{key}`"));
        }
    }
    let Some(jobs) = block(text, 0, "jobs:") else {
        return errors;
    };
    let mut job: Option<&str> = None;
    let mut runs = false;
    let close = |job: Option<&str>, runs: bool, errors: &mut Vec<String>| {
        if let Some(job) = job {
            if !runs {
                errors.push(format!("{name}: job `{job}` has no `runs-on` or `uses`"));
            }
        }
    };
    for line in jobs {
        let indent = line.len() - line.trim_start().len();
        let trimmed = line.trim();
        if indent == 2 && trimmed.ends_with(':') && !trimmed.starts_with('#') {
            close(job, runs, &mut errors);
            job = Some(trimmed.trim_end_matches(':'));
            runs = false;
        } else if indent == 4 && (trimmed.starts_with("runs-on:") || trimmed.starts_with("uses:")) {
            runs = true;
        }
    }
    close(job, runs, &mut errors);
    errors
}

/// One line (#1357): the workflow that picked main's commits onto beta is removed, and no
/// workflow names it (a dispatch of it, a `--workflow` wait, a comment that says it runs). Its
/// name is written in two parts, so the issue's search for it over `.github` and `tests` finds
/// no line here.
#[test]
fn no_workflow_syncs_main_into_beta_1357() {
    const REMOVED: &str = concat!("sync-main", "-into-beta");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join(".github/workflows");
    assert!(
        !dir.join(format!("{REMOVED}.yml")).exists(),
        "{REMOVED}.yml is back"
    );
    let mut named = Vec::new();
    for entry in fs::read_dir(&dir).expect("the workflows") {
        let path = entry.expect("a workflow").path();
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if !(std::path::Path::new(&name)
            .extension()
            .is_some_and(|ext| ext == "yml")
            || std::path::Path::new(&name)
                .extension()
                .is_some_and(|ext| ext == "yaml"))
        {
            continue;
        }
        if read(&format!(".github/workflows/{name}")).contains(REMOVED) {
            named.push(name);
        }
    }
    assert!(named.is_empty(), "workflows naming {REMOVED}: {named:?}");
}

/// One line (#1357): no job of `ci.yml` holds the commits of a pull request into main to a
/// source on beta, and neither the script it sourced nor its test is in the tree. The job's and
/// the script's names are written in two parts, so the issue's search over `.github` and `tests`
/// finds no line here.
#[test]
fn no_job_holds_a_pull_request_into_main_to_beta_1357() {
    let job = concat!("beta", "-born");
    let script = concat!(".github/scripts/beta", "_born_admitted_merge.sh");
    let test = concat!("tests/arch_ci_beta", "_born_front_pages_tag_909.rs");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ci = read(".github/workflows/ci.yml");
    assert!(
        block(&ci, 2, &format!("{job}:")).is_none(),
        "ci.yml has a `{job}` job again"
    );
    assert!(!ci.contains(job), "ci.yml names `{job}`");
    for path in [script, test] {
        assert!(!root.join(path).exists(), "{path} is back");
    }
}

/// What a workflow's text (`name` its file's name) says of a second line (#1357), each a refusal
/// naming its line: a `beta` branch in a trigger's `branches:` (a flow list or a block list under
/// the `on:` key, the list's items indented below the key or at its own indent), and, on every
/// line outside a comment, a condition or an expression that reads `beta`'s ref
/// (`refs/heads/beta`) or compares a ref or a base with `'beta'`. The Rust toolchain named
/// `beta` in `ci.yml`'s test matrix is no line and is not read (it is written `"beta"` inside a
/// JSON list), nor is a matrix value `beta` outside the `on:` key.
fn second_line_refusals(name: &str, ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut in_on = false;
    let mut in_branches: Option<usize> = None;
    for (n, line) in ci.lines().enumerate() {
        let at = n + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let code = line.split(" # ").next().unwrap_or(line);
        let trimmed = code.trim();
        if indent == 0 {
            in_on = trimmed == "on:";
            in_branches = None;
            continue;
        }
        let words = |text: &str| -> bool {
            text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .any(|w| w == "beta")
        };
        if in_on {
            if let Some(depth) = in_branches {
                if indent >= depth && trimmed.starts_with('-') {
                    if words(trimmed) {
                        errors.push(format!(
                            "{name}:{at}: a trigger names the branch beta: `{trimmed}`"
                        ));
                    }
                    continue;
                }
                in_branches = None;
            }
            if let Some(value) = trimmed.strip_prefix("branches:") {
                if value.trim().is_empty() {
                    in_branches = Some(indent);
                } else if words(value) {
                    errors.push(format!(
                        "{name}:{at}: a trigger names the branch beta: `{trimmed}`"
                    ));
                }
            }
        }
        if code.contains("refs/heads/beta") || code.contains("'beta'") {
            errors.push(format!(
                "{name}:{at}: a condition reads beta's ref: `{trimmed}`"
            ));
        }
    }
    errors
}

/// One line (#1357): `ci.yml` runs on a pull request into `main` and a push to `main` alone, and
/// no condition, cache rule or expression of it reads `beta`'s ref, so no job of it serves a
/// second line. The plants are the forms the file held before: `[main, beta]` on both triggers,
/// a block list, the dependents' and the cache's `refs/heads/beta`, and the `sibling` job's
/// `github.base_ref == 'beta'`.
#[test]
fn ci_yml_runs_on_main_alone_and_reads_no_ref_of_a_second_line_1357() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(second_line_refusals("ci.yml", &ci), Vec::<String>::new());
    assert_eq!(
        ci.matches("    branches: [main]\n").count(),
        3,
        "push, pull_request, merge_group"
    );
    let plant = |old: &str, new: &str| {
        assert_eq!(ci.matches(old).count(), 1, "the plant's site: {old}");
        second_line_refusals("ci.yml", &ci.replacen(old, new, 1))
    };
    for (old, new, refused) in [
        (
            "  push:\n    branches: [main]\n",
            "  push:\n    branches: [main, beta]\n",
            "a trigger names the branch beta: `branches: [main, beta]`",
        ),
        (
            "  pull_request:\n    branches: [main]\n",
            "  pull_request:\n    branches: [main, beta]\n",
            "a trigger names the branch beta: `branches: [main, beta]`",
        ),
        (
            "  pull_request:\n    branches: [main]\n",
            "  pull_request:\n    branches:\n      - main\n      - beta\n",
            "a trigger names the branch beta: `- beta`",
        ),
        (
            "  pull_request:\n    branches: [main]\n",
            "  pull_request:\n    branches:\n    - main\n    - beta\n",
            "a trigger names the branch beta: `- beta`",
        ),
        (
            "      (github.event_name != 'pull_request' && github.event_name != 'schedule')\n    runs-on",
            "      (github.event_name != 'pull_request' && github.event_name != 'schedule' && !(github.event_name == 'push' && github.ref == 'refs/heads/beta'))\n    runs-on",
            "a condition reads beta's ref: `(github.event_name != 'pull_request'",
        ),
        (
            "&& github.ref == 'refs/heads/main') }}",
            "&& (github.ref == 'refs/heads/beta' || github.ref == 'refs/heads/main')) }}",
            "a condition reads beta's ref: `save-if: ",
        ),
        (
            "      github.event_name != 'pull_request' && github.event_name != 'merge_group' &&\n",
            "      (github.event_name != 'pull_request' || github.base_ref == 'beta') && github.event_name != 'merge_group' &&\n",
            "a condition reads beta's ref: `(github.event_name != 'pull_request' || github.base_ref == 'beta')",
        ),
    ] {
        let errors = plant(old, new);
        assert_eq!(errors.len(), 1, "{new}: {errors:?}");
        assert!(errors[0].contains(refused), "{new}: {errors:?}");
    }
    // the toolchain named `beta` in a JSON list, and a comment that names the branch, are no line
    assert!(ci.contains("'[\"stable\", \"beta\"]'"));
    assert_eq!(second_line_refusals("ci.yml", "on:\n  push:\n    branches: [main] # not beta\njobs:\n  a:\n    # refs/heads/beta\n    runs-on: x\n"), <[std::string::String; 0]>::default());
}

/// One line (#1357), over every workflow: no workflow under `.github/workflows` but the judge's
/// two (`is_the_judges`, the judge's own change reads them) names `beta` in a trigger's
/// `branches:` or reads `beta`'s ref in a condition (a `push` or `pull_request` trigger with no
/// `branches:` filter is not read here; none of these workflows holds one).
/// The plant is the form `proof.yml` held before: a pull request into `main` or `beta`.
#[test]
fn no_workflow_but_the_judges_runs_on_an_event_of_a_second_line_1357() {
    let workflows: Vec<(String, String)> = every_workflow_1340()
        .into_iter()
        .filter(|(path, _)| !is_the_judges(path))
        .collect();
    assert!(workflows
        .iter()
        .any(|(path, _)| path.ends_with("/proof.yml")));
    assert!(workflows.iter().any(|(path, _)| path.ends_with("/ci.yml")));
    let refusals = |files: &[(String, String)]| -> Vec<String> {
        files
            .iter()
            .flat_map(|(path, text)| second_line_refusals(path, text))
            .collect()
    };
    assert_eq!(refusals(&workflows), Vec::<String>::new());
    let planted: Vec<(String, String)> = workflows
        .iter()
        .map(|(path, text)| {
            if path.ends_with("/proof.yml") {
                let old = "  pull_request:\n    branches: [main]\n";
                assert_eq!(text.matches(old).count(), 1, "the plant's site in {path}");
                let new = "  pull_request:\n    branches: [main, beta]\n";
                (path.clone(), text.replacen(old, new, 1))
            } else {
                (path.clone(), text.clone())
            }
        })
        .collect();
    let errors = refusals(&planted);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with(".github/workflows/proof.yml:")
            && errors[0].ends_with("a trigger names the branch beta: `branches: [main, beta]`"),
        "{errors:?}"
    );
}

/// The judge's own files under `.github` (#97): its two workflows and every script whose path
/// below `.github/scripts/` has `sibling_` in a part, as the judge's class rule reads them. They
/// change in a pull request of the judge alone, so they are read apart here.
fn is_the_judges(path: &str) -> bool {
    path == ".github/workflows/sibling-run.yml"
        || path == ".github/workflows/sibling-judge.yml"
        || path
            .strip_prefix(".github/scripts/")
            .is_some_and(|rest| rest.split('/').any(|part| part.contains("sibling_")))
}

/// Whether `text` names the file `name` as a word: the name not run on from a longer one
/// (a name run on from a longer one, a prefix before it or a letter after it, is not that name).
fn names_file(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Every file under `dir` (a path from the root), its path from the root with `/`, sorted.
fn files_under(root: &std::path::Path, dir: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut todo = vec![dir.to_owned()];
    while let Some(at) = todo.pop() {
        for entry in fs::read_dir(root.join(&at)).unwrap_or_else(|e| panic!("read {at}: {e}")) {
            let entry = entry.expect("an entry");
            let path = format!("{at}/{}", entry.file_name().to_string_lossy());
            if entry.file_type().expect("its type").is_dir() {
                todo.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The files under `.github/workflows` and `.github/scripts`, the judge's own aside, whose text
/// names the file `name`.
fn naming_outside_the_judge(files: &[(String, String)], name: &str) -> Vec<String> {
    files
        .iter()
        .filter(|(path, text)| !is_the_judges(path) && names_file(text, name))
        .map(|(path, _)| path.clone())
        .collect()
}

/// One line (#1357): the reader of the line, which no workflow sourced once every job that read
/// the line was removed, is gone with its test, and no workflow or script under `.github` names
/// it, the judge's own files read apart (they hold the line's commit until the judge's change of
/// that issue). The two names are written in two parts, so the issue's search over `.github` and
/// `tests` finds no line here.
#[test]
fn no_line_reader_is_left_1357() {
    let reader = concat!("line", ".sh");
    let reader_path = format!(".github/scripts/{reader}");
    let test = concat!("tests/arch_ci_one", "_line.rs");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for path in [reader_path.as_str(), test] {
        assert!(!root.join(path).exists(), "{path} is back");
    }
    let mut files = Vec::new();
    for dir in [".github/workflows", ".github/scripts"] {
        for path in files_under(&root, dir) {
            // a fixture that is not text names nothing
            if let Ok(text) = fs::read_to_string(root.join(&path)) {
                files.push((path, text));
            }
        }
    }
    assert!(
        files.iter().any(|(p, _)| p == ".github/workflows/ci.yml")
            && files
                .iter()
                .any(|(p, _)| p == ".github/scripts/rows_from_sources.py"),
        "the workflows and the scripts are read"
    );
    let named = naming_outside_the_judge(&files, reader);
    assert!(named.is_empty(), "files naming {reader_path}: {named:?}");

    // Each refusal shown on a planted text: a step that sources the reader, a script that names
    // it, both found outside the judge's files; inside them, and a longer name, not.
    let plant = |path: &str, text: &str| vec![(path.to_owned(), text.to_owned())];
    for (path, text) in [
        (
            ".github/workflows/ci.yml",
            format!("        run: . .github/scripts/{reader}\n"),
        ),
        (
            ".github/workflows/weekly.yml",
            format!("        run: bash {reader_path} one\n"),
        ),
        (
            ".github/scripts/landing_commit.py",
            format!("READER = \"{reader_path}\"\n"),
        ),
        (
            ".github/scripts/fixtures/a/b.txt",
            format!("see {reader}.\n"),
        ),
    ] {
        assert_eq!(
            naming_outside_the_judge(&plant(path, &text), reader),
            [path],
            "{path}: {text}"
        );
    }
    for (path, text) in [
        (
            ".github/workflows/sibling-judge.yml",
            format!("# {reader_path}\n"),
        ),
        (
            ".github/workflows/sibling-run.yml",
            format!("# {reader_path}\n"),
        ),
        (
            ".github/scripts/sibling_judge.py",
            format!("# {reader_path}\n"),
        ),
        (
            ".github/scripts/fixtures/sibling_judge/x.json",
            format!("\"{reader_path}\"\n"),
        ),
        (
            ".github/workflows/ci.yml",
            format!("run: ./off{reader} && ./{reader}x\n"),
        ),
    ] {
        assert!(
            naming_outside_the_judge(&plant(path, &text), reader).is_empty(),
            "{path}: {text}"
        );
    }
}

#[test]
fn ci_yml_has_a_workflows_shape() {
    let errors = shape("ci.yml", &read(".github/workflows/ci.yml"));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// The node oracle's two workflows (#97) keep a workflow's shape on beta: stage R, which beta
/// alone carries, and the trampoline, which main takes by pick (main carries no copy of this test;
/// its file is held there by the judge's comparison of the file it runs with beta's, by the
/// rehearsal of each pick and by `docs.yml` before each tag).
#[test]
fn the_judges_two_workflows_have_a_workflows_shape_97() {
    let mut errors = shape(
        "sibling-run.yml",
        &read(".github/workflows/sibling-run.yml"),
    );
    errors.extend(shape(
        "sibling-judge.yml",
        &read(".github/workflows/sibling-judge.yml"),
    ));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let judge = read(".github/workflows/sibling-judge.yml");
    let unpinned = judge.replacen(
        "actions/create-github-app-token@PINNED_COMMIT",
        "actions/create-github-app-token@v3",
        1,
    );
    assert_ne!(
        unpinned, judge,
        "the token step's pin is where the plant goes"
    );
    assert_eq!(
        shape("sibling-judge.yml", &unpinned),
        ["sibling-judge.yml: `uses: actions/create-github-app-token@v3` is not pinned by sha"]
    );
}

/// One line (#1357): `ci.yml` holds no job that held `beta` to carry every commit of `main`, and
/// no workflow or script under `.github` names it. Its name is written in two parts, so the
/// issue's search for it over `.github` and `tests` finds no line here; the node oracle judge's
/// own files are read apart (they change in a pull request of their own).
#[test]
fn no_job_holds_beta_to_carry_main_1357() {
    const REMOVED: &str = concat!("main-in", "-beta");
    let ci = read(".github/workflows/ci.yml");
    assert!(
        !ci.contains(&format!("\n  {REMOVED}:\n")),
        "ci.yml holds a `{REMOVED}` job again"
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut named = Vec::new();
    for folder in [".github/workflows", ".github/scripts"] {
        for entry in fs::read_dir(root.join(folder)).expect("the folder") {
            let path = entry.expect("a file").path();
            let name = path
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned();
            if !path.is_file() || name.contains("sibling") {
                continue;
            }
            let rel = format!("{folder}/{name}");
            if fs::read_to_string(&path).is_ok_and(|text| text.contains(REMOVED)) {
                named.push(rel);
            }
        }
    }
    assert!(named.is_empty(), "files naming {REMOVED}: {named:?}");
}

/// What the ritual says of the judge's silences (#958), read from `RELEASING.md` beside the lines
/// of the trampoline that make each sentence true: while the trampoline's jobs test the ref `main`
/// the ritual names the default branch among the silences, with the read-back that prints it and
/// the repository's visibility.
fn releasing_refusals(releasing: &str, judge: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut need = |holds: bool, needle: &str, why: &str| {
        if holds && !releasing.contains(needle) {
            errors.push(format!("RELEASING.md: {why}; it lacks `{needle}` (#958)"));
        }
    };
    let on_main = judge.contains("if: github.ref == 'refs/heads/main'");
    need(
        on_main,
        "a default branch that is no longer `main`",
        "the trampoline's jobs run on the ref `main` alone, so a changed default branch silences the judge",
    );
    need(
        on_main,
        "a repository that is no longer public",
        "`report` reads through a token of `checks: write` alone, so a private repository silences the judge",
    );
    need(
        on_main,
        "gh api repos/Calhooon/bsv-rs --jq '{default_branch, visibility}'",
        "the two settings have their read-back",
    );
    errors
}

#[test]
fn releasing_names_the_settings_that_silence_the_judge_958() {
    let releasing = read("RELEASING.md");
    let judge = read(".github/workflows/sibling-judge.yml");
    let errors = releasing_refusals(&releasing, &judge);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // Every job of the trampoline tests the ref in its own `if:`, however many there are
    // (#909: a count of two in the whole file failed when the trampoline gained a job).
    let jobs = block(&judge, 0, "jobs:").expect("the trampoline's jobs");
    let conditions: Vec<bool> = jobs
        .split(|line| {
            line.starts_with("  ") && !line.starts_with("   ") && !line.starts_with("  #")
        })
        .skip(1)
        .map(|job| {
            job.iter().any(|line| {
                line.starts_with("    if: ") && line.contains("github.ref == 'refs/heads/main'")
            })
        })
        .collect();
    assert!(
        conditions.len() >= 2,
        "the trampoline's jobs: {conditions:?}"
    );
    assert!(
        conditions.iter().all(|tests| *tests),
        "a job of the trampoline does not test the ref: {conditions:?}"
    );
    for needle in [
        "a default branch that is no longer `main`",
        "a repository that is no longer public",
        "{default_branch, visibility}",
    ] {
        let planted = releasing.replace(needle, "");
        assert_ne!(planted, releasing, "{needle}");
        let errors = releasing_refusals(&planted, &judge);
        assert!(
            errors.iter().any(|e| e.contains("(#958)")),
            "{needle}: {errors:?}"
        );
    }
    assert_eq!(
        releasing_refusals("", ""),
        <[std::string::String; 0]>::default()
    );
}

/// What the ritual reads back of the key's environment (#958, the bucket's line on
/// `can_admins_bypass`): while the trampoline's `report` job takes its token from the environment
/// `sibling-judge`, `RELEASING.md` step 25 reads that environment back beside the protection, by
/// the two `gh api` lines that print its bypass setting and its branch policy, and names the
/// answers a sitting must read (`can_admins_bypass` false, the one policy `main`). No test can
/// hold a repository setting; the read-back in the ritual is the machine.
fn environment_refusals(releasing: &str, judge: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if !judge.contains("    environment: sibling-judge\n") {
        return errors;
    }
    for (needle, why) in [
        (
            "gh api repos/Calhooon/bsv-rs/environments/sibling-judge --jq '{can_admins_bypass, deployment_branch_policy}'",
            "the environment's bypass setting has its read-back",
        ),
        (
            "gh api repos/Calhooon/bsv-rs/environments/sibling-judge/deployment-branch-policies",
            "the environment's branch policy has its read-back",
        ),
        (
            "answering `can_admins_bypass` false",
            "the read-back names the answer a sitting must read",
        ),
        (
            "answering the one entry `main` of type `branch`",
            "the read-back names the one branch the policy admits",
        ),
    ] {
        if !releasing.contains(needle) {
            errors.push(format!("RELEASING.md: {why}; it lacks `{needle}` (#958)"));
        }
    }
    errors
}

#[test]
fn releasing_reads_back_the_keys_environment_beside_the_protection_958() {
    let releasing = read("RELEASING.md");
    let judge = read(".github/workflows/sibling-judge.yml");
    let errors = environment_refusals(&releasing, &judge);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    for needle in [
        "--jq '{can_admins_bypass, deployment_branch_policy}'",
        "/deployment-branch-policies",
        "answering `can_admins_bypass` false",
        "answering the one entry `main` of type `branch`",
    ] {
        let planted = releasing.replace(needle, "");
        assert_ne!(planted, releasing, "{needle}");
        assert!(
            environment_refusals(&planted, &judge)
                .iter()
                .any(|e| e.contains("(#958)")),
            "{needle}: not refused"
        );
    }
    assert_eq!(
        environment_refusals("", ""),
        <[std::string::String; 0]>::default()
    );
}

/// What `RELEASING.md` prescribed until #849 and may not prescribe again: a `RustSec` file, a pull
/// request to that database, a CVE request, each of them a standing duty of a release sitting.
const STALE_ADVISORY_DUTIES_849: &[&str] = &[
    "CVE requested",
    "RustSec entry filed",
    "the RustSec file needs no second pull request",
    "a second pull request there",
    "in the RustSec file's `patched`",
    "(iv) the RustSec files",
    "rustsec-admin lint",
];

/// What the ritual said of a CVE from #849's lane until its fold of 2026-11-15 and may not say
/// again: that no CVE is requested unless the security page names the advisory, and that a
/// sitting edits that page to name one. Nobody made that rule. A CVE was requested from GitHub
/// for each of the six advisories of 0.8.5 to 0.8.9 at its publication, and the decision of
/// 2026-11-13 that the lane cited is about the `RustSec` advisory database alone.
const FORMER_CVE_RULES_849: &[&str] = &[
    "no CVE is requested",
    "to name an advisory for which a CVE is requested",
];

/// The direction rule's class of a security advisory as it read until the fold of 2026-11-15, "a
/// security advisory (a `RustSec` entry against this crate or a dependency)". No advisory of this
/// crate published after 2026-11-13 is a `RustSec` entry, so by that letter the class admitted no
/// later security patch of this crate. Refused wherever the ritual describes a security patch's
/// sitting (its step 23 drafts the advisory on the Security tab); `main`'s older ritual carries
/// the sentence beside no such step and is not judged for it.
const STALE_ADVISORY_CLASS_849: &str = "a RustSec entry against this crate";

/// What the ritual says of an advisory's record since #849, each with why, wherever the ritual
/// describes a security patch's sitting at all (it names a draft security advisory; `main`'s
/// older ritual names none and is judged for the stale duties alone). The last two are the
/// direction rule's class, true of both kinds since the fold of 2026-11-15; the third, the sixth
/// and the seventh are what the fold says of a CVE.
const ADVISORY_RECORD_849: &[(&str, &str)] = &[
    (
        "the advisory on this repository's Security tab is the record, and the one place where the sitting publishes it",
        "step 23 (f) says where an advisory is published",
    ),
    (
        "no file and no pull request is sent to the RustSec advisory database",
        "step 23 (f) sends the RustSec database nothing",
    ),
    (
        "a CVE is requested from GitHub at the publication when the project's owner has said so for the release",
        "step 23 (f) requests a CVE on the owner's word for the release",
    ),
    (
        "(iv) no RustSec file (a decision of the project's owner, 2026-11-13)",
        "step 23 (f)(iv) is the decision, where it was the filing's lessons",
    ),
    (
        "`cargo audit` and `cargo deny` therefore report no later advisory of this crate",
        "step 23 (f)(iv) says what the two tools no longer report",
    ),
    (
        "that decision is about the RustSec advisory database alone",
        "step 23 (f)(iv) keeps the decision of 2026-11-13 to the RustSec database",
    ),
    (
        "a CVE was requested for each of the six advisories of 0.8.5 to 0.8.9 at its publication",
        "step 23 (f)(iv) records the CVE requests of the six advisories of 0.8.5 to 0.8.9",
    ),
    (
        "is closed and gains no row",
        "step 23 (f)(iv) says the security page's table is closed",
    ),
    (
        "nothing is sent to the RustSec advisory database (step 23 (f)(iv)",
        "step 14 owes the RustSec database nothing when a patched prerelease publishes",
    ),
    (
        "- a security advisory: of this crate, one drafted on this repository's Security tab (step 23",
        "the direction rule's class admits an advisory of this crate drafted on the Security tab",
    ),
    (
        "against a dependency, an entry of the RustSec advisory database, which `cargo deny` reports",
        "the direction rule's class admits a dependency's advisory read from the RustSec database",
    ),
];

/// Every refusal of a release ritual's text on an advisory's record (#849).
fn advisory_record_refusals(releasing: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let line_of = |needle: &str| {
        releasing
            .lines()
            .position(|l| l.contains(needle))
            .map(|n| n + 1)
    };
    for duty in STALE_ADVISORY_DUTIES_849 {
        if let Some(n) = line_of(duty) {
            errors.push(format!(
                "RELEASING.md:{n}: `{duty}` prescribes what is no standing duty of a sitting since 2026-11-13 (#849)"
            ));
        }
    }
    for rule in FORMER_CVE_RULES_849 {
        if let Some(n) = line_of(rule) {
            errors.push(format!(
                "RELEASING.md:{n}: `{rule}` states a rule about CVE requests that nobody made (#849, the fold of 2026-11-15)"
            ));
        }
    }
    if releasing.contains("draft security advisory") {
        if let Some(n) = line_of(STALE_ADVISORY_CLASS_849) {
            errors.push(format!(
                "RELEASING.md:{n}: `{STALE_ADVISORY_CLASS_849}` calls an advisory of this crate a RustSec entry, which none published after 2026-11-13 is (#849, the fold of 2026-11-15)"
            ));
        }
        for (needle, why) in ADVISORY_RECORD_849 {
            if !releasing.contains(needle) {
                errors.push(format!(
                    "RELEASING.md no longer says that {why}; it lacks `{needle}` (#849)"
                ));
            }
        }
    }
    errors
}

/// #849: the release ritual publishes an advisory on this repository's Security tab and
/// nowhere else. Until #849 step 23 (f) prescribed "a CVE requested and a `RustSec` entry filed
/// from it", its point (iv) was the lessons of filing `RustSec` files, and step 14 owed that
/// database a second pull request for a patched prerelease. The fold of 2026-11-15: the
/// direction rule's class of a security advisory names both kinds (this crate's, drafted on the
/// Security tab; a dependency's, an entry of the `RustSec` database), and a CVE is requested from
/// GitHub at an advisory's publication when the project's owner has said so for the release, as
/// it was for each of the six advisories of 0.8.5 to 0.8.9.
#[test]
fn releasing_publishes_an_advisory_on_the_security_tab_and_files_none_with_rustsec_849() {
    let releasing = read("RELEASING.md");
    assert!(
        releasing.contains("draft security advisory"),
        "this line's RELEASING.md describes a security patch's sitting"
    );
    let errors = advisory_record_refusals(&releasing);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    for (needle, why) in ADVISORY_RECORD_849 {
        let planted = releasing.replace(needle, "");
        assert_ne!(planted, releasing, "{needle}");
        let errors = advisory_record_refusals(&planted);
        assert!(
            errors.iter().any(|e| e.contains(why)),
            "{needle}: {errors:?}"
        );
    }
    // Each duty of the ritual before #849 is refused where it returns, by its own words.
    for (old, duty) in [
        (
            "(the patch, and the next beta prerelease that carries the fix when it is published, step 14), a CVE requested and a RustSec entry filed from it; nothing yanked",
            "CVE requested",
        ),
        (
            "a CVE requested and a RustSec entry filed from it",
            "RustSec entry filed",
        ),
        (
            "the RustSec file needs no second pull request if the form that names every version after the last affected prerelease under `patched` from the start is merged there",
            "the RustSec file needs no second pull request",
        ),
        (
            "if it is not, a second pull request there adds the patched prerelease",
            "a second pull request there",
        ),
        (
            "the minor's own sitting adds it: `\">= X.Y.0\"` in the RustSec file's `patched`",
            "in the RustSec file's `patched`",
        ),
        (
            "(iv) the RustSec files. What this project found by its own runs",
            "(iv) the RustSec files",
        ),
        (
            "Run their linter (`rustsec-admin lint`) on each file before the pull request",
            "rustsec-admin lint",
        ),
    ] {
        let planted = format!("{releasing}\n{old}\n");
        let errors = advisory_record_refusals(&planted);
        assert!(
            errors
                .iter()
                .any(|e| e.contains(&format!("`{duty}` prescribes"))),
            "{old}: {errors:?}"
        );
    }
    // Each sentence on a CVE that the fold of 2026-11-15 removed is refused where it returns:
    // step 23 (f)'s, point (iv)'s, and the edit of `SECURITY.md` that followed from them.
    for (old, rule) in [
        (
            "no file and no pull request is sent to the RustSec advisory database, and no CVE is requested unless `SECURITY.md` names the advisory and says so (point (iv) below and `SECURITY.md`, \"Published advisories\")",
            "no CVE is requested",
        ),
        (
            "no CVE is requested unless `SECURITY.md` names the advisory and says so, and it names none",
            "no CVE is requested",
        ),
        (
            "so a sitting edits `SECURITY.md` only to name an advisory for which a CVE is requested, by a pull request on `beta` and its pick under the fifth class",
            "to name an advisory for which a CVE is requested",
        ),
    ] {
        let planted = format!("{releasing}\n{old}\n");
        let errors = advisory_record_refusals(&planted);
        assert!(
            errors
                .iter()
                .any(|e| e.contains(&format!("`{rule}` states a rule about CVE requests"))),
            "{old}: {errors:?}"
        );
    }
    // The class's older sentence is refused beside a security patch's sitting: put back in the
    // place of the one that names both kinds (the two held sentences go with it), and written
    // back beside it.
    let older = "- a security advisory (a RustSec entry against this crate or a dependency);";
    let class = releasing
        .lines()
        .find(|l| l.starts_with("- a security advisory"))
        .expect("the direction rule lists the class of a security advisory");
    let calls = "calls an advisory of this crate a RustSec entry";
    let put_back = advisory_record_refusals(&releasing.replace(class, older));
    for expected in [
        calls,
        "admits an advisory of this crate drafted on the Security tab",
        "admits a dependency's advisory read from the RustSec database",
    ] {
        assert!(
            put_back.iter().any(|e| e.contains(expected)),
            "{expected}: {put_back:?}"
        );
    }
    assert_eq!(put_back.len(), 3, "{put_back:?}");
    let beside = advisory_record_refusals(&format!("{releasing}\n{older}\n"));
    assert_eq!(beside.len(), 1, "{beside:?}");
    assert!(beside.iter().all(|e| e.contains(calls)), "{beside:?}");
    // A ritual that describes no security sitting (`main`'s, until the cut) owes no sentence and
    // is not judged for the class's older sentence, which it carries beside no step 23; it is
    // still refused a stale duty and a rule about CVE requests that nobody made.
    assert_eq!(
        advisory_record_refusals(&format!("{older}\n")),
        <[std::string::String; 0]>::default()
    );
    assert_eq!(
        advisory_record_refusals("a CVE requested and a RustSec entry filed from it\n").len(),
        2
    );
    assert_eq!(
        advisory_record_refusals("no CVE is requested unless `SECURITY.md` names the advisory\n")
            .len(),
        1
    );
}

#[test]
fn the_shape_check_names_a_job_with_no_runner_and_an_unpinned_action() {
    let text = "name: x\non:\n  push:\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n  b:\n    steps: []\n";
    assert_eq!(
        shape("x.yml", text),
        vec![
            "x.yml: `- uses: actions/checkout@v4` is not pinned by sha".to_owned(),
            "x.yml: job `b` has no `runs-on` or `uses`".to_owned(),
        ]
    );
}

/// The gates of each bundled job: (job, [(step id, gate)]). The gate is the line's word, the
/// context each step replaced.
const BUNDLES: &[(&str, &[(&str, &str)])] = &[
    (
        "lint",
        &[
            ("fmt", "Rustfmt"),
            // the repository's Python scripts under ruff and mypy (#1339)
            ("ruff", "ruff"),
            ("mypy", "mypy"),
            ("clippy", "Clippy"),
            ("deny", "deny"),
            ("ratchet", "ratchet"),
            // the public text a change adds, read on a docs-only change too (#1187)
            ("public-text", "public text"),
        ],
    ),
    (
        "checks",
        &[
            ("mutants-entries", "mutants-entries"),
            // the Release page generator's and the reconciler's tests (front_pages.py), run
            // at every pull request so release.yml's page job never meets them broken
            ("front-pages", "front-pages"),
            // the node oracle's judge and harness tests (#97): sibling_judge.py and
            // sibling_harness.py on hermetic fixtures, on every pull request
            ("judge-tests", "judge-tests"),
            // the workflows under actionlint, shellcheck on every `run:` block, and every
            // action pinned by a full commit id (#1340)
            ("workflows", "workflows"),
            // zizmor over every workflow, in a step that is its one command (#1340)
            ("zizmor", "zizmor"),
            ("vectors", "vectors"),
            ("fixtures", "fixtures"),
            ("front-page", "front page"),
            ("secrets", "secrets"),
            // the landing commit of a group of main's merge queue (landing_commit.py)
            ("landing-commit", "landing commit"),
            ("docs", "Documentation"),
            ("wasm32", "wasm32 (combined)"),
            // the package's size under the registry's upload limit (package_size.py, #1458)
            ("package-size", "package size"),
            // the library on the minimum compiler, the number read from `rust-version`
            ("msrv", "msrv"),
        ],
    ),
];

/// The steps of a job: each from its `- ` line at six spaces to the next.
fn steps(job: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in job {
        if line.starts_with("      - ") {
            out.push(String::new());
        }
        if let Some(step) = out.last_mut() {
            step.push_str(line);
            step.push('\n');
        }
    }
    out
}

/// What a bundled job of ci.yml must hold: every gate a step that runs after an earlier
/// failure and prints its own line, one cache restore, no matrix, and a last step that runs
/// whatever failed and names every gate whose step did not succeed.
fn bundle(ci: &str, id: &str, gates: &[(&str, &str)]) -> Vec<String> {
    let Some(job) = block(ci, 2, &format!("{id}:")) else {
        return vec![format!("ci.yml: no `{id}` job")];
    };
    let mut errors = Vec::new();
    if job.iter().any(|l| l.trim_start().starts_with("strategy:")) {
        errors.push(format!("{id}: a matrix; the gates are steps of one runner"));
    }
    let caches = job
        .iter()
        .filter(|l| l.contains("uses: Swatinem/rust-cache@"))
        .count();
    if caches != 1 {
        errors.push(format!("{id}: {caches} cache restores, not one"));
    }
    let steps = steps(&job);
    let named_steps: Vec<&str> = steps
        .iter()
        .filter_map(|s| {
            s.lines()
                .find_map(|l| l.trim().strip_prefix("id: "))
                // the lockfile step and the docs-only plan (#668) are no gates
                .filter(|i| *i != "ready" && *i != "plan")
        })
        .collect();
    for gate_id in &named_steps {
        if !gates.iter().any(|(g, _)| g == gate_id) {
            errors.push(format!(
                "{id}: step `{gate_id}` is no gate of the verdict list"
            ));
        }
    }
    for (step_id, gate) in gates {
        let Some(step) = steps
            .iter()
            .find(|s| s.lines().any(|l| l.trim() == format!("id: {step_id}")))
        else {
            errors.push(format!("{id}: no step `{step_id}` for the gate {gate}"));
            continue;
        };
        // `secrets` also runs on a docs-only change, whose `ready` is skipped (#668), and so
        // does `package-size`, the package holding Markdown (#1485), and `landing-commit`,
        // which builds nothing and is the gate a docs-only group of the merge queue is judged by,
        // and `lint`'s `public-text`, which builds nothing and reads a docs-only change's text
        let runs_after = step
            .contains("        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n")
            || ((*step_id == "secrets"
                || (id == "checks" && matches!(*step_id, "package-size" | "landing-commit"))
                || (id == "lint" && *step_id == "public-text"))
                && step.contains("        if: ${{ !cancelled() && (steps.ready.outcome == 'success' || steps.plan.outputs.docs_only == 'true') }}\n"));
        if !runs_after {
            errors.push(format!(
                "{id}: `{step_id}` does not run after an earlier gate failed (`!cancelled()`)"
            ));
        }
        let line = format!(
            "trap 'if [ $? -eq 0 ]; then echo \"PASS {gate}\"; else echo \"FAIL {gate}\"; fi' EXIT"
        );
        // `zizmor`'s `run:` is the scanner's one command, so that the command's exit status is
        // the step's: no trap, the step's whole text held by `arch_ci_zizmor_step_1340.rs`
        let one_command = id == "checks" && *step_id == "zizmor";
        if !one_command && !step.contains(&line) {
            errors.push(format!(
                "{id}: `{step_id}` prints no PASS/FAIL line of its own"
            ));
        }
    }
    let Some(last) = steps.last() else {
        errors.push(format!("{id}: no steps"));
        return errors;
    };
    if !last.contains("- name: Every gate passed\n        if: ${{ !cancelled() }}\n") {
        errors.push(format!(
            "{id}: the last step is not `Every gate passed` on `!cancelled()`"
        ));
    }
    for (step_id, gate) in gates {
        if !last.contains(&format!("${{{{ steps.{step_id}.outcome }}}} {gate}\n")) {
            errors.push(format!("{id}: the last step does not judge `{gate}`"));
        }
    }
    for needle in ["echo \"FAIL $gate", "failed+=(\"$gate\")", "exit 1"] {
        if !last.contains(needle) {
            errors.push(format!(
                "{id}: the last step does not fail naming the gate (`{needle}`)"
            ));
        }
    }
    errors
}

#[test]
fn the_bundled_gates_each_run_and_report_and_the_last_step_names_every_failure() {
    let ci = read(".github/workflows/ci.yml");
    let mut errors = Vec::new();
    for (id, gates) in BUNDLES {
        errors.extend(bundle(&ci, id, gates));
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // the contexts a bundle replaced are gone as jobs: one runner per bundle, not two
    for gone in [
        "\n  clippy:\n",
        "\n  fmt:\n",
        "\n  deny:\n",
        "\n  ratchet:\n",
        "\n  vectors:\n",
        "\n  fixtures:\n",
        "\n  secrets:\n",
        "\n  docs:\n",
        "\n  wasm32:\n",
    ] {
        assert!(!ci.contains(gone), "a bundled gate is a job again: {gone}");
    }
}

#[test]
fn a_bundle_with_a_gate_stopped_unreported_or_unjudged_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let (_, lint) = BUNDLES[0];
    let (_, checks) = BUNDLES[1];
    let stopping = ci.replacen(
        "        id: deny\n        if: ${{ !cancelled() && steps.ready.outcome == 'success' }}\n",
        "        id: deny\n",
        1,
    );
    assert_eq!(
        bundle(&stopping, "lint", lint),
        ["lint: `deny` does not run after an earlier gate failed (`!cancelled()`)"]
    );
    let silent = ci.replacen(
        "          trap 'if [ $? -eq 0 ]; then echo \"PASS fixtures\"; else echo \"FAIL fixtures\"; fi' EXIT\n",
        "",
        1,
    );
    assert_eq!(
        bundle(&silent, "checks", checks),
        ["checks: `fixtures` prints no PASS/FAIL line of its own"]
    );
    let unjudged = ci.replacen(
        "            ${{ steps.docs.outcome }} Documentation\n",
        "",
        1,
    );
    assert_eq!(
        bundle(&unjudged, "checks", checks),
        ["checks: the last step does not judge `Documentation`"]
    );
    let gone = ci.replacen("        id: ratchet\n", "        id: ratchet-gone\n", 1);
    assert_eq!(
        bundle(&gone, "lint", lint),
        [
            "lint: step `ratchet-gone` is no gate of the verdict list",
            "lint: no step `ratchet` for the gate ratchet",
        ]
    );
    let twice = ci.replacen(
        "      - name: Cache the checks' builds\n",
        "      - uses: Swatinem/rust-cache@PINNED_COMMIT\n      - name: Cache the checks' builds\n",
        1,
    );
    assert_eq!(
        bundle(&twice, "checks", checks),
        ["checks: 2 cache restores, not one"]
    );
    let lenient = ci.replacen(
        "      - name: Every gate passed\n        if: ${{ !cancelled() }}\n",
        "      - name: Every gate passed\n",
        1,
    );
    assert_eq!(
        bundle(&lenient, "lint", lint),
        ["lint: the last step is not `Every gate passed` on `!cancelled()`"]
    );
}

/// The line of `checks`' `wasm32 (combined)` step that builds the combined slice's probe under
/// the compiler the job pins by number (#1354), writing its two records to the runner's scratch.
const PROBE_COMBINED_LINE: &str = "RUSTUP_TOOLCHAIN=\"$PROBE_TOOLCHAIN\" python3 -B .github/scripts/wasm_sizes.py probe combined --out \"$RUNNER_TEMP/wasm-sizes/wasm-sizes.json\" --attribution \"$RUNNER_TEMP/wasm-sizes/wasm-attribution.json\"";

/// The line after it: the probe's own two records held to the combined slice's ceiling in
/// `docs/wasm-budgets.json` (#1353, #1354).
const CHECK_COMBINED_LINE: &str = "python3 -B .github/scripts/wasm_sizes.py check combined --sizes \"$RUNNER_TEMP/wasm-sizes/wasm-sizes.json\" --attribution \"$RUNNER_TEMP/wasm-sizes/wasm-attribution.json\"";

/// What the combined slice's step of `checks` must hold so that every pull request holds the
/// slice's probe to its ceiling (#1354): the probe line under the pinned compiler after every
/// build and the `http` refusal of the step, the check of the probe's own records on the line
/// after it and last, in the same step (a second step could be skipped by an earlier failure,
/// or judged apart), and nothing that lets a failure of either pass (`continue-on-error`,
/// `set +e`, `|| true`).
fn combined_size_refusals(ci: &str) -> Vec<String> {
    let Some(job) = block(ci, 2, "checks:") else {
        return vec!["ci.yml: no `checks` job".to_owned()];
    };
    let Some(step) = steps(&job)
        .into_iter()
        .find(|s| s.lines().any(|l| l.trim() == "id: wasm32"))
    else {
        return vec!["checks: no step `wasm32`".to_owned()];
    };
    let mut errors = Vec::new();
    let lines: Vec<&str> = step
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let at = |line: &str| lines.iter().position(|l| *l == line);
    let probe = at(PROBE_COMBINED_LINE);
    let check = at(CHECK_COMBINED_LINE);
    if probe.is_none() {
        errors.push(
            "checks: `wasm32 (combined)` builds no probe of the combined slice under the pinned compiler"
                .to_owned(),
        );
    }
    if check.is_none() {
        errors.push(
            "checks: `wasm32 (combined)` holds no probe record of the combined slice to its ceiling"
                .to_owned(),
        );
    }
    if let (Some(probe), Some(check)) = (probe, check) {
        if check != probe + 1 {
            errors.push(
                "checks: `wasm32 (combined)` does not check the ceiling on the line after the probe"
                    .to_owned(),
            );
        }
        if check + 1 != lines.len() {
            errors.push(
                "checks: `wasm32 (combined)` runs a line after the ceiling's check".to_owned(),
            );
        }
        let last_build = lines.iter().rposition(|l| {
            l.contains("cargo build") || l.contains("native-only and does not build")
        });
        if last_build.is_some_and(|b| b > probe) {
            errors.push(
                "checks: `wasm32 (combined)` builds the probe before the slice's builds and the `http` refusal"
                    .to_owned(),
            );
        }
    }
    for (needle, what) in [
        ("continue-on-error", "`continue-on-error`"),
        ("set +e", "`set +e`"),
        ("|| true", "`|| true`"),
        (
            "\n        shell:",
            "a `shell:` of its own (the default `bash -e` is what stops the step at a failed build)",
        ),
    ] {
        if step.contains(needle) {
            errors.push(format!(
                "checks: `wasm32 (combined)` absorbs a failure by {what}"
            ));
        }
    }
    errors
}

#[test]
fn every_pull_request_holds_the_combined_slices_probe_to_its_ceiling_1354() {
    let ci = read(".github/workflows/ci.yml");
    let errors = combined_size_refusals(&ci);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_combined_step_without_its_ceilings_check_or_its_pinned_probe_is_refused_1354() {
    let ci = read(".github/workflows/ci.yml");
    let probe = format!("          {PROBE_COMBINED_LINE}\n");
    let check = format!("          {CHECK_COMBINED_LINE}\n");
    assert!(ci.contains(&probe) && ci.contains(&check));
    let refused = |text: &str, want: &[&str]| {
        assert_ne!(text, ci, "the plant changed nothing");
        assert_eq!(combined_size_refusals(text), want);
    };
    // the check dropped
    refused(
        &ci.replacen(&check, "", 1),
        &["checks: `wasm32 (combined)` holds no probe record of the combined slice to its ceiling"],
    );
    // the probe under the runner's stable, the pin not named
    refused(
        &ci.replacen("RUSTUP_TOOLCHAIN=\"$PROBE_TOOLCHAIN\" python3", "python3", 1),
        &["checks: `wasm32 (combined)` builds no probe of the combined slice under the pinned compiler"],
    );
    // the check before the probe
    refused(
        &ci.replacen(&format!("{probe}{check}"), &format!("{check}{probe}"), 1),
        &[
            "checks: `wasm32 (combined)` does not check the ceiling on the line after the probe",
            "checks: `wasm32 (combined)` runs a line after the ceiling's check",
        ],
    );
    // the check of another slice
    refused(
        &ci.replacen("check combined --sizes", "check monitor --sizes", 1),
        &["checks: `wasm32 (combined)` holds no probe record of the combined slice to its ceiling"],
    );
    // the check of another record than the probe's
    refused(
        &ci.replacen(
            "check combined --sizes \"$RUNNER_TEMP/wasm-sizes/wasm-sizes.json\"",
            "check combined --sizes \"$RUNNER_TEMP/old/wasm-sizes.json\"",
            1,
        ),
        &["checks: `wasm32 (combined)` holds no probe record of the combined slice to its ceiling"],
    );
    // the probe moved above the slice's builds
    let http_refusal = "          if cargo build --lib --target wasm32-unknown-unknown --no-default-features --features \"$SLICE_FEATURES,http\"";
    assert!(ci.contains(http_refusal));
    refused(
        &ci.replacen(&probe, "", 1)
            .replacen(http_refusal, &format!("{probe}{http_refusal}"), 1),
        &[
            "checks: `wasm32 (combined)` does not check the ceiling on the line after the probe",
            "checks: `wasm32 (combined)` builds the probe before the slice's builds and the `http` refusal",
        ],
    );
    // a failure absorbed
    refused(
        &ci.replacen(&check, &format!("          {CHECK_COMBINED_LINE} || true\n"), 1),
        &[
            "checks: `wasm32 (combined)` holds no probe record of the combined slice to its ceiling",
            "checks: `wasm32 (combined)` absorbs a failure by `|| true`",
        ],
    );
    refused(
        &ci.replacen(
            "        id: wasm32\n",
            "        id: wasm32\n        continue-on-error: true\n",
            1,
        ),
        &["checks: `wasm32 (combined)` absorbs a failure by `continue-on-error`"],
    );
    refused(
        &ci.replacen("        id: wasm32\n", "        id: wasm32\n        shell: bash {0}\n", 1),
        &["checks: `wasm32 (combined)` absorbs a failure by a `shell:` of its own (the default `bash -e` is what stops the step at a failed build)"],
    );
    // the old form: the dead-code size printed, nothing checked
    refused(
        &ci.replacen(
            &format!("{probe}{check}"),
            "          python3 -B .github/scripts/wasm_sizes.py measure combined\n",
            1,
        ),
        &[
            "checks: `wasm32 (combined)` builds no probe of the combined slice under the pinned compiler",
            "checks: `wasm32 (combined)` holds no probe record of the combined slice to its ceiling",
        ],
    );
}

/// The two commands of the `lint` job's Python gates (#1339): every script under
/// `.github/scripts` and `tools`, the node oracle judge's among them, with no path left out.
const PYTHON_LINT_LINES: &[&str] = &[
    "          \"$RUNNER_TEMP/python-lint/bin/ruff\" check --no-cache .github/scripts tools\n",
    "          \"$RUNNER_TEMP/python-lint/bin/mypy\" --cache-dir \"$RUNNER_TEMP/mypy-cache\" .github/scripts tools\n",
];

/// The version `.github/lint-requirements.txt` pins for `name` (`name==<version> \`).
fn pinned_version<'a>(requirements: &'a str, name: &str) -> Option<&'a str> {
    requirements.lines().find_map(|l| {
        l.strip_prefix(&format!("{name}=="))
            .map(|rest| rest.trim_end_matches('\\').trim())
    })
}

/// What the Python gates of `lint` must hold (#1339): the install step named by the versions the
/// requirements file pins and installing them by their hashes alone, each pinned package carrying
/// a hash, the two commands over both folders whole, and no path excluded in `ruff.toml`.
fn python_lint(ci: &str, requirements: &str, ruff_toml: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let job = block(ci, 2, "lint:").unwrap_or_default();
    let steps = steps(&job);
    match (
        pinned_version(requirements, "ruff"),
        pinned_version(requirements, "mypy"),
    ) {
        (Some(ruff), Some(mypy)) => {
            let name = format!("      - name: Install ruff {ruff} and mypy {mypy}\n");
            match steps.iter().find(|s| s.starts_with(&name)) {
                Some(step) => {
                    if !step.contains(" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/lint-requirements.txt\n") {
                        errors.push("lint: the install step does not install the requirements by their hashes alone".to_owned());
                    }
                    if !step.contains("        if: steps.plan.outputs.docs_only != 'true'\n") {
                        errors.push("lint: the install step does not skip a docs-only change".to_owned());
                    }
                }
                None => errors.push(format!(
                    "lint: no step `Install ruff {ruff} and mypy {mypy}`, the versions .github/lint-requirements.txt pins"
                )),
            }
        }
        _ => errors.push(".github/lint-requirements.txt pins no ruff or no mypy".to_owned()),
    }
    let pins: Vec<&str> = requirements
        .lines()
        .filter(|l| {
            !l.starts_with('#') && !l.trim_start().starts_with("--hash") && !l.trim().is_empty()
        })
        .collect();
    for pin in pins {
        if !pin.contains("==") || !pin.ends_with(" \\") {
            errors.push(format!(
                ".github/lint-requirements.txt: `{pin}` is no exact version followed by its hashes"
            ));
        }
    }
    for (line, id) in PYTHON_LINT_LINES.iter().zip(["ruff", "mypy"]) {
        let held = steps
            .iter()
            .any(|s| s.contains(&format!("        id: {id}\n")) && s.contains(line));
        if !held {
            errors.push(format!(
                "lint: the `{id}` step does not run `{}`",
                line.trim()
            ));
        }
    }
    for line in ruff_toml.lines() {
        if !line.starts_with('#') && line.contains("exclude") {
            errors.push(format!("ruff.toml: `{line}` leaves a path out"));
        }
    }
    errors
}

/// The configuration files either tool reads beside `ruff.toml`: one of them at the root or in
/// either folder could leave a path out of a gate.
const PYTHON_LINT_OTHER_CONFIGS: &[&str] = &[
    "pyproject.toml",
    "setup.cfg",
    "mypy.ini",
    ".mypy.ini",
    ".ruff.toml",
    "tox.ini",
];

/// What the files the Python gates read must not hold (#1339): no second configuration of
/// either tool (`ruff.toml` at the root alone), and no file-level suppression that would leave
/// a script out. `files` is each file's path from the root, with its text for a `.py` file.
fn python_lint_files(files: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (path, text) in files {
        let base = path.rsplit('/').next().unwrap_or(path);
        if PYTHON_LINT_OTHER_CONFIGS.contains(&base) || (base == "ruff.toml" && path != "ruff.toml")
        {
            errors.push(format!(
                "{path}: a second ruff or mypy configuration can leave a path out"
            ));
        }
        if std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext == "py")
            && text.lines().any(|l| {
                let t = l.trim();
                t.starts_with("# ruff: noqa")
                    || t.starts_with("# mypy: ignore-errors")
                    || t == "# type: ignore"
            })
        {
            errors.push(format!(
                "{path}: a file-level suppression leaves the file out"
            ));
        }
    }
    errors
}

/// The files at the root and under `.github/scripts` and `tools` (build output and caches
/// left aside), each with its text when it is a `.py` file.
fn python_lint_tree() -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for entry in fs::read_dir(&root).expect("read the root") {
        let entry = entry.expect("a root entry");
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            files.push((
                entry.file_name().to_string_lossy().into_owned(),
                String::new(),
            ));
        }
    }
    let mut folders = vec![".github/scripts".to_owned(), "tools".to_owned()];
    while let Some(folder) = folders.pop() {
        for entry in fs::read_dir(root.join(&folder)).expect("read a folder") {
            let entry = entry.expect("a folder entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = format!("{folder}/{name}");
            let kind = entry.file_type().expect("an entry's type");
            if kind.is_dir() {
                if !["target", "__pycache__", ".mypy_cache", ".ruff_cache"].contains(&name.as_str())
                {
                    folders.push(path);
                }
            } else if kind.is_file() {
                let text = if std::path::Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext == "py")
                {
                    read(&path)
                } else {
                    String::new()
                };
                files.push((path, text));
            }
        }
    }
    files
}

#[test]
fn the_python_gates_read_every_script_at_the_pinned_versions_1339() {
    let mut errors = python_lint(
        &read(".github/workflows/ci.yml"),
        &read(".github/lint-requirements.txt"),
        &read("ruff.toml"),
    );
    errors.extend(python_lint_files(&python_lint_tree()));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_second_configuration_or_a_file_level_suppression_is_refused_1339() {
    let mut files = python_lint_tree();
    assert_eq!(
        python_lint_files(&files),
        <[std::string::String; 0]>::default()
    );
    for config in [
        "pyproject.toml",
        "tools/mypy.ini",
        ".github/scripts/ruff.toml",
        "setup.cfg",
    ] {
        let mut planted = files.clone();
        planted.push((config.to_owned(), String::new()));
        assert_eq!(
            python_lint_files(&planted),
            [format!(
                "{config}: a second ruff or mypy configuration can leave a path out"
            )]
        );
    }
    let script = files
        .iter()
        .position(|(path, _)| {
            std::path::Path::new(path)
                .extension()
                .is_some_and(|ext| ext == "py")
        })
        .expect("a script");
    for suppression in ["# ruff: noqa", "# mypy: ignore-errors", "# type: ignore"] {
        let mut planted = files.clone();
        planted[script].1 = format!("{suppression}\n{}", planted[script].1);
        assert_eq!(
            python_lint_files(&planted),
            [format!(
                "{}: a file-level suppression leaves the file out",
                planted[script].0
            )]
        );
    }
    files[script]
        .1
        .push_str("x = 1  # type: ignore[assignment]\n");
    assert_eq!(
        python_lint_files(&files),
        <[std::string::String; 0]>::default()
    );
}

#[test]
fn a_python_gate_with_a_moved_version_a_path_left_out_or_no_hash_is_refused_1339() {
    let ci = read(".github/workflows/ci.yml");
    let requirements = read(".github/lint-requirements.txt");
    let ruff_toml = read("ruff.toml");
    let moved = requirements.replacen("ruff==", "ruff==9", 1);
    assert_eq!(python_lint(&ci, &moved, &ruff_toml).len(), 1);
    let narrowed = ci.replacen(
        "ruff\" check --no-cache .github/scripts tools\n",
        "ruff\" check --no-cache --extend-exclude '.github/scripts/*sibling_*' .github/scripts tools\n",
        1,
    );
    assert_eq!(
        python_lint(&narrowed, &requirements, &ruff_toml),
        ["lint: the `ruff` step does not run `\"$RUNNER_TEMP/python-lint/bin/ruff\" check --no-cache .github/scripts tools`"]
    );
    let excluded = format!("{ruff_toml}extend-exclude = [\".github/scripts/*sibling_*\"]\n");
    assert_eq!(python_lint(&ci, &requirements, &excluded).len(), 1);
    let unhashed = ci.replacen(
        " --require-hashes --only-binary :all: -r .github/lint-requirements.txt",
        " --only-binary :all: -r .github/lint-requirements.txt",
        1,
    );
    assert_ne!(unhashed, ci);
    assert_eq!(
        python_lint(&unhashed, &requirements, &ruff_toml),
        ["lint: the install step does not install the requirements by their hashes alone"]
    );
    let loose = requirements.replacen("pathspec==1.1.1 \\", "pathspec>=1.1.1", 1);
    assert_eq!(python_lint(&ci, &loose, &ruff_toml).len(), 1);
}

/// The cargo-mutants version a workflow names in `CARGO_MUTANTS_VERSION: '<v>'`.
fn mutants_version(text: &str) -> Option<&str> {
    let at = text.find("CARGO_MUTANTS_VERSION: '")? + "CARGO_MUTANTS_VERSION: '".len();
    text[at..].split('\'').next()
}

/// #663: the equivalence entries' check runs in the `checks` gate and in the nightly's pin
/// job before the plan (so before any shard), both at the nightly's cargo-mutants version.
fn mutants_entries(ci: &str, nightly: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let check = "python3 .github/scripts/mutants_entries.py\n";
    let gate = block(ci, 2, "checks:")
        .map(|j| steps(&j))
        .unwrap_or_default();
    if !gate
        .iter()
        .any(|s| s.contains("id: mutants-entries\n") && s.contains(check))
    {
        errors.push("checks: the mutants-entries gate does not run mutants_entries.py".to_owned());
    }
    // The nightly scripts' own tests run in the same gate, so a file added to a measured
    // surface is recounted on its own pull request (the pins of test_nightly_mutants.py).
    let own_tests =
        "python3 -B -m unittest discover -s .github/scripts -p 'test_nightly_mutants.py'\n";
    if !gate
        .iter()
        .any(|s| s.contains("id: mutants-entries\n") && s.contains(own_tests))
    {
        errors.push(
            "checks: the mutants-entries gate does not run test_nightly_mutants.py".to_owned(),
        );
    }
    let pin = block(nightly, 2, "source:")
        .map(|j| steps(&j))
        .unwrap_or_default();
    let at = pin.iter().position(|s| s.contains(check));
    let plan = pin.iter().position(|s| s.contains("id: plan\n"));
    if !matches!((at, plan), (Some(a), Some(p)) if a < p) {
        errors.push("nightly: the pin job does not check the entries before its plan".to_owned());
    }
    if pin.iter().any(|s| s.contains(check) && s.contains("--fix"))
        || ci.contains("mutants_entries.py --fix")
    {
        errors
            .push("a workflow rewrites the entries (`--fix` is the captain's, by hand)".to_owned());
    }
    match (mutants_version(ci), mutants_version(nightly)) {
        (Some(c), Some(n)) if c == n => {}
        (c, n) => errors.push(format!(
            "cargo-mutants {c:?} in ci.yml, {n:?} in the nightly"
        )),
    }
    errors
}

#[test]
fn every_mutants_entry_is_checked_in_checks_and_the_pin_job_at_one_version_663() {
    let ci = read(".github/workflows/ci.yml");
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(mutants_entries(&ci, &nightly), Vec::<String>::new());
    let moved = ci.replacen("CARGO_MUTANTS_VERSION: '", "CARGO_MUTANTS_VERSION: '0.", 1);
    assert_eq!(mutants_entries(&moved, &nightly).len(), 1);
    // The plants stand in the job the rule reads, the pin job and the `checks` gate (#909: the
    // earliest copy of the line in the whole file was another job's on a workflow that gained
    // one running the check ahead of them).
    let unchecked = grown::in_job(
        &nightly,
        "source",
        "PATH=\"$RUNNER_TEMP/tools/bin:$PATH\" python3 .github/scripts/mutants_entries.py\n",
        "\n",
    );
    assert_eq!(
        mutants_entries(&ci, &unchecked),
        ["nightly: the pin job does not check the entries before its plan"]
    );
    let fixing = grown::in_job(
        &ci,
        "checks",
        "python3 .github/scripts/mutants_entries.py\n",
        "python3 .github/scripts/mutants_entries.py --fix\n",
    );
    assert_eq!(
        mutants_entries(&fixing, &nightly),
        [
            "checks: the mutants-entries gate does not run mutants_entries.py",
            "a workflow rewrites the entries (`--fix` is the captain's, by hand)",
        ]
    );
    // RED before the gate ran the nightly scripts' own tests: the nightly run alone ran
    // them, and a file added to a measured surface stopped the night after its merge.
    let unrun = grown::in_job(
        &ci,
        "checks",
        "-p 'test_nightly_mutants.py'\n",
        "-p 'test_nightly.py'\n",
    );
    assert_eq!(
        mutants_entries(&unrun, &nightly),
        ["checks: the mutants-entries gate does not run test_nightly_mutants.py"]
    );
}

/// The version job's last step (#867), byte for byte: the refusal of a version that is already
/// published and of a tag an earlier run ran at another commit.
const PUBLISHED_ONCE: &str = r#"      # A version is published once, from one commit (#867; RELEASING.md steps 8 and 9). The
      # repository's ruleset forbids moving or deleting a `v*` tag; this step is the workflow's
      # own refusal, should the ruleset ever change. It refuses, before any job that publishes
      # starts (every one of them needs this job), a tag whose version crates.io's index
      # lists (yanked included), a tag that has a Release page, and a tag an earlier run of
      # this workflow ran at another commit (v0.9.0-beta.4 ran at three on 2026-10-30). It
      # fails closed: an answer it cannot read (crates.io or GitHub unreachable, an index
      # without 0.8.9, a status other than 200 or 404, a run list without this run's own
      # commit) refuses too. Nothing here is consumed, so "Re-run failed jobs" tries again.
      - name: The version is not published and the tag ran at no other commit
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          version="${GITHUB_REF_NAME#v}"
          curl -fsS --retry 3 --max-time 60 -o "$RUNNER_TEMP/index.jsonl" https://index.crates.io/bs/v-/bsv-rs
          listed="$(jq -r 'select(.name == "bsv-rs") | .vers' "$RUNNER_TEMP/index.jsonl")"
          if ! grep -qxF '0.8.9' <<< "$listed"; then
            echo "::error::crates.io's index for bsv-rs could not be read (its answer does not list 0.8.9); nothing is published on an answer that cannot be read: re-run this job when https://index.crates.io/bs/v-/bsv-rs answers"
            exit 1
          fi
          if grep -qxF -- "$version" <<< "$listed"; then
            echo "::error::bsv-rs ${version} is already on crates.io; a version is published once (RELEASING.md step 9). Leave the tag where it is and ship the fix as the next version, by a release pull request and a new tag (step 8)"
            exit 1
          fi
          page="$(curl -sS --retry 3 --max-time 60 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${GH_TOKEN}" -H 'Accept: application/vnd.github+json' "${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/releases/tags/${GITHUB_REF_NAME}")"
          case "$page" in
            404) ;;
            200)
              echo "::error::${GITHUB_REF_NAME} already has a Release page (gh release view ${GITHUB_REF_NAME}); a version is released once. If the page was made by mistake for a version crates.io does not list, delete the page and re-run this job; otherwise ship the next version (RELEASING.md step 8)"
              exit 1
              ;;
            *)
              echo "::error::GitHub answered ${page} for the Release page of ${GITHUB_REF_NAME}; nothing is published on an answer that cannot be read: re-run this job"
              exit 1
              ;;
          esac
          gh run list --repo "$GITHUB_REPOSITORY" --workflow release.yml --branch "$GITHUB_REF_NAME" --event push --limit 100 --json headSha,headBranch > "$RUNNER_TEMP/runs.json"
          count="$(jq -r 'if type == "array" then length else error("not a list") end' "$RUNNER_TEMP/runs.json")"
          if [ "$count" -ge 100 ]; then
            echo "::error::100 runs of release.yml or more name ${GITHUB_REF_NAME}; the list cannot be read whole, so the tag is refused: ship the next version (RELEASING.md step 8)"
            exit 1
          fi
          commits="$(jq -r --arg tag "$GITHUB_REF_NAME" '[.[] | select(.headBranch == $tag) | .headSha] | unique | .[]' "$RUNNER_TEMP/runs.json")"
          if ! grep -qxF -- "$GITHUB_SHA" <<< "$commits"; then
            echo "::error::the runs of release.yml for ${GITHUB_REF_NAME} do not list this run's own commit ${GITHUB_SHA}; nothing is published on an answer that cannot be read: re-run this job"
            exit 1
          fi
          others="$(grep -vxF -- "$GITHUB_SHA" <<< "$commits" || true)"
          if [ -n "$others" ]; then
            echo "::error::${GITHUB_REF_NAME} was moved: release.yml ran for it at $(tr '\n' ' ' <<< "$others")and now at ${GITHUB_SHA}. A v* tag is never moved (RELEASING.md step 8): leave it, say in its CHANGELOG.md section that it was tagged and never published, and ship the next version"
            exit 1
          fi
          echo "bsv-rs ${version}: not on crates.io, no Release page, release.yml ran for ${GITHUB_REF_NAME} at ${GITHUB_SHA} alone"
"#;

/// The ids of the jobs under `jobs:`, in order.
fn job_ids(text: &str) -> Vec<&str> {
    block(text, 0, "jobs:")
        .unwrap_or_default()
        .into_iter()
        .filter(|l| {
            l.starts_with("  ")
                && !l.starts_with("   ")
                && !l.trim_start().starts_with('#')
                && l.trim_end().ends_with(':')
        })
        .map(|l| l.trim().trim_end_matches(':'))
        .collect()
}

/// What release.yml must hold so that a version is published once, from one commit (#867):
/// `PUBLISHED_ONCE` the version job's last step, byte for byte; the job's permissions the two
/// its reads need; no failure of the job absorbed; and every other job behind it, directly or
/// through a job that is (so nothing is published, and no page made, before it has passed).
fn release_once(release: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let job = |name: &str| block(release, 2, &format!("{name}:")).unwrap_or_default();
    let version = job("version").join("\n");
    let head = "      # A version is published once, from one commit (#867;";
    match version.find(head) {
        None => errors.push(
            "release.yml: the version job does not refuse a version that is already published (#867): no `PUBLISHED_ONCE` step".to_owned(),
        ),
        Some(at) => {
            let tail = version[at..].trim_end();
            let pin = PUBLISHED_ONCE.trim_end();
            if tail != pin {
                let found = tail
                    .lines()
                    .zip(pin.lines())
                    .position(|(a, b)| a != b)
                    .unwrap_or_else(|| tail.lines().count().min(pin.lines().count()));
                errors.push(format!(
                    "release.yml: the version job's last step is not `PUBLISHED_ONCE` byte for byte to the job's end (#867); line {} of the pin is `{}`, found `{}`",
                    found + 1,
                    pin.lines().nth(found).unwrap_or("<end>"),
                    tail.lines().nth(found).unwrap_or("<end>"),
                ));
            }
        }
    }
    if !version.contains(
        "\n    permissions:\n      contents: read # the checkout\n      actions: read # the last step's list of this workflow's runs of the tag\n    steps:\n",
    ) {
        errors.push(
            "release.yml: the version job's permissions are not `contents: read` and `actions: read` alone (the run list needs the second, #867)".to_owned(),
        );
    }
    for line in version.lines() {
        let key = line.trim().trim_start_matches("- ");
        if key.starts_with("if:") || key.starts_with("continue-on-error") {
            errors.push(format!(
                "release.yml: the version job carries `{}`; every step of it runs and none of its failures is absorbed (#867)",
                line.trim()
            ));
        }
    }
    // every other job waits for the version job, itself or through a job that does
    let ids = job_ids(release);
    let needs = |name: &str| -> Vec<String> {
        job(name)
            .iter()
            .find_map(|l| l.strip_prefix("    needs:"))
            .map(|list| {
                list.trim()
                    .trim_matches(|c| c == '[' || c == ']')
                    .split(',')
                    .map(|n| n.trim().to_owned())
                    .filter(|n| !n.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut behind: Vec<String> = vec!["version".to_owned()];
    loop {
        let more: Vec<String> = ids
            .iter()
            .filter(|id| !behind.iter().any(|b| b == *id))
            .filter(|id| needs(id).iter().any(|n| behind.contains(n)))
            .map(|id| (*id).to_owned())
            .collect();
        if more.is_empty() {
            break;
        }
        behind.extend(more);
    }
    for id in &ids {
        if !behind.iter().any(|b| b == id) {
            errors.push(format!(
                "release.yml: job `{id}` does not wait for the version job (`needs:`), so it could run for a version the job refuses (#867)"
            ));
        }
        let body = job(id).join("\n");
        if *id != "version"
            && (body.contains("always()")
                || body.contains("failure()")
                || body.contains("cancelled()"))
        {
            errors.push(format!(
                "release.yml: job `{id}` runs on a failed or cancelled `needs:`; nothing runs past a refused version job (#867)"
            ));
        }
    }
    if !needs("publish").iter().any(|n| n == "version") {
        errors.push(
            "release.yml: `publish` does not name `version` in its `needs:` (#867)".to_owned(),
        );
    }
    errors
}

#[test]
fn a_tags_run_refuses_a_version_that_is_already_published_867() {
    let release = read(".github/workflows/release.yml");
    let errors = release_once(&release);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert_eq!(
        job_ids(&release),
        [
            "version",
            "ci",
            "docs",
            "msrv",
            "features",
            "machete",
            "advisories",
            "bench",
            "checks",
            "attest",
            "publish",
            "served",
            "page",
            "front-pages"
        ]
    );
}

#[test]
fn a_release_whose_refusal_is_weakened_absorbed_or_bypassed_is_refused_867() {
    let release = read(".github/workflows/release.yml");
    let pin_message = |line: usize, pinned: &str, found: &str| {
        format!(
            "release.yml: the version job's last step is not `PUBLISHED_ONCE` byte for byte to the job's end (#867); line {line} of the pin is `{pinned}`, found `{found}`"
        )
    };
    let plant = |from: &str, to: &str| {
        assert_eq!(
            release.matches(from).count(),
            1,
            "the plant's text `{from}` is in release.yml once"
        );
        release.replacen(from, to, 1)
    };
    // the step gone
    let gone = plant(PUBLISHED_ONCE, "");
    assert_eq!(
        release_once(&gone),
        ["release.yml: the version job does not refuse a version that is already published (#867): no `PUBLISHED_ONCE` step"]
    );
    // each of the three refusals, and each closed failure, turned into a pass
    for (from, to) in [
        // the index's read absorbed
        (
            "          curl -fsS --retry 3 --max-time 60 -o \"$RUNNER_TEMP/index.jsonl\" https://index.crates.io/bs/v-/bsv-rs\n",
            "          curl -fsS --retry 3 --max-time 60 -o \"$RUNNER_TEMP/index.jsonl\" https://index.crates.io/bs/v-/bsv-rs || true\n",
        ),
        // an index that does not list a known version read as an answer
        ("          if ! grep -qxF '0.8.9' <<< \"$listed\"; then\n", "          if false; then\n"),
        // a listed version published again
        ("          if grep -qxF -- \"$version\" <<< \"$listed\"; then\n", "          if false; then\n"),
        // a status that is neither 200 nor 404 read as no page
        ("            404) ;;\n", "            404|5*) ;;\n"),
        // an earlier run at another commit let through
        ("          if [ -n \"$others\" ]; then\n", "          if false; then\n"),
        // a run list without this run's own commit trusted
        ("          if ! grep -qxF -- \"$GITHUB_SHA\" <<< \"$commits\"; then\n", "          if false; then\n"),
        // a failing command no longer stopping the step
        ("          set -euo pipefail\n          version=\"${GITHUB_REF_NAME#v}\"\n          curl", "          version=\"${GITHUB_REF_NAME#v}\"\n          curl"),
    ] {
        let errors = release_once(&plant(from, to));
        assert_eq!(errors.len(), 1, "{from}: {errors:?}");
        assert!(
            errors[0].starts_with("release.yml: the version job's last step is not `PUBLISHED_ONCE` byte for byte"),
            "{from}: {errors:?}"
        );
    }
    // a step added after it, where it could publish or undo the refusal's exit
    let after = plant(
        "\n  ci:\n    name: CI\n",
        "      - name: late\n        run: echo late\n\n  ci:\n    name: CI\n",
    );
    assert_eq!(
        release_once(&after),
        [pin_message(
            PUBLISHED_ONCE.trim_end().lines().count() + 1,
            "<end>",
            "      - name: late"
        )]
    );
    // the failure absorbed
    let absorbed = plant(
        "      - name: The version is not published and the tag ran at no other commit\n",
        "      - name: The version is not published and the tag ran at no other commit\n        continue-on-error: true\n",
    );
    let errors = release_once(&absorbed);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(
        errors[1],
        "release.yml: the version job carries `continue-on-error: true`; every step of it runs and none of its failures is absorbed (#867)"
    );
    // the permission the run list needs dropped
    let unread = plant(
        "      contents: read # the checkout\n      actions: read # the last step's list of this workflow's runs of the tag\n    steps:\n",
        "      contents: read # the checkout\n    steps:\n",
    );
    assert_eq!(
        release_once(&unread),
        ["release.yml: the version job's permissions are not `contents: read` and `actions: read` alone (the run list needs the second, #867)"]
    );
    // the publish no longer behind the version job
    let loose = plant(
        "    needs: [version, ci, docs, msrv, features, machete, advisories, checks, attest]\n",
        "    needs: [ci, docs, msrv, features, machete]\n",
    );
    assert_eq!(
        release_once(&loose),
        ["release.yml: `publish` does not name `version` in its `needs:` (#867)"]
    );
    // a called workflow started beside the version job, and the publish behind it alone
    let beside = release
        .replacen("    name: CI\n    needs: version\n", "    name: CI\n", 1)
        .replacen(
            "    needs: [version, ci, docs, msrv, features, machete, advisories, checks, attest]\n",
            "    needs: [ci]\n",
            1,
        );
    assert_eq!(
        release_once(&beside),
        [
            "release.yml: job `ci` does not wait for the version job (`needs:`), so it could run for a version the job refuses (#867)",
            "release.yml: job `publish` does not wait for the version job (`needs:`), so it could run for a version the job refuses (#867)",
            "release.yml: job `served` does not wait for the version job (`needs:`), so it could run for a version the job refuses (#867)",
            "release.yml: job `page` does not wait for the version job (`needs:`), so it could run for a version the job refuses (#867)",
            "release.yml: job `front-pages` does not wait for the version job (`needs:`), so it could run for a version the job refuses (#867)",
            "release.yml: `publish` does not name `version` in its `needs:` (#867)",
        ]
    );
    // the publish run whatever the version job answered
    let always = plant(
        "    name: Publish to crates.io\n    needs: [version, ci, docs, msrv, features, machete, advisories, checks, attest]\n",
        "    name: Publish to crates.io\n    needs: [version, ci, docs, msrv, features, machete, advisories, checks, attest]\n    if: always()\n",
    );
    assert_eq!(
        release_once(&always),
        ["release.yml: job `publish` runs on a failed or cancelled `needs:`; nothing runs past a refused version job (#867)"]
    );
}

/// The version job's test of a tag's form: `vX.Y.Z` or `vX.Y.Z-beta.N`, no other.
const TAG_FORMS: &str = r#"if [[ "$GITHUB_REF_NAME" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-beta\.(0|[1-9][0-9]*))?$ ]]; then"#;

/// The page job's two lines that make the page, whole: each carries the notes file and the
/// flags (the strength re-read's F-3: a prefix pin let either be dropped).
const PAGE_EDIT: &str = r#"gh release edit "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --title "$title" --notes-file "$RUNNER_TEMP/notes.md" "${flags[@]}""#;
const PAGE_CREATE: &str = r#"gh release create "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --verify-tag --title "$title" --notes-file "$RUNNER_TEMP/notes.md" "${flags[@]}""#;

/// What release.yml and front-pages.yml must hold for the Release page and the reconciler.
fn release_pages(release: &str, dispatch: &str) -> Vec<String> {
    let mut errors = shape("release.yml", release);
    errors.extend(shape("front-pages.yml", dispatch));
    let job = |name: &str| {
        block(release, 2, &format!("{name}:"))
            .unwrap_or_default()
            .join("\n")
    };
    let version = job("version");
    if !version.contains("- name: The tag's changelog has its section")
        || !version.contains(r#"grep -qE "^## \[${version//./\\.}\]( |$)" CHANGELOG.md"#)
    {
        errors.push("release.yml: the version job does not refuse a tag without its changelog section before the publish".to_owned());
    }
    if !version.contains("section is empty; the Release page is made from that section") {
        errors.push("release.yml: the version job does not refuse an empty changelog section before the publish".to_owned());
    }
    // Two forms of tag and no other (RELEASING.md step 14; the captain's ruling T7): a tag the
    // regex refuses (`-rc.1`, `-alpha`, `+1`) stops the version job before anything is published
    if !version.contains(TAG_FORMS)
        || !version.contains(
            "is neither vX.Y.Z (cut from main) nor vX.Y.Z-beta.N (cut from beta); no other form is released",
        )
    {
        errors.push(
            "release.yml: the version job does not refuse a tag of another form than vX.Y.Z and vX.Y.Z-beta.N".to_owned(),
        );
    }
    let page = job("page");
    if page.is_empty() {
        errors.push("release.yml: no `page` job".to_owned());
    }
    for (needle, why) in [
        (
            "needs: publish",
            "the page is made after the crate is published",
        ),
        ("contents: write", "it creates the release"),
        (
            "test_front_pages.py",
            "the generator's tests before it runs",
        ),
        (
            r#"front_pages.py notes "$GITHUB_REF_NAME" --run "$GITHUB_RUN_ID""#,
            "the notes from the tag and this run",
        ),
        (
            r#"front_pages.py flags "$GITHUB_REF_NAME""#,
            "prerelease and Latest from the version",
        ),
        (
            r#"gh release create "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" --verify-tag"#,
            "the page of the pushed tag alone",
        ),
        // The flags read into a variable on a line of their own, so that `set -e` stops the
        // step when `flags` fails: read inside `read <<< "$(...)"` the failure is lost, the
        // page goes out with no mark and GitHub's default makes a back-patch Latest (the
        // strength read of 2026-11-11, run under bash -e; the captain's ruling R1)
        (
            "\n          marks=\"$(python3 -B .github/scripts/front_pages.py flags \"$GITHUB_REF_NAME\")\"\n          read -r -a flags <<< \"$marks\"\n",
            "the flags on a line of their own, a failure stopping the step",
        ),
        ("set -euo pipefail", "a failing command stops the step"),
        // a page that exists (thirteen made by hand on 2026-11-11, or an earlier attempt) is
        // edited, never created twice, so re-running the failed job heals it
        (
            r#"if gh release view "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" > /dev/null 2>&1; then"#,
            "a page that exists is found",
        ),
        (
            r#"gh release edit "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY""#,
            "a page that exists is edited",
        ),
        ("persist-credentials: false", "the write token is not left in the checkout"),
        (
            "sed 's/^/::warning::/'",
            "every not recorded line of the notes a warning of the run",
        ),
    ] {
        if !page.contains(needle) {
            errors.push(format!("release.yml page: no `{needle}` ({why})"));
        }
    }
    for (line, what) in [(PAGE_CREATE, "create"), (PAGE_EDIT, "edit")] {
        if !page.lines().any(|l| l.trim() == line) {
            errors.push(format!(
                "release.yml page: the {what} line is not `{line}` whole (the notes file and the flags on it)"
            ));
        }
    }
    // a page for a version crates.io lacks, after a failed publish, or a reconciler run past a
    // failed page: neither job runs on any outcome but its `needs:` succeeding (F-3)
    for (name, body) in [("page", &page), ("front-pages", &job("front-pages"))] {
        for absorb in ["always()", "cancelled()", "continue-on-error", "failure()"] {
            if body.contains(absorb) {
                errors.push(format!(
                    "release.yml {name}: carries `{absorb}`; it runs only after its `needs:` succeeded"
                ));
            }
        }
    }
    if page.contains("<<< \"$(") {
        errors.push(
            "release.yml page: a command read inside `<<< \"$(...)\"`, its failure lost".to_owned(),
        );
    }
    let writers = release.matches("contents: write").count();
    if writers != 1 {
        errors.push(format!(
            "release.yml: `contents: write` in {writers} places, not the page job's alone"
        ));
    }
    let agree = job("front-pages");
    for (needle, why) in [
        ("needs: page", "the reconciler reads the page just made"),
        (
            "front_pages.py check --wait 3600",
            "the reconciler waits for what time heals",
        ),
        ("timeout-minutes: 75", "the wait is bounded past its hour"),
    ] {
        if !agree.contains(needle) {
            errors.push(format!("release.yml front-pages: no `{needle}` ({why})"));
        }
    }
    let on = block(dispatch, 0, "on:").unwrap_or_default().join("\n");
    if !on.contains("workflow_dispatch:") {
        errors.push("front-pages.yml: not dispatchable".to_owned());
    }
    for trigger in ["schedule:", "push:", "pull_request", "workflow_run:"] {
        if on.contains(trigger) {
            errors.push(format!(
                "front-pages.yml: fires on `{trigger}`; the reconciler runs on a dispatch alone"
            ));
        }
    }
    if !dispatch.contains("front_pages.py check") {
        errors.push("front-pages.yml: does not run the reconciler".to_owned());
    }
    errors
}

#[test]
fn the_release_makes_its_page_after_the_publish_and_the_reconciler_runs_on_dispatch_alone() {
    let release = read(".github/workflows/release.yml");
    let dispatch = read(".github/workflows/front-pages.yml");
    let errors = release_pages(&release, &dispatch);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn a_release_page_made_early_with_write_elsewhere_or_a_scheduled_reconciler_is_refused() {
    let release = read(".github/workflows/release.yml");
    let dispatch = read(".github/workflows/front-pages.yml");
    let unchecked = release.replacen(
        "      - name: The tag's changelog has its section\n",
        "      - name: renamed\n",
        1,
    );
    assert_eq!(
        release_pages(&unchecked, &dispatch),
        ["release.yml: the version job does not refuse a tag without its changelog section before the publish"]
    );
    let early = release.replacen(
        "    needs: publish\n    runs-on: ubuntu-latest\n    permissions:\n      contents: write # the Release page made or edited, and its files uploaded\n",
        "    needs: ci\n    runs-on: ubuntu-latest\n    permissions:\n      contents: write # the Release page made or edited, and its files uploaded\n",
        1,
    );
    assert_eq!(
        release_pages(&early, &dispatch),
        ["release.yml page: no `needs: publish` (the page is made after the crate is published)"]
    );
    let wide = release.replacen(
        "permissions:\n  contents: read\n",
        "permissions:\n  contents: write\n",
        1,
    );
    assert_eq!(
        release_pages(&wide, &dispatch),
        ["release.yml: `contents: write` in 2 places, not the page job's alone"]
    );
    let back_patch = release.replacen(
        r#"front_pages.py flags "$GITHUB_REF_NAME""#,
        "echo --latest",
        1,
    );
    assert_eq!(
        release_pages(&back_patch, &dispatch),
        [
            r#"release.yml page: no `front_pages.py flags "$GITHUB_REF_NAME"` (prerelease and Latest from the version)"#,
            "release.yml page: no `\n          marks=\"$(python3 -B .github/scripts/front_pages.py flags \"$GITHUB_REF_NAME\")\"\n          read -r -a flags <<< \"$marks\"\n` (the flags on a line of their own, a failure stopping the step)",
        ]
    );
    let swallowed = release.replacen(
        "          marks=\"$(python3 -B .github/scripts/front_pages.py flags \"$GITHUB_REF_NAME\")\"\n          read -r -a flags <<< \"$marks\"\n",
        "          read -r -a flags <<< \"$(python3 -B .github/scripts/front_pages.py flags \"$GITHUB_REF_NAME\")\"\n",
        1,
    );
    assert_eq!(
        release_pages(&swallowed, &dispatch),
        [
            "release.yml page: no `\n          marks=\"$(python3 -B .github/scripts/front_pages.py flags \"$GITHUB_REF_NAME\")\"\n          read -r -a flags <<< \"$marks\"\n` (the flags on a line of their own, a failure stopping the step)",
            "release.yml page: a command read inside `<<< \"$(...)\"`, its failure lost",
        ]
    );
    let create_only = release.replacen(
        r#"          if gh release view "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" > /dev/null 2>&1; then"#,
        "          if false; then",
        1,
    );
    assert_eq!(
        release_pages(&create_only, &dispatch),
        [
            r#"release.yml page: no `if gh release view "$GITHUB_REF_NAME" --repo "$GITHUB_REPOSITORY" > /dev/null 2>&1; then` (a page that exists is found)"#
        ]
    );
    let empty_section = release.replacen(
        "section is empty; the Release page",
        "section is empty; the page",
        1,
    );
    assert_eq!(
        release_pages(&empty_section, &dispatch),
        ["release.yml: the version job does not refuse an empty changelog section before the publish"]
    );
    let no_wait = release.replacen(
        "front_pages.py check --wait 3600",
        "front_pages.py check",
        1,
    );
    assert_eq!(
        release_pages(&no_wait, &dispatch),
        ["release.yml front-pages: no `front_pages.py check --wait 3600` (the reconciler waits for what time heals)"]
    );
    // T7: a third form of tag admitted
    let any_tag = release.replacen(
        TAG_FORMS,
        r#"if [[ "$GITHUB_REF_NAME" =~ ^v.+$ ]]; then"#,
        1,
    );
    assert_eq!(
        release_pages(&any_tag, &dispatch),
        ["release.yml: the version job does not refuse a tag of another form than vX.Y.Z and vX.Y.Z-beta.N"]
    );
    // T8: the flags dropped from the create line, the notes file from the edit line, and a
    // page made whatever the publish did
    let unmarked = release.replacen(
        &format!("{PAGE_CREATE}\n"),
        &format!("{}\n", PAGE_CREATE.replace(r#" "${flags[@]}""#, "")),
        1,
    );
    assert_eq!(
        release_pages(&unmarked, &dispatch),
        [format!("release.yml page: the create line is not `{PAGE_CREATE}` whole (the notes file and the flags on it)")]
    );
    let blank = release.replacen(
        &format!("{PAGE_EDIT}\n"),
        &format!(
            "{}\n",
            PAGE_EDIT.replace(r#" --notes-file "$RUNNER_TEMP/notes.md""#, "")
        ),
        1,
    );
    assert_eq!(
        release_pages(&blank, &dispatch),
        [format!("release.yml page: the edit line is not `{PAGE_EDIT}` whole (the notes file and the flags on it)")]
    );
    let always = release.replacen(
        "    name: Release page\n    needs: publish\n",
        "    name: Release page\n    needs: publish\n    if: always()\n",
        1,
    );
    assert_eq!(
        release_pages(&always, &dispatch),
        ["release.yml page: carries `always()`; it runs only after its `needs:` succeeded"]
    );
    let absorbed = release.replacen(
        "    name: Front pages agree\n    needs: page\n",
        "    name: Front pages agree\n    needs: page\n    continue-on-error: true\n",
        1,
    );
    assert_eq!(
        release_pages(&absorbed, &dispatch),
        ["release.yml front-pages: carries `continue-on-error`; it runs only after its `needs:` succeeded"]
    );
    let scheduled = dispatch.replacen(
        "on:\n  workflow_dispatch:\n",
        "on:\n  schedule:\n    - cron: '0 6 * * *'\n  workflow_dispatch:\n",
        1,
    );
    assert_eq!(
        release_pages(&release, &scheduled),
        ["front-pages.yml: fires on `schedule:`; the reconciler runs on a dispatch alone"]
    );
}

/// The rule that checks every text file out as the repository holds it (lane fix-windows-crlf).
const LF_RULE: &str = "* text=auto eol=lf";

/// Every path of pinned bytes `.gitattributes` keeps from any conversion: the five of pull
/// request #1021's day and the two its strength read named (row (b), lane after-tag-hygiene).
const BYTE_PATHS: &[&str] = &[
    "tests/vectors/**",
    "tests/fixtures/**",
    "fuzz/corpus/**",
    "src/compat/bip39/wordlists/*.txt",
    "src/wallet/collation_latin1.txt",
    "tests/data/**",
    "tests/chain_vectors/**",
];

/// What `.gitattributes` must say about line endings: the rule `* text=auto eol=lf`, whole and
/// once, no other line for the pattern `*` (git takes the last line that matches a path, so a
/// second one would replace the rule), the rule above every `-text` line (a `-text` line above
/// it is overridden by it), and a `-text` line for each path of `BYTE_PATHS`. A comment and a
/// blank line are not read.
fn line_ending_refusals(text: &str) -> Vec<String> {
    let lines: Vec<(usize, Vec<&str>)> = text
        .lines()
        .enumerate()
        .map(|(n, l)| (n + 1, l.split_whitespace().collect::<Vec<_>>()))
        .filter(|(_, words)| !words.is_empty() && !words[0].starts_with('#'))
        .collect();
    let mut errors = Vec::new();
    let rule: Vec<&str> = LF_RULE.split_whitespace().collect();
    let stars: Vec<&(usize, Vec<&str>)> = lines.iter().filter(|(_, w)| w[0] == "*").collect();
    let rule_line = match stars.as_slice() {
        [] => {
            errors.push(format!(
                ".gitattributes: no line for `*`; `{LF_RULE}` is the rule"
            ));
            None
        }
        [(n, words)] if *words == rule => Some(*n),
        [(n, words)] => {
            errors.push(format!(
                ".gitattributes:{n}: `{}` is not `{LF_RULE}` whole",
                words.join(" ")
            ));
            None
        }
        many => {
            errors.push(format!(
                ".gitattributes: {} lines for `*` (at {}); `{LF_RULE}` alone is the rule",
                many.len(),
                many.iter()
                    .map(|(n, _)| n.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            None
        }
    };
    for (n, words) in &lines {
        if words[1..].contains(&"-text") && rule_line.is_some_and(|r| r > *n) {
            errors.push(format!(
                ".gitattributes:{n}: `{}` is above `{LF_RULE}`, which then overrides it",
                words.join(" ")
            ));
        }
    }
    for path in BYTE_PATHS {
        if !lines.iter().any(|(_, w)| w.as_slice() == [*path, "-text"]) {
            errors.push(format!(
                ".gitattributes: no line `{path} -text`; its bytes are pinned"
            ));
        }
    }
    errors
}

/// Rows (a) and (b) of the strength read of pull request #1021: until this test nothing on
/// Linux or macOS turned red when the LF rule was removed, weakened or moved below a `-text`
/// line (the six document tests that need it are red on a Windows checkout alone), and two
/// paths of pinned bytes had no `-text` line. `read` sets a CR aside, so the test reads a CRLF
/// checkout of `.gitattributes` as it reads an LF one.
#[test]
fn gitattributes_holds_the_lf_rule_above_every_byte_path_it_names() {
    let text = read(".gitattributes");
    assert_eq!(line_ending_refusals(&text), Vec::<String>::new());
    assert_eq!(
        line_ending_refusals(&text.replace('\n', "\r\n")),
        Vec::<String>::new(),
        "a CRLF text is read as the LF one"
    );

    let rule = format!("{LF_RULE}\n");
    let removed = text.replacen(&rule, "", 1);
    assert_eq!(
        line_ending_refusals(&removed),
        [format!(
            ".gitattributes: no line for `*`; `{LF_RULE}` is the rule"
        )]
    );
    let moved = format!("{removed}{rule}");
    let above = line_ending_refusals(&moved);
    assert_eq!(above.len(), BYTE_PATHS.len(), "{above:?}");
    assert!(
        above
            .iter()
            .all(|e| e.ends_with(&format!("is above `{LF_RULE}`, which then overrides it"))),
        "{above:?}"
    );
    let weakened = text.replacen(&rule, "* text=auto\n", 1);
    let refusals = line_ending_refusals(&weakened);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(
        refusals[0].ends_with(&format!("`* text=auto` is not `{LF_RULE}` whole")),
        "{refusals:?}"
    );
    let replaced = format!("{text}* -text\n");
    let refusals = line_ending_refusals(&replaced);
    assert_eq!(refusals.len(), 1, "{refusals:?}");
    assert!(refusals[0].contains("2 lines for `*`"), "{refusals:?}");
    for path in BYTE_PATHS {
        let line = format!("{path} -text\n");
        assert!(text.contains(&line), "{path}");
        assert_eq!(
            line_ending_refusals(&text.replacen(&line, "", 1)),
            [format!(
                ".gitattributes: no line `{path} -text`; its bytes are pinned"
            )]
        );
    }
}

/// The tests of two rules hold on workflows that gained what the rules allow (#909): the
/// trampoline a third job that tests the ref as its two do, and `ci.yml` and the nightly a
/// job, ahead of every other, that runs the entries' check as the gate and the pin job run
/// it. Until #909 one test counted the ref's tests in the trampoline, and the other planted
/// its changes on the earliest copy of a line wherever it stood.
#[test]
fn the_tests_of_two_rules_hold_on_workflows_that_gained_what_the_rules_allow_909() {
    let judge = format!(
        "{}\n  third-909:\n    name: A third job of the trampoline (#909)\n    if: github.ref == 'refs/heads/main'\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        read(".github/workflows/sibling-judge.yml").trim_end()
    );
    let ci = grown::with_job_ahead(
        &read(".github/workflows/ci.yml"),
        "  entries-909:\n    name: The entries checked once more (#909)\n    runs-on: ubuntu-latest\n    steps:\n      - name: Check the entries\n        run: |\n          python3 .github/scripts/mutants_entries.py\n\n",
    );
    let nightly = grown::with_job_ahead(
        &read(".github/workflows/nightly.yml"),
        "  entries-909:\n    name: The entries checked once more (#909)\n    runs-on: ubuntu-latest\n    steps:\n      - name: Check the entries\n        run: |\n          PATH=\"$RUNNER_TEMP/tools/bin:$PATH\" python3 .github/scripts/mutants_entries.py\n\n",
    );
    grown::growing(
        vec![
            ("sibling-judge.yml", judge),
            ("ci.yml", ci),
            ("nightly.yml", nightly),
        ],
        || {
            assert!(read(".github/workflows/sibling-judge.yml").contains("  third-909:\n"));
            assert!(read(".github/workflows/ci.yml").contains("  entries-909:\n"));
            assert!(read(".github/workflows/nightly.yml").contains("  entries-909:\n"));
            grown::holding(&[
                (
                    "releasing_names_the_settings_that_silence_the_judge_958",
                    releasing_names_the_settings_that_silence_the_judge_958,
                ),
                (
                    "every_mutants_entry_is_checked_in_checks_and_the_pin_job_at_one_version_663",
                    every_mutants_entry_is_checked_in_checks_and_the_pin_job_at_one_version_663,
                ),
            ]);
        },
    );
}

/// The line of `checks`' Documentation step that builds every item, private ones too, under
/// rustdoc's own lint group (#1337), `private_doc_tests` alone allowed.
const PRIVATE_DOCS_1337: &str = "          RUSTDOCFLAGS=\"-D warnings -D rustdoc::all -A rustdoc::private_doc_tests\" cargo doc --no-deps --all-features --document-private-items\n";

/// What is wrong with `checks`' Documentation step in `ci`: the public build with warnings
/// denied and the private build under rustdoc's lint group, each a line of its own, neither
/// absorbed.
fn documentation_step_refusals_1337(ci: &str) -> Vec<String> {
    let Some(checks) = ci.split("\n  checks:\n").nth(1) else {
        return vec!["no `checks` job".to_string()];
    };
    let checks = checks.split("\n  sibling:\n").next().unwrap_or_default();
    let Some(step) = checks.split("      - name: Documentation\n").nth(1) else {
        return vec!["checks: no Documentation step".to_string()];
    };
    let step = step.split("\n      - ").next().unwrap_or_default();
    let step = format!("{step}\n");
    let mut errors = Vec::new();
    if !step.contains("        env:\n          RUSTDOCFLAGS: -Dwarnings\n") {
        errors.push("Documentation: the public build does not deny warnings".to_string());
    }
    if !step.contains("          cargo doc --no-deps --all-features\n") {
        errors.push("Documentation: no public build".to_string());
    }
    if !step.contains(PRIVATE_DOCS_1337) {
        errors.push(
            "Documentation: no build of private items under rustdoc's lint group".to_string(),
        );
    }
    for absorbing in ["continue-on-error", "|| true", "--cap-lints"] {
        if step.contains(absorbing) {
            errors.push(format!(
                "Documentation: a failure is absorbed (`{absorbing}`)"
            ));
        }
    }
    errors
}

#[test]
fn the_documentation_step_builds_private_items_under_rustdocs_lint_group_1337() {
    let ci = read(".github/workflows/ci.yml");
    let errors = documentation_step_refusals_1337(&ci);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let private_line = "Documentation: no build of private items under rustdoc's lint group";
    // the step as it stood before #1337: the public build alone
    let old = ci.replacen(PRIVATE_DOCS_1337, "", 1);
    assert_eq!(documentation_step_refusals_1337(&old), [private_line]);
    for (flag, without) in [
        (
            "-D rustdoc::all",
            PRIVATE_DOCS_1337.replacen(" -D rustdoc::all", "", 1),
        ),
        (
            "-A rustdoc::private_doc_tests",
            PRIVATE_DOCS_1337.replacen(" -A rustdoc::private_doc_tests", "", 1),
        ),
        (
            "--document-private-items",
            PRIVATE_DOCS_1337.replacen(" --document-private-items", "", 1),
        ),
        (
            "-D warnings",
            PRIVATE_DOCS_1337.replacen("-D warnings ", "", 1),
        ),
    ] {
        let planted = ci.replacen(PRIVATE_DOCS_1337, &without, 1);
        assert_eq!(
            documentation_step_refusals_1337(&planted),
            [private_line],
            "{flag} dropped"
        );
    }
    let absorbed = ci.replacen(
        PRIVATE_DOCS_1337,
        &PRIVATE_DOCS_1337.replacen(
            "--document-private-items\n",
            "--document-private-items || true\n",
            1,
        ),
        1,
    );
    assert_eq!(
        documentation_step_refusals_1337(&absorbed),
        [
            private_line.to_string(),
            "Documentation: a failure is absorbed (`|| true`)".to_string()
        ]
    );
    let public_gone = ci.replacen("          cargo doc --no-deps --all-features\n", "", 1);
    assert_eq!(
        documentation_step_refusals_1337(&public_gone),
        ["Documentation: no public build"]
    );
}

/// The lines of `checks`' `workflows` step (#1340): shellcheck and actionlint each fetched at
/// the version the step names, its tarball checked against the step's SHA-256, actionlint run
/// over every workflow with that shellcheck reading each `run:` block, the same shellcheck over
/// the repository's own shell scripts (`SHELL_SCRIPTS_LINE_1340`), then the pin grep; then zizmor
/// installed from `.github/zizmor-requirements.txt` with its wheel's hash required. The
/// scanner judges in the step after this one, `zizmor`; that step, and the whole text of this
/// one, are held by `tests/arch_ci_zizmor_step_1340.rs`.
const WORKFLOWS_LINES_1340: &[&str] = &[
    "          echo \"${SHELLCHECK_SHA256}  $RUNNER_TEMP/shellcheck.tar.xz\" | sha256sum -c -\n",
    "          echo \"${ACTIONLINT_SHA256}  $RUNNER_TEMP/actionlint.tar.gz\" | sha256sum -c -\n",
    "          \"$RUNNER_TEMP/bin/shellcheck\" --version | grep -Fx \"version: ${SHELLCHECK_VERSION}\"\n",
    "          \"$RUNNER_TEMP/bin/actionlint\" -no-color -shellcheck \"$RUNNER_TEMP/bin/shellcheck\"\n",
    "          \"$RUNNER_TEMP/bin/shellcheck\" .github/scripts/*.sh tools/ratchet/run\n",
    "          if grep -nE '^\\s*-?\\s*uses:' .github/workflows/*.yml | grep -vE 'uses: (\\./|[^@ ]+@[0-9a-f]{40} # v)'; then\n",
    "          \"$RUNNER_TEMP/zizmor/bin/python\" -m pip install --no-deps --require-hashes --only-binary :all: -r .github/zizmor-requirements.txt\n",
];

/// The value of `key: <value>` in `text`'s first such line at any indent, or `None`.
fn env_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix(&format!("{key}: ")))
        .map(str::trim)
}

/// What is wrong with `checks`' `workflows` step in `ci` (#1340), beside the bundle's own rules:
/// the step present, each tool at a version and a SHA-256 of 64 hex digits, the lines of
/// `WORKFLOWS_LINES_1340`, no failure absorbed, and actionlint at the one version `docs` names.
fn workflows_step_refusals_1340(ci: &str, docs: &str) -> Vec<String> {
    let Some(checks) = block(ci, 2, "checks:") else {
        return vec!["no `checks` job".to_string()];
    };
    let Some(step) = steps(&checks)
        .into_iter()
        .find(|s| s.lines().any(|l| l.trim() == "id: workflows"))
    else {
        return vec!["checks: no `workflows` step".to_string()];
    };
    let mut errors = Vec::new();
    for tool in ["ACTIONLINT", "SHELLCHECK"] {
        let version = env_value(&step, &format!("{tool}_VERSION"));
        if !version.is_some_and(|v| {
            !v.is_empty()
                && v.split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        }) {
            errors.push(format!("workflows: no `{tool}_VERSION` of digits and dots"));
        }
        let digest = env_value(&step, &format!("{tool}_SHA256"));
        if !digest.is_some_and(|d| {
            d.len() == 64
                && d.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }) {
            errors.push(format!("workflows: no `{tool}_SHA256` of 64 hex digits"));
        }
    }
    for line in WORKFLOWS_LINES_1340 {
        if !step.contains(line) {
            errors.push(format!("workflows: no line `{}`", line.trim()));
        }
    }
    for absorbing in ["continue-on-error", "|| true", "|| :"] {
        if step.contains(absorbing) {
            errors.push(format!("workflows: a failure is absorbed (`{absorbing}`)"));
        }
    }
    let here = env_value(&step, "ACTIONLINT_VERSION");
    let there = env_value(docs, "ACTIONLINT_VERSION");
    if there.is_some() && here != there {
        errors.push("workflows: actionlint at another version than docs.yml's".to_string());
    }
    errors
}

#[test]
fn the_checks_job_lints_every_workflow_with_actionlint_and_shellcheck_1340() {
    let ci = read(".github/workflows/ci.yml");
    let docs = read(".github/workflows/docs.yml");
    let errors = workflows_step_refusals_1340(&ci, &docs);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // the step gone (the job as it stood before #1340)
    let gone = ci.replacen("        id: workflows\n", "        id: workflows-gone\n", 1);
    assert_eq!(
        workflows_step_refusals_1340(&gone, &docs),
        ["checks: no `workflows` step"]
    );
    // each line of the step dropped is named
    for line in WORKFLOWS_LINES_1340 {
        let planted = ci.replacen(line, "", 1);
        assert_eq!(
            workflows_step_refusals_1340(&planted, &docs),
            [format!("workflows: no line `{}`", line.trim())]
        );
    }
    // actionlint run without the pinned shellcheck
    let plain = ci.replacen(
        " -no-color -shellcheck \"$RUNNER_TEMP/bin/shellcheck\"\n",
        " -no-color\n",
        1,
    );
    assert_eq!(
        workflows_step_refusals_1340(&plain, &docs),
        [format!(
            "workflows: no line `{}`",
            WORKFLOWS_LINES_1340[3].trim()
        )]
    );
    // a failure absorbed
    let absorbed = ci.replacen(
        "-shellcheck \"$RUNNER_TEMP/bin/shellcheck\"\n",
        "-shellcheck \"$RUNNER_TEMP/bin/shellcheck\" || true\n",
        1,
    );
    assert!(workflows_step_refusals_1340(&absorbed, &docs)
        .contains(&"workflows: a failure is absorbed (`|| true`)".to_string()));
    // a digest that is not 64 hex digits, and a second version of actionlint
    let short = ci.replacen(
        "SHELLCHECK_SHA256: 8c3be12b",
        "SHELLCHECK_SHA256: 8c3be12",
        1,
    );
    assert_eq!(
        workflows_step_refusals_1340(&short, &docs),
        ["workflows: no `SHELLCHECK_SHA256` of 64 hex digits"]
    );
    let other = docs.replacen(
        "ACTIONLINT_VERSION: 1.7.12",
        "ACTIONLINT_VERSION: 1.7.11",
        1,
    );
    assert_eq!(
        workflows_step_refusals_1340(&ci, &other),
        ["workflows: actionlint at another version than docs.yml's"]
    );
}

/// The node oracle judge's two workflows (#1340): the `workflows` step hands them to zizmor with
/// every other workflow, and the tests below read them by name.
const JUDGE_WORKFLOWS_1340: [&str; 2] = [
    ".github/workflows/sibling-run.yml",
    ".github/workflows/sibling-judge.yml",
];

/// Why a called workflow keeps no `concurrency:` of its own.
const RELEASE_CHECKS_GROUP_1340: &str =
    "a called workflow: its run holds its caller's group (release.yml's on a tag, docs.yml's on a \
     dispatch), and a group of its own could cancel a queued call and fail the caller's job; its \
     own dispatch writes nothing";

/// Why the toolchain action stands where zizmor would have `rustup` lines.
const TOOLCHAIN_ACTION_1340: &str =
    "one pinned action installs each job's default Rust, and the tests that hold a job's \
     toolchain read the action's `toolchain` input; `rustup` lines in each job would restate \
     what the action does. One compiler is installed by a `rustup` line instead \
     (`RUSTUP_INSTALLS`): the minimum compiler of `checks`' `msrv` step, because its number is \
     `Cargo.toml`'s `rust-version`, read when the step runs, which the action's input cannot \
     read, and it is never made a default";

/// The one line of every workflow that installs a compiler by `rustup` rather than by the
/// pinned action (see [`TOOLCHAIN_ACTION_1340`]): its file, its job, and the line. A second
/// such line, in this job or any other, is refused until it has a row here and a reason above.
const RUSTUP_INSTALLS: &[(&str, &str, &str)] = &[(
    ".github/workflows/ci.yml",
    "checks",
    "rustup toolchain install \"$msrv\" --profile minimal --target wasm32-unknown-unknown --no-self-update",
)];

/// Whether `line` installs a compiler (or makes one a default) by `rustup`: a run line naming
/// `rustup` with `install`, `toolchain add`, `update`, `default` or `override`. `rustup target
/// add` adds a target to a compiler already there and is no install.
fn rustup_installs_on(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with('#') {
        return false;
    }
    t.match_indices("rustup ").any(|(at, _)| {
        let words: Vec<&str> = t[at + "rustup ".len()..]
            .split_whitespace()
            .filter(|w| !w.starts_with('+') && !w.starts_with('-'))
            .take(2)
            .collect();
        matches!(
            words.as_slice(),
            ["install" | "update" | "default" | "override", ..]
                | ["toolchain", "install" | "add", ..]
        )
    })
}

/// Every `rustup` install in `workflows` against `pinned`: each found that no row names (by
/// file, job and line), and each row not found exactly once.
fn rustup_install_refusals(
    workflows: &[(String, String)],
    pinned: &[(&str, &str, &str)],
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut found: Vec<(String, String, String)> = Vec::new();
    for (path, text) in workflows {
        for id in job_ids(text) {
            for line in block(text, 2, &format!("{id}:")).unwrap_or_default() {
                if rustup_installs_on(line) {
                    found.push((path.clone(), id.to_owned(), line.trim().to_owned()));
                }
            }
        }
    }
    for (path, job, line) in &found {
        if !pinned
            .iter()
            .any(|(f, j, l)| f == path && j == job && l == line)
        {
            errors.push(format!(
                "{path}: job `{job}` installs a compiler by `rustup` with no row in RUSTUP_INSTALLS: `{line}`"
            ));
        }
    }
    for (file, job, line) in pinned {
        let n = found
            .iter()
            .filter(|(f, j, l)| f == file && j == job && l == line)
            .count();
        if n != 1 {
            errors.push(format!(
                "{file}: job `{job}` carries the pinned `rustup` install {n} times, not once: `{line}`"
            ));
        }
    }
    errors
}

#[test]
fn every_compiler_is_installed_by_the_action_but_the_one_pinned_rustup_line() {
    let workflows = every_workflow_1340();
    assert_eq!(RUSTUP_INSTALLS.len(), 1);
    let errors = rustup_install_refusals(&workflows, RUSTUP_INSTALLS);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // what is no install
    assert!(!rustup_installs_on(
        "          rustup target add wasm32-unknown-unknown"
    ));
    assert!(!rustup_installs_on(
        "          # rustup toolchain install 1.88"
    ));
    let with = |old: &str, new: &str| -> Vec<(String, String)> {
        workflows
            .iter()
            .map(|(p, t)| {
                if p == ".github/workflows/ci.yml" {
                    assert_eq!(t.matches(old).count(), 1, "the edit's site: {old}");
                    (p.clone(), t.replacen(old, new, 1))
                } else {
                    (p.clone(), t.clone())
                }
            })
            .collect()
    };
    let pinned = RUSTUP_INSTALLS[0].2;
    // a second install in the same job, after the pinned one
    let second = with(
        &format!("          {pinned}\n"),
        &format!("          {pinned}\n          rustup toolchain install 1.89 --profile minimal\n"),
    );
    assert_eq!(
        rustup_install_refusals(&second, RUSTUP_INSTALLS),
        [".github/workflows/ci.yml: job `checks` installs a compiler by `rustup` with no row in RUSTUP_INSTALLS: `rustup toolchain install 1.89 --profile minimal`"]
    );
    // a default made by `rustup` in another job
    let default = with(
        "          rustup target add wasm32-unknown-unknown\n",
        "          rustup default 1.89\n          rustup target add wasm32-unknown-unknown\n",
    );
    let refused = rustup_install_refusals(&default, RUSTUP_INSTALLS);
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(refused[0].ends_with("with no row in RUSTUP_INSTALLS: `rustup default 1.89`"));
    // the pinned install gone
    let gone = with(&format!("          {pinned}\n"), "");
    assert_eq!(
        rustup_install_refusals(&gone, RUSTUP_INSTALLS),
        [format!(
            ".github/workflows/ci.yml: job `checks` carries the pinned `rustup` install 0 times, not once: `{pinned}`"
        )]
    );
}

/// Why a called workflow is named by its local path.
const LOCAL_CALL_1340: &str =
    "a called workflow named by its local path runs at the caller's own commit, the tree a tag's \
     run checks; the pin check of the `workflows` step and actionlint at the step's version read \
     no other form of a local call";

/// Why the judge's trampoline keeps its `workflow_run` trigger.
const JUDGE_TRIGGER_1340: &str =
    "each of its jobs runs the judge checked out from main, never the head's code, and reads \
     stage R's artifact in memory as data";

/// Why stage R keeps the toolchain action.
const JUDGE_TOOLCHAIN_1340: &str =
    "the toolchain the harness names is installed by the one pinned action every workflow here \
     installs its default Rust with";

/// A row of the pinned suppressions: a workflow, an audit, the number of lines of the workflow
/// that carry the audit's suppression, and the reason.
type Suppression<'a> = (&'a str, &'a str, usize, &'a str);

/// Every `# zizmor: ignore[<audit>]` comment a workflow may carry (#1340): its file, its audit,
/// on how many lines, and its reason. A suppression silences an audit the step fails on, so one
/// is added, on a line more or in another file, only with its row moved here, in the same
/// diff.
const ZIZMOR_SUPPRESSIONS_1340: &[Suppression] = &[
    (
        ".github/workflows/advisories.yml",
        "superfluous-actions",
        1,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/bench.yml",
        "superfluous-actions",
        3,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/ci.yml",
        "superfluous-actions",
        11,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/docs.yml",
        "self-repository",
        1,
        LOCAL_CALL_1340,
    ),
    (
        ".github/workflows/docs.yml",
        "superfluous-actions",
        1,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/features.yml",
        "superfluous-actions",
        6,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/machete.yml",
        "superfluous-actions",
        1,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/macos-arm64.yml",
        "superfluous-actions",
        1,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/msrv.yml",
        "superfluous-actions",
        1,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/nightly.yml",
        "superfluous-actions",
        4,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/proof.yml",
        "superfluous-actions",
        2,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/release.yml",
        "self-repository",
        7,
        LOCAL_CALL_1340,
    ),
    (
        ".github/workflows/release.yml",
        "superfluous-actions",
        3,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/release-checks.yml",
        "concurrency-limits",
        1,
        RELEASE_CHECKS_GROUP_1340,
    ),
    (
        ".github/workflows/release-checks.yml",
        "superfluous-actions",
        3,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/sibling-judge.yml",
        "dangerous-triggers",
        1,
        JUDGE_TRIGGER_1340,
    ),
    (
        ".github/workflows/sibling-run.yml",
        "superfluous-actions",
        1,
        JUDGE_TOOLCHAIN_1340,
    ),
    (
        ".github/workflows/speed-guards.yml",
        "superfluous-actions",
        4,
        TOOLCHAIN_ACTION_1340,
    ),
    (
        ".github/workflows/speed-stage1.yml",
        "superfluous-actions",
        1,
        TOOLCHAIN_ACTION_1340,
    ),
];

/// The `(file, audit)` of every zizmor suppression in `workflows` (each a path and its text),
/// one pair for each line and audit: a `zizmor: ignore[...]` whose brackets hold audit names
/// (lower-case letters, digits and `-`, separated by commas). A placeholder such as `<audit>`
/// in a comment that describes the form is no audit name.
fn zizmor_suppressions_1340(workflows: &[(String, String)]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (path, text) in workflows {
        for line in text.lines() {
            let names = zizmor_audits_on_1340(line);
            found.extend(names.iter().map(|n| (path.clone(), (*n).to_string())));
        }
    }
    found.sort();
    found
}

/// The audits `line` suppresses, one for each name of each `zizmor: ignore[...]` on it.
fn zizmor_audits_on_1340(line: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find("zizmor: ignore[") {
        rest = &rest[at + "zizmor: ignore[".len()..];
        let Some(end) = rest.find(']') else { break };
        let names: Vec<&str> = rest[..end].split(',').map(str::trim).collect();
        if names.iter().all(|n| {
            !n.is_empty()
                && n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }) {
            found.extend(names);
        }
        rest = &rest[end..];
    }
    found
}

/// The one place the reason of a pinned suppression of `audit` describes (#1340), in the words
/// a refusal says it by, or `None` for an audit no row of the set suppresses.
fn zizmor_suppression_place_1340(audit: &str) -> Option<&'static str> {
    match audit {
        "superfluous-actions" => Some("a step that uses the pinned action that installs Rust"),
        "self-repository" => Some("a call of a workflow of this repository by its local path"),
        "concurrency-limits" => Some("the `on:` line of a called workflow"),
        "dangerous-triggers" => Some("the `workflow_run` trigger naming stage R's workflow"),
        _ => None,
    }
}

/// Whether the suppression of `audit` on line `at` of a workflow's `lines` stands where its
/// reason says (#1340): `superfluous-actions` on a step whose `uses:`, on the comment's line or
/// a later line of the same step, is the Rust toolchain action at a full commit id (as `read`
/// writes a pinned action);
/// `self-repository` on the `uses:` line of a workflow called by its local path;
/// `concurrency-limits` on the `on:` line of a workflow that is called; `dangerous-triggers` on
/// the line of the `workflow_run` trigger that names stage R's workflow. A row counts a file's
/// suppressions of an audit, so without this one moved onto another line of the file, where it
/// silences another finding of the audit, kept its row's count and its row's reason.
fn zizmor_suppression_in_place_1340(audit: &str, lines: &[&str], at: usize) -> bool {
    let line = lines[at].trim_start();
    match audit {
        "superfluous-actions" => {
            let step = lines[at..]
                .iter()
                .enumerate()
                .take_while(|(n, l)| *n == 0 || !l.trim_start().starts_with("- "))
                .map(|(_, l)| l.trim_start().trim_start_matches("- "));
            let uses: Vec<&str> = step.filter_map(|l| l.strip_prefix("uses: ")).collect();
            uses == ["dtolnay/rust-toolchain@PINNED_COMMIT"]
        }
        "self-repository" => line.starts_with("uses: ./.github/workflows/"),
        "concurrency-limits" => {
            line.starts_with("on:") && lines.iter().any(|l| l.trim() == "workflow_call:")
        }
        // one comment silences the audit for every trigger of the file's `on:` block
        // (zizmor 1.33.1), so this place holds only while no workflow names
        // `pull_request_target`, which `tests/arch_ci_sibling_judge_97.rs` refuses
        "dangerous-triggers" => {
            line.starts_with("workflows: [sibling-run]")
                && lines[..at].iter().any(|l| l.trim() == "workflow_run:")
        }
        _ => true,
    }
}

/// What is wrong with the suppressions found in `workflows` against `pinned` (#1340): one found
/// that the pin does not name, one named that is not found, one found on another number of
/// lines than its row says, a row without its reason, and one standing on another line than
/// its reason describes, named by its file and line.
fn zizmor_suppression_refusals_1340(
    workflows: &[(String, String)],
    pinned: &[Suppression],
) -> Vec<String> {
    let found = zizmor_suppressions_1340(workflows);
    let lines_of = |file: &str, audit: &str| {
        found
            .iter()
            .filter(|(f, a)| f == file && a == audit)
            .count()
    };
    let mut distinct = found.clone();
    distinct.dedup();
    let mut errors = Vec::new();
    for (file, audit) in &distinct {
        if !pinned.iter().any(|(f, a, _, _)| f == file && a == audit) {
            errors.push(format!(
                "{file}: suppresses `{audit}` with no row in the pinned set"
            ));
        }
    }
    let mut rows: Vec<&Suppression> = pinned.iter().collect();
    rows.sort();
    for (file, audit, lines, _) in rows {
        let carried = lines_of(file, audit);
        if carried == 0 {
            errors.push(format!(
                "{file}: a pinned row for `{audit}` with no suppression"
            ));
        } else if carried != *lines {
            errors.push(format!(
                "{file}: `{audit}` is suppressed on {carried} lines, its pinned row says {lines}"
            ));
        }
    }
    for (file, audit, _, reason) in pinned {
        if reason.trim().is_empty() {
            errors.push(format!(
                "{file}: the pinned row for `{audit}` gives no reason"
            ));
        }
    }
    for (file, text) in workflows {
        let lines: Vec<&str> = text.lines().collect();
        for at in 0..lines.len() {
            for audit in zizmor_audits_on_1340(lines[at]) {
                if !zizmor_suppression_in_place_1340(audit, &lines, at) {
                    errors.push(zizmor_misplaced_1340(file, at + 1, audit));
                }
            }
        }
    }
    errors
}

/// The refusal of a suppression of `audit` on line `number` of `file`, off its place.
fn zizmor_misplaced_1340(file: &str, number: usize, audit: &str) -> String {
    let place = zizmor_suppression_place_1340(audit).unwrap_or("its place");
    format!("{file}:{number}: `{audit}` is suppressed off {place}")
}

#[test]
fn no_workflow_suppresses_a_zizmor_audit_unless_pinned_1340() {
    let ci = read(".github/workflows/ci.yml");
    // every workflow is read, the judge's two among them, as the step hands zizmor the folder
    let workflows = every_workflow_1340();
    for path in JUDGE_WORKFLOWS_1340
        .iter()
        .chain(&[".github/workflows/ci.yml"])
    {
        assert!(workflows.iter().any(|(p, _)| p == path), "{path} not read");
    }
    let errors = zizmor_suppression_refusals_1340(&workflows, ZIZMOR_SUPPRESSIONS_1340);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // the comment that describes the form names no audit
    assert!(ci.contains("`# zizmor: ignore[<audit>]`"));
    // a suppression planted on a line of a workflow is refused until the pin names it
    let mut planted = workflows.clone();
    let (path, text) = planted
        .iter_mut()
        .find(|(path, _)| path == ".github/workflows/ci.yml")
        .unwrap();
    *text = text.replacen(
        "          persist-credentials: false\n",
        "          persist-credentials: false # zizmor: ignore[artipacked,excessive-permissions]\n",
        1,
    );
    let path = path.clone();
    assert_eq!(
        zizmor_suppression_refusals_1340(&planted, ZIZMOR_SUPPRESSIONS_1340),
        [
            format!("{path}: suppresses `artipacked` with no row in the pinned set"),
            format!("{path}: suppresses `excessive-permissions` with no row in the pinned set"),
        ]
    );
    let rows: [Suppression; 2] = [
        (path.as_str(), "artipacked", 1, "a reason"),
        (path.as_str(), "excessive-permissions", 1, "a reason"),
    ];
    // the pinned rows with the planted ones beside them
    let pinned_and = |more: &[Suppression]| -> Vec<(String, String, usize, String)> {
        ZIZMOR_SUPPRESSIONS_1340
            .iter()
            .chain(more)
            .map(|(f, a, n, r)| ((*f).to_string(), (*a).to_string(), *n, (*r).to_string()))
            .collect()
    };
    let refusals = |workflows: &[(String, String)], rows: &[(String, String, usize, String)]| {
        let rows: Vec<Suppression> = rows
            .iter()
            .map(|(f, a, n, r)| (f.as_str(), a.as_str(), *n, r.as_str()))
            .collect();
        zizmor_suppression_refusals_1340(workflows, &rows)
    };
    assert_eq!(refusals(&planted, &pinned_and(&rows)), Vec::<String>::new());
    // a row without its reason, and a row with no suppression behind it
    assert_eq!(
        refusals(
            &planted,
            &pinned_and(&[rows[0], (path.as_str(), "excessive-permissions", 1, " ")])
        ),
        [format!(
            "{path}: the pinned row for `excessive-permissions` gives no reason"
        )]
    );
    assert_eq!(
        refusals(&workflows, &pinned_and(&rows[..1])),
        [format!(
            "{path}: a pinned row for `artipacked` with no suppression"
        )]
    );
    // every pinned row is a suppression the workflows carry on the lines it counts: one taken
    // out of its workflow is refused by its row, and so is one more written beside them
    for (file, audit, lines, _) in ZIZMOR_SUPPRESSIONS_1340 {
        let marker = format!("# zizmor: ignore[{audit}]");
        let (_, original) = workflows.iter().find(|(p, _)| p == file).unwrap();
        assert!(original.contains(&marker), "{file}: no `{marker}`");
        let with = |changed: String| {
            let mut copy = workflows.clone();
            copy.iter_mut().find(|(p, _)| p == file).unwrap().1 = changed;
            zizmor_suppression_refusals_1340(&copy, ZIZMOR_SUPPRESSIONS_1340)
        };
        let fewer = lines - 1;
        let lifted = if fewer == 0 {
            format!("{file}: a pinned row for `{audit}` with no suppression")
        } else {
            format!("{file}: `{audit}` is suppressed on {fewer} lines, its pinned row says {lines}")
        };
        assert_eq!(
            with(original.replacen(&marker, "# zizmor: lifted", 1)),
            [lifted]
        );
        // one more, written on a line of its own: counted against its row, and off the place
        // its reason describes
        let more = lines + 1;
        assert_eq!(
            with(format!("{original}# a line more {marker} a reason\n")),
            [
                format!(
                    "{file}: `{audit}` is suppressed on {more} lines, its pinned row says {lines}"
                ),
                zizmor_misplaced_1340(file, original.lines().count() + 1, audit),
            ]
        );
    }
}

/// `text` with the first `# zizmor: ignore[<audit>]` comment and its reason cut from its line
/// and written at the end of the first line `onto` accepts, and that line's number: the file's
/// count of the audit's suppressions unchanged.
fn suppression_moved_1340(text: &str, audit: &str, onto: impl Fn(&str) -> bool) -> (String, usize) {
    let marker = format!(" # zizmor: ignore[{audit}]");
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let from = lines
        .iter()
        .position(|l| l.contains(&marker))
        .expect("a suppression of the audit");
    let cut = lines[from].find(&marker).expect("the marker");
    let comment = lines[from].split_off(cut);
    let to = lines
        .iter()
        .position(|l| onto(l) && !l.contains("zizmor: ignore["))
        .expect("a line to move the suppression onto");
    assert_ne!(from, to);
    lines[to].push_str(&comment);
    (lines.join("\n") + "\n", to + 1)
}

#[test]
fn a_zizmor_suppression_stands_only_on_the_line_its_reason_describes_1340() {
    let workflows = every_workflow_1340();
    assert_eq!(
        zizmor_suppression_refusals_1340(&workflows, ZIZMOR_SUPPRESSIONS_1340),
        Vec::<String>::new()
    );
    let with = |file: &str, changed: String| {
        let mut copy = workflows.clone();
        copy.iter_mut()
            .find(|(p, _)| p == file)
            .expect("the workflow")
            .1 = changed;
        zizmor_suppression_refusals_1340(&copy, ZIZMOR_SUPPRESSIONS_1340)
    };
    let text = |file: &str| {
        let (_, text) = workflows.iter().find(|(p, _)| p == file).expect(file);
        text.clone()
    };
    // every pinned row: its first suppression moved onto the file's first line, the count its
    // row holds unchanged, is refused by the line it now stands on and by nothing else
    for (file, audit, _, _) in ZIZMOR_SUPPRESSIONS_1340 {
        assert!(
            zizmor_suppression_place_1340(audit).is_some(),
            "{file}: no place is stated for `{audit}`"
        );
        let first = text(file).lines().next().expect("a line").to_string();
        let (moved, number) = suppression_moved_1340(&text(file), audit, |l| l == first);
        assert_eq!(number, 1);
        assert_eq!(
            with(file, moved),
            [zizmor_misplaced_1340(file, 1, audit)],
            "{file} {audit}"
        );
    }
    // the Rust action's suppression moved onto another action's step: a checkout
    let ci = ".github/workflows/ci.yml";
    let rust = "superfluous-actions";
    let (moved, number) = suppression_moved_1340(&text(ci), rust, |l| {
        l.trim_start().starts_with("- uses: actions/checkout@")
    });
    assert_eq!(with(ci, moved), [zizmor_misplaced_1340(ci, number, rust)]);
    // onto the name of a step that uses another action
    let (moved, number) = suppression_moved_1340(&text(ci), rust, |l| {
        l.trim_start() == "- name: Check out the locked default-branch revision"
    });
    assert_eq!(with(ci, moved), [zizmor_misplaced_1340(ci, number, rust)]);
    // left where it is, the step's action another one, or the Rust action at no commit id
    let marked = |text: &str| {
        text.lines()
            .position(|l| l.contains("# zizmor: ignore[superfluous-actions]"))
            .expect("a suppression")
            + 1
    };
    for other in [
        "other/rust-toolchain@PINNED_COMMIT",
        "dtolnay/rust-toolchain@stable",
    ] {
        let changed = text(ci).replacen("dtolnay/rust-toolchain@PINNED_COMMIT", other, 1);
        assert_ne!(changed, text(ci));
        let number = marked(&changed);
        assert_eq!(
            with(ci, changed),
            [zizmor_misplaced_1340(ci, number, rust)],
            "{other}"
        );
    }
    // a local call's suppression moved onto a step that uses an action
    let release = ".github/workflows/release.yml";
    let local = "self-repository";
    let (moved, number) = suppression_moved_1340(&text(release), local, |l| {
        l.trim_start().starts_with("- uses: actions/checkout@")
    });
    assert_eq!(
        with(release, moved),
        [zizmor_misplaced_1340(release, number, local)]
    );
    // a suppression of an audit no row names is refused by its missing row alone
    assert_eq!(zizmor_suppression_place_1340("artipacked"), None);
}

/// The index in `WORKFLOWS_LINES_1340` of the line that runs shellcheck over the repository's
/// own shell scripts.
const SHELL_SCRIPTS_LINE_1340: usize = 4;

/// Whether `first_line` is a `#!` line naming a POSIX family shell, directly or through `env`.
fn names_a_shell(first_line: &str) -> bool {
    let Some(rest) = first_line.strip_prefix("#!") else {
        return false;
    };
    let mut words = rest.split_whitespace();
    let Some(mut program) = words.next() else {
        return false;
    };
    if program.rsplit('/').next() == Some("env") {
        match words.find(|w| !w.starts_with('-')) {
            Some(next) => program = next,
            None => return false,
        }
    }
    matches!(
        program.rsplit('/').next(),
        Some("sh" | "bash" | "dash" | "ksh" | "zsh")
    )
}

/// Whether a tracked file is a shell file: by its name, `.sh` or `.bash`, or by its `#!` line.
fn is_shell_file(path: &str, first_line: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|ext| ext == "sh")
        || std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext == "bash")
        || names_a_shell(first_line)
}

/// Whether `path` is one of the operands of the shellcheck line: a path named whole, or a
/// `dir/*.sh` glob matching a file of that directory alone (the shell's glob does not descend).
fn read_by(operands: &[&str], path: &str) -> bool {
    operands
        .iter()
        .any(|operand| match operand.strip_suffix("*.sh") {
            Some(dir) => path.strip_prefix(dir).is_some_and(|name| {
                !name.contains('/')
                    && std::path::Path::new(name)
                        .extension()
                        .is_some_and(|ext| ext == "sh")
            }),
            None => *operand == path,
        })
}

/// The tracked shell files (by name, `.sh` or `.bash`, or by a `#!` line naming a shell) that
/// the `workflows` step's shellcheck line does not read, one message each (#1340).
fn shell_files_unread_1340(line: &str, files: &[(&str, &str)]) -> Vec<String> {
    let operands: Vec<&str> = line
        .trim()
        .strip_prefix("\"$RUNNER_TEMP/bin/shellcheck\" ")
        .unwrap_or("")
        .split_whitespace()
        .collect();
    files
        .iter()
        .filter(|(path, first)| is_shell_file(path, first))
        .filter(|(path, _)| !read_by(&operands, path))
        .map(|(path, _)| format!("workflows: the shell file `{path}` is read by no shellcheck"))
        .collect()
}

/// Every tracked file of the repository with its first line, read up to 256 bytes.
fn tracked_files_with_first_lines() -> Vec<(String, String)> {
    use std::io::Read;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let out = std::process::Command::new("git")
        .current_dir(&root)
        .args(["ls-files", "-z"])
        .output()
        .expect("git ls-files runs");
    assert!(out.status.success(), "git ls-files failed");
    String::from_utf8(out.stdout)
        .expect("tracked paths are UTF-8")
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(|path| {
            let mut head = Vec::new();
            if let Ok(file) = fs::File::open(root.join(path)) {
                drop(file.take(256).read_to_end(&mut head));
            }
            let text = String::from_utf8_lossy(&head);
            let first = text.split('\n').next().unwrap_or("").to_string();
            (path.to_string(), first)
        })
        .collect()
}

#[test]
fn every_tracked_shell_file_is_read_by_the_workflows_shellcheck_1340() {
    let ci = read(".github/workflows/ci.yml");
    let line = WORKFLOWS_LINES_1340[SHELL_SCRIPTS_LINE_1340];
    assert!(
        ci.contains(line),
        "ci.yml carries no line `{}`",
        line.trim()
    );
    let owned = tracked_files_with_first_lines();
    let files: Vec<(&str, &str)> = owned
        .iter()
        .map(|(p, f)| (p.as_str(), f.as_str()))
        .collect();
    let errors = shell_files_unread_1340(line, &files);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // the files the line reads today are found as shell files, so the reading is not empty
    let read_now: Vec<&str> = files
        .iter()
        .filter(|(p, f)| is_shell_file(p, f))
        .map(|(p, _)| *p)
        .collect();
    assert!(read_now.contains(&"tools/ratchet/run"), "{read_now:?}");
    assert!(read_now.iter().any(|p| p.starts_with(".github/scripts/")
        && std::path::Path::new(p)
            .extension()
            .is_some_and(|ext| ext == "sh")));
    // planted: a shell file by name elsewhere, one by its `#!` line alone, one below the glob's
    // directory, each refused; a `#!` line of another language passes
    for (path, first) in [
        ("tools/new.sh", ""),
        ("tools/runner", "#!/usr/bin/env bash"),
        ("scripts/run", "#!/bin/sh -eu"),
        (".github/scripts/nested/x.sh", "#!/bin/bash"),
    ] {
        let mut planted = files.clone();
        planted.push((path, first));
        assert_eq!(
            shell_files_unread_1340(line, &planted),
            [format!(
                "workflows: the shell file `{path}` is read by no shellcheck"
            )]
        );
    }
    let mut python = files.clone();
    python.push(("tools/x", "#!/usr/bin/env python3"));
    assert_eq!(
        shell_files_unread_1340(line, &python),
        <[std::string::String; 0]>::default()
    );
    // the line without the ratchet's launcher names it
    let narrowed = line.replace(" tools/ratchet/run", "");
    assert_eq!(
        shell_files_unread_1340(&narrowed, &files),
        ["workflows: the shell file `tools/ratchet/run` is read by no shellcheck"]
    );
}

/// What one workflow grants that its jobs do not need (#1340), read for every workflow under
/// `.github/workflows/`, the node oracle judge's two among them, which the `workflows` step's
/// scanner does not read: a workflow with no top-level `permissions`, whose jobs take the
/// repository's default, or one whose top-level `permissions` is `write-all` or holds a scope at
/// `write`, grants a write to every job (the top-level key alone: a comment or a key nested under
/// another opens no block); a job whose own `permissions` is `write-all` is refused at its line;
/// and a checkout step (`uses: actions/checkout@...`) that
/// does not set `persist-credentials: false` in so many words, the key unset or `true`, leaves the
/// job's token in the configuration of the repository it checked out.
fn workflow_grant_refusals_1340(path: &str, text: &str) -> Vec<String> {
    let value = |line: &str| -> String {
        line.split('#')
            .next()
            .unwrap_or("")
            .split_once(':')
            .map_or("", |(_, v)| v)
            .trim()
            .to_string()
    };
    let mut errors = Vec::new();
    let top: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("permissions:"))
        .collect();
    match top.as_slice() {
        [] => errors.push(format!(
            "{path}: no top-level `permissions`, so every job takes the default grant"
        )),
        [line] => {
            let inline = value(line);
            let writes = if inline.is_empty() {
                block(text, 0, line.trim_end())
                    .unwrap_or_default()
                    .iter()
                    .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                    .any(|l| value(l).trim_matches(|c| c == '"' || c == '\'') == "write")
            } else {
                inline.contains("write")
            };
            if writes {
                errors.push(format!(
                    "{path}: the top-level `permissions` grants a write to every job"
                ));
            }
        }
        _ => errors.push(format!("{path}: more than one top-level `permissions`")),
    }
    // a job's own `permissions` at `write-all` grants every scope to that job
    for (at, line) in text.lines().enumerate() {
        if line.starts_with(' ')
            && line.trim_start().starts_with("permissions:")
            && value(line).trim_matches(|c| c == '"' || c == '\'') == "write-all"
        {
            errors.push(format!(
                "{path}:{}: a job's `permissions` is `write-all`",
                at + 1
            ));
        }
    }
    for (line, values) in checkouts_1340(text) {
        if values.is_empty() {
            errors.push(format!(
                "{path}:{line}: a checkout leaves `persist-credentials` unset"
            ));
        } else if values.iter().any(|v| v != "false") {
            errors.push(format!(
                "{path}:{line}: a checkout sets `persist-credentials` to `{}`",
                values.join("`, `")
            ));
        }
    }
    errors
}

/// Every checkout step of a workflow's text: the line of its `uses: actions/checkout@` (counted
/// from 1) and the values its step gives `persist-credentials`, comments set aside.
fn checkouts_1340(text: &str) -> Vec<(usize, Vec<String>)> {
    let lines: Vec<&str> = text.lines().collect();
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut found = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let bare = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if !bare.starts_with("uses: actions/checkout@") {
            continue;
        }
        // the step opens at this line's `- ` or at the nearest one above it, shallower
        let start = if trimmed.starts_with("- ") {
            at
        } else {
            (0..at)
                .rev()
                .find(|&i| {
                    lines[i].trim_start().starts_with("- ") && indent(lines[i]) < indent(line)
                })
                .unwrap_or(at)
        };
        let dash = indent(lines[start]);
        let values = lines[start + 1..]
            .iter()
            .take_while(|l| {
                let t = l.trim_start();
                t.is_empty() || t.starts_with('#') || indent(l) > dash
            })
            .chain(std::iter::once(&lines[start]))
            .map(|l| l.trim_start().trim_start_matches("- "))
            .filter(|l| l.starts_with("persist-credentials:"))
            .map(|l| {
                l["persist-credentials:".len()..]
                    .split('#')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
            .collect();
        found.push((at + 1, values));
    }
    found
}

/// Every workflow under `.github/workflows/`, with its text: the scanner step's inputs.
fn every_workflow_1340() -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut workflows: Vec<(String, String)> = fs::read_dir(root.join(".github/workflows"))
        .expect("read .github/workflows")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|e| e == "yml" || e == "yaml"))
        .map(|path| {
            let name = path.file_name().expect("a file name").to_string_lossy();
            let path = format!(".github/workflows/{name}");
            let text = read(&path);
            (path, text)
        })
        .collect();
    workflows.sort();
    workflows
}

#[test]
fn no_workflow_grants_a_write_to_every_job_or_persists_a_checkouts_credentials_1340() {
    let workflows = every_workflow_1340();
    // the judge's two workflows are read here
    for unread in JUDGE_WORKFLOWS_1340 {
        let (_, text) = workflows
            .iter()
            .find(|(path, _)| path == unread)
            .unwrap_or_else(|| panic!("{unread} is not read"));
        assert!(
            !checkouts_1340(text).is_empty(),
            "{unread}: no checkout found"
        );
    }
    assert!(workflows.len() > JUDGE_WORKFLOWS_1340.len());
    let errors: Vec<String> = workflows
        .iter()
        .flat_map(|(path, text)| workflow_grant_refusals_1340(path, text))
        .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // planted on a copy of one of the judge's workflows, each refused by its words
    let path = JUDGE_WORKFLOWS_1340[1];
    let (_, judge) = workflows.iter().find(|(p, _)| p == path).unwrap();
    let (line, _) = checkouts_1340(judge)[0];
    let persisted = "          persist-credentials: false\n";
    let unset = judge.replacen(persisted, "", 1);
    assert_eq!(
        workflow_grant_refusals_1340(path, &unset),
        [format!(
            "{path}:{line}: a checkout leaves `persist-credentials` unset"
        )]
    );
    let kept = judge.replacen(persisted, "          persist-credentials: true\n", 1);
    assert_eq!(
        workflow_grant_refusals_1340(path, &kept),
        [format!(
            "{path}:{line}: a checkout sets `persist-credentials` to `true`"
        )]
    );
    let top = "permissions:\n  contents: read\n";
    assert!(judge.contains(top));
    for grant in [
        "permissions:\n  contents: write\n",
        "permissions: # a comment\n  contents: write\n",
        "permissions:\n  contents: \"write\"\n",
        "permissions:\n  contents: read\n  issues: write # a comment\n",
        "permissions: write-all\n",
        "permissions: { contents: write }\n",
    ] {
        assert_eq!(
            workflow_grant_refusals_1340(path, &judge.replacen(top, grant, 1)),
            [format!(
                "{path}: the top-level `permissions` grants a write to every job"
            )],
            "{grant}"
        );
    }
    assert_eq!(
        workflow_grant_refusals_1340(path, &judge.replacen(top, "", 1)),
        [format!(
            "{path}: no top-level `permissions`, so every job takes the default grant"
        )]
    );
    // a read at the top, and a write a job states for itself, are not a grant to every job
    for kept in ["permissions: {}\n", "permissions: read-all\n"] {
        assert_eq!(
            workflow_grant_refusals_1340(path, &judge.replacen(top, kept, 1)),
            <[std::string::String; 0]>::default()
        );
    }
    let job =
        "permissions:\n  contents: read\n\njobs:\n  a:\n    permissions:\n      contents: write\n";
    assert_eq!(
        workflow_grant_refusals_1340(path, job),
        <[std::string::String; 0]>::default()
    );
    // a job's own `permissions` at `write-all` is refused at its line
    let all = job.replacen(
        "    permissions:\n      contents: write\n",
        "    permissions: write-all\n",
        1,
    );
    assert_eq!(
        workflow_grant_refusals_1340(path, &all),
        [format!("{path}:6: a job's `permissions` is `write-all`")]
    );
    // a line that only looks like the top-level key opens no block: a workflow whose only
    // `permissions:` is a comment or a key nested under another holds none
    for only in [
        "# permissions:\n  contents: read\n\njobs:\n  a:\n    runs-on: x\n",
        "jobs:\n  a:\n    permissions:\n      contents: read\n",
    ] {
        assert_eq!(
            workflow_grant_refusals_1340(path, only),
            [format!(
                "{path}: no top-level `permissions`, so every job takes the default grant"
            )],
            "{only}"
        );
    }
    // a checkout opened by `- uses:` with its `with:` below, the form most workflows use
    let ci = read(".github/workflows/ci.yml");
    let dash = "      - uses: actions/checkout@";
    assert!(ci.contains(dash));
    let first = checkouts_1340(&ci)
        .into_iter()
        .find(|(l, _)| ci.lines().nth(l - 1).unwrap().starts_with(dash))
        .expect("a `- uses:` checkout in ci.yml");
    assert_eq!(first.1, ["false"]);
}

/// The first gate of `BUNDLES` that section 7 of `docs/ARCH-RULES.md` does not name, or `None`.
fn first_unnamed_rules_gate(rules: &str) -> Option<String> {
    let gates: Vec<String> = BUNDLES
        .iter()
        .flat_map(|(_, gates)| gates.iter().map(|(_, gate)| (*gate).to_owned()))
        .collect();
    let section = rules::flatten(rules::section(rules, "7."));
    let bundled = rules::between(
        &section,
        "restore each:",
        "`semver` and the dependents jobs",
    );
    rules::first_missing_phrase("7.", bundled, &gates)
}

#[test]
fn the_rules_name_every_bundled_gate() {
    assert_eq!(first_unnamed_rules_gate(&rules::document()), None);
}

#[test]
fn a_bundled_gate_the_rules_do_not_name_is_named() {
    let rules = rules::document();
    let section = rules::section(&rules, "7.");
    let planted = section.replace("judge-tests", "judge");
    assert_ne!(planted, section, "the plant found no judge gate");
    let changed = rules.replacen(section, &planted, 1);
    assert_eq!(
        first_unnamed_rules_gate(&changed).as_deref(),
        Some("docs/ARCH-RULES.md section 7: the document does not read `judge-tests`")
    );
    // A gate named elsewhere in the section but not among the bundled ones is named too.
    let dropped = section.replacen("deny, ratchet", "ratchet", 1);
    assert_ne!(dropped, section, "the plant found no deny gate");
    let changed = rules.replacen(section, &dropped, 1);
    assert_eq!(
        first_unnamed_rules_gate(&changed).as_deref(),
        Some("docs/ARCH-RULES.md section 7: the document does not read `deny`")
    );
}
