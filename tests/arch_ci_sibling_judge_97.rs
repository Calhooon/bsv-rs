//! The node oracle's judge, built on beta by the judge lane and wired by the second (#97; the two-stage judge decided
//! 2026-11-10, the three design reads of 2026-11-12): what the judge rests on that a file of this
//! tree can break, read at the string level (no network, no environment).
//!
//! `tests/sibling/PIN` is one line of 40 lower-case hex digits and equals `column.json`'s
//! `sibling`; no workflow names `pull_request_target`; no job of any workflow has the id or the
//! `name:` `sibling-judge` (the check is the App's alone, reported by `sibling_judge.py report`);
//! `sibling_judge.py` imports the standard library alone and loads `sibling_harness.py` by its
//! file path, with no `sys.path` write, no `extractall` and no `download-artifact`; no
//! `include_str!`, `include_bytes!` or `include!` under `src/` or in `build.rs` names
//! `CHANGELOG.md`, a path under `docs/`, `changelog.d/` or `tests/rows/` or a `CLAUDE.md` (what
//! makes the judge's class N, words no verdict reads, a class that cannot move a verdict); and
//! `REQUIRED_ON_MAIN` of
//! `tests/arch_ci_pr_runs_the_required_set.rs` never names `sibling-judge` (the constant is the
//! tree's set, each entry a job of ci.yml, and no job of ci.yml reports the App's check; main's
//! PROTECTION names it from the minor's merge). Since the line's change (#97): the judge's line is
//! read on `main`'s history by one witness ([`THE_WITNESS`], under the name `ONE_LINE_COMMIT` at
//! stage R and in `sibling_judge.py`): one line once `main`'s history holds that commit, two
//! otherwise, a refusal where neither answer reads, never `HEAD` or a pull request's ref and never a
//! file of a tree ([`witness_refusals`]); stage R runs on pull requests into beta and main and on
//! a group of main's merge queue, and checks out the line's tip. The wiring adds:
//! `.github/workflows/sibling-run.yml` (stage R) and `.github/workflows/sibling-judge.yml` (the
//! trampoline) pinned whole, byte for byte, a failure naming the file's line, the pinned line and
//! the line found; beside the bytes each workflow's named rules ([`run_refusals`],
//! [`judge_refusals`]) say why a change matters; and across the tree the App's key expression is
//! written once (the token step), the environment `sibling-judge` and `workflow_run` in no other
//! workflow ([`tree_refusals`]; this file, which holds the trampoline's pin, is passed over and
//! builds its needle with `concat!`). Since #958's sitting [`owed_and_bound_refusals`]: `report`
//! asks beta's `owed` with no key before the mint, the mint and the post skipped only on a plain
//! `no` of an asking that succeeded, and `judge` hands `report` the run and attempt it judged.
//! Each refusal is shown
//! on a mutated text. Not read: a job whose id or name is written as an expression, an import
//! made by `__import__` or `importlib.import_module` (refused by name), an include whose path is
//! built by a macro other than `concat!`.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    fs::read_to_string(root().join(path))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
        .replace("\r\n", "\n")
}

/// The pin's file: 40 lower-case hex digits and a newline, equal to the column's `sibling`.
fn pin_refusals(pin: &str, column: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let digits = pin.strip_suffix('\n').unwrap_or("");
    if digits.len() != 40
        || !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        errors.push(format!(
            "tests/sibling/PIN is not 40 lower-case hex digits and a newline: {pin:?}"
        ));
    }
    let named = column
        .lines()
        .find_map(|l| l.trim().strip_prefix("\"sibling\": \""))
        .and_then(|rest| rest.split('"').next());
    if named != Some(digits) {
        errors.push(format!(
            "tests/sibling/column.json's `sibling` is {named:?}, the PIN {digits:?}: the column is recorded at the pin"
        ));
    }
    errors
}

/// The workflows by file name.
fn workflows() -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = fs::read_dir(root().join(".github/workflows"))
        .expect("the workflows")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| n.ends_with(".yml") || n.ends_with(".yaml"))
        .map(|n| {
            let text = read(&format!(".github/workflows/{n}"));
            (n, text)
        })
        .collect();
    out.sort();
    out
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// No workflow names `pull_request_target`, and no job has the id or `name:` `sibling-judge`.
fn workflow_refusals(file: &str, text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut in_jobs = false;
    for (number, line) in text.lines().enumerate() {
        let n = number + 1;
        let body = line.split(" #").next().unwrap_or(line);
        if !line.trim_start().starts_with('#') && body.contains("pull_request_target") {
            errors.push(format!(
                "{file}:{n} names `pull_request_target`: refused (#97)"
            ));
        }
        if indent(line) == 0 && !line.trim().is_empty() && !line.starts_with('#') {
            in_jobs = line.trim_end() == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        let trimmed = line.trim();
        if indent(line) == 2
            && trimmed.trim_end_matches(':').trim_matches(['\'', '"']) == "sibling-judge"
        {
            errors.push(format!(
                "{file}:{n} has a job with the id `sibling-judge`: no Actions job may report the App's check"
            ));
        }
        if indent(line) == 4 {
            if let Some(name) = trimmed.strip_prefix("name:") {
                if name.trim().trim_matches(['\'', '"']) == "sibling-judge" {
                    errors.push(format!(
                        "{file}:{n} has a job named `sibling-judge`: no Actions job may report the App's check"
                    ));
                }
            }
        }
    }
    errors
}

/// The standard modules `sibling_judge.py` may import, and nothing else; `sibling_harness.py` by
/// its path.
const STANDARD: &[&str] = &[
    "argparse",
    "base64",
    "datetime",
    "importlib.util",
    "io",
    "json",
    "os",
    "pathlib",
    "re",
    "shlex",
    "shutil",
    "subprocess",
    "sys",
    "tempfile",
    "time",
    "zipfile",
];

fn judge_script_refusals(source: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (number, line) in source.lines().enumerate() {
        let n = number + 1;
        let code = line.trim_start();
        let module = code
            .strip_prefix("import ")
            .map(|rest| rest.split(" as ").next().unwrap_or(rest))
            .or_else(|| {
                code.strip_prefix("from ")
                    .and_then(|rest| rest.split(" import ").next())
            });
        if let Some(module) = module {
            for one in module.split(',').map(str::trim) {
                if !STANDARD.contains(&one) {
                    errors.push(format!(
                        "sibling_judge.py:{n} imports `{one}`: the standard library alone, and sibling_harness.py by its path"
                    ));
                }
            }
        }
        for (word, why) in [
            ("__import__", "an import by name"),
            ("import_module", "an import by name"),
            (
                "extractall",
                "the artifact is read in memory by its allowlist, never extracted",
            ),
            (
                "download-artifact",
                "the artifact is taken by `gh api` alone",
            ),
        ] {
            if line.contains(word) {
                errors.push(format!("sibling_judge.py:{n} carries `{word}`: {why}"));
            }
        }
        let squeezed: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        if ["sys.path.", "sys.path=", "sys.path[", "sys.path+="]
            .iter()
            .any(|w| squeezed.contains(w))
        {
            errors.push(format!(
                "sibling_judge.py:{n} writes `sys.path`: .github/scripts is never put on it"
            ));
        }
    }
    if !source
        .contains("spec_from_file_location(\"sibling_harness\", HERE / \"sibling_harness.py\")")
    {
        errors
            .push("sibling_judge.py does not load sibling_harness.py by its file path".to_string());
    }
    errors
}

/// What an include's argument holds when it names a file of the judge's class N: `CHANGELOG.md`, a
/// path under `docs/`, a `CLAUDE.md`, a changelog entry (`changelog.d/`) or a row of the tests'
/// guide (`tests/rows/`).
const CLASS_N_NEEDLES: [&str; 5] = [
    "CHANGELOG.md",
    "docs/",
    "CLAUDE.md",
    "changelog.d/",
    "tests/rows/",
];

/// Every `include_str!`, `include_bytes!` and `include!` of a file, its argument to the closing
/// parenthesis (across lines), refused when it names `CHANGELOG.md`, `docs/`, `changelog.d/`,
/// `tests/rows/` or `CLAUDE.md` ([`CLASS_N_NEEDLES`]).
fn include_refusals(file: &str, text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for macro_name in ["include_str!", "include_bytes!", "include!"] {
        let mut from = 0;
        while let Some(at) = text[from..].find(macro_name) {
            let start = from + at;
            from = start + macro_name.len();
            let rest = &text[from..];
            let Some(open) = rest.find('(') else { continue };
            if rest[..open].trim() != "" {
                continue;
            }
            let mut depth = 0usize;
            let mut end = rest.len();
            for (i, c) in rest.char_indices().skip(open) {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end = i;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let argument = &rest[open..end];
            if CLASS_N_NEEDLES.iter().any(|w| argument.contains(w)) {
                let line = text[..start].matches('\n').count() + 1;
                errors.push(format!(
                    "{file}:{line}: {macro_name}{}) names a file of class N; words no verdict reads must stay unread by the crate",
                    argument.replace('\n', " ")
                ));
            }
        }
    }
    errors
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a directory") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `REQUIRED_ON_MAIN`'s body never names `sibling-judge`: the constant is the set ci.yml's jobs report
/// on main, and the App's check is no job's (main's protection, a setting, names it).
fn main_refusals(required_set: &str) -> Vec<String> {
    let Some(start) = required_set.find("const REQUIRED_ON_MAIN: &[&str] = &[") else {
        return vec!["no `REQUIRED_ON_MAIN` in arch_ci_pr_runs_the_required_set.rs".to_string()];
    };
    let body = &required_set[start..];
    let body = &body[..body.find("];").unwrap_or(body.len())];
    if body.contains("\"sibling-judge\"") {
        return vec![
            "REQUIRED_ON_MAIN names `sibling-judge`: no job of ci.yml reports the App's check, so the tree's set cannot name it (main's protection names it from the minor's merge)"
                .to_string(),
        ];
    }
    Vec::new()
}

/// The witness of the judge's line (#97): one line, `main`, once `main`'s history contains this
/// commit (the commit of the last prerelease of the 0.9 line, tagged `v0.9.0-beta.13`, a commit of
/// beta: a pick makes another commit, so only the minor's merge of beta's history brings it to
/// main, and no deletion in a tree takes it away), else two lines and the judge's is `beta`. Stage R
/// reads it by git, the script by GitHub's comparison, each under the name `ONE_LINE_COMMIT`.
const THE_WITNESS: &str = "d3aec0f0fbb38d6e56d51453aef24835d555f548";

/// The earlier form of the line, refused by a built case (a pick admitted on main brought the
/// script to main's tree before the merge, and a later deletion took it away): no site states it.
const FILE_PRESENCE: [&str; 3] = [
    "contains the path `.github/scripts/sibling_judge.py`",
    "LINE_PATH",
    "holds_path",
];

/// The body of `name`'s `def` in the script, to the next top-level line.
fn python_function<'a>(source: &'a str, name: &str) -> Option<&'a str> {
    let at = source.find(&format!("\ndef {name}("))? + 1;
    let rest = &source[at..];
    let end = rest[1..].find("\n\n\n").map_or(rest.len(), |e| e + 1);
    Some(&rest[..end])
}

/// The lines of stage R's step `Check out the line` (its `run:` block), trimmed.
fn line_step(run: &str) -> Vec<&str> {
    let lines: Vec<&str> = run.lines().collect();
    let Some(at) = lines
        .iter()
        .position(|l| *l == "      - name: Check out the line")
    else {
        return Vec::new();
    };
    lines[at + 1..]
        .iter()
        .take_while(|l| !l.trim_start().starts_with("- name:"))
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The two sites of the judge's line hold the witness (#97): stage R's step and `line_of` read
/// `main`'s branch (never `HEAD`, a pull request's ref or a file of a tree) against
/// `ONE_LINE_COMMIT`, carried once under that name with [`THE_WITNESS`]'s digits, and an answer
/// that names neither line ends the step or the judgement with its words: no fallback.
fn witness_refusals(run: &str, script: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let r = ".github/workflows/sibling-run.yml";
    let p = ".github/scripts/sibling_judge.py";
    for (file, text) in [(r, run), (p, script)] {
        for word in FILE_PRESENCE {
            if text.contains(word) {
                errors.push(format!("{file}: names `{word}`, the line by a file of main's tree (refused: a pick brings the file early and a deletion takes it away)"));
            }
        }
    }
    if run.contains("ls-tree") {
        errors.push(format!(
            "{r}: names `ls-tree`, the line by a file of main's tree"
        ));
    }
    // stage R: the constant once, the fetch of main's branch with the commit, the ancestry, three answers
    let assigned = format!("ONE_LINE_COMMIT={THE_WITNESS}");
    let count = run
        .lines()
        .filter(|l| l.contains("ONE_LINE_COMMIT=") || l.contains("ONE_LINE_COMMIT:"))
        .count();
    let step = line_step(run);
    if count != 1 || !step.contains(&assigned.as_str()) {
        errors.push(format!("{r}: the step `Check out the line` does not carry `{assigned}` once, the file no other"));
    }
    for want in [
        "refuse() { echo \"::error::the judge's line cannot be read: $1\"; exit 1; }",
        "git -C \"$RUNNER_TEMP/line\" -c gc.auto=0 -c maintenance.auto=false fetch -q --no-tags --filter=tree:0 \"$url\" \\",
        "+refs/heads/main:refs/line/main \"$ONE_LINE_COMMIT\" || refuse \"the fetch of refs/heads/main and $ONE_LINE_COMMIT failed\"",
        "[ \"$(git -C \"$RUNNER_TEMP/line\" rev-parse --is-shallow-repository)\" = false ] || refuse \"the repository is shallow\"",
        "rc=0",
        "git -C \"$RUNNER_TEMP/line\" merge-base --is-ancestor \"$ONE_LINE_COMMIT\" refs/line/main || rc=$?",
        "0) name=main ;;",
        "1) name=beta ;;",
        "*) refuse \"git merge-base --is-ancestor exited $rc\" ;;",
        "[[ \"$tip\" =~ ^[0-9a-f]{40}$ ]] || refuse \"the tip of $name does not read as a commit\"",
    ] {
        if !step.contains(&want) {
            errors.push(format!("{r}: the step `Check out the line` lacks `{want}` (main's history against ONE_LINE_COMMIT, three answers)"));
        }
    }
    for l in &step {
        let reads_other = [
            "refs/pull/",
            "GITHUB_REF",
            "GITHUB_SHA",
            "github.ref",
            "FETCH_HEAD",
            "origin/",
        ]
        .iter()
        .any(|w| l.contains(w));
        let reads_head =
            l.contains("HEAD") && !l.starts_with("test \"$(git -C judge rev-parse HEAD)\"");
        if reads_other || reads_head {
            errors.push(format!("{r}: the step `Check out the line` reads `{l}`: the line is read on refs/heads/main alone, never HEAD or a pull request's ref"));
        }
        let falls_back = l.contains("|| true")
            || l.contains("|| name=")
            || (l.starts_with("*)") && !l.starts_with("*) refuse "));
        if falls_back {
            errors.push(format!("{r}: the step `Check out the line` falls back (`{l}`): a line that cannot be read ends the job"));
        }
    }
    // the scratch repository is quiet and is never removed: a fetch ends by starting `git
    // maintenance run --auto --detach`, and the removal that raced its writes under `.git/objects`
    // ended the step by chance (`rm: cannot remove 'line/.git': Directory not empty`). A fetch is
    // any line that names git and the word, whatever stands before the command (an environment
    // prefix); the continuation line of the one fetch names no git. A removal is any of the words
    // below as a word of the line (`find ... -delete` and a `mv` of the repository among them;
    // never `gc`, which the fetch's own `gc.auto=0` holds); the list is not a proof: the byte pin
    // of the file is what refuses a spelling it does not read
    let scratch = "git -C \"$RUNNER_TEMP/line\" ";
    let fetches: Vec<&&str> = step
        .iter()
        .filter(|l| {
            l.contains("git ") && l.contains(" fetch ") && !l.starts_with("git -C judge fetch ")
        })
        .collect();
    if fetches.len() != 1
        || !fetches[0]
            .starts_with(format!("{scratch}-c gc.auto=0 -c maintenance.auto=false fetch ").as_str())
    {
        errors.push(format!("{r}: the step `Check out the line` does not fetch main's history once, into the scratch repository under `$RUNNER_TEMP`, with git's automatic maintenance off (`-c gc.auto=0 -c maintenance.auto=false`): {fetches:?}"));
    }
    for l in &step {
        let removes = l
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|w| {
                matches!(
                    w,
                    "rm" | "rmdir" | "unlink" | "trash" | "mv" | "delete" | "clean" | "prune"
                )
            });
        let in_the_workspace = l.contains("-C line ")
            || l.contains("-C \"line\" ")
            || l.ends_with("init -q line")
            || l.ends_with("init -q \"line\"");
        if removes || in_the_workspace {
            errors.push(format!("{r}: the step `Check out the line` removes its scratch repository or keeps it in the workspace (`{l}`): it lives under `$RUNNER_TEMP` and is left there, so no removal can end the step"));
        }
    }
    if step
        .iter()
        .filter(|l| l.starts_with("git -C \"$RUNNER_TEMP/line\" merge-base"))
        .count()
        != 1
    {
        errors.push(format!(
            "{r}: the step `Check out the line` asks the ancestry other than once"
        ));
    }
    // the script: the constant once, line_of by the comparison, its four answers, a refusal otherwise
    let constant = format!("ONE_LINE_COMMIT = \"{THE_WITNESS}\"");
    let assignments: Vec<&str> = script
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            t.starts_with("ONE_LINE_COMMIT =") || t.starts_with("ONE_LINE_COMMIT=")
        })
        .collect();
    if assignments != [constant.as_str()] {
        errors.push(format!(
            "{p}: does not carry `{constant}` once at the top level: {assignments:?}"
        ));
    }
    if !script.lines().any(|l| l == "ONE_LINE_STATUSES = {\"ahead\": \"main\", \"identical\": \"main\", \"diverged\": \"beta\", \"behind\": \"beta\"}") {
        errors.push(format!("{p}: the comparison's answers are not `ahead` and `identical` for main, `diverged` and `behind` for beta, and no other"));
    }
    match python_function(script, "line_of") {
        None => errors.push(format!("{p}: no `line_of`")),
        Some(body) => {
            // the code alone: the docstring's words (`ahead`, a pull request named to say it is
            // never read) are no read
            let code: String = body.split("\"\"\"").step_by(2).collect::<Vec<_>>().join("");
            let body = code.as_str();
            if !body.contains("gh.get(f\"repos/{repository}/compare/{ONE_LINE_COMMIT}...{MAIN}?per_page=1&page=2\")")
            {
                errors.push(format!("{p}: `line_of` does not ask GitHub's comparison of ONE_LINE_COMMIT with main's branch"));
            }
            for word in [
                "pull",
                "head_sha",
                "{head}",
                "/head",
                "merge",
                "HEAD",
                "contents/",
                "?ref=",
                "BETA",
                "MAIN if",
                "return MAIN",
                "return BETA",
            ] {
                if body.contains(word) {
                    errors.push(format!("{p}: `line_of` names `{word}`: the line is the comparison's answer on main's branch, or a refusal"));
                }
            }
            for want in [
                "    except GitHubError as error:\n        raise LineUnread(",
                "    if line is None:\n        raise LineUnread(",
            ] {
                if !body.contains(want) {
                    errors.push(format!("{p}: `line_of` does not refuse (`{}`): a failed call or another answer is no line", want.trim()));
                }
            }
        }
    }
    if !script.contains("\nclass LineUnread(GitHubError):") {
        errors.push(format!(
            "{p}: no `LineUnread`, the refusal that is never a line"
        ));
    }
    errors
}

#[test]
fn the_judges_line_is_read_by_the_witness_at_stage_r_and_in_the_script_97() {
    let run = read(".github/workflows/sibling-run.yml");
    let script = read(".github/scripts/sibling_judge.py");
    let errors = witness_refusals(&run, &script);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let old = "# The line: the judge's line is `main` if the tree at the tip of `refs/heads/main` contains the path `.github/scripts/sibling_judge.py`, else `beta`.";
    let run_plants: &[(&str, &str, String, &str)] = &[
        ("the old sentence", "jobs:\n", format!("{old}\njobs:\n"), "a file of main's tree"),
        ("main's tree read", "rc=0\n", "if [ -n \"$(git -C \"$RUNNER_TEMP/line\" ls-tree refs/line/main -- .github/scripts/sibling_judge.py)\" ]; then :; fi\n          rc=0\n".into(), "names `ls-tree`"),
        ("another commit", &format!("ONE_LINE_COMMIT={THE_WITNESS}"), "ONE_LINE_COMMIT=74826e5604fe3b3359a66473dedbe7e3d48d671a".into(), "does not carry"),
        ("the constant twice", &format!("          ONE_LINE_COMMIT={THE_WITNESS}\n"), format!("          ONE_LINE_COMMIT={THE_WITNESS}\n          ONE_LINE_COMMIT={THE_WITNESS}\n"), "does not carry"),
        ("HEAD read", "merge-base --is-ancestor \"$ONE_LINE_COMMIT\" refs/line/main", "merge-base --is-ancestor \"$ONE_LINE_COMMIT\" HEAD".into(), "never HEAD"),
        ("the merge ref read", "+refs/heads/main:refs/line/main \"$ONE_LINE_COMMIT\"", "+refs/pull/1/merge:refs/line/main \"$ONE_LINE_COMMIT\"".into(), "never HEAD or a pull request's ref"),
        ("a fallback to beta", "*) refuse \"git merge-base --is-ancestor exited $rc\" ;;", "*) name=beta ;;".into(), "falls back"),
        ("a failed fetch passed over", "|| refuse \"the fetch of refs/heads/main and $ONE_LINE_COMMIT failed\"", "|| true".into(), "falls back"),
        ("the shallow check gone", "          [ \"$(git -C \"$RUNNER_TEMP/line\" rev-parse --is-shallow-repository)\" = false ] || refuse \"the repository is shallow\"\n", String::new(), "lacks"),
        ("a refusal that does not end the job", "exit 1; }", "return 0; }".into(), "lacks"),
        ("the maintenance left on", " -c gc.auto=0 -c maintenance.auto=false fetch ", " fetch ".into(), "automatic maintenance off"),
        ("the maintenance half off", " -c gc.auto=0 -c maintenance.auto=false fetch ", " -c gc.auto=0 fetch ".into(), "automatic maintenance off"),
        ("a second fetch of the history", "          rc=0\n", "          git -C \"$RUNNER_TEMP/line\" fetch -q \"$url\"\n          rc=0\n".into(), "automatic maintenance off"),
        ("the removal put back", "          git init -q judge\n", "          rm -rf line\n          git init -q judge\n".into(), "so no removal can end the step"),
        ("the scratch removed under the temp folder", "          git init -q judge\n", "          rm -rf \"$RUNNER_TEMP/line\"\n          git init -q judge\n".into(), "so no removal can end the step"),
        ("the scratch back in the workspace", "git init -q \"$RUNNER_TEMP/line\"", "git init -q line".into(), "so no removal can end the step"),
        ("the scratch deleted by find", "          git init -q judge\n", "          find \"$RUNNER_TEMP/line\" -delete\n          git init -q judge\n".into(), "so no removal can end the step"),
        ("the scratch moved away", "          git init -q judge\n", "          mv \"$RUNNER_TEMP/line\" \"$RUNNER_TEMP/gone\"\n          git init -q judge\n".into(), "so no removal can end the step"),
        ("a second fetch behind a variable", "          rc=0\n", "          GIT_TRACE=0 git -C \"$RUNNER_TEMP/line\" fetch -q \"$url\"\n          rc=0\n".into(), "automatic maintenance off"),
        ("the scratch back in the workspace, quoted", "git init -q \"$RUNNER_TEMP/line\"", "git init -q \"line\"".into(), "so no removal can end the step"),
        ("the scratch cleaned by git", "          git init -q judge\n", "          git -C \"$RUNNER_TEMP/line\" clean -fdx\n          git init -q judge\n".into(), "so no removal can end the step"),
        ("the scratch's worktrees pruned", "          git init -q judge\n", "          git -C \"$RUNNER_TEMP/line\" worktree prune\n          git init -q judge\n".into(), "so no removal can end the step"),
        ("the ancestry asked in the workspace, quoted", "git -C \"$RUNNER_TEMP/line\" merge-base", "git -C \"line\" merge-base".into(), "so no removal can end the step"),
        ("the ancestry asked in the workspace", "git -C \"$RUNNER_TEMP/line\" merge-base", "git -C line merge-base".into(), "so no removal can end the step"),
        ("the scratch removed by rmdir", "          git init -q judge\n", "          rmdir \"$RUNNER_TEMP/line\"\n          git init -q judge\n".into(), "so no removal can end the step"),
        ("the scratch unlinked", "          git init -q judge\n", "          unlink \"$RUNNER_TEMP/line\"\n          git init -q judge\n".into(), "so no removal can end the step"),
        ("the scratch trashed", "          git init -q judge\n", "          trash \"$RUNNER_TEMP/line\"\n          git init -q judge\n".into(), "so no removal can end the step"),
    ];
    for (what, from, to, refusal) in run_plants {
        assert!(run.contains(from), "{what}: the plant's anchor is gone");
        let planted = run.replacen(from, to, 1);
        let found = witness_refusals(&planted, &script);
        assert!(
            found.iter().any(|e| e.contains(refusal)),
            "{what}: not refused as {refusal:?}: {found:?}"
        );
    }
    let script_plants: &[(&str, &str, String, &str)] = &[
        ("the old sentence", "MAIN = \"main\"\n", "LINE_PATH = \".github/scripts/sibling_judge.py\"\nMAIN = \"main\"\n".into(), "names `LINE_PATH`"),
        ("another commit", THE_WITNESS, "74826e5604fe3b3359a66473dedbe7e3d48d671a".into(), "does not carry"),
        ("a pull request's ref compared", "/compare/{ONE_LINE_COMMIT}...{MAIN}?per_page=1&page=2\")", "/compare/{ONE_LINE_COMMIT}...refs/pull/1/merge?per_page=1&page=2\")".into(), "does not ask GitHub's comparison"),
        ("behind read as one line", "\"behind\": \"beta\"}", "\"behind\": \"main\"}".into(), "the comparison's answers are not"),
        ("a failed call read as beta", "    except GitHubError as error:\n        raise LineUnread(error.status,", "    except GitHubError as error:\n        return BETA\n        raise LineUnread(error.status,".into(), "names `return BETA`"),
        ("another answer read as beta", "    if line is None:\n        raise LineUnread(", "    if line is None:\n        line = BETA\n    if line is None:\n        raise LineUnread(".into(), "names `BETA`"),
        ("the main tree read", "        answer = gh.get(f\"repos/{repository}/compare/", "        gh.get(f\"repos/{repository}/contents/x?ref=main\")\n        answer = gh.get(f\"repos/{repository}/compare/".into(), "names `contents/`"),
    ];
    for (what, from, to, refusal) in script_plants {
        assert!(script.contains(from), "{what}: the plant's anchor is gone");
        let planted = script.replacen(from, to, 1);
        let found = witness_refusals(&run, &planted);
        assert!(
            found.iter().any(|e| e.contains(refusal)),
            "{what}: not refused as {refusal:?}: {found:?}"
        );
    }
}

#[test]
fn the_pin_is_forty_hex_digits_and_the_columns_sibling_97() {
    let pin = read("tests/sibling/PIN");
    let column = read("tests/sibling/column.json");
    let errors = pin_refusals(&pin, &column);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let digits = pin.trim_end();
    for (what, planted) in [
        ("upper case", format!("{}\n", digits.to_uppercase())),
        ("no newline", digits.to_string()),
        ("39 digits", format!("{}\n", &digits[..39])),
        ("two lines", format!("{digits}\n{digits}\n")),
    ] {
        assert!(
            pin_refusals(&planted, &column)
                .iter()
                .any(|e| e.contains("not 40 lower-case hex digits")),
            "{what}: not refused"
        );
    }
    let other = column.replacen(digits, &"0".repeat(40), 1);
    assert_eq!(
        pin_refusals(&pin, &other),
        [format!("tests/sibling/column.json's `sibling` is Some(\"{}\"), the PIN \"{digits}\": the column is recorded at the pin", "0".repeat(40))]
    );
}

#[test]
fn no_workflow_names_pull_request_target_or_a_sibling_judge_job_97() {
    let mut errors = Vec::new();
    for (file, text) in workflows() {
        errors.extend(workflow_refusals(&file, &text));
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let base =
        "name: x\non:\n  pull_request:\njobs:\n  a:\n    name: a\n    runs-on: ubuntu-latest\n";
    assert!(workflow_refusals("x.yml", base).is_empty());
    let target = base.replace("  pull_request:\n", "  pull_request_target:\n");
    assert_eq!(
        workflow_refusals("x.yml", &target),
        ["x.yml:3 names `pull_request_target`: refused (#97)"]
    );
    let by_id = format!("{base}  sibling-judge:\n    runs-on: ubuntu-latest\n");
    assert_eq!(
        workflow_refusals("x.yml", &by_id),
        ["x.yml:8 has a job with the id `sibling-judge`: no Actions job may report the App's check"]
    );
    let by_name = base.replace("    name: a\n", "    name: 'sibling-judge'\n");
    assert_eq!(
        workflow_refusals("x.yml", &by_name),
        ["x.yml:6 has a job named `sibling-judge`: no Actions job may report the App's check"]
    );
    // the workflow's own name, at the top, is no job's
    let workflow_name = base.replace("name: x\n", "name: sibling-judge\n");
    assert!(workflow_refusals("x.yml", &workflow_name).is_empty());
}

#[test]
fn the_judge_imports_the_standard_library_and_the_harness_by_path_alone_97() {
    let source = read(".github/scripts/sibling_judge.py");
    let errors = judge_script_refusals(&source);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let plants = [
        ("import requests\n", "imports `requests`"),
        ("import sibling_harness\n", "imports `sibling_harness`"),
        ("from json import loads\nimport yaml\n", "imports `yaml`"),
        ("sys.path.insert(0, str(HERE))\n", "writes `sys.path`"),
        ("sys.path = [str(HERE)]\n", "writes `sys.path`"),
        ("archive.extractall(dest)\n", "carries `extractall`"),
        (
            "# uses: actions/download-artifact@v4\n",
            "carries `download-artifact`",
        ),
        ("module = __import__('json')\n", "carries `__import__`"),
    ];
    for (planted, refusal) in plants {
        let text = format!("{source}{planted}");
        assert!(
            judge_script_refusals(&text)
                .iter()
                .any(|e| e.contains(refusal)),
            "{planted:?}: not refused"
        );
    }
    let by_name = source.replace(
        "spec_from_file_location(\"sibling_harness\", HERE / \"sibling_harness.py\")",
        "spec_from_file_location(\"sibling_harness\", \"sibling_harness.py\")",
    );
    assert!(judge_script_refusals(&by_name)
        .iter()
        .any(|e| e.contains("does not load sibling_harness.py by its file path")));
}

#[test]
fn no_include_under_src_or_in_build_rs_names_a_file_of_class_n_97() {
    let mut files = vec![root().join("build.rs")];
    rust_files(&root().join("src"), &mut files);
    let mut errors = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path)
            .expect("a source")
            .replace("\r\n", "\n");
        let name = path
            .strip_prefix(root())
            .unwrap_or(path)
            .display()
            .to_string();
        errors.extend(include_refusals(&name, &text));
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert!(files.len() > 100, "the walk found {} files", files.len());
    for planted in [
        "const C: &str = include_str!(\"../CHANGELOG.md\");\n",
        "#![doc = include_str!(\n    \"../docs/ARCHITECTURE.md\"\n)]\n",
        "const B: &[u8] = include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/script/CLAUDE.md\"));\n",
        "include!(\"../docs/x.rs\");\n",
        "const F: &str = include_str!(\"../changelog.d/20261205T001500Z-a-change.md\");\n",
        "const R: &str = include_str!(\"../tests/rows/arch_ci_sibling_judge_97.md\");\n",
        "const S: &[u8] = include_bytes!(concat!(\n    env!(\"CARGO_MANIFEST_DIR\"),\n    \"/tests/rows/a.md\"\n));\n",
    ] {
        let errors = include_refusals("src/x.rs", planted);
        assert_eq!(errors.len(), 1, "{planted:?}: {errors:?}");
        assert!(errors[0].starts_with("src/x.rs:1: include"), "{errors:?}");
    }
    assert!(include_refusals(
        "src/x.rs",
        "const V: &str = include_str!(\"../tests/vectors/a.json\");\n"
    )
    .is_empty());
    // a path that holds a folder's name less its slash, or as a part of another name, is no file of
    // the class
    for kept in [
        "const V: &str = include_str!(\"../tests/vectors/rows.json\");\n",
        "const V: &str = include_str!(\"../tests/vectors/changelog.d.json\");\n",
        "const V: &str = include_str!(\"../tests/vectors/rows/a.json\");\n",
    ] {
        assert!(include_refusals("src/x.rs", kept).is_empty(), "{kept:?}");
    }
}

#[test]
fn the_trees_required_set_on_main_cannot_name_the_apps_check_97() {
    let text = read("tests/arch_ci_pr_runs_the_required_set.rs");
    assert!(main_refusals(&text).is_empty());
    let planted = text.replacen(
        "const REQUIRED_ON_MAIN: &[&str] = &[\n",
        "const REQUIRED_ON_MAIN: &[&str] = &[\n    \"sibling-judge\",\n",
        1,
    );
    assert_ne!(
        planted, text,
        "the constant's opening line is where the plant goes"
    );
    assert_eq!(
        main_refusals(&planted),
        ["REQUIRED_ON_MAIN names `sibling-judge`: no job of ci.yml reports the App's check, so the tree's set cannot name it (main's protection names it from the minor's merge)"]
    );
    // beta's set may name it, after the witnesses and the soak (the owner's word of 2026-11-12)
    let beta = text.replacen(
        "const REQUIRED_ON_BETA: &[&str] = &[\n",
        "const REQUIRED_ON_BETA: &[&str] = &[\n    \"sibling-judge\",\n",
        1,
    );
    assert!(main_refusals(&beta).is_empty());
}

// ---- The wiring (#97, the second lane): stage R and stage J, pinned whole and by named rules ----

/// The file `.github/workflows/sibling-run.yml`, byte for byte: a change to it is a change to this
/// test in the same diff (both are class J, so the judge holds them together).
const SIBLING_RUN: &str = r##"name: sibling-run
run-name: sibling-run ${{ github.event.pull_request.head.sha || github.sha }}

# The node oracle's judge, stage R (#97; tests/sibling/CLAUDE.md, "The judge"; RELEASING.md step
# 25): the one job a pull request into the line runs outside ci.yml. It builds the head's crate
# against the sibling at the head's own pin and runs the line's `sibling_harness.py raw` on it,
# with no secret, no environment and no write: it judges nothing and uploads the raw output as
# `sibling-raw`, which sibling-judge.yml, on main, reads with the line's files and reports as the
# App's check `sibling-judge`. It runs on every pull request into beta or main and on a dispatch
# (the sync's on its branch, a re-drive by hand), with no path filter and no condition but the
# upload's: a skipped stage R would be a run without an artifact. Which of those pull requests is
# owed a check is the judge's question, not this file's. A run that reached a verdict ends success
# whatever the verdict; a crate that does not build ends failure with no artifact. ci.yml's
# `sibling` stays.
# A group of main's merge queue (`merge_group`) runs the same job on the group's head, the commit
# GitHub merges: `sibling-judge` is a required check of main, and a required check that no run
# reports on a group holds the queue until its timeout. The group's branch names the pull request
# it was built for, which the stamp carries; the judge reads the rest from the run.
# The line: one line, `main`, once the history of `refs/heads/main` contains ONE_LINE_COMMIT (the
# commit of the last prerelease of the 0.9 line, a commit of beta that only the minor's merge brings
# to main), else the judge's line is `beta`; read by git in the step below, never by HEAD or a pull
# request's ref, and a line that cannot be read ends the job, never a guess.
on:
  pull_request:
    branches: [beta, main]
  merge_group:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

# keyed as ci.yml is: a newer push to the same pull request or ref cancels the run it supersedes
concurrency:
  group: sibling-run-${{ github.event_name }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  raw:
    name: raw
    runs-on: ubuntu-latest
    timeout-minutes: 15
    env:
      CARGO_TARGET_DIR: ${{ github.workspace }}/sibling-target
    steps:
      # the head itself, never the merge ref: the judge reads the head's PIN and column by its sha
      - name: Check out the head
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          ref: ${{ github.event.pull_request.head.sha || github.sha }}
          path: head
          persist-credentials: false

      # the line by the witness above: main's branch fetched with its history and no tree (never the
      # merge ref, whose second parent is the head, and never the head), the commit fetched by its
      # id, then the ancestry: 0 is one line (main), 1 is two (beta), anything else, a shallow
      # history or a failed fetch ends the job with its words. The tip of the line it names is
      # checked out by sha to `judge/`: the line's scripts run on the head's tree, the head's own
      # .github/scripts is never executed (git alone, no credential kept and no expression, so stage
      # R's steps and their expressions are those of before). The history is read in a scratch
      # repository under the runner's temp folder, where the trampoline's stands, and here fetched
      # with git's automatic maintenance off and never removed: a fetch ends by starting `git
      # maintenance run --auto --detach`, which was still writing the commit-graph under
      # `.git/objects` when this step removed the repository (`rm: cannot remove 'line/.git':
      # Directory not empty`)
      - name: Check out the line
        shell: bash
        run: |
          set -euo pipefail
          ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548
          refuse() { echo "::error::the judge's line cannot be read: $1"; exit 1; }
          url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY.git"
          git init -q "$RUNNER_TEMP/line"
          git -C "$RUNNER_TEMP/line" -c gc.auto=0 -c maintenance.auto=false fetch -q --no-tags --filter=tree:0 "$url" \
            +refs/heads/main:refs/line/main "$ONE_LINE_COMMIT" || refuse "the fetch of refs/heads/main and $ONE_LINE_COMMIT failed"
          [ "$(git -C "$RUNNER_TEMP/line" rev-parse --is-shallow-repository)" = false ] || refuse "the repository is shallow"
          rc=0
          git -C "$RUNNER_TEMP/line" merge-base --is-ancestor "$ONE_LINE_COMMIT" refs/line/main || rc=$?
          case "$rc" in
            0) name=main ;;
            1) name=beta ;;
            *) refuse "git merge-base --is-ancestor exited $rc" ;;
          esac
          if [ "$name" = main ]; then
            tip="$(git -C "$RUNNER_TEMP/line" rev-parse refs/line/main)"
          else
            tip="$(git ls-remote "$url" refs/heads/beta | cut -f1)" || refuse "the read of refs/heads/beta failed"
          fi
          [[ "$tip" =~ ^[0-9a-f]{40}$ ]] || refuse "the tip of $name does not read as a commit"
          git init -q judge
          git -C judge fetch -q --no-tags --depth 1 "$url" "$tip"
          git -C judge checkout -q --detach "$tip"
          test "$(git -C judge rev-parse HEAD)" = "$tip"
          echo "the judge's line: $name at $tip (one line once main's history holds $ONE_LINE_COMMIT)"

      # the head's pin, never the line's: a pull request that moves the pin is run at its own
      - name: Read the head's pin
        id: pin
        shell: bash
        run: |
          set -euo pipefail
          pin="$(cat head/tests/sibling/PIN)"
          printf '%s\n' "$pin" | cmp -s - head/tests/sibling/PIN
          [[ "$pin" =~ ^[0-9a-f]{40}$ ]]
          echo "sibling=$pin" >> "$GITHUB_OUTPUT"

      # the harness, the pins it reads and the nine corpora (ci.yml's `sibling` list), nothing else
      - name: Check out the sibling at the pin
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          repository: Calhooon/bsv-script-lean
          ref: ${{ steps.pin.outputs.sibling }}
          path: sibling
          persist-credentials: false
          sparse-checkout-cone-mode: false
          sparse-checkout: |
            /harness/
            /docs/PROVENANCE.md
            /corpus/seed/
            /corpus/flow/
            /corpus/arith/
            /corpus/stack/
            /corpus/crypto/
            /corpus/bytes/
            /corpus/eras/
            /corpus/gen/
            /corpus/tx/

      # the harness's own toolchain file (`harness/rust-toolchain.toml`) names 1.95.0
      - name: Install Rust
        uses: dtolnay/rust-toolchain@e2a55d2ffb04f378e9626c28d38b36d230d1e12f # v1
        with:
          toolchain: 1.95.0

      # beta's push run of ci.yml's `sibling` saves this cache; a pull request's head never does
      - name: Restore the harness's build
        uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3
        with:
          shared-key: sibling
          workspaces: sibling/harness -> ../../sibling-target
          save-if: false

      # the raw output and its stamp, then the allowlist's members alone into the upload's folder
      - name: raw
        shell: bash
        env:
          PIN: ${{ steps.pin.outputs.sibling }}
          HEAD_SHA: ${{ github.event.pull_request.head.sha || github.sha }}
          PULL_REQUEST: ${{ github.event.pull_request.number }}
        run: |
          set -euo pipefail
          test "$(git -C sibling rev-parse HEAD)" = "$PIN"
          if [ "$GITHUB_EVENT_NAME" = merge_group ]; then
            # the pull request a group of main's queue was built for, by the group's branch
            queue='^refs/heads/gh-readonly-queue/main/pr-([1-9][0-9]{0,9})-[0-9a-f]{40}$'
            [[ "$GITHUB_REF" =~ $queue ]] || { echo "::error::$GITHUB_REF is not a branch of main's merge queue"; exit 1; }
            PULL_REQUEST="${BASH_REMATCH[1]}"
          fi
          python3 -I -B judge/.github/scripts/sibling_harness.py raw --tree head --sibling sibling \
            --corpus all --scratch "$RUNNER_TEMP/sibling-scratch" --out "$RUNNER_TEMP/sibling-out" \
            --head-sha "$HEAD_SHA" --pull-request "$PULL_REQUEST"
          python3 -I -B judge/.github/scripts/sibling_judge.py members > "$RUNNER_TEMP/sibling-members.txt"
          mkdir "$RUNNER_TEMP/sibling-raw"
          while IFS= read -r name; do
            if [ -f "$RUNNER_TEMP/sibling-out/$name" ] && [ ! -L "$RUNNER_TEMP/sibling-out/$name" ]; then
              mkdir -p "$(dirname "$RUNNER_TEMP/sibling-raw/$name")"
              cp "$RUNNER_TEMP/sibling-out/$name" "$RUNNER_TEMP/sibling-raw/$name"
            fi
          done < "$RUNNER_TEMP/sibling-members.txt"

      # a re-run replaces its earlier attempt's artifact (`overwrite`); 30 days, past which no run
      # can be re-run, so a longer life serves no re-drive
      - name: Upload the raw output
        if: always()
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: sibling-raw
          path: ${{ runner.temp }}/sibling-raw
          if-no-files-found: error
          retention-days: 30
          overwrite: true
"##;

/// The file `.github/workflows/sibling-judge.yml` (the trampoline main takes by pick), byte for
/// byte.
const SIBLING_JUDGE: &str = r##"name: sibling-judge
run-name: sibling-judge ${{ github.event.workflow_run.head_sha || format('of run {0}', inputs.run_id) }}

# The node oracle's judge, stage J (#97; tests/sibling/CLAUDE.md, "The judge"; RELEASING.md step
# 25). This file is the trampoline: it holds no rule, and while the line is beta it lives on main
# and on beta byte for byte.
# It runs from main alone (each job tests the ref, and the environment `sibling-judge` admits main
# alone), checks the judge's line out to `judge/` and runs that line's `sibling_judge.py`. The
# line, one sentence: there is one line (`main`) once the history of refs/heads/main holds the
# commit ONE_LINE_COMMIT (the commit of v0.9.0-beta.13, on beta), else two (`beta`). A pick makes a
# new commit, so only the release's merge of beta's history puts it there, and nothing deleted from
# a tree takes it out. Each job reads it from the repository itself before its checkout: the
# history of refs/heads/main and the commit by its id, fetched with no tree and no credential,
# never HEAD, never a pull request's ref; ancestry answers 0 (one line) or 1 (two), and a failed
# fetch, a shallow repository or any other answer ends the job with the reader's words, never a
# fallback to either branch. The literal stands in each job under the name ONE_LINE_COMMIT, the
# name every reader of the line gives it. `judge`, holding no key,
# reads stage R's run and its artifact and writes six outputs, the run and attempt it judged among
# them; `report`, the one job holding the App's token (`bsv-rs-sibling-judge`), asks with no key
# whether a check is owed, mints the token only when the answer is not a plain `no`, hands the
# script the run judged, posts the check `sibling-judge` on the run's head and never opens the
# artifact. While the line is beta a change to this file is one sitting with the queue held: beta's
# pull request, main's pick, then the sweep and one re-judge dispatch for each open pull request;
# once the line is main it is main's pull request, then the same sweep and re-judges.
on:
  workflow_run:
    workflows: [sibling-run]
    types: [completed]
  # the re-judge of one stage R run: gh workflow run sibling-judge.yml --ref main -f run_id=<run>
  workflow_dispatch:
    inputs:
      run_id:
        description: The id of a completed sibling-run run, judged again
        required: true
        type: string

permissions:
  contents: read

# one group per judged head for an event's judgement, and one per run id for a dispatch (a hand
# re-judge, the sequencer's, the sync's): an event's judgements of a head run one at a time; a
# dispatch may run beside them, which is safe because every judgement judges the newest stage R run
# of its head (one verdict per head), and the line's strict protection bounds a slower one posting
# last. GitHub keeps one pending run per group, and a newer pending run replaces (cancels) an older
# one, so a judgement can be dropped; what recovers it: every judgement judges the newest stage R
# run of its head (sibling_judge.py's `resolve`), so the one that runs posts the verdict a dropped
# one would have, and the sweep names a head left with none, with its re-judge
concurrency:
  group: sibling-judge-${{ github.event.workflow_run.head_sha || inputs.run_id }}
  cancel-in-progress: false

jobs:
  judge:
    name: judge
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    permissions:
      actions: read
      contents: read
      pull-requests: read
    outputs:
      post: ${{ steps.judge.outputs.post }}
      conclusion: ${{ steps.judge.outputs.conclusion }}
      title: ${{ steps.judge.outputs.title }}
      text: ${{ steps.judge.outputs.text }}
      run: ${{ steps.judge.outputs.run }}
      attempt: ${{ steps.judge.outputs.attempt }}
    steps:
      # the judge's line (#97): main once main's history holds ONE_LINE_COMMIT, else beta
      - name: The judge's line
        id: line
        run: |
          set -euo pipefail
          ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548
          refuse() { echo "::error::the judge's line cannot be read: $1"; exit 1; }
          git init -q "$RUNNER_TEMP/line"
          git -C "$RUNNER_TEMP/line" fetch -q --no-tags --filter=tree:0 "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
            +refs/heads/main:refs/line/main "$ONE_LINE_COMMIT" || refuse "the fetch of refs/heads/main and $ONE_LINE_COMMIT failed"
          [ "$(git -C "$RUNNER_TEMP/line" rev-parse --is-shallow-repository)" = false ] || refuse "the repository is shallow"
          rc=0
          git -C "$RUNNER_TEMP/line" merge-base --is-ancestor "$ONE_LINE_COMMIT" refs/line/main || rc=$?
          case "$rc" in
            0) line=main ;;
            1) line=beta ;;
            *) refuse "git merge-base --is-ancestor exited $rc" ;;
          esac
          echo "the judge's line: $line (main's tip $(git -C "$RUNNER_TEMP/line" rev-parse refs/line/main); one line once main's history holds $ONE_LINE_COMMIT)"
          echo "line=$line" >> "$GITHUB_OUTPUT"

      - name: Check out the judge's line
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          ref: refs/heads/${{ steps.line.outputs.line }}
          path: judge
          fetch-depth: 0
          persist-credentials: false

      - name: Judge
        id: judge
        env:
          GH_TOKEN: ${{ github.token }}
          RUN_ID: ${{ github.event.workflow_run.id || inputs.run_id }}
          ATTEMPT: ${{ github.event.workflow_run.run_attempt }}
          REPOSITORY_ID: ${{ github.repository_id }}
          WORKFLOW_SHA: ${{ github.workflow_sha }}
        run: |
          set -euo pipefail
          [[ "$RUN_ID" =~ ^[1-9][0-9]{0,19}$ ]]
          attempt=()
          if [ -n "$ATTEMPT" ]; then attempt=(--attempt "$ATTEMPT"); fi
          python3 -I -B judge/.github/scripts/sibling_judge.py judge --judge judge --run-id "$RUN_ID" \
            "${attempt[@]}" --repository "$GITHUB_REPOSITORY" --repository-id "$REPOSITORY_ID" \
            --workflow-sha "$WORKFLOW_SHA"

  report:
    name: report
    needs: judge
    if: always() && github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    environment: sibling-judge
    permissions:
      actions: read
      contents: read
      pull-requests: read
    steps:
      # the judge's line (#97): main once main's history holds ONE_LINE_COMMIT, else beta
      - name: The judge's line
        id: line
        run: |
          set -euo pipefail
          ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548
          refuse() { echo "::error::the judge's line cannot be read: $1"; exit 1; }
          git init -q "$RUNNER_TEMP/line"
          git -C "$RUNNER_TEMP/line" fetch -q --no-tags --filter=tree:0 "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
            +refs/heads/main:refs/line/main "$ONE_LINE_COMMIT" || refuse "the fetch of refs/heads/main and $ONE_LINE_COMMIT failed"
          [ "$(git -C "$RUNNER_TEMP/line" rev-parse --is-shallow-repository)" = false ] || refuse "the repository is shallow"
          rc=0
          git -C "$RUNNER_TEMP/line" merge-base --is-ancestor "$ONE_LINE_COMMIT" refs/line/main || rc=$?
          case "$rc" in
            0) line=main ;;
            1) line=beta ;;
            *) refuse "git merge-base --is-ancestor exited $rc" ;;
          esac
          echo "the judge's line: $line (main's tip $(git -C "$RUNNER_TEMP/line" rev-parse refs/line/main); one line once main's history holds $ONE_LINE_COMMIT)"
          echo "line=$line" >> "$GITHUB_OUTPUT"

      - name: Check out the judge's line
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          ref: refs/heads/${{ steps.line.outputs.line }}
          path: judge
          fetch-depth: 0
          persist-credentials: false

      # asked with no key, before the mint: `owed=no` only where `report` would post nothing (a
      # fork's run, a decoy, no open pull request owed a check, a newer run still running). Every
      # failure of the asking is read as owed: the step may fail without ending the job, and the two
      # steps below are skipped only when it succeeded and answered a plain `no`
      - name: Is a check owed
        id: owed
        continue-on-error: true
        timeout-minutes: 3
        env:
          GH_TOKEN: ${{ github.token }}
          RUN_ID: ${{ github.event.workflow_run.id || inputs.run_id }}
          REPOSITORY_ID: ${{ github.repository_id }}
        run: |
          set -euo pipefail
          [[ "$RUN_ID" =~ ^[1-9][0-9]{0,19}$ ]]
          python3 -I -B judge/.github/scripts/sibling_judge.py owed --run-id "$RUN_ID" \
            --repository "$GITHUB_REPOSITORY" --repository-id "$REPOSITORY_ID"

      - name: Mint the App's token
        id: token
        if: steps.owed.outcome != 'success' || steps.owed.outputs.owed != 'no'
        uses: actions/create-github-app-token@64ab729a6294000f5aa4a4bc0b73d1f32bc45510 # v3.3.0
        with:
          client-id: ${{ vars.SIBLING_JUDGE_CLIENT_ID }}
          private-key: ${{ secrets.SIBLING_JUDGE_KEY }}
          permission-checks: write

      - name: Report
        if: steps.owed.outcome != 'success' || steps.owed.outputs.owed != 'no'
        env:
          GH_TOKEN: ${{ steps.token.outputs.token }}
          RUN_ID: ${{ github.event.workflow_run.id || inputs.run_id }}
          ATTEMPT: ${{ github.event.workflow_run.run_attempt }}
          REPOSITORY_ID: ${{ github.repository_id }}
          APP_ID: ${{ vars.SIBLING_JUDGE_APP_ID }}
          JUDGE_RESULT: ${{ needs.judge.result }}
          POST: ${{ needs.judge.outputs.post }}
          CONCLUSION: ${{ needs.judge.outputs.conclusion }}
          TITLE: ${{ needs.judge.outputs.title }}
          TEXT: ${{ needs.judge.outputs.text }}
          JUDGED_RUN: ${{ needs.judge.outputs.run }}
          JUDGED_ATTEMPT: ${{ needs.judge.outputs.attempt }}
          DETAILS_URL: ${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ github.run_id }}
        run: |
          set -euo pipefail
          [[ "$RUN_ID" =~ ^[1-9][0-9]{0,19}$ ]]
          attempt=()
          if [ -n "$ATTEMPT" ]; then attempt=(--attempt "$ATTEMPT"); fi
          python3 -I -B judge/.github/scripts/sibling_judge.py report --run-id "$RUN_ID" "${attempt[@]}" \
            --repository "$GITHUB_REPOSITORY" --repository-id "$REPOSITORY_ID" --app-id "$APP_ID" \
            --judge-result "$JUDGE_RESULT" --details-url "$DETAILS_URL"
"##;

/// The first difference of `found` from `pinned`, or `None` when they are equal byte for byte:
/// the file's line, the pinned line and the line found, each quoted so a space or a tab shows.
fn first_difference(file: &str, pinned: &str, found: &str) -> Option<String> {
    if found == pinned {
        return None;
    }
    let expected: Vec<&str> = pinned.split('\n').collect();
    let got: Vec<&str> = found.split('\n').collect();
    let at = got
        .iter()
        .zip(&expected)
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| got.len().min(expected.len()));
    let shown = |l: Option<&&str>| l.map_or("<end>".to_string(), |l| format!("{l:?}"));
    Some(format!(
        "{file} is not its pin byte for byte (a change to it is a change to this test in the same diff): line {}\n  expected: {}\n  found:    {}",
        at + 1,
        shown(expected.get(at)),
        shown(got.get(at))
    ))
}

/// A line's text with a trailing ` # comment` cut and the indent kept; a comment line is empty.
fn code(line: &str) -> &str {
    if line.trim_start().starts_with('#') {
        return "";
    }
    line.split(" #").next().unwrap_or(line).trim_end()
}

/// The top-level block opened by `key:`: the lines under it, comment lines dropped.
fn top_block<'a>(text: &'a str, key: &str) -> Vec<&'a str> {
    let open = format!("{key}:");
    let mut lines = text.lines().skip_while(|l| code(l) != open);
    if lines.next().is_none() {
        return Vec::new();
    }
    lines
        .map(code)
        .filter(|l| !l.is_empty())
        .take_while(|l| indent(l) > 0)
        .collect()
}

/// The jobs: (id, the job's lines, comment lines dropped), in order.
fn jobs(text: &str) -> Vec<(String, Vec<&str>)> {
    let mut out: Vec<(String, Vec<&str>)> = Vec::new();
    for line in top_block(text, "jobs") {
        if indent(line) == 2 {
            out.push((line.trim().trim_end_matches(':').to_string(), Vec::new()));
        } else if let Some((_, lines)) = out.last_mut() {
            lines.push(line);
        }
    }
    out
}

/// A job's steps: each step's lines, from its `- ` line to the next.
fn steps<'a>(job: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut out: Vec<Vec<&str>> = Vec::new();
    let mut inside = false;
    for line in job {
        if indent(line) == 4 {
            inside = line.trim() == "steps:";
            continue;
        }
        if !inside {
            continue;
        }
        if indent(line) == 6 && line.trim_start().starts_with("- ") {
            out.push(vec![*line]);
        } else if let Some(step) = out.last_mut() {
            step.push(*line);
        }
    }
    out
}

/// A step's own key (`uses`, `name`, `if`, ...) read at the step's own level.
fn step_key<'a>(step: &[&'a str], key: &str) -> Option<&'a str> {
    let open = format!("{key}:");
    step.iter().find_map(|l| {
        let k = l.trim_start().trim_start_matches("- ");
        (indent(l) <= 8)
            .then(|| k.strip_prefix(&open))
            .flatten()
            .map(str::trim)
    })
}

/// A step's `with:` input, as written.
fn with_input<'a>(step: &[&'a str], input: &str) -> Option<&'a str> {
    let open = format!("{input}:");
    step.iter()
        .find_map(|l| {
            (indent(l) == 10)
                .then(|| l.trim().strip_prefix(&open))
                .flatten()
        })
        .map(str::trim)
}

/// A job's own key at the job's level (4 spaces).
fn job_key<'a>(job: &[&'a str], key: &str) -> Option<&'a str> {
    let open = format!("{key}:");
    job.iter()
        .find_map(|l| {
            (indent(l) == 4)
                .then(|| l.trim().strip_prefix(&open))
                .flatten()
        })
        .map(str::trim)
}

/// A job's `permissions:` lines, sorted.
fn job_permissions(job: &[&str]) -> Vec<String> {
    let mut lines = job
        .iter()
        .skip_while(|l| !(indent(l) == 4 && l.trim() == "permissions:"));
    if lines.next().is_none() {
        return Vec::new();
    }
    let mut out: Vec<String> = lines
        .take_while(|l| indent(l) > 4)
        .map(|l| l.trim().to_string())
        .collect();
    out.sort();
    out
}

/// A job's block under `key:` at the job's level (4 spaces): its lines, trimmed, in order.
fn job_block(job: &[&str], key: &str) -> Vec<String> {
    let open = format!("{key}:");
    let mut lines = job
        .iter()
        .skip_while(|l| !(indent(l) == 4 && l.trim() == open));
    if lines.next().is_none() {
        return Vec::new();
    }
    lines
        .take_while(|l| indent(l) > 4)
        .map(|l| l.trim().to_string())
        .collect()
}

/// A step's `env:` entry, as written.
fn env_entry<'a>(step: &[&'a str], name: &str) -> Option<&'a str> {
    let open = format!("{name}:");
    step.iter()
        .find_map(|l| {
            (indent(l) == 10)
                .then(|| l.trim().strip_prefix(&open))
                .flatten()
        })
        .map(str::trim)
}

/// The one condition of the trampoline's steps (#958): the mint and the post are skipped only
/// when the asking succeeded and answered a plain `no`.
const OWED_IF: &str = "steps.owed.outcome != 'success' || steps.owed.outputs.owed != 'no'";

/// The judge job's six outputs, in order (#958: the run and attempt judged handed to `report`).
const JUDGE_OUTPUTS: [&str; 6] = [
    "post: ${{ steps.judge.outputs.post }}",
    "conclusion: ${{ steps.judge.outputs.conclusion }}",
    "title: ${{ steps.judge.outputs.title }}",
    "text: ${{ steps.judge.outputs.text }}",
    "run: ${{ steps.judge.outputs.run }}",
    "attempt: ${{ steps.judge.outputs.attempt }}",
];

/// The rules of #958's sitting on the trampoline's jobs: `report` asks beta's `owed`, with no
/// key, before the step that mints; the asking may fail without ending the job and is read as
/// owed unless it succeeded and answered `no`; the mint and the post carry that one condition and
/// no other step carries any; `judge` hands on the run and attempt it judged and `report` passes
/// them to the script under the names it reads.
fn owed_and_bound_refusals(file: &str, all: &[(String, Vec<&str>)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (id, job) in all {
        let steps = steps(job);
        let named = |name: &str| steps.iter().position(|s| step_key(s, "name") == Some(name));
        if id == "judge" {
            if job_block(job, "outputs") != JUDGE_OUTPUTS {
                errors.push(format!("{file}: `judge`'s outputs are not the six, the run and attempt it judged among them"));
            }
            if steps.iter().any(|s| step_key(s, "if").is_some()) {
                errors.push(format!("{file}: a step of `judge` has an `if:`"));
            }
            continue;
        }
        if id != "report" {
            continue;
        }
        let mint = steps.iter().position(|s| {
            step_key(s, "uses").is_some_and(|u| u.starts_with("actions/create-github-app-token@"))
        });
        let (Some(owed), Some(mint), Some(post)) =
            (named("Is a check owed"), mint, named("Report"))
        else {
            errors.push(format!("{file}: `report` lacks one of its three steps after the checkout: the asking (`Is a check owed`), the mint, `Report`"));
            continue;
        };
        if !(owed < mint && mint < post) {
            errors.push(format!("{file}: `report` does not ask whether a check is owed before it mints, and mint before it posts"));
        }
        for (n, step) in steps.iter().enumerate() {
            let holds_key = step
                .iter()
                .any(|l| l.contains("secrets.") || l.contains("steps.token."));
            if n < mint && holds_key {
                errors.push(format!(
                    "{file}: a step of `report` before the mint names the key or the token"
                ));
            }
            let cond = step_key(step, "if");
            let want = (n == mint || n == post).then_some(OWED_IF);
            if cond != want {
                errors.push(format!("{file}: step {} of `report` has `if: {cond:?}`; the mint and the post alone carry `{OWED_IF}` (skipped only on a plain `no` of an asking that succeeded)", n + 1));
            }
            let absorbed = step_key(step, "continue-on-error");
            if absorbed != (n == owed).then_some("true") {
                errors.push(format!("{file}: step {} of `report` has `continue-on-error: {absorbed:?}`; the asking alone may fail without ending the job (a failed asking is read as owed)", n + 1));
            }
        }
        let asking = &steps[owed];
        if step_key(asking, "id") != Some("owed")
            || env_entry(asking, "GH_TOKEN") != Some("${{ github.token }}")
            || !asking.iter().any(|l| {
                l.trim_start()
                    .starts_with("python3 -I -B judge/.github/scripts/sibling_judge.py owed ")
            })
        {
            errors.push(format!("{file}: the asking is not beta's `sibling_judge.py owed` under the job's own token with the id `owed`"));
        }
        if step_key(asking, "timeout-minutes").is_none() {
            errors.push(format!("{file}: the asking has no `timeout-minutes` (a hung asking is read as owed, never the job's end)"));
        }
        for (name, want) in [
            ("JUDGED_RUN", "${{ needs.judge.outputs.run }}"),
            ("JUDGED_ATTEMPT", "${{ needs.judge.outputs.attempt }}"),
        ] {
            if env_entry(&steps[post], name) != Some(want) {
                errors.push(format!("{file}: `Report` does not hand the script `{name}` as `{want}` (the run `judge` judged)"));
            }
        }
    }
    errors
}

/// Every `${{` inside a step's `run:` block, by its line.
fn expressions_in_run(file: &str, text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut block: Option<usize> = None;
    for (number, line) in text.lines().enumerate() {
        let n = number + 1;
        if let Some(at) = block {
            if line.trim().is_empty() || indent(line) > at {
                if line.contains("${{") {
                    errors.push(format!("{file}:{n}: an expression inside a `run:` block; it travels through `env:`"));
                }
                continue;
            }
            block = None;
        }
        let key = line.trim_start().trim_start_matches("- ");
        // a step's key sits at column 8; a job output named `run` (column 6) is no command
        let column = line.len() - key.len();
        if let Some(rest) = key.strip_prefix("run:").filter(|_| column >= 8) {
            let rest = rest.trim();
            if rest.starts_with('|') || rest.starts_with('>') {
                block = Some(indent(line));
            } else if rest.contains("${{") {
                errors.push(format!(
                    "{file}:{n}: an expression inside a `run:` line; it travels through `env:`"
                ));
            }
        }
    }
    errors
}

/// Stage R's named rules (#97: decided 2026-11-10, the design reads of 2026-11-12, the brief's
/// [b04], [b06], [b07], [b16], [b19], and lane 1's reads' R2 and row).
fn run_refusals(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let file = "sibling-run.yml";
    let on = top_block(text, "on");
    if on
        != [
            "  pull_request:",
            "    branches: [beta, main]",
            "  merge_group:",
            "    branches: [main]",
            "  workflow_dispatch:",
        ]
    {
        errors.push(format!("{file}: its triggers are not `pull_request` into beta and main (`branches` exactly `[beta, main]`), `merge_group` of main's queue (`branches` exactly `[main]`) and `workflow_dispatch` alone: {on:?}"));
    }
    if text.lines().any(|l| {
        let k = code(l).trim_start();
        k.starts_with("paths:")
            || k.starts_with("paths-ignore:")
            || k.starts_with("branches-ignore:")
    }) {
        errors.push(format!(
            "{file}: a path or branch filter; stage R runs on every pull request into beta or main"
        ));
    }
    if top_block(text, "permissions") != ["  contents: read"] {
        errors.push(format!(
            "{file}: its `permissions:` is not `contents: read` alone"
        ));
    }
    if text.lines().any(|l| code(l).contains("secrets.")) {
        errors.push(format!("{file}: names a secret; stage R holds none"));
    }
    if text
        .lines()
        .any(|l| code(l).trim_start().starts_with("environment:"))
    {
        errors.push(format!("{file}: names an environment; stage R holds none"));
    }
    if text.lines().any(|l| {
        let k = code(l).trim_start();
        k.starts_with("permissions:") && indent(l) > 0
    }) {
        errors.push(format!("{file}: a job widens `permissions:`"));
    }
    let all = jobs(text);
    let ids: Vec<&str> = all.iter().map(|(id, _)| id.as_str()).collect();
    if ids != ["raw"] {
        errors.push(format!("{file}: its one job is not `raw` (the context `sibling` is ci.yml's job's alone): {ids:?}"));
    }
    let mut ifs = 0;
    for (id, job) in &all {
        if job_key(job, "timeout-minutes").is_none() {
            errors.push(format!("{file}: job `{id}` has no `timeout-minutes`"));
        }
        if job_key(job, "if").is_some() {
            errors.push(format!(
                "{file}: job `{id}` has an `if:`; a skipped stage R is a run without an artifact"
            ));
        }
        if job_key(job, "name").is_some_and(|n| n.trim_matches(['\'', '"']) == "sibling") {
            errors.push(format!(
                "{file}: job `{id}` is named `sibling`, ci.yml's job's context"
            ));
        }
        for step in steps(job) {
            let uses = step_key(&step, "uses").unwrap_or("");
            if let Some(cond) = step_key(&step, "if") {
                ifs += 1;
                if !uses.starts_with("actions/upload-artifact@") || cond != "always()" {
                    errors.push(format!("{file}: a step has `if: {cond}`; the upload's `always()` is the one condition"));
                }
            }
            if uses.starts_with("actions/checkout@") {
                if with_input(&step, "persist-credentials") != Some("false") {
                    errors.push(format!("{file}: a checkout keeps its credentials (`persist-credentials: false` on every checkout)"));
                }
                let checkout_ref = with_input(&step, "ref");
                let head_ref = "${{ github.event.pull_request.head.sha || github.sha }}";
                match with_input(&step, "path") {
                    Some("head") if checkout_ref != Some(head_ref) => {
                        errors.push(format!("{file}: the head is not checked out by `github.event.pull_request.head.sha || github.sha` (never the merge ref)"));
                    }
                    Some("judge") => {
                        errors.push(format!("{file}: `judge/` is not the line's checkout (the step `Check out the line` makes it from the tip it found, by sha; no checkout action names a branch for it)"));
                    }
                    _ => {}
                }
            }
            if uses.starts_with("Swatinem/rust-cache@")
                && with_input(&step, "save-if") != Some("false")
            {
                errors.push(format!("{file}: the cache step saves (`save-if: false`: a pull request's head never writes beta's cache)"));
            }
            if uses.starts_with("actions/upload-artifact@") {
                for (input, want) in [
                    ("name", "sibling-raw"),
                    ("if-no-files-found", "error"),
                    ("retention-days", "30"),
                    ("overwrite", "true"),
                ] {
                    if with_input(&step, input) != Some(want) {
                        errors.push(format!("{file}: the upload's `{input}` is not `{want}`"));
                    }
                }
            }
        }
    }
    if ifs != 1 {
        errors.push(format!(
            "{file}: {ifs} steps carry an `if:`; the upload's `always()` is the one"
        ));
    }
    let lines: Vec<&str> = text.lines().map(code).collect();
    if !lines
        .iter()
        .any(|l| l.contains("pin=\"$(cat head/tests/sibling/PIN)\""))
    {
        errors.push(format!(
            "{file}: the pin is not read from the head's tests/sibling/PIN"
        ));
    }
    if !lines.iter().any(|l| {
        l.trim_start()
            .starts_with("python3 -I -B judge/.github/scripts/sibling_harness.py raw --tree head ")
    }) {
        errors.push(format!("{file}: stage R does not run the line's harness (`judge/`) on the head's tree under `python3 -I -B`"));
    }
    if !text
        .lines()
        .any(|l| l.starts_with("# The line: ") && l.contains("ONE_LINE_COMMIT"))
    {
        errors.push(format!(
            "{file}: the line's witness is not stated (`# The line: ` naming ONE_LINE_COMMIT)"
        ));
    }
    for want in [
        "+refs/heads/main:refs/line/main \"$ONE_LINE_COMMIT\" || refuse \"the fetch of refs/heads/main and $ONE_LINE_COMMIT failed\"",
        "git -C judge checkout -q --detach \"$tip\"",
        "test \"$(git -C judge rev-parse HEAD)\" = \"$tip\"",
    ] {
        if !lines.iter().any(|l| l.trim() == want) {
            errors.push(format!(
                "{file}: `judge/` is not the line's checkout (no line `{want}` in the step that finds the line)"
            ));
        }
    }
    for (n, l) in lines.iter().enumerate() {
        if l.contains(".github/scripts/") && !l.contains("judge/.github/scripts/") {
            errors.push(format!(
                "{file}:{}: runs a script outside the line's `judge/` checkout: {}",
                n + 1,
                l.trim()
            ));
        }
    }
    errors.extend(expressions_in_run(file, text));
    errors
}

/// Stage J's named rules (#97: the brief's [b02], [b14], [b15]).
fn judge_refusals(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let file = "sibling-judge.yml";
    let on = top_block(text, "on");
    let triggers: Vec<&str> = on.iter().filter(|l| indent(l) == 2).copied().collect();
    if triggers != ["  workflow_run:", "  workflow_dispatch:"]
        || !on.contains(&"    workflows: [sibling-run]")
        || !on.contains(&"    types: [completed]")
        || !on.contains(&"      run_id:")
    {
        errors.push(format!("{file}: its triggers are not a `workflow_run` of `sibling-run` (`types: [completed]`) and a dispatch with `run_id`: {on:?}"));
    }
    if top_block(text, "permissions") != ["  contents: read"] {
        errors.push(format!(
            "{file}: its `permissions:` is not `contents: read` alone"
        ));
    }
    let concurrency = top_block(text, "concurrency");
    if !concurrency.iter().any(|l| {
        l.trim().starts_with(
            "group: sibling-judge-${{ github.event.workflow_run.head_sha || inputs.run_id }}",
        )
    }) || !concurrency.contains(&"  cancel-in-progress: false")
    {
        errors.push(format!("{file}: its concurrency is not one group per judged head with `cancel-in-progress: false`"));
    }
    let all = jobs(text);
    let ids: Vec<&str> = all.iter().map(|(id, _)| id.as_str()).collect();
    if ids != ["judge", "report"] {
        errors.push(format!(
            "{file}: its jobs are not `judge` and `report`: {ids:?}"
        ));
    }
    let reads = ["actions: read", "contents: read", "pull-requests: read"];
    for (id, job) in &all {
        let want_if = if id == "report" {
            "always() && github.ref == 'refs/heads/main'"
        } else {
            "github.ref == 'refs/heads/main'"
        };
        if job_key(job, "if") != Some(want_if) {
            errors.push(format!(
                "{file}: job `{id}` does not test the ref (`if: {want_if}`)"
            ));
        }
        if job_key(job, "runs-on") != Some("ubuntu-latest") {
            errors.push(format!(
                "{file}: job `{id}` does not run on `ubuntu-latest`"
            ));
        }
        if job_key(job, "timeout-minutes").is_none() {
            errors.push(format!("{file}: job `{id}` has no `timeout-minutes`"));
        }
        if job_permissions(job) != reads {
            errors.push(format!(
                "{file}: job `{id}`'s `permissions:` is not the three reads"
            ));
        }
        let environment = job_key(job, "environment");
        match (id.as_str(), environment) {
            ("report", Some("sibling-judge")) | ("judge", None) => {}
            _ => errors.push(format!("{file}: job `{id}` has the environment {environment:?}; `sibling-judge` is `report`'s alone")),
        }
        if id == "report" && job_key(job, "needs") != Some("judge") {
            errors.push(format!("{file}: `report` does not need `judge`"));
        }
        if id == "judge" && job.iter().any(|l| l.contains("secrets.")) {
            errors.push(format!("{file}: `judge` names a secret; it holds no key"));
        }
        let mut checkouts = 0;
        for step in steps(job) {
            let uses = step_key(&step, "uses").unwrap_or("");
            if uses.starts_with("actions/checkout@") {
                checkouts += 1;
                for (input, want) in [
                    ("ref", LINE_REF),
                    ("path", "judge"),
                    ("fetch-depth", "0"),
                    ("persist-credentials", "false"),
                ] {
                    if with_input(&step, input) != Some(want) {
                        errors.push(format!(
                            "{file}: job `{id}`'s checkout `{input}` is not `{want}`"
                        ));
                    }
                }
            }
            if uses.contains("cache") || with_input(&step, "cache").is_some() {
                errors.push(format!("{file}: job `{id}` restores a cache"));
            }
            if uses.starts_with("actions/create-github-app-token@") {
                if id != "report" {
                    errors.push(format!(
                        "{file}: job `{id}` mints the App's token; `report` alone does"
                    ));
                }
                let inputs: Vec<&str> = step
                    .iter()
                    .filter(|l| indent(l) == 10)
                    .map(|l| l.trim())
                    .collect();
                if inputs
                    != [
                        "client-id: ${{ vars.SIBLING_JUDGE_CLIENT_ID }}",
                        concat!("private-key: ${{ secrets.", "SIBLING_JUDGE_KEY }}"),
                        "permission-checks: write",
                    ]
                {
                    errors.push(format!("{file}: the token step's inputs are not the App's client id, its key and `permission-checks: write` alone: {inputs:?}"));
                }
            }
        }
        if checkouts != 1 {
            errors.push(format!(
                "{file}: job `{id}` has {checkouts} checkouts; one of the judge's line, to `judge/`"
            ));
        }
    }
    let runs: Vec<&str> = text
        .lines()
        .map(code)
        .filter(|l| l.contains("sibling_judge.py") || l.contains("sibling_harness.py"))
        .collect();
    let judge = runs
        .iter()
        .filter(|l| {
            l.trim_start()
                .starts_with("python3 -I -B judge/.github/scripts/sibling_judge.py judge ")
        })
        .count();
    let report = runs
        .iter()
        .filter(|l| {
            l.trim_start()
                .starts_with("python3 -I -B judge/.github/scripts/sibling_judge.py report ")
        })
        .count();
    let owed = runs
        .iter()
        .filter(|l| {
            l.trim_start()
                .starts_with("python3 -I -B judge/.github/scripts/sibling_judge.py owed ")
        })
        .count();
    if (judge, report, owed, runs.len()) != (1, 1, 1, 3) {
        errors.push(format!("{file}: the three commands are not beta's `sibling_judge.py judge`, `owed` and `report` under `python3 -I -B` from `judge/`: {runs:?}"));
    }
    errors.extend(owed_and_bound_refusals(file, &all));
    errors.extend(expressions_in_run(file, text));
    errors
}

/// The checkout's ref in both jobs of the trampoline (#97): the line the job's own step names.
const LINE_REF: &str = "refs/heads/${{ steps.line.outputs.line }}";

/// The commit whose presence in the history of refs/heads/main makes one line (#97): the commit
/// of v0.9.0-beta.13, on beta. A pick makes a new commit, so no landing but the release's merge
/// of beta's history puts it there, and nothing deleted from a tree takes it out. Every reader of
/// the line names it `ONE_LINE_COMMIT` and holds this value.
const ONE_LINE_COMMIT: &str = "d3aec0f0fbb38d6e56d51453aef24835d555f548";

/// The line's sentence, as each job of the trampoline runs it (#97): one line (`main`) once the
/// history of refs/heads/main holds `ONE_LINE_COMMIT`, else two (`beta`). The history of
/// refs/heads/main and the commit by its id fetched from the repository itself, with no tree and
/// no credential, never HEAD and never a pull request's ref; ancestry answers 0 or 1, and a failed
/// fetch, a shallow repository or any other answer refuses with the reader's words, never a
/// fallback to either branch.
const LINE_RUN: [&str; 17] = [
    "set -euo pipefail",
    "ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548",
    "refuse() { echo \"::error::the judge's line cannot be read: $1\"; exit 1; }",
    "git init -q \"$RUNNER_TEMP/line\"",
    "git -C \"$RUNNER_TEMP/line\" fetch -q --no-tags --filter=tree:0 \"$GITHUB_SERVER_URL/$GITHUB_REPOSITORY\" \\",
    "  +refs/heads/main:refs/line/main \"$ONE_LINE_COMMIT\" || refuse \"the fetch of refs/heads/main and $ONE_LINE_COMMIT failed\"",
    "[ \"$(git -C \"$RUNNER_TEMP/line\" rev-parse --is-shallow-repository)\" = false ] || refuse \"the repository is shallow\"",
    "rc=0",
    "git -C \"$RUNNER_TEMP/line\" merge-base --is-ancestor \"$ONE_LINE_COMMIT\" refs/line/main || rc=$?",
    "case \"$rc\" in",
    "  0) line=main ;;",
    "  1) line=beta ;;",
    "  *) refuse \"git merge-base --is-ancestor exited $rc\" ;;",
    "esac",
    "echo \"the judge's line: $line (main's tip $(git -C \"$RUNNER_TEMP/line\" rev-parse refs/line/main); one line once main's history holds $ONE_LINE_COMMIT)\"",
    "echo \"line=$line\" >> \"$GITHUB_OUTPUT\"",
    "",
];

/// A step's `run: |` block: its lines below the key, the step's indent and two more cut.
fn run_block(step: &[&str]) -> Vec<String> {
    let Some(at) = step
        .iter()
        .position(|l| indent(l) == 8 && l.trim() == "run: |")
    else {
        return Vec::new();
    };
    let mut lines: Vec<String> = step[at + 1..]
        .iter()
        .take_while(|l| indent(l) >= 10)
        .map(|l| l.get(10..).unwrap_or("").to_string())
        .collect();
    lines.push(String::new());
    lines
}

/// The trampoline checks out the judge's line (#97, the comment of 2026-12-01 and the three
/// design reads after it): in each job the step before the checkout is the line's, computing the
/// one sentence and nothing else, and the checkout takes the ref that step names and no other.
fn line_refusals(text: &str) -> Vec<String> {
    let file = "sibling-judge.yml";
    let mut errors = Vec::new();
    let all = jobs(text);
    for want in ["judge", "report"] {
        let Some((_, job)) = all.iter().find(|(id, _)| id == want) else {
            errors.push(format!("{file}: no job `{want}`"));
            continue;
        };
        let steps = steps(job);
        let Some(checkout) = steps
            .iter()
            .position(|s| step_key(s, "uses").is_some_and(|u| u.starts_with("actions/checkout@")))
        else {
            errors.push(format!("{file}: job `{want}` checks nothing out"));
            continue;
        };
        if checkout != 1 {
            errors.push(format!("{file}: job `{want}` has {checkout} steps before its checkout; the line's step alone"));
            continue;
        }
        let line = &steps[0];
        if step_key(line, "name") != Some("The judge's line")
            || step_key(line, "id") != Some("line")
        {
            errors.push(format!("{file}: job `{want}`'s step before the checkout is not `The judge's line` with the id `line`"));
        }
        for key in [
            "uses",
            "with",
            "env",
            "if",
            "continue-on-error",
            "shell",
            "working-directory",
        ] {
            if step_key(line, key).is_some() {
                errors.push(format!("{file}: job `{want}`'s line step has `{key}:`; it runs the sentence alone, reading nothing it is handed"));
            }
        }
        if run_block(line) != LINE_RUN {
            errors.push(format!(
                "{file}: job `{want}`'s line step does not run the line's sentence: {:?}",
                run_block(line)
            ));
        }
        if with_input(&steps[checkout], "ref") != Some(LINE_REF) {
            errors.push(format!(
                "{file}: job `{want}`'s checkout `ref` is not the line's, `{LINE_REF}`"
            ));
        }
    }
    errors
}

/// Every line of the trampoline's code (comments cut) that names `beta`: the sentence's answer for
/// two lines alone (`1) line=beta ;;`), once in each job, and `refs/heads/beta` nowhere (#97).
fn beta_refusals(text: &str) -> Vec<String> {
    let file = "sibling-judge.yml";
    let fallback = LINE_RUN[11].trim();
    let mut errors = Vec::new();
    let mut fallbacks = 0;
    for (n, line) in text.lines().enumerate() {
        let line = code(line);
        if line.contains("refs/heads/beta") {
            errors.push(format!(
                "{file}:{}: names `refs/heads/beta`: {}",
                n + 1,
                line.trim()
            ));
        } else if line.contains("beta") {
            if line.trim() == fallback {
                fallbacks += 1;
            } else {
                errors.push(format!(
                    "{file}:{}: names beta outside the line's answer for two lines: {}",
                    n + 1,
                    line.trim()
                ));
            }
        }
    }
    if fallbacks != 2 {
        errors.push(format!(
            "{file}: the line's answer for two lines is written {fallbacks} times; once in each job"
        ));
    }
    errors
}

/// Every assignment of `ONE_LINE_COMMIT` in one text (`ONE_LINE_COMMIT=<v>`, `ONE_LINE_COMMIT: <v>`,
/// `ONE_LINE_COMMIT = "<v>"`), with its line number and the value read: forty lower-case hex
/// digits, or the text that stands there. A use (`$ONE_LINE_COMMIT`, `"$ONE_LINE_COMMIT"`) is no
/// assignment.
fn one_line_assignments(text: &str) -> Vec<(usize, String)> {
    let name = "ONE_LINE_COMMIT";
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let mut from = 0;
        while let Some(at) = line[from..].find(name) {
            let start = from + at;
            from = start + name.len();
            if line[..start].ends_with('$') || line[..start].ends_with("${") {
                continue;
            }
            let rest = line[from..].trim_start();
            let Some(rest) = rest.strip_prefix('=').or_else(|| rest.strip_prefix(':')) else {
                continue;
            };
            let rest = rest.trim_start().trim_start_matches(['"', '\'']);
            let value: String = rest
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
                .collect();
            found.push((n + 1, value));
        }
    }
    found
}

/// The line's constant is one value wherever it stands under `.github/` (#97): every assignment
/// of `ONE_LINE_COMMIT` holds `ONE_LINE_COMMIT`'s forty digits, and the trampoline holds it in
/// each job.
fn one_line_refusals(files: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    for (path, text) in files {
        let found = one_line_assignments(text);
        for (n, value) in &found {
            if value != ONE_LINE_COMMIT {
                errors.push(format!(
                    "{path}:{n}: ONE_LINE_COMMIT is `{value}`; the line's commit is {ONE_LINE_COMMIT}, the same at every reader"
                ));
            }
        }
        if path == ".github/workflows/sibling-judge.yml" && found.len() != 2 {
            errors.push(format!(
                "{path}: ONE_LINE_COMMIT is assigned {} times; once in each job",
                found.len()
            ));
        }
    }
    errors
}

/// Every file under `.github/`, its path from the tree's root and its text (a file that is no
/// text skipped).
fn github_files() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut paths = Vec::new();
    tree_files(&root.join(".github"), &mut paths);
    paths.sort();
    paths
        .into_iter()
        .filter_map(|p| {
            let text = fs::read_to_string(&p).ok()?;
            let rel = p
                .strip_prefix(root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            Some((rel, text))
        })
        .collect()
}

/// Every file of the tree, `.git` and every `target` folder aside.
fn tree_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a directory") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if path.is_dir() {
            if name != ".git" && name != "target" {
                tree_files(&path, out);
            }
        } else {
            out.push(path);
        }
    }
}

/// Across the tree: the key's expression once (the token step; this file holds the trampoline's pin
/// and builds its needle with `concat!`), the environment `sibling-judge` in no other workflow, and
/// `workflow_run` in no other workflow.
fn tree_refusals(workflows: &[(String, String)], texts: &[(String, String)]) -> Vec<String> {
    let mut errors = Vec::new();
    let key = concat!("secrets.", "SIBLING_JUDGE_KEY");
    let found: Vec<String> = texts
        .iter()
        .filter(|(name, _)| name != "tests/arch_ci_sibling_judge_97.rs")
        .flat_map(|(name, text)| {
            text.lines()
                .enumerate()
                .filter(|(_, l)| l.contains(key))
                .map(move |(n, _)| format!("{name}:{}", n + 1))
        })
        .collect();
    if found.len() != 1 || !found[0].starts_with(".github/workflows/sibling-judge.yml:") {
        errors.push(format!("the App's key is named {} times in the tree, where the token step alone names it: {found:?}", found.len()));
    }
    for (file, text) in workflows {
        if file == "sibling-judge.yml" {
            continue;
        }
        let lines: Vec<&str> = text.lines().map(code).collect();
        for (n, l) in lines.iter().enumerate() {
            let k = l.trim_start();
            let named = k
                .strip_prefix("environment:")
                .is_some_and(|v| v.contains("sibling-judge"))
                || (k == "environment:"
                    && lines[n + 1..]
                        .iter()
                        .find(|l| !l.trim().is_empty())
                        .is_some_and(|l| l.contains("sibling-judge")));
            if named {
                errors.push(format!("{file}:{}: names the environment `sibling-judge`, sibling-judge.yml's `report`'s alone", n + 1));
            }
            if l.contains("workflow_run") {
                errors.push(format!(
                    "{file}:{}: names `workflow_run`; the trampoline alone is started by one",
                    n + 1
                ));
            }
        }
    }
    errors
}

#[test]
fn the_two_workflows_of_the_judge_are_pinned_whole_97() {
    let run = read(".github/workflows/sibling-run.yml");
    let judge = read(".github/workflows/sibling-judge.yml");
    let errors: Vec<String> = [
        first_difference(".github/workflows/sibling-run.yml", SIBLING_RUN, &run),
        first_difference(".github/workflows/sibling-judge.yml", SIBLING_JUDGE, &judge),
    ]
    .into_iter()
    .flatten()
    .collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let planted = judge.replacen("timeout-minutes: 10", "timeout-minutes: 11", 1);
    assert_eq!(
        first_difference(".github/workflows/sibling-judge.yml", SIBLING_JUDGE, &planted).as_deref(),
        Some(".github/workflows/sibling-judge.yml is not its pin byte for byte (a change to it is a change to this test in the same diff): line 57\n  expected: \"    timeout-minutes: 10\"\n  found:    \"    timeout-minutes: 11\"")
    );
    let shorter = run.trim_end_matches('\n');
    assert!(
        first_difference(".github/workflows/sibling-run.yml", SIBLING_RUN, shorter).is_some_and(
            |e| e.contains("found:    <end>")
                || e.contains("found:    \"\"")
                || e.contains("expected: \"\"")
        )
    );
}

#[test]
fn stage_r_holds_its_named_rules_97() {
    let text = read(".github/workflows/sibling-run.yml");
    let errors = run_refusals(&text);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let head_ref = "          ref: ${{ github.event.pull_request.head.sha || github.sha }}\n";
    let plants: &[(&str, &str, String, &str)] = &[
        ("a path filter", "    branches: [beta, main]\n", "    branches: [beta, main]\n    paths: ['src/**']\n".into(), "a path or branch filter"),
        ("a push trigger", "  workflow_dispatch:\n", "  workflow_dispatch:\n  push:\n".into(), "its triggers are not"),
        ("into beta alone", "    branches: [beta, main]\n", "    branches: [beta]\n".into(), "its triggers are not"),
        ("into main alone", "    branches: [beta, main]\n", "    branches: [main]\n".into(), "its triggers are not"),
        ("into a third branch", "    branches: [beta, main]\n", "    branches: [beta, main, other]\n".into(), "its triggers are not"),
        ("no merge group", "  merge_group:\n    branches: [main]\n", "".into(), "its triggers are not"),
        ("a group of beta's queue", "  merge_group:\n    branches: [main]\n", "  merge_group:\n    branches: [beta, main]\n".into(), "its triggers are not"),
        ("a group of any queue", "  merge_group:\n    branches: [main]\n", "  merge_group:\n".into(), "its triggers are not"),
        ("a checkout of beta by name", "      # the head's pin, never the line's", "      - name: Check out beta\n        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n        with:\n          ref: refs/heads/beta\n          path: judge\n          persist-credentials: false\n\n      # the head's pin, never the line's".into(), "is not the line's checkout"),
        ("the tip unchecked", "          test \"$(git -C judge rev-parse HEAD)\" = \"$tip\"\n", "".into(), "is not the line's checkout"),
        ("main's history unread", "+refs/heads/main:refs/line/main", "+refs/heads/beta:refs/line/main".into(), "is not the line's checkout"),
        ("the line's witness unstated", "# The line: one line", "# The line, once: one line".into(), "the line's witness is not stated"),
        ("the head's script named", "          git init -q judge\n", "          python3 head/.github/scripts/x.py\n          git init -q judge\n".into(), "runs a script outside"),
        ("permissions widened", "permissions:\n  contents: read\n", "permissions:\n  contents: write\n".into(), "is not `contents: read` alone"),
        ("a job's permissions", "    timeout-minutes: 15\n", "    timeout-minutes: 15\n    permissions:\n      contents: read\n".into(), "a job widens"),
        ("a secret", "          PULL_REQUEST: ${{ github.event.pull_request.number }}\n", "          PULL_REQUEST: ${{ github.event.pull_request.number }}\n          T: ${{ secrets.X }}\n".into(), "names a secret"),
        ("an environment", "    timeout-minutes: 15\n", "    timeout-minutes: 15\n    environment: sibling-judge\n".into(), "names an environment"),
        ("credentials kept", "          path: head\n          persist-credentials: false\n", "          path: head\n          persist-credentials: true\n".into(), "keeps its credentials"),
        ("the merge ref", head_ref, "          ref: ${{ github.ref }}\n".into(), "never the merge ref"),
        ("beta's pin", "pin=\"$(cat head/tests/sibling/PIN)\"", "pin=\"$(cat judge/tests/sibling/PIN)\"".into(), "the pin is not read from the head's"),
        ("the cache saves", "          save-if: false\n", "          save-if: true\n".into(), "the cache step saves"),
        ("the job named sibling", "  raw:\n    name: raw\n", "  sibling:\n    name: sibling\n".into(), "its one job is not `raw`"),
        ("a second job", "jobs:\n", "jobs:\n  other:\n    runs-on: ubuntu-latest\n    timeout-minutes: 1\n".into(), "its one job is not `raw`"),
        ("a job condition", "    timeout-minutes: 15\n", "    timeout-minutes: 15\n    if: github.event.pull_request.draft == false\n".into(), "has an `if:`"),
        ("a step condition", "      - name: raw\n", "      - name: raw\n        if: github.event_name == 'pull_request'\n".into(), "the upload's `always()` is the one condition"),
        ("the upload's condition", "        if: always()\n", "        if: success()\n".into(), "the upload's `always()` is the one condition"),
        ("the upload renamed", "          name: sibling-raw\n", "          name: raw\n".into(), "the upload's `name` is not `sibling-raw`"),
        ("no files allowed", "          if-no-files-found: error\n", "          if-no-files-found: warn\n".into(), "the upload's `if-no-files-found`"),
        ("a longer life", "          retention-days: 30\n", "          retention-days: 90\n".into(), "the upload's `retention-days`"),
        ("no overwrite", "          overwrite: true\n", "".into(), "the upload's `overwrite`"),
        ("no timeout", "    timeout-minutes: 15\n", "".into(), "has no `timeout-minutes`"),
        ("the head's harness", "python3 -I -B judge/.github/scripts/sibling_harness.py raw --tree head", "python3 -I -B head/.github/scripts/sibling_harness.py raw --tree head".into(), "does not run the line's harness"),
        ("not isolated", "python3 -I -B judge/.github/scripts/sibling_harness.py raw", "python3 -B judge/.github/scripts/sibling_harness.py raw".into(), "does not run the line's harness"),
        ("the head's member list", "python3 -I -B judge/.github/scripts/sibling_judge.py members", "python3 -I -B head/.github/scripts/sibling_judge.py members".into(), "runs a script outside the line's"),
        ("an expression in run", "          test \"$(git -C sibling rev-parse HEAD)\" = \"$PIN\"\n", "          test \"$(git -C sibling rev-parse HEAD)\" = \"${{ steps.pin.outputs.sibling }}\"\n".into(), "an expression inside a `run:` block"),
    ];
    for (what, from, to, refusal) in plants {
        assert!(text.contains(from), "{what}: the plant's anchor is gone");
        let planted = text.replacen(from, to, 1);
        assert!(
            run_refusals(&planted).iter().any(|e| e.contains(refusal)),
            "{what}: not refused as {refusal:?}: {:?}",
            run_refusals(&planted)
        );
    }
}

#[test]
fn stage_j_holds_its_named_rules_97() {
    let text = read(".github/workflows/sibling-judge.yml");
    let errors = judge_refusals(&text);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let key_line = concat!(
        "          private-key: ${{ secrets.",
        "SIBLING_JUDGE_KEY }}\n"
    );
    let client_line = "          client-id: ${{ vars.SIBLING_JUDGE_CLIENT_ID }}\n";
    let plants: &[(&str, &str, String, &str)] = &[
        ("a pull_request trigger", "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n".into(), "its triggers are not"),
        ("every conclusion's event", "    types: [completed]\n", "    types: [requested, completed]\n".into(), "its triggers are not"),
        ("another workflow's run", "    workflows: [sibling-run]\n", "    workflows: [CI]\n".into(), "its triggers are not"),
        ("the judge off main", "    if: github.ref == 'refs/heads/main'\n", "    if: true\n".into(), "job `judge` does not test the ref"),
        ("the report off main", "    if: always() && github.ref == 'refs/heads/main'\n", "    if: always()\n".into(), "job `report` does not test the ref"),
        ("the environment on judge", "    timeout-minutes: 10\n    permissions:\n", "    timeout-minutes: 10\n    environment: sibling-judge\n    permissions:\n".into(), "job `judge` has the environment"),
        ("no environment on report", "    environment: sibling-judge\n", "".into(), "job `report` has the environment None"),
        ("a secret in judge", "          GH_TOKEN: ${{ github.token }}\n", "          GH_TOKEN: ${{ secrets.SIBLING_JUDGE_KEY }}\n".into(), "`judge` names a secret"),
        ("one group for every head", "  group: sibling-judge-${{ github.event.workflow_run.head_sha || inputs.run_id }}\n", "  group: sibling-judge\n".into(), "one group per judged head"),
        ("judgements cancelled", "  cancel-in-progress: false\n", "  cancel-in-progress: true\n".into(), "one group per judged head"),
        ("not isolated", "python3 -I -B judge/.github/scripts/sibling_judge.py judge", "python3 judge/.github/scripts/sibling_judge.py judge".into(), "the three commands are not"),
        ("the head's script", "python3 -I -B judge/.github/scripts/sibling_judge.py report", "python3 -I -B .github/scripts/sibling_judge.py report".into(), "the three commands are not"),
        ("a cache step", "      - name: Judge\n", "      - name: Cache\n        uses: actions/cache@0000000000000000000000000000000000000000 # v4\n\n      - name: Judge\n".into(), "restores a cache"),
        ("an expression in run", "            --workflow-sha \"$WORKFLOW_SHA\"\n", "            --workflow-sha \"${{ github.workflow_sha }}\"\n".into(), "an expression inside a `run:` block"),
        ("an output in run", "            --judge-result \"$JUDGE_RESULT\" --details-url \"$DETAILS_URL\"\n", "            --judge-result \"${{ needs.judge.result }}\" --details-url \"$DETAILS_URL\"\n".into(), "an expression inside a `run:` block"),
        ("a wider token", "          permission-checks: write\n", "          permission-checks: write\n          permission-contents: write\n".into(), "the token step's inputs"),
        ("the key from elsewhere", key_line, "          private-key: ${{ vars.KEY }}\n".into(), "the token step's inputs"),
        ("the deprecated app id", client_line, "          app-id: ${{ vars.SIBLING_JUDGE_APP_ID }}\n".into(), "the token step's inputs"),
        ("the app id beside the client id", client_line, format!("{client_line}          app-id: ${{{{ vars.SIBLING_JUDGE_APP_ID }}}}\n"), "the token step's inputs"),
        ("credentials kept", "          persist-credentials: false\n", "          persist-credentials: true\n".into(), "checkout `persist-credentials` is not `false`"),
        ("a shallow beta", "          fetch-depth: 0\n", "          fetch-depth: 1\n".into(), "checkout `fetch-depth` is not `0`"),
        ("the head checked out", "          ref: refs/heads/${{ steps.line.outputs.line }}\n", "          ref: ${{ github.event.workflow_run.head_sha }}\n".into(), "checkout `ref` is not `refs/heads/${{ steps.line.outputs.line }}`"),
        ("a job id sibling-judge", "  report:\n", "  sibling-judge:\n".into(), "its jobs are not `judge` and `report`"),
        ("no timeout", "    timeout-minutes: 10\n", "".into(), "has no `timeout-minutes`"),
        ("a write permission", "      pull-requests: read\n", "      pull-requests: write\n".into(), "is not the three reads"),
        ("no needs", "    needs: judge\n", "".into(), "`report` does not need `judge`"),
        ("the mint unasked", &format!("        id: token\n        if: {OWED_IF}\n"), "        id: token\n".into(), "the mint and the post alone carry"),
        ("the post unasked", &format!("      - name: Report\n        if: {OWED_IF}\n"), "      - name: Report\n".into(), "the mint and the post alone carry"),
        ("skipped unless a yes", &format!("        id: token\n        if: {OWED_IF}\n"), "        id: token\n        if: steps.owed.outputs.owed == 'yes'\n".into(), "the mint and the post alone carry"),
        ("a failed asking's no trusted", &format!("        id: token\n        if: {OWED_IF}\n"), "        id: token\n        if: steps.owed.outputs.owed != 'no'\n".into(), "the mint and the post alone carry"),
        ("a failed asking ends the job", "        continue-on-error: true\n", "".into(), "the asking alone may fail without ending the job"),
        ("a failed post absorbed", "      - name: Report\n", "      - name: Report\n        continue-on-error: true\n".into(), "the asking alone may fail without ending the job"),
        ("the asking with the App's token", "        id: owed\n        continue-on-error: true\n        timeout-minutes: 3\n        env:\n          GH_TOKEN: ${{ github.token }}\n", "        id: owed\n        continue-on-error: true\n        timeout-minutes: 3\n        env:\n          GH_TOKEN: ${{ steps.token.outputs.token }}\n".into(), "before the mint names the key or the token"),
        ("the asking unbounded", "        continue-on-error: true\n        timeout-minutes: 3\n", "        continue-on-error: true\n".into(), "the asking has no `timeout-minutes`"),
        ("the asking by another script", "python3 -I -B judge/.github/scripts/sibling_judge.py owed", "python3 -I -B judge/.github/scripts/sibling_judge.py sweep".into(), "the asking is not beta's `sibling_judge.py owed`"),
        ("the asking renamed", "      - name: Is a check owed\n", "      - name: Ask\n".into(), "lacks one of its three steps"),
        ("a condition in judge", "      - name: Judge\n", "      - name: Judge\n        if: github.event_name == 'workflow_run'\n".into(), "a step of `judge` has an `if:`"),
        ("the run judged not written out", "      run: ${{ steps.judge.outputs.run }}\n", "".into(), "`judge`'s outputs are not the six"),
        ("the attempt judged not written out", "      attempt: ${{ steps.judge.outputs.attempt }}\n", "".into(), "`judge`'s outputs are not the six"),
        ("the run judged not handed on", "          JUDGED_RUN: ${{ needs.judge.outputs.run }}\n", "".into(), "does not hand the script `JUDGED_RUN`"),
        ("the event's attempt for the judged one", "          JUDGED_ATTEMPT: ${{ needs.judge.outputs.attempt }}\n", "          JUDGED_ATTEMPT: ${{ github.event.workflow_run.run_attempt }}\n".into(), "does not hand the script `JUDGED_ATTEMPT`"),
    ];
    for (what, from, to, refusal) in plants {
        assert!(text.contains(from), "{what}: the plant's anchor is gone");
        let planted = text.replacen(from, to, 1);
        assert!(
            judge_refusals(&planted).iter().any(|e| e.contains(refusal)),
            "{what}: not refused as {refusal:?}: {:?}",
            judge_refusals(&planted)
        );
    }
}

/// #97: both jobs of the trampoline compute the judge's line by its one sentence (the history of
/// refs/heads/main holds `ONE_LINE_COMMIT`) and check that line out, nothing else; each refusal
/// shown on a planted text: HEAD or a pull request's ref read, a refusal that falls back, a second
/// constant that differs, the file-presence sentence the second stage replaced.
#[test]
fn the_trampoline_checks_out_the_judges_line_97() {
    let text = read(".github/workflows/sibling-judge.yml");
    let errors = line_refusals(&text);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let checkout = format!("          ref: {LINE_REF}\n");
    let fetch = "  +refs/heads/main:refs/line/main \"$ONE_LINE_COMMIT\" || refuse ";
    let ancestry = "merge-base --is-ancestor \"$ONE_LINE_COMMIT\" refs/line/main || rc=$?";
    let refusal = "  *) refuse \"git merge-base --is-ancestor exited $rc\" ;;";
    let old_sentence = "          git -C \"$RUNNER_TEMP/line\" fetch -q --no-tags --depth=1 --filter=blob:none \\\n            \"$GITHUB_SERVER_URL/$GITHUB_REPOSITORY\" refs/heads/main\n          held=\"$(git -C \"$RUNNER_TEMP/line\" ls-tree --format='%(objecttype)' FETCH_HEAD -- .github/scripts/sibling_judge.py)\"\n          if [ \"$held\" = blob ]; then line=main; else line=beta; fi\n";
    let new_body = &text[text
        .find("          git -C \"$RUNNER_TEMP/line\" fetch")
        .expect("the fetch")
        ..text
            .find("          echo \"the judge's line: ")
            .expect("the echo")];
    let plants: &[(&str, &str, String, &str)] = &[
        ("beta checked out again", &checkout, "          ref: refs/heads/beta\n".into(), "checkout `ref` is not the line's"),
        ("main checked out always", &checkout, "          ref: refs/heads/main\n".into(), "checkout `ref` is not the line's"),
        ("HEAD read", ancestry, "merge-base --is-ancestor \"$ONE_LINE_COMMIT\" HEAD || rc=$?".into(), "does not run the line's sentence"),
        ("a pull request's merge ref read", fetch, "  +refs/pull/1/merge:refs/line/main \"$ONE_LINE_COMMIT\" || refuse ".into(), "does not run the line's sentence"),
        ("beta's history read", fetch, "  +refs/heads/beta:refs/line/main \"$ONE_LINE_COMMIT\" || refuse ".into(), "does not run the line's sentence"),
        ("a refusal that falls back to beta", refusal, "  *) line=beta ;;".into(), "does not run the line's sentence"),
        ("a refusal that falls back to main", refusal, "  *) line=main ;;".into(), "does not run the line's sentence"),
        ("a failed fetch that falls through", " || refuse \"the fetch of refs/heads/main", " || true; : \"the fetch of refs/heads/main".into(), "does not run the line's sentence"),
        ("a shallow repository read", " || refuse \"the repository is shallow\"", " || true".into(), "does not run the line's sentence"),
        ("errors that fall through", "          set -euo pipefail\n          ONE_LINE_COMMIT", "          set -uo pipefail\n          ONE_LINE_COMMIT".into(), "does not run the line's sentence"),
        ("a second constant that differs", "ONE_LINE_COMMIT=d3aec0f0fbb38d6e56d51453aef24835d555f548", "ONE_LINE_COMMIT=74826e5604fe3b3359a66473dedbe7e3d48d671a".into(), "does not run the line's sentence"),
        ("the old file-presence sentence", new_body, old_sentence.into(), "does not run the line's sentence"),
        ("a pull request's word", "        id: line\n", "        id: line\n        env:\n          LINE: ${{ github.event.workflow_run.head_branch }}\n".into(), "has `env:`"),
        ("the step skipped", "        id: line\n", "        id: line\n        if: github.event_name == 'workflow_run'\n".into(), "has `if:`"),
        ("the line step gone", "      - name: The judge's line\n        id: line\n", "      - name: The judge's line\n        id: other\n".into(), "with the id `line`"),
        ("a step between", "      - name: Check out the judge's line\n", "      - name: Between\n        run: \"true\"\n\n      - name: Check out the judge's line\n".into(), "steps before its checkout"),
    ];
    for (what, from, to, refusal) in plants {
        assert!(text.contains(from), "{what}: the plant's anchor is gone");
        let planted = text.replacen(from, to, 1);
        assert!(
            line_refusals(&planted).iter().any(|e| e.contains(refusal)),
            "{what}: not refused as {refusal:?}: {:?}",
            line_refusals(&planted)
        );
    }
    // the report job's step too, not the judge's alone
    let last = text.rfind(&checkout).expect("report's checkout");
    let planted = format!(
        "{}          ref: refs/heads/beta\n{}",
        &text[..last],
        &text[last + checkout.len()..]
    );
    assert_eq!(
        line_refusals(&planted),
        ["sibling-judge.yml: job `report`'s checkout `ref` is not the line's, `refs/heads/${{ steps.line.outputs.line }}`"]
    );
}

/// #97: no step of the trampoline names `refs/heads/beta`, and `beta` is named in its code by the
/// line's answer for two lines alone (`1) line=beta ;;`), once in each job.
#[test]
fn no_step_of_the_trampoline_names_beta_but_the_lines_fallback_97() {
    let text = read(".github/workflows/sibling-judge.yml");
    let errors = beta_refusals(&text);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let checkout = format!("          ref: {LINE_REF}\n");
    let plants: &[(&str, &str, String, &str)] = &[
        ("beta checked out", &checkout, "          ref: refs/heads/beta\n".into(), "names `refs/heads/beta`"),
        ("beta's tip read", "          set -euo pipefail\n          ONE_LINE_COMMIT", "          set -euo pipefail\n          git fetch origin refs/heads/beta\n          ONE_LINE_COMMIT".into(), "names `refs/heads/beta`"),
        ("a second branch", "    timeout-minutes: 10\n", "    timeout-minutes: 10\n    env:\n      BRANCH: beta\n".into(), "names beta outside the line's answer for two lines"),
        ("the answer for two lines gone", "  1) line=beta ;;", "  1) exit 1 ;;".into(), "written 1 times"),
    ];
    for (what, from, to, refusal) in plants {
        assert!(text.contains(from), "{what}: the plant's anchor is gone");
        let planted = text.replacen(from, to, 1);
        assert!(
            beta_refusals(&planted).iter().any(|e| e.contains(refusal)),
            "{what}: not refused as {refusal:?}: {:?}",
            beta_refusals(&planted)
        );
    }
    // a comment that names beta is no step
    let planted = text.replacen("jobs:\n", "jobs:\n  # refs/heads/beta in a comment\n", 1);
    assert!(beta_refusals(&planted).is_empty());
}

/// #97: `ONE_LINE_COMMIT` is one value wherever it stands under `.github/`, named the same way at
/// every reader of the line, and the trampoline holds it in each job; each refusal shown on a
/// planted text.
#[test]
fn every_one_line_commit_under_github_is_the_same_97() {
    let files = github_files();
    let errors = one_line_refusals(&files);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert!(
        files
            .iter()
            .map(|(_, text)| one_line_assignments(text).len())
            .sum::<usize>()
            >= 2,
        "the trampoline's two assignments are read"
    );
    let judge = ".github/workflows/sibling-judge.yml";
    let text = read(judge);
    let value = format!("ONE_LINE_COMMIT={ONE_LINE_COMMIT}");
    let other = "ONE_LINE_COMMIT=74826e5604fe3b3359a66473dedbe7e3d48d671a";
    let planted = |path: &str, from: &str, to: &str| -> Vec<String> {
        let mut planted = files.clone();
        for (p, t) in &mut planted {
            if p == path {
                assert!(t.contains(from), "the plant's anchor is gone: {from}");
                *t = t.replacen(from, to, 1);
            }
        }
        one_line_refusals(&planted)
    };
    // a second constant that differs, in the trampoline
    let refused = planted(judge, &value, other);
    assert!(
        refused
            .iter()
            .any(|e| e.contains("ONE_LINE_COMMIT is `74826e56")),
        "{refused:?}"
    );
    // the constant dropped from one job
    let refused = planted(judge, &format!("          {value}\n"), "");
    assert!(
        refused.iter().any(|e| e.contains("assigned 1 times")),
        "{refused:?}"
    );
    // a reader elsewhere under .github/ that holds another value, in each spelling
    for spelling in [
        "ONE_LINE_COMMIT=d3aec0f0",
        "ONE_LINE_COMMIT: 0000000000000000000000000000000000000000",
        "ONE_LINE_COMMIT = \"D3AEC0F0FBB38D6E56D51453AEF24835D555F548\"",
    ] {
        let mut more = files.clone();
        more.push((
            ".github/scripts/line.sh".into(),
            format!("#!/usr/bin/env bash\n{spelling}\n"),
        ));
        let refused = one_line_refusals(&more);
        assert!(
            refused
                .iter()
                .any(|e| e.starts_with(".github/scripts/line.sh:2:")),
            "{spelling}: {refused:?}"
        );
    }
    // the same value in another file, and a use of the name, pass
    let mut more = files.clone();
    more.push((
        ".github/scripts/line.sh".into(),
        format!(
            "#!/usr/bin/env bash\n{value}\ngit merge-base --is-ancestor \"$ONE_LINE_COMMIT\" x\n"
        ),
    ));
    assert!(one_line_refusals(&more).is_empty());
    assert_eq!(text.matches(&value).count(), 2);
}

/// #958's sitting, the two rules a plant of one line cannot show: the order of the asking and the
/// mint, and that the names the trampoline hands on are the names beta's script writes and reads.
#[test]
fn the_trampoline_asks_before_it_mints_and_hands_report_the_run_judged_958() {
    let text = read(".github/workflows/sibling-judge.yml");
    let all = jobs(&text);
    let errors = owed_and_bound_refusals("sibling-judge.yml", &all);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    // the asking moved below the mint: the key is minted before anything is asked
    let from = text
        .find("      # asked with no key, before the mint")
        .expect("the asking's comment");
    let mint = text
        .find("      - name: Mint the App's token\n")
        .expect("the mint");
    let post = text.find("      - name: Report\n").expect("the post");
    assert!(from < mint && mint < post);
    let moved = format!(
        "{}{}{}{}",
        &text[..from],
        &text[mint..post],
        &text[from..mint],
        &text[post..]
    );
    let found = owed_and_bound_refusals("sibling-judge.yml", &jobs(&moved));
    assert!(
        found
            .iter()
            .any(|e| e.contains("does not ask whether a check is owed before it mints")),
        "{found:?}"
    );
    // the condition's two halves, as GitHub reads them: a step skipped only when the asking's
    // outcome is `success` and its answer is `no`; an absent answer is the empty string
    let skipped = |outcome: &str, answer: &str| !(outcome != "success" || answer != "no");
    assert_eq!(
        OWED_IF,
        "steps.owed.outcome != 'success' || steps.owed.outputs.owed != 'no'"
    );
    for (outcome, answer, skip) in [
        ("success", "no", true),
        ("success", "yes", false),
        ("success", "", false),
        ("success", "maybe", false),
        ("failure", "no", false),
        ("failure", "", false),
        ("cancelled", "no", false),
        ("skipped", "", false),
    ] {
        assert_eq!(skipped(outcome, answer), skip, "{outcome} {answer:?}");
    }
    // the names: every output the trampoline maps is a line beta's `write_outputs` writes, the
    // two names it hands `report` are the two `judged_of` reads, and `owed` writes the one output
    // the condition reads
    let script = read(".github/scripts/sibling_judge.py");
    for output in JUDGE_OUTPUTS {
        let name = output.split(':').next().unwrap_or(output);
        assert!(
            script.contains(&format!("f\"{name}={{")),
            "sibling_judge.py writes no output `{name}`"
        );
        assert!(
            output.ends_with(&format!("steps.judge.outputs.{name} }}}}")),
            "{output}"
        );
    }
    assert!(script.contains("env.get(\"JUDGED_RUN\"), env.get(\"JUDGED_ATTEMPT\")"));
    assert!(script.contains("output.write(f\"owed={owed}\\n\")"));
}

#[test]
fn the_key_the_environment_and_workflow_run_belong_to_the_trampoline_alone_97() {
    let mut files = Vec::new();
    tree_files(&root(), &mut files);
    let texts: Vec<(String, String)> = files
        .iter()
        .filter_map(|path| {
            let text = String::from_utf8(fs::read(path).ok()?).ok()?;
            let name = path
                .strip_prefix(root())
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            Some((name, text))
        })
        .collect();
    assert!(texts.len() > 1000, "the walk read {} files", texts.len());
    let workflows = workflows();
    let errors = tree_refusals(&workflows, &texts);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    let key = concat!("${{ secrets.", "SIBLING_JUDGE_KEY }}");
    let mut twice = texts.clone();
    twice.push(("docs/x.md".to_string(), format!("a step reads {key}\n")));
    assert!(tree_refusals(&workflows, &twice)
        .iter()
        .any(|e| e.contains("named 2 times")));
    let mut other = workflows.clone();
    other.push((
        "x.yml".to_string(),
        "on:\n  workflow_run:\n    workflows: [CI]\njobs:\n  a:\n    environment: sibling-judge\n    runs-on: ubuntu-latest\n  b:\n    environment:\n      name: sibling-judge\n".to_string(),
    ));
    let found = tree_refusals(&other, &texts);
    assert_eq!(
        found,
        [
            "x.yml:2: names `workflow_run`; the trampoline alone is started by one",
            "x.yml:6: names the environment `sibling-judge`, sibling-judge.yml's `report`'s alone",
            "x.yml:9: names the environment `sibling-judge`, sibling-judge.yml's `report`'s alone",
        ]
    );
}
