//! One line or two, and the born-on-`beta` guard standing down by itself at the 0.9.0 merge
//! (RELEASING.md, "The direction rule").
//!
//! The witness: there is one line once `main`'s history contains `ONE_LINE_COMMIT`, a commit
//! of `beta` (the commit tagged `v0.9.0-beta.13`, a prerelease of the 0.9 line). A pick makes a new commit, so
//! no landing the guards admit on `main` puts it there; only the release's one merge of `beta`'s
//! history does. `.github/scripts/line.sh` holds the constant and the reader, `the_line`, which
//! reads `refs/heads/main` of `origin` (fetched by the reader) and answers `one`, `two`, or
//! refuses with words and a status of 2. `ci.yml`'s `beta-born` steps pass on one line and judge
//! as before on two; `main-in-beta` refuses on one line; each fails on a refusal.
//!
//! These tests live in a file of their own: they hold the reader and the three steps that read
//! it across the states of the line (two lines, the merge's pull request open, one line, and
//! the states that must not switch), where `arch_ci_beta_born_front_pages_tag_909.rs` holds what
//! the tag step judges on two lines.
//!
//! Each step's own lines are run under `bash`, as the runner runs them, in clones of a small
//! repository built here with `git` in a temporary directory, `line.sh` written into each clone
//! with the constant read as that repository's commit of `beta`. No network: the only remote is
//! a directory, and `git` reads no global or system configuration. Run on Unix alone (a Windows
//! cell reads the lexical half).
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Test assertions.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LINE: &str = ".github/scripts/line.sh";
const ADMITTED_MERGE: &str = ".github/scripts/beta_born_admitted_merge.sh";
const THE_COMMIT: &str = "d3aec0f0fbb38d6e56d51453aef24835d555f548";
const LINK_STEP: &str =
    "      - name: Every commit of the PR is on origin/beta by sha, patch or cherry-pick link\n";
const TAG_STEP: &str =
    "      - name: A workflow file of the front pages was run by a tag on beta before its pick\n";
const MAIN_IN_BETA_STEP: &str =
    "      - name: Every commit of origin/main is on HEAD by sha, patch or cherry-pick link\n";
const ONE_LINE_WORDS: &str = "one line: `main` is the only line since the 0.9.0 merge; every commit of this pull request is born here";
const ENDED_LINE_WORDS: &str = "::error::the line is `main` since the 0.9.0 merge: `beta` takes no landing; open this change against `main`";
const NOT_BORN_WORDS: &str =
    "were not born on beta; land each on beta through a PR, then cherry-pick it here with -x";

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

/// A job's text: its key's line to the next key at two spaces.
fn job<'a>(ci: &'a str, key: &str) -> &'a str {
    let at = ci
        .find(&format!("\n  {key}:\n"))
        .unwrap_or_else(|| panic!("ci.yml: no `{key}` job"))
        + 1;
    let end = ci[at + 4..]
        .match_indices('\n')
        .map(|(i, _)| at + 4 + i + 1)
        .find(|&i| {
            let rest = &ci[i..];
            !rest.is_empty() && !rest.starts_with("   ") && !rest.starts_with('\n')
        })
        .unwrap_or(ci.len());
    &ci[at..end]
}

/// A step's text, from its `- name:` line to the next step's or the job's end.
fn step<'a>(job: &'a str, name: &str) -> &'a str {
    let at = job
        .find(name)
        .unwrap_or_else(|| panic!("no step `{}`", name.trim()));
    let end = job[at + name.len()..]
        .find("\n      - ")
        .map_or(job.len(), |i| at + name.len() + i + 1);
    &job[at..end]
}

/// The lines of a step's `run: |` block, its ten spaces of indentation taken off.
fn script(step: &str) -> String {
    let (_, body) = step
        .split_once("        run: |\n")
        .expect("the step has no `run: |` block");
    body.lines()
        .map(|line| line.strip_prefix("          ").unwrap_or(line.trim_start()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The three steps that read the line: `(what, its script)`.
fn steps() -> Vec<(&'static str, String)> {
    let ci = read(".github/workflows/ci.yml");
    let born = job(&ci, "beta-born");
    vec![
        ("beta-born link", script(step(born, LINK_STEP))),
        ("beta-born tag", script(step(born, TAG_STEP))),
        (
            "main-in-beta",
            script(step(job(&ci, "main-in-beta"), MAIN_IN_BETA_STEP)),
        ),
    ]
}

fn git_in(dir: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=a test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
        .args(["-c", "init.defaultBranch=main", "-c", "core.autocrlf=false"])
        .args(["-c", "protocol.file.allow=always"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_DATE", "2026-12-01T00:00:00Z")
        .env("GIT_COMMITTER_DATE", "2026-12-01T00:00:00Z")
        .output()
        .expect("git");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text.trim().to_owned())
}

fn git(dir: &Path, args: &[&str]) -> String {
    let (ok, text) = git_in(dir, args);
    assert!(ok, "git {args:?}: {text}");
    text
}

/// The repository: `main` at a root commit, `beta` three commits on (the middle one the
/// witness `g`), and the pull requests the cases judge.
///
/// The one-line world is built exactly as the release builds it (`RELEASING.md` step 16): a
/// true two-parent merge whose first parent is `main`'s tip and whose second is `beta`'s tip,
/// its tree `beta`'s, and `main` fast-forwarded to it. `main`'s tip there is `pr-pick`, a
/// `cherry-pick -x` of a commit of `beta`: a pick is a new commit, so `main` holds commits
/// `beta`'s history lacks, and a fast-forward of `main` to `beta`'s tip itself cannot happen.
struct World {
    dir: PathBuf,
    origin: PathBuf,
    g: String,
    merge: String,
    clones: usize,
}

impl World {
    fn commit(&self, path: &str, text: &str, subject: &str) -> String {
        let file = self.origin.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
        git(&self.origin, &["add", "-A"]);
        git(&self.origin, &["commit", "-q", "-m", subject]);
        git(&self.origin, &["rev-parse", "HEAD"])
    }

    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("bsv-rs-one-line-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let origin = dir.join("origin");
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "-q", "-b", "main"]);
        let mut world = World {
            dir,
            origin,
            g: String::new(),
            merge: String::new(),
            clones: 0,
        };
        world.commit("README.md", "a crate\n", "the root");
        let o = world.origin.clone();
        git(&o, &["checkout", "-q", "-b", "beta"]);
        let work = world.commit("src.txt", "1\n", "beta work");
        world.g = world.commit(
            "CHANGELOG.md",
            "0.9.0-beta.13\n",
            "the prerelease tagged v0.9.0-beta.13",
        );
        world.commit("src.txt", "2\n", "beta later");
        // (a) a pick of a beta commit, a commit born on main, the admitted merge
        git(&o, &["checkout", "-q", "-b", "pr-pick", "main"]);
        git(&o, &["cherry-pick", "-x", &work]);
        git(&o, &["checkout", "-q", "-b", "pr-main-born", "main"]);
        world.commit("fix.txt", "a fix\n", "a fix born on main");
        let tree = git(&o, &["rev-parse", "beta^{tree}"]);
        world.merge = git(
            &o,
            &[
                "commit-tree",
                &tree,
                "-p",
                "pr-pick",
                "-p",
                "beta",
                "-m",
                "the merge of beta's tip",
            ],
        );
        git(&o, &["branch", "pr-merge", &world.merge]);
        // (c) after the merge: a commit born on main, and a pull request into beta
        git(&o, &["checkout", "-q", "-b", "pr-after", &world.merge]);
        world.commit("fix.txt", "after\n", "a fix born on main after the merge");
        git(&o, &["checkout", "-q", "-b", "pr-into-beta", "beta"]);
        world.commit("late.txt", "late\n", "a landing on beta after the merge");
        // (d) a pick of the witness itself, and a squash in place of the merge
        git(&o, &["checkout", "-q", "-b", "pick-g", "main"]);
        git(&o, &["cherry-pick", "-x", &world.g]);
        let squash = git(
            &o,
            &["commit-tree", &tree, "-p", "main", "-m", "beta, squashed"],
        );
        git(&o, &["branch", "squash", &squash]);
        git(&o, &["checkout", "-q", "--detach", "main"]);
        world
    }

    /// `main` moved in the origin to `rev` (what a landing or the release's merge does).
    fn main_at(&self, rev: &str) {
        let sha = git(&self.origin, &["rev-parse", rev]);
        git(&self.origin, &["update-ref", "refs/heads/main", &sha]);
    }

    /// A fresh clone, `line.sh` and the admitted merge's file written into it, `line.sh`'s
    /// constant read as `constant`.
    fn clone(&mut self, flags: &[&str], constant: &str) -> PathBuf {
        self.clones += 1;
        let clone = self.dir.join(format!("clone-{}", self.clones));
        let url = format!("file://{}", self.origin.display());
        let mut args = vec!["clone", "-q"];
        args.extend(flags);
        args.extend([url.as_str(), clone.to_str().unwrap()]);
        git(&self.dir, &args);
        fs::create_dir_all(clone.join(".github/scripts")).unwrap();
        let line = read(LINE);
        assert!(line.contains(THE_COMMIT));
        fs::write(clone.join(LINE), line.replace(THE_COMMIT, constant)).unwrap();
        fs::write(clone.join(ADMITTED_MERGE), read(ADMITTED_MERGE)).unwrap();
        clone
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// `bash -c` in `dir` with `env`; the exit and what it wrote.
fn bash(dir: &Path, script: &str, env: &[(&str, String)]) -> (i32, String) {
    let mut command = Command::new("bash");
    command
        .arg("-c")
        .arg(script)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", "file");
    for (key, value) in env {
        command.env(key, value);
    }
    let out = command.output().expect("bash");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), text)
}

/// The reader alone in `clone`: `(status, its stdout and stderr)`.
fn the_line(clone: &Path) -> (i32, String) {
    bash(clone, &format!(". {LINE}\nthe_line"), &[])
}

/// A step run in `clone` for the pull request `branch` into `base` (`main` or `beta`): the
/// checkout is the branch's head, `PR_BASE` the base's tip.
fn run(clone: &Path, script: &str, base: &str, branch: &str) -> (i32, String) {
    git(
        clone,
        &["checkout", "-q", "--detach", &format!("origin/{branch}")],
    );
    let base_sha = git(clone, &["rev-parse", &format!("origin/{base}")]);
    let head = git(clone, &["rev-parse", "HEAD"]);
    bash(clone, script, &[("PR_BASE", base_sha), ("PR_HEAD", head)])
}

fn unix() -> bool {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the steps' lines are run under bash on Unix alone");
        return false;
    }
    true
}

#[test]
fn two_lines_a_pick_passes_a_main_born_commit_is_refused_and_the_merge_is_admitted() {
    let steps = steps();
    if !unix() {
        return;
    }
    let mut world = World::new("two");
    let g = world.g.clone();
    let clone = world.clone(&[], &g);
    assert_eq!(the_line(&clone), (0, "two\n".to_owned()));
    let (link, tag, main_in_beta) = (&steps[0].1, &steps[1].1, &steps[2].1);
    let (code, text) = run(&clone, link, "main", "pr-pick");
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("one line"), "{text}");
    let (code, text) = run(&clone, link, "main", "pr-main-born");
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains(NOT_BORN_WORDS) && text.contains("a fix born on main"),
        "{text}"
    );
    for script in [link, tag] {
        let (code, text) = run(&clone, script, "main", "pr-merge");
        assert_eq!(code, 0, "{text}");
        assert!(
            text.contains("the merge of beta's tip, its tree beta's"),
            "{text}"
        );
    }
    // a pull request into beta on two lines is judged as before
    let (code, text) = run(&clone, main_in_beta, "beta", "pr-into-beta");
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("every commit of origin/main"), "{text}");
    // a constant naming a commit of no line (main lacks it, so the reader says two) is refused
    // by main-in-beta, the tree it judges lacking it
    let stray = git(&world.origin, &["rev-parse", "pr-main-born"]);
    let clone = world.clone(&[], &stray);
    assert_eq!(the_line(&clone), (0, "two\n".to_owned()));
    let (code, text) = run(&clone, main_in_beta, "beta", "pr-into-beta");
    assert_eq!(code, 1, "{text}");
    assert!(
        text.contains("is not a commit of this tree's history"),
        "{text}"
    );
}

#[test]
fn the_merge_pull_request_open_reads_two_lines_on_main_and_one_on_its_own_head() {
    let ci = read(".github/workflows/ci.yml");
    let line = read(LINE);
    // the reader names main's history and nothing of the run's own refs
    let reader = &line[line.find("the_line() {").expect("no the_line")..];
    let reader = &reader[..reader.find("\n}\n").unwrap()];
    for needle in [
        "git fetch --no-tags --quiet origin \"+refs/heads/main:refs/remotes/origin/main\"",
        "git merge-base --is-ancestor \"$ONE_LINE_COMMIT\" refs/remotes/origin/main",
    ] {
        assert!(reader.contains(needle), "the_line lacks `{needle}`");
    }
    for refused in [
        "HEAD",
        "$1",
        "refs/pull",
        "base_ref",
        "PR_BASE",
        "PR_HEAD",
        "github.",
    ] {
        assert!(!reader.contains(refused), "the_line reads `{refused}`");
    }
    // each step that sources the reader calls it with no argument, before any fetch
    for (what, script) in steps() {
        let calls: Vec<&str> = script.lines().filter(|l| l.contains("the_line")).collect();
        assert_eq!(calls.len(), 1, "{what}: {calls:?}");
        assert!(
            calls[0].starts_with("line=\"$(the_line)\" || {"),
            "{what}: {}",
            calls[0]
        );
        let at = script.find("line=\"$(the_line)\"").unwrap();
        let fetch = script.find("git fetch").unwrap();
        assert!(at < fetch, "{what}: a fetch comes before the line is read");
        assert!(script.contains(". .github/scripts/line.sh"), "{what}");
    }
    assert_eq!(ci.matches(". .github/scripts/line.sh").count(), 3);
    if !unix() {
        return;
    }
    let mut world = World::new("open");
    let g = world.g.clone();
    let clone = world.clone(&[], &g);
    assert_eq!(the_line(&clone), (0, "two\n".to_owned()));
    // THE TRAP: the same predicate read at the merge's own head says one line
    let merge = world.merge.clone();
    let (ok, _) = git_in(&clone, &["merge-base", "--is-ancestor", &g, &merge]);
    assert!(ok, "the merge's head holds the witness");
    // so a run whose checkout is the merge reads two lines: the guards judge it as before
    let (code, text) = run(&clone, &steps()[0].1, "main", "pr-merge");
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("one line"), "{text}");
}

#[test]
fn one_line_a_main_born_commit_passes_and_a_pull_request_into_beta_is_refused() {
    let steps = steps();
    if !unix() {
        return;
    }
    let mut world = World::new("one");
    let g = world.g.clone();
    // main holds a pick beta's history lacks, then the release's merge: a fast-forward of main
    world.main_at("pr-pick");
    world.main_at("pr-merge");
    let clone = world.clone(&[], &g);
    assert_eq!(the_line(&clone), (0, "one\n".to_owned()));
    for (what, script) in &steps[..2] {
        let (code, text) = run(&clone, script, "main", "pr-after");
        assert_eq!(code, 0, "{what}: {text}");
        assert!(text.contains(ONE_LINE_WORDS), "{what}: {text}");
    }
    let (code, text) = run(&clone, &steps[2].1, "beta", "pr-into-beta");
    assert_eq!(code, 1, "{text}");
    assert!(text.contains(ENDED_LINE_WORDS), "{text}");
    // and with beta removed after the merge, still one line, the guards still passing
    git(&world.origin, &["branch", "-D", "beta"]);
    let clone = world.clone(&[], &g);
    assert_eq!(the_line(&clone), (0, "one\n".to_owned()));
    for (what, script) in &steps[..2] {
        let (code, text) = run(&clone, script, "main", "pr-after");
        assert_eq!(code, 0, "{what}: {text}");
        assert!(text.contains(ONE_LINE_WORDS), "{what}: {text}");
    }
}

#[test]
fn a_pick_of_the_witness_or_a_squash_on_main_leaves_two_lines() {
    let steps = steps();
    if !unix() {
        return;
    }
    let mut world = World::new("pick");
    let g = world.g.clone();
    for state in ["pick-g", "squash"] {
        world.main_at(state);
        let clone = world.clone(&[], &g);
        assert_eq!(the_line(&clone), (0, "two\n".to_owned()), "{state}");
        let (code, text) = run(&clone, &steps[0].1, state, "pr-main-born");
        assert_eq!(code, 1, "{state}: {text}");
        assert!(text.contains(NOT_BORN_WORDS), "{state}: {text}");
    }
}

#[test]
fn a_shallow_clone_a_failed_fetch_and_an_unknown_commit_each_refuse_and_fail_each_guard() {
    let steps = steps();
    if !unix() {
        return;
    }
    let mut world = World::new("refuse");
    let g = world.g.clone();
    let shallow = world.clone(&["--depth", "1", "--no-single-branch"], &g);
    let failed = world.clone(&[], &g);
    git(
        &failed,
        &[
            "remote",
            "set-url",
            "origin",
            "/nonexistent/bsv-rs-one-line",
        ],
    );
    // the synthetic repository holds no commit of the real constant
    let unknown = world.clone(&[], THE_COMMIT);
    // an origin that is itself shallow, its main holding the release's merge and two commits
    // this clone lacks (one line) while the clone's origin/main is two lines behind: git fails
    // the fetch, or rejects the ref with a warning and exits 0 (which of the two is the git
    // version's and the ref's); either way the reader refuses and never answers the stale `two`
    let stale = world.clone(&[], &g);
    assert_eq!(the_line(&stale), (0, "two\n".to_owned()));
    git(&world.origin, &["checkout", "-q", "--detach", "pr-merge"]);
    world.commit("fix.txt", "one\n", "a landing on main after the merge");
    world.commit(
        "fix.txt",
        "two\n",
        "another landing on main after the merge",
    );
    world.main_at("HEAD");
    let shallow_origin = world.dir.join("shallow-origin");
    git(
        &world.dir,
        &[
            "clone",
            "-q",
            "--depth",
            "1",
            "--branch",
            "main",
            &format!("file://{}", world.origin.display()),
            shallow_origin.to_str().unwrap(),
        ],
    );
    git(
        &stale,
        &[
            "remote",
            "set-url",
            "origin",
            &format!("file://{}", shallow_origin.display()),
        ],
    );
    for (case, clone, words) in [
        ("shallow", &shallow, "the repository is shallow"),
        (
            "failed fetch",
            &failed,
            "the fetch of origin's refs/heads/main failed",
        ),
        (
            "unknown commit",
            &unknown,
            "this repository holds no commit",
        ),
        (
            "a shallow origin",
            &stale,
            "the fetch of origin's refs/heads/main",
        ),
    ] {
        let (code, text) = the_line(clone);
        assert_eq!(code, 2, "{case}: {text}");
        assert!(
            text.contains(&format!("::error::line reader: {words}")),
            "{case}: {text}"
        );
        assert!(
            !text.contains("one\n") && !text.contains("two\n"),
            "{case}: {text}"
        );
        for (what, script) in &steps {
            let (base, branch) = if *what == "main-in-beta" {
                ("beta", "pr-into-beta")
            } else {
                ("main", "pr-pick")
            };
            // the shallow clone holds the branch heads alone; read them by their remote names
            let (code, text) = run(clone, script, base, branch);
            assert_eq!(code, 1, "{case}, {what}: {text}");
            assert!(
                text.contains(words) && text.contains("could not be read"),
                "{case}, {what}: {text}"
            );
        }
    }
    // a fetch that exits 0 and moves no ref (a `git` on PATH whose fetch does nothing): the
    // clone's origin/main still reads two lines, origin's main one; the reader refuses
    let mut world = World::new("unmoved");
    let g = world.g.clone();
    let clone = world.clone(&[], &g);
    assert_eq!(the_line(&clone), (0, "two\n".to_owned()));
    world.main_at("pr-pick");
    world.main_at("pr-merge");
    let path = git_answering(&world, "if [ \"$1\" = fetch ]; then exit 0; fi");
    let words = "the fetch of origin's refs/heads/main moved no ref";
    let (code, text) = bash(
        &clone,
        &format!(". {LINE}\nthe_line"),
        &[("PATH", path.clone())],
    );
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains(&format!("::error::line reader: {words}")),
        "{text}"
    );
    assert!(!text.contains("one\n") && !text.contains("two\n"), "{text}");
    for (what, script) in &steps {
        let (base, branch) = if *what == "main-in-beta" {
            ("beta", "pr-into-beta")
        } else {
            ("main", "pr-pick")
        };
        git(
            &clone,
            &["checkout", "-q", "--detach", &format!("origin/{branch}")],
        );
        let base_sha = git(&clone, &["rev-parse", &format!("origin/{base}")]);
        let head = git(&clone, &["rev-parse", "HEAD"]);
        let (code, text) = bash(
            &clone,
            script,
            &[
                ("PR_BASE", base_sha),
                ("PR_HEAD", head),
                ("PATH", path.clone()),
            ],
        );
        assert_eq!(code, 1, "{what}: {text}");
        assert!(
            text.contains(words) && text.contains("could not be read"),
            "{what}: {text}"
        );
    }
}

/// A `git` on `PATH` that answers 128 to `merge-base --is-ancestor` and hands every other
/// call to the real one: the ancestry's answer that is neither yes nor no.
fn git_answering_128(world: &World) -> String {
    git_answering(
        world,
        "if [ \"$1\" = merge-base ] && [ \"$2\" = --is-ancestor ]; then exit 128; fi",
    )
}

/// A `git` on `PATH` that answers by `rule` (a line of `sh`) where it applies and hands every
/// other call to the real one.
fn git_answering(world: &World, rule: &str) -> String {
    let (_, real) = {
        let out = Command::new("sh")
            .args(["-c", "command -v git"])
            .output()
            .expect("sh");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
        )
    };
    assert!(!real.is_empty(), "no git on PATH");
    let bin = world.dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let fake = bin.join("git");
    fs::write(&fake, format!("#!/bin/sh\n{rule}\nexec '{real}' \"$@\"\n")).unwrap();
    Command::new("chmod")
        .args(["+x", fake.to_str().unwrap()])
        .status()
        .unwrap();
    format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

#[test]
fn an_ancestry_answer_neither_yes_nor_no_refuses_and_fails_each_guard() {
    let steps = steps();
    if !unix() {
        return;
    }
    let mut world = World::new("answer");
    let g = world.g.clone();
    let clone = world.clone(&[], &g);
    let path = git_answering_128(&world);
    let words = "git merge-base --is-ancestor answered 128, neither 0 nor 1";
    let (code, text) = bash(
        &clone,
        &format!(". {LINE}\nthe_line"),
        &[("PATH", path.clone())],
    );
    assert_eq!(code, 2, "{text}");
    assert!(
        text.contains(&format!("::error::line reader: {words}")),
        "{text}"
    );
    assert!(!text.contains("one\n") && !text.contains("two\n"), "{text}");
    for (what, script) in &steps {
        let (base, branch) = if *what == "main-in-beta" {
            ("beta", "pr-into-beta")
        } else {
            ("main", "pr-pick")
        };
        git(
            &clone,
            &["checkout", "-q", "--detach", &format!("origin/{branch}")],
        );
        let base_sha = git(&clone, &["rev-parse", &format!("origin/{base}")]);
        let head = git(&clone, &["rev-parse", "HEAD"]);
        let (code, text) = bash(
            &clone,
            script,
            &[
                ("PR_BASE", base_sha),
                ("PR_HEAD", head),
                ("PATH", path.clone()),
            ],
        );
        assert_eq!(code, 1, "{what}: {text}");
        assert!(
            text.contains(words) && text.contains("could not be read"),
            "{what}: {text}"
        );
        assert!(!text.contains("one line:"), "{what}: {text}");
    }
}

/// Every assignment of `ONE_LINE_COMMIT` under `.github/` (`ONE_LINE_COMMIT=` in a script,
/// `ONE_LINE_COMMIT: ` in a workflow's `env:`, `ONE_LINE_COMMIT = "..."` in a Python file,
/// with or without the spaces and the quotes) and the value it names.
fn constants(root: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            for (at, name) in text
                .match_indices("ONE_LINE_COMMIT=")
                .chain(text.match_indices("ONE_LINE_COMMIT: "))
                .chain(text.match_indices("ONE_LINE_COMMIT = "))
            {
                let rest = &text[at + name.len()..];
                let value: String = rest
                    .strip_prefix(['"', '\''])
                    .unwrap_or(rest)
                    .chars()
                    .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
                    .collect();
                found.push((path.clone(), value));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn every_one_line_commit_under_github_names_the_same_commit() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".github");
    let found = constants(&root);
    assert!(!found.is_empty(), "no ONE_LINE_COMMIT= under .github/");
    assert!(
        found
            .iter()
            .any(|(path, _)| path.ends_with("scripts/line.sh")),
        "line.sh holds no ONE_LINE_COMMIT="
    );
    for (path, value) in &found {
        assert_eq!(value, THE_COMMIT, "{}", path.display());
    }
    // the scanner reads each form an assignment is written in: a differing value planted in
    // each is found, the Python form with its spaces and quotes among them
    let planted =
        std::env::temp_dir().join(format!("bsv-rs-one-line-forms-{}", std::process::id()));
    let _ = fs::remove_dir_all(&planted);
    fs::create_dir_all(planted.join("scripts")).unwrap();
    let other = "0123456789abcdef0123456789abcdef01234567";
    for (file, text) in [
        ("scripts/a.sh", format!("ONE_LINE_COMMIT={other}\n")),
        (
            "b.yml",
            format!("    env:\n      ONE_LINE_COMMIT: {other}\n"),
        ),
        ("scripts/c.py", format!("ONE_LINE_COMMIT = \"{other}\"\n")),
        ("scripts/d.py", format!("ONE_LINE_COMMIT = '{other}'\n")),
        ("scripts/e.py", format!("ONE_LINE_COMMIT=\"{other}\"\n")),
        ("f.yml", format!("      ONE_LINE_COMMIT: \"{other}\"\n")),
    ] {
        fs::write(planted.join(file), text).unwrap();
    }
    let read = constants(&planted);
    let _ = fs::remove_dir_all(&planted);
    assert_eq!(read.len(), 6, "{read:?}");
    for (path, value) in &read {
        assert_eq!(value, other, "{}", path.display());
    }
    assert!(
        THE_COMMIT.len() == 40
            && THE_COMMIT
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
}

/// The constant is a commit of `beta`'s history and never on `main`'s first-parent chain
/// (a pick makes another commit; the merge brings it by its second parent). Read where this
/// checkout holds both lines; skipped LOUDLY where it does not (a shallow checkout, a line's
/// ref absent): `main-in-beta` holds the half that needs history on every run (the commit is
/// in the history of the tree it judges, and the reader's `two` says main lacks it).
#[test]
fn the_commit_is_on_beta_and_never_on_mains_first_parent_chain() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (_, shallow) = git_in(repo, &["rev-parse", "--is-shallow-repository"]);
    let (beta, _) = git_in(
        repo,
        &["rev-parse", "-q", "--verify", "refs/remotes/origin/beta"],
    );
    let (main, _) = git_in(
        repo,
        &["rev-parse", "-q", "--verify", "refs/remotes/origin/main"],
    );
    let (known, _) = git_in(
        repo,
        &["cat-file", "-e", &format!("{THE_COMMIT}^{{commit}}")],
    );
    if shallow != "false" || !beta || !main || !known {
        eprintln!(
            "SKIPPED LOUDLY: this checkout cannot read the line's history (shallow: {shallow}, origin/beta: {beta}, origin/main: {main}, the commit held: {known}); main-in-beta's step holds the pin on every run"
        );
        return;
    }
    let (on_beta, text) = git_in(
        repo,
        &[
            "merge-base",
            "--is-ancestor",
            THE_COMMIT,
            "refs/remotes/origin/beta",
        ],
    );
    assert!(on_beta, "ONE_LINE_COMMIT is not in beta's history: {text}");
    let chain = git(
        repo,
        &["rev-list", "--first-parent", "refs/remotes/origin/main"],
    );
    assert!(
        !chain.lines().any(|sha| sha == THE_COMMIT),
        "ONE_LINE_COMMIT is on main's first-parent chain"
    );
}
