//! A workflow file of the front pages reaches `main` only after a tag on `beta` has run it
//! (#909; RELEASING.md, "The direction rule", the front pages' class).
//!
//! Until #909 the guard was a sentence. The machine is the second step of `ci.yml`'s
//! `beta-born` job, which runs on every pull request into `main`: for each commit of the pull
//! request that changes `.github/workflows/front-pages.yml`, `.github/scripts/front_pages.py`,
//! the script's tests or their fixtures (the page job and `front-pages.yml` run them), or the
//! `page` or `front-pages` job of `.github/workflows/release.yml`, the commit names its `beta`
//! source (a `git cherry-pick -x` link, or its own sha on `beta`) and a `v*` tag whose commit
//! is on `beta` holds that source; any other such commit fails the job, named. Of several
//! links in one commit, one at the least names a commit of `beta` and each that does is held
//! by such a tag.
//!
//! This file reads the step out of the tree's `ci.yml` and does two things with it:
//!
//! - it runs the step's own lines under `bash`, as the runner runs them, in a clone of a small
//!   repository built here with `git` in a temporary directory (two lines, a tag on `beta`,
//!   one pull request for each case), and reads the exit and the commits named;
//! - it holds, lexically, that the step stands in the `beta-born` job, under that job's own
//!   condition, absorbs no failure, and that RELEASING.md and the root CLAUDE.md name it.
//!
//! No network and no environment: the only remote is a directory beside the clone, `git`
//! reads no global or system configuration, and the tags are fetched from that directory by
//! the step itself. The step's lines are run on Unix alone (a Windows cell reads the lexical
//! half). The bound: the step runs from the `ci.yml` of a pull request's merge commit, so it
//! judges pull requests into `main` once `main`'s own `ci.yml` carries it; on `beta` the job's
//! condition keeps it from running, and this file is what holds it there.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Test assertions.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const STEP_NAME: &str =
    "      - name: A workflow file of the front pages was run by a tag on beta before its pick\n";

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

/// The `beta-born` job's text: its key's line to the next key at two spaces.
fn beta_born(ci: &str) -> &str {
    let at = ci
        .find("\n  beta-born:\n")
        .expect("ci.yml: no `beta-born` job")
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

/// The step's text in the job, from its `- name:` line to the next step's or the job's end.
fn step(job: &str) -> Option<&str> {
    let at = job.find(STEP_NAME)?;
    let end = job[at + STEP_NAME.len()..]
        .find("\n      - ")
        .map_or(job.len(), |i| at + STEP_NAME.len() + i + 1);
    Some(&job[at..end])
}

/// The lines of the step's `run: |` block, its ten spaces of indentation taken off.
fn script(step: &str) -> String {
    let (_, body) = step
        .split_once("        run: |\n")
        .expect("the step has no `run: |` block");
    body.lines()
        .map(|line| line.strip_prefix("          ").unwrap_or(line.trim_start()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn git(dir: &Path, args: &[&str]) -> String {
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

const RELEASE: &str = "name: Release\non:\n  push:\n    tags: ['v*']\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo publish\n      - run: echo one\n      - run: echo two\n      - run: echo three\n\n  page:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo page\n      - run: echo one\n      - run: echo two\n      - run: echo three\n\n  front-pages:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo reconcile\n";

/// The repository the cases share: `main` at its root commit, `beta` nine commits on, the
/// tag `v0.9.0-beta.1` at the second of them, a tag that is no `v*` tag at the last, a `v*`
/// tag on a commit `beta` lacks, and one branch a case.
struct World {
    origin: PathBuf,
}

impl World {
    fn write(&self, path: &str, text: &str) {
        let file = self.origin.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }

    /// One commit on the branch checked out, changing `path` to `text`; its sha.
    fn commit(&self, path: &str, text: &str, subject: &str) -> String {
        self.write(path, text);
        git(&self.origin, &["add", "-A"]);
        git(&self.origin, &["commit", "-q", "-m", subject]);
        git(&self.origin, &["rev-parse", "HEAD"])
    }

    /// The branch `name` from `main`, each of `sources` picked onto it with `-x`.
    fn picks(&self, name: &str, sources: &[&str]) {
        git(&self.origin, &["checkout", "-q", "-b", name, "main"]);
        for source in sources {
            git(&self.origin, &["cherry-pick", "-x", source]);
        }
    }
}

fn world(dir: &Path) -> (World, Vec<(&'static str, String)>) {
    let world = World {
        origin: dir.join("origin"),
    };
    fs::create_dir_all(&world.origin).unwrap();
    git(&world.origin, &["init", "-q", "-b", "main"]);
    world.write(".github/workflows/release.yml", RELEASE);
    world.write(".github/workflows/front-pages.yml", "name: Front pages\n");
    world.write(".github/scripts/front_pages.py", "RETRY = 1\n");
    world.write("README.md", "a crate\n");
    git(&world.origin, &["add", "-A"]);
    git(&world.origin, &["commit", "-q", "-m", "the root"]);
    git(&world.origin, &["checkout", "-q", "-b", "beta"]);
    let mut on_beta = Vec::new();
    let script_run = world.commit(
        ".github/scripts/front_pages.py",
        "RETRY = 2\n",
        "the script, tagged",
    );
    let readme = world.commit("README.md", "a crate, described\n", "the README");
    git(&world.origin, &["tag", "v0.9.0-beta.1"]);
    let script_unrun = world.commit(
        ".github/scripts/front_pages.py",
        "RETRY = 3\n",
        "the script, after the tag",
    );
    let page = world.commit(
        ".github/workflows/release.yml",
        &RELEASE.replace("echo page", "echo the page"),
        "release.yml's page job",
    );
    let reconciler = world.commit(
        ".github/workflows/release.yml",
        &RELEASE
            .replace("echo page", "echo the page")
            .replace("echo reconcile", "echo reconcile them"),
        "release.yml's front-pages job",
    );
    let publish = world.commit(
        ".github/workflows/release.yml",
        &RELEASE
            .replace("echo page", "echo the page")
            .replace("echo reconcile", "echo reconcile them")
            .replace("echo publish", "echo publish it"),
        "release.yml's publish job",
    );
    let workflow = world.commit(
        ".github/workflows/front-pages.yml",
        "name: The front pages\n",
        "front-pages.yml",
    );
    let tests = world.commit(
        ".github/scripts/test_front_pages.py",
        "import unittest\n",
        "the script's tests",
    );
    let fixture = world.commit(
        ".github/scripts/fixtures/front_pages/releases.json",
        "[]\n",
        "a fixture of the script's tests",
    );
    // a tag that is no `v*` tag holds every commit of beta: it runs nothing
    git(&world.origin, &["tag", "nightly-1"]);
    for (name, sha) in [
        ("script_run", &script_run),
        ("readme", &readme),
        ("script_unrun", &script_unrun),
        ("page", &page),
        ("reconciler", &reconciler),
        ("publish", &publish),
        ("workflow", &workflow),
        ("tests", &tests),
        ("fixture", &fixture),
    ] {
        on_beta.push((name, sha.clone()));
    }
    // a `v*` tag that holds every commit of beta and whose own commit is not on beta
    git(&world.origin, &["checkout", "-q", "-b", "off-beta", "beta"]);
    world.commit("README.md", "a crate, off beta\n", "a commit beta lacks");
    git(&world.origin, &["tag", "v9.9.9-beta.1"]);
    // pull requests whose commits are beta's own, by sha
    git(
        &world.origin,
        &["branch", "pr-beta-tagged", "v0.9.0-beta.1"],
    );
    git(&world.origin, &["branch", "pr-beta-tip", "beta"]);
    world.picks("pr-run", &[&script_run, &readme]);
    world.picks("pr-readme", &[&readme]);
    world.picks("pr-unrun-script", &[&script_run, &script_unrun]);
    world.picks("pr-page", &[&page]);
    world.picks("pr-reconciler", &[&page, &reconciler]);
    world.picks("pr-publish", &[&page, &reconciler, &publish]);
    world.picks("pr-workflow", &[&workflow]);
    world.picks("pr-tests", &[&tests]);
    world.picks("pr-fixture", &[&fixture]);
    // one commit carrying two links, the tagged source's and then the untagged one's (a pick
    // of a pick, or a squash of two): the tagged link does not carry the other
    git(
        &world.origin,
        &["checkout", "-q", "-b", "pr-two-links", "main"],
    );
    world.write(".github/scripts/front_pages.py", "RETRY = 3\n");
    git(&world.origin, &["add", "-A"]);
    let body = format!(
        "the script, two links\n\n(cherry picked from commit {script_run})\n(cherry picked from commit {script_unrun})"
    );
    git(&world.origin, &["commit", "-q", "-m", &body]);
    // the same with both links under the tag: the commit passes
    git(
        &world.origin,
        &["checkout", "-q", "-b", "pr-two-run-links", "main"],
    );
    world.write(".github/scripts/front_pages.py", "RETRY = 2\n");
    git(&world.origin, &["add", "-A"]);
    let body = format!(
        "the script, two tagged links\n\n(cherry picked from commit {script_run})\n(cherry picked from commit {readme})"
    );
    git(&world.origin, &["commit", "-q", "-m", &body]);
    // a commit of the class born on the pull request: no link, no sha on beta
    git(
        &world.origin,
        &["checkout", "-q", "-b", "pr-born-here", "main"],
    );
    world.commit(
        ".github/workflows/front-pages.yml",
        "name: Front pages, edited\n",
        "front-pages.yml, born here",
    );
    // a link that names a commit beta does not hold: a pick from a branch that is not beta
    git(&world.origin, &["checkout", "-q", "-b", "side", "main"]);
    let foreign = world.commit(
        ".github/scripts/front_pages.py",
        "RETRY = 9\n",
        "the script, on a side branch",
    );
    world.picks("pr-foreign-link", &[&foreign]);
    git(&world.origin, &["checkout", "-q", "main"]);
    (world, on_beta)
}

/// The step's lines run in a fresh clone of the world for the pull request `branch`: the
/// exit code and what the step wrote.
fn judge(dir: &Path, world: &World, script: &str, branch: &str) -> (i32, String) {
    let clone = dir.join(format!("clone-{branch}"));
    let origin = world.origin.to_str().unwrap();
    git(dir, &["clone", "-q", origin, clone.to_str().unwrap()]);
    // the step fetches the `v*` tags itself: none is here before it runs (the tag that is
    // no `v*` tag stays, as a full checkout would hold it)
    for tag in git(&clone, &["tag", "--list", "v*"]).lines() {
        git(&clone, &["tag", "-d", tag]);
    }
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .current_dir(&clone)
        .env("PR_BASE", git(&clone, &["rev-parse", "origin/main"]))
        .env(
            "PR_HEAD",
            git(&clone, &["rev-parse", &format!("origin/{branch}")]),
        )
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .expect("bash");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), text)
}

/// Every case and its verdict: `(the pull request's branch, the subjects the step must name
/// as not run; none when the pull request passes)`.
const CASES: &[(&str, &[&str])] = &[
    // the script's commit a tag on beta holds, and a README beside it
    ("pr-run", &[]),
    // no file of the class
    ("pr-readme", &[]),
    // the tagged commit passes; the script's commit after the tag is named, alone
    ("pr-unrun-script", &["the script, after the tag"]),
    ("pr-page", &["release.yml's page job"]),
    (
        "pr-reconciler",
        &["release.yml's page job", "release.yml's front-pages job"],
    ),
    // a job of release.yml that is no page job is no file of the class
    (
        "pr-publish",
        &["release.yml's page job", "release.yml's front-pages job"],
    ),
    ("pr-workflow", &["front-pages.yml"]),
    // the script's tests: the page job and front-pages.yml run them
    ("pr-tests", &["the script's tests"]),
    // and the saved answers those tests read
    ("pr-fixture", &["a fixture of the script's tests"]),
    // two links in one commit, the later one's source after the tag: named
    ("pr-two-links", &["the script, two links"]),
    // two links, both sources under the tag: passes
    ("pr-two-run-links", &[]),
    ("pr-born-here", &["front-pages.yml, born here"]),
    // beta's own commits, by sha: up to the tag every one was run, after it six were not
    ("pr-beta-tagged", &[]),
    (
        "pr-beta-tip",
        &[
            "the script, after the tag",
            "release.yml's page job",
            "release.yml's front-pages job",
            "front-pages.yml",
            "the script's tests",
            "a fixture of the script's tests",
        ],
    ),
    // the link names a commit of a branch that is not beta: no tag on beta holds it
    ("pr-foreign-link", &["the script, on a side branch"]),
];

#[test]
fn a_pick_of_a_front_pages_workflow_file_no_beta_tag_has_run_fails_beta_born_909() {
    let ci = read(".github/workflows/ci.yml");
    let step = step(beta_born(&ci))
        .expect("ci.yml: the `beta-born` job has no step that asks a tag on beta of a front pages' workflow file");
    if cfg!(windows) {
        eprintln!("skipped on Windows: the step's lines are run under bash on Unix alone");
        return;
    }
    let script = script(step);
    let dir = std::env::temp_dir().join(format!(
        "bsv-rs-beta-born-front-pages-tag-909-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (world, on_beta) = world(&dir);
    assert_eq!(on_beta.len(), 9);
    let mut wrong = Vec::new();
    for (branch, named) in CASES {
        let (code, text) = judge(&dir, &world, &script, branch);
        let unrun: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("not run by a tag on beta: "))
            .map(|line| line.split_once(' ').map_or(line, |(_, subject)| subject))
            .collect();
        let wanted = i32::from(!named.is_empty());
        if code != wanted || unrun != *named {
            wrong.push(format!(
                "{branch}: exit {code} naming {unrun:?}, wanted exit {wanted} naming {named:?}\n{text}"
            ));
        }
        if !named.is_empty() && !text.contains("::error::") {
            wrong.push(format!(
                "{branch}: a failure with no `::error::` line\n{text}"
            ));
        }
    }
    fs::remove_dir_all(&dir).unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What is wrong with where the step stands and what it may absorb.
fn standing(ci: &str) -> Vec<String> {
    let job = beta_born(ci);
    let Some(step) = step(job) else {
        return vec![
            "beta-born: no step asks a tag on beta of a front pages' workflow file".into(),
        ];
    };
    let mut errors = Vec::new();
    if !job.contains("    if: github.event_name == 'pull_request' && github.base_ref == 'main'\n") {
        errors.push("beta-born: the job does not run on every pull request into main".to_owned());
    }
    let code: Vec<&str> = step
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .collect();
    for (needle, why) in [
        ("set -euo pipefail", "a failed command fails the step"),
        (
            "git fetch --no-tags origin beta 'refs/tags/v*:refs/tags/v*'",
            "it reads beta's tip and the v* tags",
        ),
        (
            "git tag --list 'v*' --merged origin/beta --contains \"$src\"",
            "the tag is a v* tag whose commit is on beta and that holds the source",
        ),
        (
            "git merge-base --is-ancestor \"$src\" origin/beta",
            "the source is a commit of beta",
        ),
        (
            "done < <(git rev-list --reverse \"$base..$PR_HEAD\")",
            "every commit of the pull request is read",
        ),
        ("exit 1", "it fails"),
    ] {
        if !code.iter().any(|line| line.contains(needle)) {
            errors.push(format!("beta-born: the step lacks `{needle}` ({why})"));
        }
    }
    if code
        .iter()
        .any(|line| line.starts_with("if:") || line.starts_with("continue-on-error"))
    {
        errors.push("beta-born: the step carries a condition or absorbs its failure".to_owned());
    }
    if job.contains("continue-on-error") {
        errors.push("beta-born: the job absorbs a failure".to_owned());
    }
    errors
}

#[test]
fn the_tag_step_stands_in_beta_born_and_absorbs_nothing_909() {
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(standing(&ci), Vec::<String>::new());
    let planted = |from: &str, to: &str| {
        let job = beta_born(&ci);
        let step = step(job).expect("the step");
        let edited = step.replacen(from, to, 1);
        assert_ne!(edited, step, "{from}");
        standing(&ci.replacen(step, &edited, 1))
    };
    assert_eq!(
        planted("--merged origin/beta ", ""),
        ["beta-born: the step lacks `git tag --list 'v*' --merged origin/beta --contains \"$src\"` (the tag is a v* tag whose commit is on beta and that holds the source)"]
    );
    assert_eq!(
        planted("--list 'v*'", "--list"),
        ["beta-born: the step lacks `git tag --list 'v*' --merged origin/beta --contains \"$src\"` (the tag is a v* tag whose commit is on beta and that holds the source)"]
    );
    assert_eq!(
        planted(
            "        run: |\n",
            "        continue-on-error: true\n        run: |\n"
        ),
        [
            "beta-born: the step carries a condition or absorbs its failure",
            "beta-born: the job absorbs a failure"
        ]
    );
    assert_eq!(
        planted("        run: |\n", "        if: false\n        run: |\n"),
        ["beta-born: the step carries a condition or absorbs its failure"]
    );
    let gone = ci.replacen(STEP_NAME, "      - name: Another step\n", 1);
    assert_eq!(
        standing(&gone),
        ["beta-born: no step asks a tag on beta of a front pages' workflow file"]
    );
    let off_main = ci.replacen(
        "    if: github.event_name == 'pull_request' && github.base_ref == 'main'\n",
        "    if: github.event_name == 'pull_request' && github.base_ref == 'beta'\n",
        ci.matches("    if: github.event_name == 'pull_request' && github.base_ref == 'main'\n")
            .count(),
    );
    assert!(standing(&off_main)
        .contains(&"beta-born: the job does not run on every pull request into main".to_owned()));
}

/// The two documents that stated the guard as a sentence no machine held name the machine.
#[test]
fn the_documents_name_the_machine_that_holds_the_guard_909() {
    for (file, held, former) in [
        (
            "RELEASING.md",
            "a workflow file of the class reaches `main` only after a tag on `beta` has run it, which `beta-born`'s second step holds",
            "",
        ),
        (
            "CLAUDE.md",
            "a workflow file of the class reaching `main` only after a tag on `beta` has run it (`beta-born`'s second step",
            "a sentence, held by no machine, #909",
        ),
    ] {
        let text = read(file);
        assert!(text.contains(held), "{file} does not say `{held}`");
        assert!(
            text.contains("tests/arch_ci_beta_born_front_pages_tag_909.rs"),
            "{file} does not name this test"
        );
        assert!(
            former.is_empty() || !text.contains(former),
            "{file} still says `{former}`"
        );
    }
}
