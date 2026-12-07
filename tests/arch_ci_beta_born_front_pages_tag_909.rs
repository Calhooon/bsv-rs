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

/// The job's other step, which reads each commit's link and each merge commit.
const LINK_STEP_NAME: &str =
    "      - name: Every commit of the PR is on origin/beta by sha, patch or cherry-pick link\n";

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
    step_named(job, STEP_NAME)
}

fn step_named<'a>(job: &'a str, name: &str) -> Option<&'a str> {
    let at = job.find(name)?;
    let end = job[at + name.len()..]
        .find("\n      - ")
        .map_or(job.len(), |i| at + name.len() + i + 1);
    Some(&job[at..end])
}

/// The file that states the admitted merge once for both steps, which each step sources from
/// the checkout; the test writes it into each clone it judges.
const ADMITTED_MERGE: &str = ".github/scripts/beta_born_admitted_merge.sh";

/// The line's reader each step sources first, and the commit it names.
const LINE: &str = ".github/scripts/line.sh";
const ONE_LINE_COMMIT: &str = "d3aec0f0fbb38d6e56d51453aef24835d555f548";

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
fn judge(
    dir: &Path,
    world: &World,
    (script, function): (&str, &str),
    base: &str,
    branch: &str,
) -> (i32, String) {
    let clone = dir.join(format!("clone-{}", dir.read_dir().unwrap().count()));
    let origin = world.origin.to_str().unwrap();
    git(dir, &["clone", "-q", origin, clone.to_str().unwrap()]);
    // the checkout's copy of the admitted merge's file, as the step sources it
    fs::write(clone.join(ADMITTED_MERGE), function).unwrap();
    // the line's reader, its commit read as beta's tip: a commit main's history lacks, so the
    // steps judge on two lines (tests/arch_ci_one_line.rs holds the other states)
    let tip = git(&clone, &["rev-parse", "origin/beta"]);
    fs::write(clone.join(LINE), read(LINE).replace(ONE_LINE_COMMIT, &tip)).unwrap();
    // the step fetches the `v*` tags itself: none is here before it runs (the tag that is
    // no `v*` tag stays, as a full checkout would hold it)
    for tag in git(&clone, &["tag", "--list", "v*"]).lines() {
        git(&clone, &["tag", "-d", tag]);
    }
    let out = Command::new("bash")
        .arg("-c")
        .arg(script)
        .current_dir(&clone)
        .env(
            "PR_BASE",
            git(&clone, &["rev-parse", &format!("origin/{base}")]),
        )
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
    let job = beta_born(&ci);
    let step = step(job)
        .expect("ci.yml: the `beta-born` job has no step that asks a tag on beta of a front pages' workflow file");
    if cfg!(windows) {
        eprintln!("skipped on Windows: the step's lines are run under bash on Unix alone");
        return;
    }
    let script = script(step);
    let function = read(ADMITTED_MERGE);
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
        let (code, text) = judge(&dir, &world, (&script, &function), "main", branch);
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

/// The merges of the world, on a `main` that has moved. `main-moved` is `main` with a
/// `cherry-pick -x` of `beta`'s tagged script commit, a commit `beta`'s tip carries (by
/// patch), so the merge of `beta`'s tip into it is the admitted form. `main-ahead` is `main`
/// with a `release.yml` holding no `page` or `front-pages` job, a commit `beta` lacks in every
/// way, so a merge whose tree is `beta`'s differs from it in the page jobs and the merge of
/// `beta`'s tip into it fails main-in-beta's rule. Each merge but the resolved ones is built
/// with `commit-tree`, its tree its second parent's; the admitted form is the merge of
/// `beta`'s tip with `beta`'s tree, as the minor's merge of `beta` into `main` carries it. The
/// resolved merges carry a tree of their own, `beta`'s tip's tree with one file changed.
/// `main-at-tip` is a single-parent commit on `main` whose tree is `beta`'s tip's, so a merge
/// into it differs from it by its own change alone.
fn merges(world: &World, script_run: &str) {
    let origin = &world.origin;
    world.picks("main-moved", &[script_run]);
    git(origin, &["checkout", "-q", "-b", "main-ahead", "main"]);
    let without_pages = &RELEASE[..RELEASE.find("\n  page:\n").unwrap() + 1];
    world.commit(
        ".github/workflows/release.yml",
        without_pages,
        "release.yml without the page jobs, on main",
    );
    git(origin, &["checkout", "-q", "-b", "side-readme", "main"]);
    world.commit(
        "README.md",
        "a crate, aside\n",
        "the README, on a side branch",
    );
    let merge = |branch: &str, parents: &[&str], subject: &str| {
        let tree = git(origin, &["rev-parse", &format!("{}^{{tree}}", parents[1])]);
        let mut args = vec!["commit-tree", tree.as_str()];
        for parent in parents {
            args.extend(["-p", parent]);
        }
        args.extend(["-m", subject]);
        let sha = git(origin, &args);
        git(origin, &["branch", branch, &sha]);
    };
    merge(
        "pr-merge-tip",
        &["main-moved", "beta"],
        "the merge of beta's tip",
    );
    merge(
        "pr-merge-tip-ahead",
        &["main-ahead", "beta"],
        "the merge of beta's tip, main ahead of it",
    );
    merge(
        "pr-merge-ancestor",
        &["main-ahead", "v0.9.0-beta.1"],
        "the merge of an older commit of beta",
    );
    merge(
        "pr-merge-off-beta",
        &["main-ahead", "side-readme"],
        "the merge of a side branch",
    );
    merge(
        "pr-merge-octopus",
        &["main-ahead", "beta", "side-readme"],
        "an octopus of beta's tip and a side branch",
    );
    // beta's tip's tree with one file changed, made on a throwaway branch
    let tree_beside_tip = |branch: &str, path: &str, text: &str, subject: &str| {
        git(origin, &["checkout", "-q", "-b", branch, "beta"]);
        world.commit(path, text, subject);
        git(origin, &["rev-parse", "HEAD^{tree}"])
    };
    let resolved = |branch: &str, first: &str, tree: &str, subject: &str| {
        let sha = git(
            origin,
            &[
                "commit-tree",
                tree,
                "-p",
                first,
                "-p",
                "beta",
                "-m",
                subject,
            ],
        );
        git(origin, &["branch", branch, &sha]);
    };
    let tip_release = git(origin, &["show", "beta:.github/workflows/release.yml"]);
    let page_edited = tree_beside_tip(
        "tree-page-edited",
        ".github/workflows/release.yml",
        &format!(
            "{}\n",
            tip_release.replace("echo the page", "echo a page of its own")
        ),
        "a page job edited",
    );
    resolved(
        "pr-merge-resolved-page",
        "main-ahead",
        &page_edited,
        "the merge of beta's tip, a page job resolved by hand",
    );
    let readme_edited = tree_beside_tip(
        "tree-readme-edited",
        "README.md",
        "a crate, resolved by hand\n",
        "the README edited",
    );
    let at_tip = git(
        origin,
        &[
            "commit-tree",
            &git(origin, &["rev-parse", "beta^{tree}"]),
            "-p",
            "main",
            "-m",
            "main, beta's tree",
        ],
    );
    git(origin, &["branch", "main-at-tip", &at_tip]);
    resolved(
        "pr-merge-resolved-readme",
        "main-at-tip",
        &readme_edited,
        "the merge of beta's tip, the README resolved by hand",
    );
    let front_pages_edited = tree_beside_tip(
        "tree-front-pages-edited",
        ".github/workflows/front-pages.yml",
        "name: The front pages, resolved by hand\n",
        "front-pages.yml edited",
    );
    resolved(
        "pr-merge-resolved-front-pages",
        "main-at-tip",
        &front_pages_edited,
        "the merge of beta's tip, front-pages.yml resolved by hand",
    );
    git(
        origin,
        &["checkout", "-q", "-b", "pr-moved-single", "main-ahead"],
    );
    world.commit(
        ".github/workflows/release.yml",
        RELEASE,
        "release.yml's page jobs, born on main",
    );
    git(origin, &["checkout", "-q", "main"]);
}

/// The commits of `beta` after the tag that change a file of the class: what the merge of
/// `beta`'s tip brings that no tag has run while the tip is untagged.
const AFTER_THE_TAG: &[&str] = &[
    "the script, after the tag",
    "release.yml's page job",
    "release.yml's front-pages job",
    "front-pages.yml",
    "the script's tests",
    "a fixture of the script's tests",
];

/// One merge case: whether `beta`'s tip carries a `v*` tag when it runs, the pull request's
/// base and branch, whether both steps admit a merge of it, the subjects the tag step names
/// and the subjects the link step names.
struct MergeCase {
    tip_tagged: bool,
    base: &'static str,
    branch: &'static str,
    admitted: bool,
    tag_step: &'static [&'static str],
    link_step: &'static [&'static str],
}

const MERGE_CASES: &[MergeCase] = &[
    // the admitted form while beta's tip is untagged: both steps admit the merge, and the tag
    // step holds what it brings to the rule, naming each commit of the class after the tag
    MergeCase {
        tip_tagged: false,
        base: "main-moved",
        branch: "pr-merge-tip",
        admitted: true,
        tag_step: AFTER_THE_TAG,
        link_step: &[],
    },
    // a second parent that is an ancestor of beta's tip, its tree that ancestor's: not the
    // admitted form, refused and named by both steps
    MergeCase {
        tip_tagged: false,
        base: "main-ahead",
        branch: "pr-merge-ancestor",
        admitted: false,
        tag_step: &["the merge of an older commit of beta"],
        link_step: &["the merge of an older commit of beta"],
    },
    // a second parent off beta: judged by its first parent; the side branch's own commit is
    // named by the link step too
    MergeCase {
        tip_tagged: false,
        base: "main-ahead",
        branch: "pr-merge-off-beta",
        admitted: false,
        tag_step: &["the merge of a side branch"],
        link_step: &["the README, on a side branch", "the merge of a side branch"],
    },
    // one parent changing the page jobs with no beta source: refused by both, as before
    MergeCase {
        tip_tagged: false,
        base: "main-ahead",
        branch: "pr-moved-single",
        admitted: false,
        tag_step: &["release.yml's page jobs, born on main"],
        link_step: &["release.yml's page jobs, born on main"],
    },
    // the release's stand-in: the merge of beta's tip with beta's tree, the tip tagged; it
    // passes both steps
    MergeCase {
        tip_tagged: true,
        base: "main-moved",
        branch: "pr-merge-tip",
        admitted: true,
        tag_step: &[],
        link_step: &[],
    },
    // the admitted shape on a main that carries a commit beta's tip lacks in every way:
    // main-in-beta's rule refuses the merge, the link step names it and that commit of main,
    // and the tag step judges it by its own diff against its first parent
    MergeCase {
        tip_tagged: true,
        base: "main-ahead",
        branch: "pr-merge-tip-ahead",
        admitted: false,
        tag_step: &["the merge of beta's tip, main ahead of it"],
        link_step: &[
            "the merge of beta's tip, main ahead of it",
            "release.yml without the page jobs, on main",
        ],
    },
    // three parents, the second beta's tip and the tree beta's: not the admitted form
    MergeCase {
        tip_tagged: true,
        base: "main-ahead",
        branch: "pr-merge-octopus",
        admitted: false,
        tag_step: &["an octopus of beta's tip and a side branch"],
        link_step: &[
            "the README, on a side branch",
            "an octopus of beta's tip and a side branch",
        ],
    },
    // two parents, the second beta's tip, the tree not the tip's: a page job resolved by hand
    // is content born on main, named by both
    MergeCase {
        tip_tagged: true,
        base: "main-ahead",
        branch: "pr-merge-resolved-page",
        admitted: false,
        tag_step: &["the merge of beta's tip, a page job resolved by hand"],
        link_step: &["the merge of beta's tip, a page job resolved by hand"],
    },
    // the same shape resolving a file outside the class (README.md): the tag step reads its
    // own diff, which changes no file of the class, and passes it; the link step refuses it
    MergeCase {
        tip_tagged: true,
        base: "main-at-tip",
        branch: "pr-merge-resolved-readme",
        admitted: false,
        tag_step: &[],
        link_step: &["the merge of beta's tip, the README resolved by hand"],
    },
    // the same shape resolving a file of the class (front-pages.yml): the tag step reads the
    // merge's diff against its first parent, which changes that file, and names it
    MergeCase {
        tip_tagged: true,
        base: "main-at-tip",
        branch: "pr-merge-resolved-front-pages",
        admitted: false,
        tag_step: &["the merge of beta's tip, front-pages.yml resolved by hand"],
        link_step: &["the merge of beta's tip, front-pages.yml resolved by hand"],
    },
];

/// The subjects a run of the link step names: the lines after its list's heading.
fn named_by_link_step(text: &str) -> Vec<&str> {
    text.lines()
        .skip_while(|line| !line.starts_with("The commits of this PR beta lacks"))
        .skip(1)
        .take_while(|line| !line.starts_with("::error::"))
        .map(|line| line.split_once(' ').map_or(line, |(_, subject)| subject))
        .collect()
}

#[test]
fn the_merge_of_beta_into_main_is_read_by_its_second_parent_909() {
    let ci = read(".github/workflows/ci.yml");
    let job = beta_born(&ci);
    let step = step(job).expect("ci.yml: no tag step in `beta-born`");
    let link_step = step_named(job, LINK_STEP_NAME).expect("ci.yml: no link step in `beta-born`");
    if cfg!(windows) {
        eprintln!("skipped on Windows: the step's lines are run under bash on Unix alone");
        return;
    }
    let tag_script = script(step);
    let link_script = script(link_step);
    let function = read(ADMITTED_MERGE);
    let dir =
        std::env::temp_dir().join(format!("bsv-rs-beta-born-merge-909-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let (world, on_beta) = world(&dir);
    assert_eq!(
        on_beta.last().unwrap().1,
        git(&world.origin, &["rev-parse", "beta"])
    );
    let script_run = &on_beta[0].1;
    assert_eq!(on_beta[0].0, "script_run");
    merges(&world, script_run);
    let mut wrong = Vec::new();
    let mut tagged = false;
    for case in MERGE_CASES {
        if case.tip_tagged && !tagged {
            git(&world.origin, &["tag", "v0.9.0-beta.2", "beta"]);
            tagged = true;
        }
        assert_eq!(
            case.tip_tagged, tagged,
            "the cases run untagged, then tagged"
        );
        let (code, text) = judge(
            &dir,
            &world,
            (&tag_script, &function),
            case.base,
            case.branch,
        );
        let read_by_parent = text.lines().any(|line| {
            line.starts_with("the merge of beta's tip, its tree beta's, read by that parent")
        });
        let unrun: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("not run by a tag on beta: "))
            .map(|line| line.split_once(' ').map_or(line, |(_, subject)| subject))
            .collect();
        let wanted = i32::from(!case.tag_step.is_empty());
        if read_by_parent != case.admitted || code != wanted || unrun != case.tag_step {
            wrong.push(format!(
                "tag step, {} (tip tagged {tagged}): admitted {read_by_parent}, exit {code} naming {unrun:?}; wanted admitted {}, exit {wanted} naming {:?}\n{text}",
                case.branch, case.admitted, case.tag_step
            ));
        }
        let (code, text) = judge(
            &dir,
            &world,
            (&link_script, &function),
            case.base,
            case.branch,
        );
        let admitted = text
            .lines()
            .any(|line| line.starts_with("the merge of beta's tip, its tree beta's (each commit"));
        let named = named_by_link_step(&text);
        let wanted = i32::from(!case.link_step.is_empty());
        if admitted != case.admitted || code != wanted || named != case.link_step {
            wrong.push(format!(
                "link step, {} (tip tagged {tagged}): admitted {admitted}, exit {code} naming {named:?}; wanted admitted {}, exit {wanted} naming {:?}\n{text}",
                case.branch, case.admitted, case.link_step
            ));
        }
    }
    fs::remove_dir_all(&dir).unwrap();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The lines of a `run:` block or a function from the line that opens with `from` to the line
/// that opens with `to`, each trimmed and cut at a trailing ` # ` comment.
fn window(text: &str, from: &str, to: &str) -> Vec<String> {
    let lines: Vec<String> = text
        .lines()
        .map(|line| {
            line.split_once(" # ")
                .map_or(line, |(code, _)| code)
                .trim()
                .to_owned()
        })
        .collect();
    let Some(start) = lines.iter().position(|line| line.starts_with(from)) else {
        return Vec::new();
    };
    let Some(end) = lines[start..].iter().position(|line| line.starts_with(to)) else {
        return Vec::new();
    };
    lines[start..=start + end].to_vec()
}

/// Where the shared file's copy of main-in-beta's rule differs from the job's own lines, the
/// job's `HEAD` read as `"$1"` and `origin/main` as `"$2"`.
fn main_in_beta_copy_differences(ci: &str, shared: &str) -> Vec<String> {
    let Some(at) = ci.find("\n  main-in-beta:\n") else {
        return vec!["ci.yml: no `main-in-beta` job".to_owned()];
    };
    let end = ci[at + 1..]
        .find("\n  beta-born:\n")
        .map_or(ci.len(), |i| at + 1 + i);
    let job = &ci[at..end];
    let ours = window(
        job,
        "base=\"$(git merge-base origin/main HEAD)\"",
        "done <<< \"$cherry\"",
    );
    if ours.is_empty() {
        return vec!["main-in-beta: its rule's lines are not found".to_owned()];
    }
    let mapped: Vec<String> = ours
        .iter()
        .map(|line| {
            line.replace(
                "git merge-base origin/main HEAD",
                "git merge-base \"$2\" \"$1\"",
            )
            .replace("\"$base..HEAD\"", "\"$base..$1\"")
            .replace(
                "--is-ancestor \"$src\" HEAD;",
                "--is-ancestor \"$src\" \"$1\";",
            )
            .replace("git cherry HEAD origin/main", "git cherry \"$1\" \"$2\"")
        })
        .collect();
    let copy = window(
        shared,
        "base=\"$(git merge-base \"$2\" \"$1\")\"",
        "done <<< \"$cherry\"",
    );
    let mut errors = Vec::new();
    if mapped
        .iter()
        .any(|line| line.contains("HEAD") || line.contains("origin/main"))
    {
        errors.push("main-in-beta: a line the copy's reading does not map".to_owned());
    }
    if copy != mapped {
        errors.push(format!(
            "the shared file's main_commits_lacking is not main-in-beta's lines:\n{copy:#?}\nwanted\n{mapped:#?}"
        ));
    }
    errors
}

/// The shared file's `main_commits_lacking` is main-in-beta's rule line for line, so the merge
/// is held to the rule the job holds `beta` to; a change of either side alone is refused.
#[test]
fn the_admitted_merge_holds_main_in_beta_s_own_lines_909() {
    let ci = read(".github/workflows/ci.yml");
    let shared = read(ADMITTED_MERGE);
    assert_eq!(
        main_in_beta_copy_differences(&ci, &shared),
        Vec::<String>::new()
    );
    let planted_shared = |from: &str, to: &str| {
        let edited = shared.replacen(from, to, 1);
        assert_ne!(edited, shared, "{from}");
        main_in_beta_copy_differences(&ci, &edited).len()
    };
    let planted_job = |from: &str, to: &str| {
        let edited = ci.replacen(from, to, 1);
        assert_ne!(edited, ci, "{from}");
        main_in_beta_copy_differences(&edited, &shared).len()
    };
    // the patch reading, the link either way, the range of the links: each a difference
    assert_eq!(planted_shared("[ \"$mark\" = \"+\" ] || continue", ":"), 1);
    assert_eq!(
        planted_shared(
            "if grep -qF \"(cherry picked from commit ${sha})\" <<< \"$linked\"; then continue; fi\n",
            ""
        ),
        1
    );
    assert_eq!(
        planted_shared(
            "--is-ancestor \"$src\" \"$1\"",
            "--is-ancestor \"$src\" \"$2\""
        ),
        1
    );
    assert_eq!(planted_shared("\"$base..$1\"", "\"$base..$2\""), 1);
    assert_eq!(
        planted_job(
            "if [ -n \"$src\" ] && git merge-base --is-ancestor \"$src\" HEAD; then continue; fi",
            ":"
        ),
        1
    );
    assert!(planted_job("  main-in-beta:\n", "  main-in-beta-gone:\n") > 0);
    // and the steps call the function the pin reads, reading a nonzero exit of it as a refusal
    let job = beta_born(&ci);
    assert!(read(ADMITTED_MERGE)
        .contains("lacking=\"$(main_commits_lacking origin/beta \"$1^1\")\" || return 1"));
    assert!(read(ADMITTED_MERGE).contains("[ -z \"$lacking\" ]"));
    assert!(job.contains("lacking=\"$(main_commits_lacking origin/beta \"$sha^1\")\""));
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
    if !job.contains("    if: (github.event_name == 'pull_request' && github.base_ref == 'main') || github.event_name == 'merge_group'\n") {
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
            "git rev-list --reverse \"$base..$PR_HEAD\"",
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
        "    if: (github.event_name == 'pull_request' && github.base_ref == 'main') || github.event_name == 'merge_group'\n",
        "    if: (github.event_name == 'pull_request' && github.base_ref == 'beta') || github.event_name == 'merge_group'\n",
        ci.matches("    if: (github.event_name == 'pull_request' && github.base_ref == 'main') || github.event_name == 'merge_group'\n")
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
