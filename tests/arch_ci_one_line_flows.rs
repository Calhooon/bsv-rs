//! One line or two at the workflows that act on a line (RELEASING.md, "The direction rule").
//!
//! `.github/scripts/line.sh` answers `one` once `main`'s history holds `ONE_LINE_COMMIT` (the
//! release's one merge of `beta`'s history puts it there), `two` before, or refuses with words.
//! Three workflows act on a line and read it before anything else:
//!
//! - the sync (`sync-main-into-beta.yml`): its `line` job reads the line; its `sync` job, which
//!   fetches `beta`, picks, pushes, opens the pull request and dispatches its checks and stage R,
//!   runs on two lines alone; on one line the run ends green with one line of words;
//! - the weekly run (`weekly.yml`): its `line` job's answer is the ref every dispatch and the
//!   issue name (`beta` on two lines, `main` on one);
//! - the nightly's full-run leg for `beta` (`nightly.yml`'s `ci-full-beta`): its dispatch runs
//!   on two lines alone; on one line the job says so in one line and dispatches nothing.
//!
//! A refusal of the reader fails each. These tests live beside `arch_ci_one_line.rs`, which holds
//! the reader and the two guards of `ci.yml` (#1235): this file holds the three workflows, each
//! step's own lines run under `bash` in clones of a small repository built here with `git` in a
//! temporary directory (`line.sh` written into each clone, its constant that repository's commit
//! of `beta`), across the states of the line: two lines, the release's own push, `beta` removed
//! after it, a shallow or failed read, and a run whose checkout is `beta`'s tip (THE TRAP: the
//! reader reads `main`'s history, never the run's own). No network: the only remote is a
//! directory, and `git` reads no global or system configuration. Run on Unix alone (a Windows
//! cell reads the lexical half). The whole texts are pinned besides: the sync's by
//! `SYNC_FILE_DIGEST` (`arch_ci_lines.rs`), the weekly's `line` step by `LINE_STEP`
//! (`arch_ci_weekly_1025.rs`).
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Test assertions.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LINE: &str = ".github/scripts/line.sh";
const THE_COMMIT: &str = "d3aec0f0fbb38d6e56d51453aef24835d555f548";
const SYNC: &str = ".github/workflows/sync-main-into-beta.yml";
const WEEKLY: &str = ".github/workflows/weekly.yml";
const NIGHTLY: &str = ".github/workflows/nightly.yml";
const LINE_STEP_NAME: &str = "      - name: Read the line on origin's main\n";
const PICK_STEP_NAME: &str = "      - name: Cherry-pick main's commits onto beta\n";

fn read(path: &str) -> String {
    fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

/// A job's text: its key's line to the next line at two spaces or none (a comment above the
/// next job is the next job's).
fn job<'a>(text: &'a str, key: &str) -> &'a str {
    let at = text
        .find(&format!("\n  {key}:\n"))
        .unwrap_or_else(|| panic!("no `{key}` job"))
        + 1;
    let end = text[at + 4..]
        .match_indices('\n')
        .map(|(i, _)| at + 4 + i + 1)
        .find(|&i| {
            let rest = &text[i..];
            !rest.is_empty() && !rest.starts_with("   ") && !rest.starts_with('\n')
        })
        .unwrap_or(text.len());
    &text[at..end]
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

/// The three steps that read the line: `(what, its job, its script)`.
fn line_steps() -> Vec<(&'static str, String, String)> {
    [(SYNC, "line"), (WEEKLY, "line"), (NIGHTLY, "ci-full-beta")]
        .into_iter()
        .map(|(file, key)| {
            let text = read(file);
            let job = job(&text, key).to_owned();
            let script = script(step(&job, LINE_STEP_NAME));
            (file, job, script)
        })
        .collect()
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
/// witness `g`), a fix born on `main` that `beta` lacks, and the release's merge of `beta`'s tip.
///
/// The one-line world is built exactly as the release builds it (`RELEASING.md` step 16): a
/// true two-parent merge whose first parent is `main`'s tip (`landed`) and whose second is
/// `beta`'s tip, its tree `beta`'s, and `main` fast-forwarded to it. `main` holds commits
/// `beta`'s history lacks (here the fix; on the real lines every pick, a new commit), so a
/// fast-forward of `main` to `beta`'s tip itself cannot happen.
struct World {
    dir: PathBuf,
    origin: PathBuf,
    g: String,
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
        let dir = std::env::temp_dir().join(format!(
            "bsv-rs-one-line-flows-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let origin = dir.join("origin");
        fs::create_dir_all(&origin).unwrap();
        git(&origin, &["init", "-q", "-b", "main"]);
        let mut world = World {
            dir,
            origin,
            g: String::new(),
            clones: 0,
        };
        world.commit("README.md", "a crate\n", "the root");
        let o = world.origin.clone();
        git(&o, &["checkout", "-q", "-b", "beta"]);
        world.commit("src.txt", "1\n", "beta work");
        world.g = world.commit(
            "CHANGELOG.md",
            "0.9.0-beta.13\n",
            "the prerelease tagged v0.9.0-beta.13",
        );
        world.commit("src.txt", "2\n", "beta later");
        // a landing on main that beta lacks: what the sync picks while there are two lines
        git(&o, &["checkout", "-q", "-b", "landed", "main"]);
        world.commit("fix.txt", "a fix\n", "a fix landed on main");
        // the release's merge of beta's tip, its tree beta's
        let tree = git(&o, &["rev-parse", "beta^{tree}"]);
        let merge = git(
            &o,
            &[
                "commit-tree",
                &tree,
                "-p",
                "landed",
                "-p",
                "beta",
                "-m",
                "the merge of beta's tip",
            ],
        );
        git(&o, &["branch", "release-merge", &merge]);
        git(&o, &["checkout", "-q", "--detach", "main"]);
        world
    }

    /// `main` moved in the origin to `rev` (a landing, or the release's own push).
    fn main_at(&self, rev: &str) {
        let sha = git(&self.origin, &["rev-parse", rev]);
        git(&self.origin, &["update-ref", "refs/heads/main", &sha]);
    }

    /// A fresh clone checked out at `at` (the run's own ref), `line.sh` written into it with
    /// its constant read as this repository's witness.
    fn clone(&mut self, flags: &[&str], at: &str) -> PathBuf {
        self.clones += 1;
        let clone = self.dir.join(format!("clone-{}", self.clones));
        let url = format!("file://{}", self.origin.display());
        let mut args = vec!["clone", "-q"];
        args.extend(flags);
        args.extend([url.as_str(), clone.to_str().unwrap()]);
        git(&self.dir, &args);
        git(
            &clone,
            &["checkout", "-q", "--detach", &format!("origin/{at}")],
        );
        fs::create_dir_all(clone.join(".github/scripts")).unwrap();
        let line = read(LINE);
        assert!(line.contains(THE_COMMIT));
        fs::write(clone.join(LINE), line.replace(THE_COMMIT, &self.g)).unwrap();
        clone
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// What a step did: its exit, what it wrote, and what it wrote to `$GITHUB_OUTPUT`.
struct Ran {
    code: i32,
    text: String,
    outputs: String,
}

/// A step's lines run under `bash -e` (the runner's shell) in `dir`, the runner's files in a
/// folder of the clone's own.
fn run(dir: &Path, script: &str, env: &[(&str, &str)]) -> Ran {
    let runner = dir.with_extension("runner");
    fs::create_dir_all(&runner).unwrap();
    let outputs = runner.join("output");
    fs::write(&outputs, "").unwrap();
    let mut command = Command::new("bash");
    command
        .arg("-e")
        .arg("-c")
        .arg(script)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_ALLOW_PROTOCOL", "file")
        .env("GITHUB_OUTPUT", &outputs)
        .env("GITHUB_STEP_SUMMARY", runner.join("summary"))
        .env("RUNNER_TEMP", &runner);
    for (key, value) in env {
        command.env(key, value);
    }
    let out = command.output().expect("bash");
    Ran {
        code: out.status.code().unwrap_or(-1),
        text: format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        outputs: fs::read_to_string(&outputs).unwrap(),
    }
}

fn unix() -> bool {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the steps' lines are run under bash on Unix alone");
        return false;
    }
    true
}

/// The sync as the runner runs it in `clone`: the `line` job's step, then the `sync` job's
/// `if:` read from the job's text and judged on that step's output (no `if:`: the job runs),
/// then, when it holds, the `sync` job's pick step. `(the line step, the pick if it ran)`.
fn run_sync(clone: &Path) -> (Ran, Option<Ran>) {
    let sync = read(SYNC);
    let line = script(step(job(&sync, "line"), LINE_STEP_NAME));
    let sync_job = job(&sync, "sync");
    let ran = run(clone, &line, &[]);
    let runs = match sync_job.lines().find_map(|l| l.strip_prefix("    if: ")) {
        None => true,
        Some(gate) => {
            let (lhs, rhs) = gate
                .split_once(" == ")
                .unwrap_or_else(|| panic!("the sync job's `if:` is no comparison: {gate}"));
            assert_eq!(lhs, "needs.line.outputs.line", "{gate}");
            let answer = ran
                .outputs
                .lines()
                .find_map(|l| l.strip_prefix("line="))
                .unwrap_or("");
            ran.code == 0 && answer == rhs.trim_matches('\'')
        }
    };
    let pick = runs.then(|| {
        let pick = script(step(sync_job, PICK_STEP_NAME));
        run(clone, &pick, &[("SYNC_BRANCH", "sync/main-into-beta")])
    });
    (ran, pick)
}

/// What each workflow's line step answers in a clone, by file: `(code, words, outputs)`
/// checked against two lines or one.
fn assert_line(what: &str, ran: &Ran, one: bool) {
    assert_eq!(ran.code, 0, "{what}: {}", ran.text);
    let said = ran
        .text
        .contains("one line: `main` is the only line since the 0.9.0 merge");
    assert_eq!(said, one, "{what}: {}", ran.text);
    let wanted = match (what, one) {
        (WEEKLY, true) => "ref=main\n",
        (WEEKLY, false) => "ref=beta\n",
        (_, true) => "line=one\n",
        (_, false) => "line=two\n",
    };
    assert_eq!(ran.outputs, wanted, "{what}: {}", ran.text);
}

#[test]
fn every_flow_reads_the_line_first_on_mains_history_and_never_on_its_own_ref() {
    for (what, job, script) in line_steps() {
        // the reader sourced from the checkout and called once with no argument
        assert!(script.contains("# shellcheck source=/dev/null\n. .github/scripts/line.sh\n"));
        let calls: Vec<&str> = script.lines().filter(|l| l.contains("the_line")).collect();
        assert_eq!(calls.len(), 1, "{what}: {calls:?}");
        assert!(
            calls[0].starts_with("line=\"$(the_line)\" || {")
                && calls[0].ends_with("exit 1; }")
                && calls[0].contains("could not be read (the reader's words above)"),
            "{what}: {}",
            calls[0]
        );
        // THE TRAP: nothing of the run's own refs, and no fetch or ref of beta, in the step
        for refused in [
            "HEAD",
            "github.",
            "GITHUB_REF",
            "GITHUB_SHA",
            "origin/beta",
            "git fetch",
            "PR_BASE",
            "PR_HEAD",
            "base_ref",
            "inputs.",
        ] {
            assert!(
                !script.contains(refused),
                "{what}: the line step reads `{refused}`"
            );
        }
        // a checkout of the whole history, keeping no credentials, before the step
        let checkout = &job[..job.find(LINE_STEP_NAME).unwrap()];
        for needle in [
            "      - uses: actions/checkout@",
            "          fetch-depth: 0\n",
            "          persist-credentials: false\n",
        ] {
            assert!(checkout.contains(needle), "{what}: no `{}`", needle.trim());
        }
        // the line step follows the job's checkout directly
        assert_eq!(checkout.matches("      - ").count(), 1, "{what}");
    }
    // the sync: the line job, first; the sync job needing it and running on two lines alone;
    // every act of the sync (a fetch of beta, a push, a pull request, a label, a dispatch) in
    // the sync job
    let sync = read(SYNC);
    let line_job = job(&sync, "line");
    let sync_job = job(&sync, "sync");
    assert!(sync.find("\n  line:\n").unwrap() < sync.find("\n  sync:\n").unwrap());
    assert!(sync_job.starts_with(
        "  sync:\n    name: Sync main into beta\n    needs: [line]\n    if: needs.line.outputs.line == 'two'\n"
    ));
    assert!(line_job.contains("      line: ${{ steps.line.outputs.line }}\n"));
    for act in [
        "git fetch --no-tags origin main beta",
        "git push",
        "gh pr ",
        "gh label",
        "gh workflow run",
        "gh api --method POST",
    ] {
        assert!(!line_job.contains(act), "the sync's line job holds `{act}`");
        assert!(sync_job.contains(act), "the sync job lacks `{act}`");
        assert_eq!(
            sync.matches(act).count(),
            sync_job.matches(act).count(),
            "`{act}` stands outside the sync job"
        );
    }
    let jobs: Vec<&str> = sync
        .lines()
        .skip_while(|l| *l != "jobs:")
        .filter(|l| l.starts_with("  ") && !l.starts_with("   ") && l.ends_with(':'))
        .collect();
    assert_eq!(jobs, ["  line:", "  sync:"]);
    // the nightly: the leg's dispatch runs on two lines alone; main's leg reads no line
    let nightly = read(NIGHTLY);
    let beta = job(&nightly, "ci-full-beta");
    assert!(beta.contains(
        "      - name: Dispatch ci.yml on beta, wait for that run and read its conclusion\n        if: steps.line.outputs.line == 'two'\n"
    ));
    assert_eq!(beta.matches("gh workflow run").count(), 1);
    assert!(!job(&nightly, "ci-full-main").contains("line.sh"));
    assert_eq!(nightly.matches(". .github/scripts/line.sh").count(), 1);
    // the weekly: every dispatch and the issue on the line job's ref (held whole by
    // arch_ci_weekly_1025.rs)
    let weekly = read(WEEKLY);
    assert_eq!(weekly.matches(". .github/scripts/line.sh").count(), 1);
    let code: Vec<&str> = weekly
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    assert!(!code
        .iter()
        .any(|l| l.contains("--ref beta") || l.contains("--branch beta")));
    // the six a tag's run calls and the arm64 macOS leg beside them (#792)
    assert_eq!(weekly.matches("--ref \"$LINE_REF\"").count(), 7);
}

#[test]
fn two_lines_each_flow_acts_on_beta_and_the_sync_picks_main_s_commit() {
    if !unix() {
        return;
    }
    let steps = line_steps();
    let mut world = World::new("two");
    world.main_at("landed");
    let clone = world.clone(&[], "main");
    for (what, _, script) in &steps {
        assert_line(what, &run(&clone, script, &[]), false);
    }
    // the sync, run as the runner runs it: its `if:` holds and its pick then does what it
    // did: it finds the commit beta lacks and picks it
    let (line, ran) = run_sync(&clone);
    assert_line(SYNC, &line, false);
    let ran = ran.expect("two lines: the sync job runs");
    assert_eq!(ran.code, 0, "{}", ran.text);
    assert!(ran.outputs.contains("state=clean\n"), "{}", ran.outputs);
    assert!(ran.outputs.contains("push=true\n"), "{}", ran.outputs);
    let landed = git(&world.origin, &["rev-parse", "landed"]);
    let log = git(&clone, &["log", "-1", "--format=%B", "HEAD"]);
    assert!(
        log.contains(&format!("(cherry picked from commit {landed})")),
        "{log}"
    );
    assert_eq!(
        git(&clone, &["rev-parse", "HEAD^"]),
        git(&clone, &["rev-parse", "origin/beta"])
    );
}

#[test]
fn the_releases_own_push_reads_one_line_and_beta_removed_after_still_does() {
    if !unix() {
        return;
    }
    let steps = line_steps();
    let mut world = World::new("one");
    // the release's own push: main fast-forwarded to the merge, the run's checkout that commit
    world.main_at("landed");
    world.main_at("release-merge");
    let clone = world.clone(&[], "main");
    for (what, _, script) in &steps {
        assert_line(what, &run(&clone, script, &[]), true);
    }
    // the sync, run as the runner runs it: its `if:` fails on the line job's answer, so the
    // pick never runs, and the run leaves every ref of origin as it found them (no sync
    // branch pushed, nothing of beta touched)
    let refs = git(&world.origin, &["for-each-ref"]);
    let (line, pick) = run_sync(&clone);
    assert_line(SYNC, &line, true);
    assert!(pick.is_none(), "one line: the sync job ran its pick");
    assert_eq!(git(&world.origin, &["for-each-ref"]), refs);
    assert!(!refs.contains("refs/heads/sync/"), "{refs}");
    // the weekly's six and its issue then name main (the job's `if:`s and the sync's are the
    // runner's: held lexically by the test above and arch_ci_weekly_1025.rs)
    let weekly = read(WEEKLY);
    assert!(weekly.contains("          title=\"weekly: ${LINE_REF}\"\n"));
    // beta removed after the merge: still one line, each line step green, where the sync job's
    // own pick, which the one-line answer skips, would fail at its fetch of beta
    git(&world.origin, &["branch", "-D", "beta"]);
    let clone = world.clone(&[], "main");
    for (what, _, script) in &steps {
        assert_line(what, &run(&clone, script, &[]), true);
    }
    let sync = read(SYNC);
    let pick = script(step(job(&sync, "sync"), PICK_STEP_NAME));
    let ran = run(&clone, &pick, &[("SYNC_BRANCH", "sync/main-into-beta")]);
    assert_ne!(ran.code, 0, "the pick ran without beta: {}", ran.text);
}

#[test]
fn a_run_dispatched_on_beta_reads_mains_history_not_its_own() {
    if !unix() {
        return;
    }
    let steps = line_steps();
    let mut world = World::new("trap");
    // two lines, the run's checkout beta's tip, whose history holds the witness
    let clone = world.clone(&[], "beta");
    let g = world.g.clone();
    let (held, _) = git_in(&clone, &["merge-base", "--is-ancestor", &g, "HEAD"]);
    assert!(held, "beta's tip holds the witness");
    for (what, _, script) in &steps {
        assert_line(what, &run(&clone, script, &[]), false);
    }
    // one line, the run's checkout beta's tip still: one
    world.main_at("landed");
    world.main_at("release-merge");
    let clone = world.clone(&[], "beta");
    for (what, _, script) in &steps {
        assert_line(what, &run(&clone, script, &[]), true);
    }
}

#[test]
fn a_shallow_or_failed_read_fails_each_flow_with_the_readers_words() {
    if !unix() {
        return;
    }
    let steps = line_steps();
    let mut world = World::new("refuse");
    let shallow = world.clone(&["--depth", "1", "--no-single-branch"], "main");
    let failed = world.clone(&[], "main");
    git(
        &failed,
        &[
            "remote",
            "set-url",
            "origin",
            "/nonexistent/bsv-rs-one-line-flows",
        ],
    );
    for (case, clone, words) in [
        ("shallow", &shallow, "the repository is shallow"),
        (
            "failed fetch",
            &failed,
            "the fetch of origin's refs/heads/main failed",
        ),
    ] {
        for (what, _, script) in &steps {
            let ran = run(clone, script, &[]);
            assert_eq!(ran.code, 1, "{case}, {what}: {}", ran.text);
            assert!(
                ran.text.contains(&format!("::error::line reader: {words}"))
                    && ran
                        .text
                        .contains("could not be read (the reader's words above)"),
                "{case}, {what}: {}",
                ran.text
            );
            assert!(!ran.text.contains("one line:"), "{case}, {what}");
            assert_eq!(ran.outputs, "", "{case}, {what}: an answer written");
        }
    }
}
