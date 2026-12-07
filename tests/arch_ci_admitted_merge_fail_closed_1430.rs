//! The admitted-merge rule and its copies read a git failure as a refusal (bsv-rs #1430).
//!
//! `.github/scripts/beta_born_admitted_merge.sh` states the one merge `beta-born` admits, read
//! by `ci.yml`'s `beta-born` and `main-in-beta` jobs. Its clauses run each git command on its
//! own and take the command's output only once the command has succeeded; a nonzero exit of a
//! git command of the rule is a refusal.
//!
//! This file builds a small repository with `git` in a temporary directory and runs the rule's
//! functions under `bash`, as the jobs run them, once with the host's `git` (the control) and
//! once behind a `git` wrapper that forces one command of the rule to exit nonzero. It also reads
//! the two jobs out of the tree's `ci.yml` and holds, lexically, that each reads `git cherry`
//! into a variable whose nonzero exit refuses and feeds its loop from that variable, and that the
//! `beta-born` job reads its `git rev-list` loops the same way.
//!
//! No network and no environment: the only remote is a directory beside the clone, `git` reads
//! no global or system configuration, and the wrapper execs the host's `git` for every command
//! but the one it forces to fail. The functions are run under `bash` on Unix alone; a Windows
//! cell reads the lexical half.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Test assertions.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const SCRIPT: &str = ".github/scripts/beta_born_admitted_merge.sh";
const CI: &str = ".github/workflows/ci.yml";

fn manifest(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn read(path: &str) -> String {
    fs::read_to_string(manifest(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

/// The host's `git`, with no global or system configuration and a fixed identity, in `dir`.
fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "user.name=a test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "init.defaultBranch=main",
        ])
        .args(["-c", "core.autocrlf=false"])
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

/// The absolute path of the host's `git`, resolved with the real `PATH` ahead of any wrapper.
fn real_git() -> String {
    let out = Command::new("sh")
        .args(["-c", "command -v git"])
        .output()
        .expect("command -v git");
    assert!(out.status.success(), "no git on PATH");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A `git` wrapper in `bin` that forces one command of the rule to exit nonzero and execs the
/// host's `git` for every other command. `which` is `cherry`, `revlist` or `mergebase` (the
/// whole command fails) or `tree` (a `rev-parse <rev>^{tree}` fails, other `rev-parse` pass).
fn wrapper(bin: &Path, which: &str, real: &str) {
    fs::create_dir_all(bin).unwrap();
    let body = match which {
        "cherry" => format!(
            "#!/bin/sh\nif [ \"$1\" = cherry ]; then echo 'wrapper: cherry forced to exit 1' >&2; exit 1; fi\nexec {real} \"$@\"\n"
        ),
        "revlist" => format!(
            "#!/bin/sh\nif [ \"$1\" = rev-list ]; then echo 'wrapper: rev-list forced to exit 1' >&2; exit 1; fi\nexec {real} \"$@\"\n"
        ),
        "mergebase" => format!(
            "#!/bin/sh\nif [ \"$1\" = merge-base ]; then echo 'wrapper: merge-base forced to exit 1' >&2; exit 1; fi\nexec {real} \"$@\"\n"
        ),
        "tree" => format!(
            "#!/bin/sh\ncase \" $* \" in *'^{{tree}}'*) echo 'wrapper: tree rev-parse forced to exit 1' >&2; exit 1 ;; esac\nexec {real} \"$@\"\n"
        ),
        other => panic!("unknown wrapper {other}"),
    };
    let path = bin.join("git");
    fs::write(&path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// Run `line` under `bash` in `dir`, `bin` prepended to `PATH` when given; its exit and output.
fn run(dir: &Path, bin: Option<&Path>, line: &str) -> (i32, String) {
    let mut cmd = Command::new("bash");
    cmd.arg("-c")
        .arg(line)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    if let Some(bin) = bin {
        let path = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{}", bin.display(), path));
    }
    let out = cmd.output().expect("bash");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.code().unwrap_or(-1), text)
}

/// A repository with two lines and the admitted-shape merge: `main` at its root, `beta` one
/// commit on, `origin/beta` the remote ref the rule reads, and a merge whose two parents are
/// `main` and `beta`'s tip and whose tree is that tip's. Returns `(dir, merge sha)`.
fn world(name: &str) -> (PathBuf, String) {
    let dir = std::env::temp_dir().join(format!(
        "bsv-rs-admitted-merge-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-q", "-b", "main"]);
    fs::write(dir.join("README.md"), "a crate\n").unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "the root"]);
    let main_tip = git(&dir, &["rev-parse", "HEAD"]);
    git(&dir, &["checkout", "-q", "-b", "beta"]);
    fs::write(dir.join("README.md"), "a crate, described\n").unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-q", "-m", "a beta commit"]);
    let beta_tip = git(&dir, &["rev-parse", "HEAD"]);
    // the remote ref the rule reads (`git rev-parse origin/beta`, `git cherry origin/beta ...`)
    git(&dir, &["update-ref", "refs/remotes/origin/beta", &beta_tip]);
    git(&dir, &["checkout", "-q", "main"]);
    let beta_tree = git(&dir, &["rev-parse", &format!("{beta_tip}^{{tree}}")]);
    // the admitted shape: two parents (main, beta's tip), the tree beta's tip's
    let merge = git(
        &dir,
        &[
            "commit-tree",
            &beta_tree,
            "-p",
            &main_tip,
            "-p",
            &beta_tip,
            "-m",
            "the merge of beta's tip",
        ],
    );
    (dir, merge)
}

/// Sourcing the rule's file and calling `$call` in `dir`.
fn call(dir: &Path, bin: Option<&Path>, call: &str) -> (i32, String) {
    let script = manifest(SCRIPT);
    run(dir, bin, &format!(". '{}'; {call}", script.display()))
}

#[test]
fn admitted_shape_refuses_when_a_tree_rev_parse_fails_1430() {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the rule's lines are run under bash on Unix alone");
        return;
    }
    let (dir, merge) = world("shape");
    let real = real_git();
    let bin = dir.join("wrapper-tree");
    wrapper(&bin, "tree", &real);
    // the control: the host's git reads the admitted shape as a match
    let (code, text) = call(&dir, None, &format!("admitted_shape {merge}"));
    assert_eq!(
        code, 0,
        "control: admitted_shape should match the admitted shape\n{text}"
    );
    // a tree rev-parse forced to fail: the shape is refused
    let (code, text) = call(&dir, Some(&bin), &format!("admitted_shape {merge}"));
    assert_ne!(
        code, 0,
        "admitted_shape read a failed tree rev-parse as a match instead of refusing\n{text}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn admitted_shape_refuses_when_a_rev_list_fails_1430() {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the rule's lines are run under bash on Unix alone");
        return;
    }
    let (dir, merge) = world("revlist");
    let real = real_git();
    let bin = dir.join("wrapper-revlist");
    wrapper(&bin, "revlist", &real);
    // the control: the host's git reads the admitted shape as a match
    let (code, text) = call(&dir, None, &format!("admitted_shape {merge}"));
    assert_eq!(
        code, 0,
        "control: admitted_shape should match the admitted shape\n{text}"
    );
    // git rev-list forced to fail: the shape is refused
    let (code, text) = call(&dir, Some(&bin), &format!("admitted_shape {merge}"));
    assert_ne!(
        code, 0,
        "admitted_shape read a failed git rev-list as a match instead of refusing\n{text}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_admitted_merge_rule_refuses_when_git_cherry_fails_1430() {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the rule's lines are run under bash on Unix alone");
        return;
    }
    let (dir, merge) = world("merge");
    let real = real_git();
    let bin = dir.join("wrapper-cherry");
    wrapper(&bin, "cherry", &real);
    // the control: the host's git admits the one admitted form
    let (code, text) = call(&dir, None, &format!("admitted_merge {merge}"));
    assert_eq!(
        code, 0,
        "control: admitted_merge should admit the one admitted form\n{text}"
    );
    // git cherry forced to fail: the merge is refused
    let (code, text) = call(&dir, Some(&bin), &format!("admitted_merge {merge}"));
    assert_ne!(
        code, 0,
        "admitted_merge admitted the merge when git cherry failed instead of refusing\n{text}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_admitted_merge_rule_refuses_when_a_merge_base_fails_1430() {
    if cfg!(windows) {
        eprintln!("skipped on Windows: the rule's lines are run under bash on Unix alone");
        return;
    }
    let (dir, merge) = world("mergebase");
    let real = real_git();
    let bin = dir.join("wrapper-mergebase");
    wrapper(&bin, "mergebase", &real);
    // the control: the host's git admits the one admitted form
    let (code, text) = call(&dir, None, &format!("admitted_merge {merge}"));
    assert_eq!(
        code, 0,
        "control: admitted_merge should admit the one admitted form\n{text}"
    );
    // git merge-base forced to fail: the merge is refused
    let (code, text) = call(&dir, Some(&bin), &format!("admitted_merge {merge}"));
    assert_ne!(
        code, 0,
        "admitted_merge admitted the merge when git merge-base failed instead of refusing\n{text}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_ci_jobs_read_git_cherry_into_a_variable_and_refuse_its_failure_1430() {
    let ci = read(CI);
    // both jobs read git cherry into a variable whose nonzero exit refuses, and feed the loop
    // from that variable: no job feeds a loop straight from the command substitution
    for needle in [
        "cherry=\"$(git cherry HEAD origin/main)\" || {",
        "cherry=\"$(git cherry origin/beta \"$PR_HEAD\" \"$base\")\" || {",
        "done <<< \"$cherry\"",
    ] {
        assert!(ci.contains(needle), "ci.yml does not read `{needle}`");
    }
    assert!(
        !ci.contains("done < <(git cherry"),
        "ci.yml must read `git cherry` into a variable and feed its loop from that variable"
    );
    // and the shared file the jobs source refuses a git failure the same way
    let script = read(SCRIPT);
    assert!(script.contains("cherry=\"$(git cherry \"$1\" \"$2\")\" || {"));
    assert!(script.contains("done <<< \"$cherry\""));
    assert!(!script.contains("done < <(git cherry"));
}

#[test]
fn the_beta_born_rev_list_loops_read_into_a_variable_and_refuse_its_failure_1430() {
    let ci = read(CI);
    // each rev-list loop of the beta-born job reads the command into a variable whose nonzero
    // exit refuses, and feeds its loop from that variable under a guard
    for needle in [
        "merges=\"$(git rev-list --merges \"$base..$PR_HEAD\")\" || {",
        "revlist=\"$(git rev-list --reverse \"$base..$PR_HEAD\")\" || {",
        "if [ -n \"$merges\" ]; then",
        "if [ -n \"$revlist\" ]; then",
        "done <<< \"$merges\"",
        "done <<< \"$revlist\"",
    ] {
        assert!(ci.contains(needle), "ci.yml does not read `{needle}`");
    }
    assert!(
        !ci.contains("done < <(git rev-list --merges"),
        "ci.yml must read `git rev-list --merges` into a variable and feed its loop from it"
    );
    assert!(
        !ci.contains("done < <(git rev-list --reverse"),
        "ci.yml must read `git rev-list --reverse` into a variable and feed its loop from it"
    );
}
