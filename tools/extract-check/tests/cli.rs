//! The command over a Git repository of its own: which changed files it judges, the refusals of
//! a whole file and of a run that judges nothing, and its exit codes.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A Git repository in a fresh folder of the system's scratch folder, removed on drop.
struct Repo(PathBuf);

impl Repo {
    fn new() -> Repo {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let dir =
            std::env::temp_dir().join(format!("extract-check-cli-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(std::fs::create_dir_all(dir.join("src")).is_ok());
        let repo = Repo(dir);
        repo.git(&["init", "--quiet"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "user.name=x", "-c", "user.email=x@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&self.0)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output();
        assert!(out.is_ok(), "git: {out:?}");
        let Ok(out) = out else {
            return String::new();
        };
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    /// Writes the files (an empty text removes one) and commits them; the commit's id.
    fn commit(&self, files: &[(&str, &str)]) -> String {
        for (path, text) in files {
            let p: &Path = &self.0.join(path);
            if text.is_empty() {
                let _ = std::fs::remove_file(p);
            } else {
                if let Some(parent) = p.parent() {
                    assert!(std::fs::create_dir_all(parent).is_ok());
                }
                assert!(std::fs::write(p, text).is_ok());
            }
        }
        self.git(&["add", "-A"]);
        self.git(&["commit", "--quiet", "--allow-empty", "-m", "c"]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn check(&self, base: &str, head: &str, more: &[&str]) -> (i32, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_extract-check"))
            .args(["--base", base, "--head", head])
            .args(more)
            .current_dir(&self.0)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output();
        assert!(out.is_ok(), "extract-check: {out:?}");
        let Ok(out): Result<Output, _> = out else {
            return (-1, String::new());
        };
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).to_string(),
        )
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const BASE: &str = "fn f(a: u8) { one(a); }\n";
const CUT: &str = "fn f(a: u8) { part(a); }\nfn part(a: u8) { one(a); }\n";

#[test]
fn a_cut_under_src_passes_and_exits_zero() {
    let r = Repo::new();
    let b = r.commit(&[("src/a.rs", BASE)]);
    let h = r.commit(&[("src/a.rs", CUT)]);
    let (code, out) = r.check(&b, &h, &[]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("PASS src/a.rs:1 fn f"), "{out}");
    assert!(out.contains("extract-check: 1 passed, 0 refused"), "{out}");
}

#[test]
fn a_rust_file_added_or_removed_under_src_is_refused() {
    let r = Repo::new();
    let b = r.commit(&[("src/a.rs", BASE)]);
    let h = r.commit(&[("src/a.rs", ""), ("src/b.rs", BASE)]);
    let (code, out) = r.check(&b, &h, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("REFUSED (src/a.rs: a Rust file removed)"),
        "{out}"
    );
    assert!(
        out.contains("REFUSED (src/b.rs: a Rust file added)"),
        "{out}"
    );
}

#[test]
fn a_run_that_judges_nothing_is_refused() {
    let r = Repo::new();
    let b = r.commit(&[("src/a.rs", BASE), ("README.md", "a")]);
    let h = r.commit(&[("README.md", "b")]);
    let (code, out) = r.check(&b, &h, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("NOT JUDGED README.md: not a Rust file"),
        "{out}"
    );
    assert!(
        out.contains("no changed function: nothing was judged"),
        "{out}"
    );
}

#[test]
fn a_file_outside_src_is_judged_only_when_named() {
    let r = Repo::new();
    let b = r.commit(&[("tests/a.rs", BASE)]);
    let h = r.commit(&[("tests/a.rs", CUT)]);
    let (code, out) = r.check(&b, &h, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("NOT JUDGED tests/a.rs: outside src/"), "{out}");
    let (code, out) = r.check(&b, &h, &["--file", "tests/a.rs"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("PASS tests/a.rs:1 fn f"), "{out}");
}

#[test]
fn a_test_file_added_under_src_is_counted_and_not_refused() {
    let r = Repo::new();
    let b = r.commit(&[("src/a.rs", BASE)]);
    let h = r.commit(&[
        ("src/a.rs", CUT),
        (
            "src/a_tests.rs",
            "#![cfg(test)]\n#[test]\nfn t() {}\n#[test]\nfn u() {}\n",
        ),
    ]);
    let (code, out) = r.check(&b, &h, &[]);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("TESTS src/a_tests.rs (added test items: 2;"),
        "{out}"
    );
    assert!(
        out.contains("extract-check: 1 passed, 0 refused, added test items: 2"),
        "{out}"
    );
    // tests alone judge no function
    let h2 = r.commit(&[("src/b_tests.rs", "#![cfg(test)]\n#[test]\nfn v() {}\n")]);
    let (code, out) = r.check(&h, &h2, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("nothing was judged"), "{out}");
    // a test file removed is counted as changed tests, not refused
    let h3 = r.commit(&[("src/a_tests.rs", "")]);
    let (_, out) = r.check(&h, &h3, &[]);
    assert!(
        out.contains(
            "TESTS src/a_tests.rs (added test items: 0; changed or removed test items: 2;"
        ),
        "{out}"
    );
    assert!(!out.contains("a Rust file removed"), "{out}");
}
