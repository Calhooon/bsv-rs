//! The `main-in-beta` job reads a git failure as a refusal (bsv-rs #1430).
//!
//! `ci.yml`'s `main-in-beta` job reads `git cherry` into a variable whose nonzero exit refuses,
//! and feeds its loop from that variable, so a failed git command is never read as an empty
//! list of commits. The admitted-merge script and the born-on-beta job this file also held are
//! removed by #1357, and the tests that ran them with them; what stays is read here, lexically,
//! out of the tree's `ci.yml`.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Test assertions.

use std::fs;
use std::path::{Path, PathBuf};

const CI: &str = ".github/workflows/ci.yml";

fn manifest(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn read(path: &str) -> String {
    fs::read_to_string(manifest(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n")
}

#[test]
fn the_ci_jobs_read_git_cherry_into_a_variable_and_refuse_its_failure_1430() {
    let ci = read(CI);
    // the job reads git cherry into a variable whose nonzero exit refuses, and feeds the loop
    // from that variable: no job feeds a loop straight from the command substitution
    for needle in [
        "cherry=\"$(git cherry HEAD origin/main)\" || {",
        "done <<< \"$cherry\"",
    ] {
        assert!(ci.contains(needle), "ci.yml does not read `{needle}`");
    }
    assert!(
        !ci.contains("done < <(git cherry"),
        "ci.yml must read `git cherry` into a variable and feed its loop from that variable"
    );
}
