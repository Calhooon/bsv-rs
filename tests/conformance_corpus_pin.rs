//! The conformance corpus is read at the tree CI pins: `tests/conformance_corpus.pin` names
//! the commit every workflow checks ts-stack out at and git's id of its `conformance` tree, and
//! any other corpus is refused in one line (`support/conformance_pin.rs`), where one was once
//! counted and the count pin failed as if the corpus had changed (found by test runs of
//! 2026-12-19).
//!
//! The plants: a git checkout of another tree (refused, both commits and both trees named), a
//! later commit whose corpus is the same (taken), a file edited and a file added in place
//! (refused, the file named), a copy outside git whose files differ (refused, both trees and
//! the pinned commit named), a relative path (judged as the folder it names), a workflow that
//! checks out another commit than the pin file's (refused). The tree id this crate computes is
//! held equal to git's own on a tree with a nested folder, an executable file and an empty
//! folder.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

#[path = "support/conformance_pin.rs"]
mod conformance_pin;

use conformance_pin::{checkout, parse_pin, pin, refusal, tree_id, Pin};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The workflows that check the corpus out at a commit written in them.
const WORKFLOWS: &[&str] = &[
    ".github/workflows/ci.yml",
    ".github/workflows/features.yml",
    ".github/workflows/nightly.yml",
];

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
        ])
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .output()
        .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A scratch folder of its own, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap_or(());
    }
}

/// A scratch folder holding a small corpus: `conformance/META.json`, a nested vector file, an
/// executable file and an empty folder.
fn scratch(tag: &str) -> (Scratch, PathBuf) {
    let root = Scratch(std::env::temp_dir().join(format!(
        "bsv-rs-conformance-pin-{tag}-{}",
        std::process::id()
    )));
    std::fs::remove_dir_all(root.path()).unwrap_or(());
    let corpus = root.path().join("conformance");
    std::fs::create_dir_all(corpus.join("vectors/sdk")).unwrap();
    std::fs::create_dir_all(corpus.join("empty")).unwrap();
    std::fs::write(corpus.join("META.json"), "{\"version\":\"1.0.0\"}\n").unwrap();
    std::fs::write(corpus.join("vectors/sdk/a.json"), "[1, 2, 3]\n").unwrap();
    std::fs::write(corpus.join("vectors.txt"), "sorts after the folder\n").unwrap();
    std::fs::write(corpus.join("run.sh"), "#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            corpus.join("run.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    (root, corpus)
}

fn hex(id: [u8; 20]) -> String {
    bsv_rs::primitives::to_hex(&id)
}

/// The refs the workflows' ts-stack checkouts name, each with its file and line.
fn workflow_refs(file: &str, text: &str) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if line.trim() != "repository: bsv-blockchain/ts-stack" {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        // the `ref:` key of the same `with:` block, before or after the repository
        let block = |range: &mut dyn Iterator<Item = usize>| -> Option<(usize, String)> {
            for i in range {
                let other = lines[i];
                if other.trim().is_empty() {
                    continue;
                }
                if other.len() - other.trim_start().len() != indent {
                    return None;
                }
                if let Some(value) = other.trim().strip_prefix("ref: ") {
                    return Some((i + 1, value.to_owned()));
                }
            }
            None
        };
        let found = block(&mut (at + 1..lines.len())).or_else(|| block(&mut (0..at).rev()));
        match found {
            Some((number, value)) => out.push((format!("{file}:{number}"), value)),
            None => out.push((format!("{file}:{}", at + 1), "no ref".to_owned())),
        }
    }
    out
}

/// A fault for each ts-stack checkout of the workflows that names a commit other than the
/// pin's; a ref a step computes (`${{ ... }}`) is that workflow's own and is not read.
fn workflow_faults(pin: &Pin, workflows: &[(&str, String)]) -> Vec<String> {
    let mut faults = Vec::new();
    for (file, text) in workflows {
        let refs = workflow_refs(file, text);
        if refs.is_empty() {
            faults.push(format!("{file}: no checkout of bsv-blockchain/ts-stack"));
        }
        for (place, value) in refs {
            if value != pin.commit && !value.starts_with("${{") {
                faults.push(format!(
                    "{place}: checks ts-stack out at {value}; tests/conformance_corpus.pin \
                     names {}: move both, and the tree with them",
                    pin.commit
                ));
            }
        }
    }
    faults
}

#[test]
fn the_pin_file_names_the_commit_every_workflow_checks_out() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let pin = pin();
    let workflows: Vec<(&str, String)> = WORKFLOWS
        .iter()
        .map(|file| (*file, std::fs::read_to_string(root.join(file)).unwrap()))
        .collect();
    let faults = workflow_faults(&pin, &workflows);
    assert!(faults.is_empty(), "{}", faults.join("\n"));

    // Plant: a workflow moved to another commit without the pin file.
    let moved = workflows[0].1.replace(&pin.commit, &"0".repeat(40));
    let faults = workflow_faults(&pin, &[(WORKFLOWS[0], moved)]);
    assert_eq!(faults.len(), 1, "{faults:?}");
    assert!(
        faults[0].contains(&"0".repeat(40)) && faults[0].contains(&pin.commit),
        "{faults:?}"
    );
    // Plant: the checkout step removed.
    let faults = workflow_faults(&pin, &[("ci.yml", "jobs: {}\n".to_owned())]);
    assert_eq!(faults.len(), 1, "{faults:?}");
}

#[test]
fn a_pin_file_without_its_two_lines_is_refused() {
    let commit = "a".repeat(40);
    let tree = "b".repeat(40);
    let good = parse_pin(&format!("# note\ncommit {commit}\ntree {tree}\n")).unwrap();
    assert_eq!((good.commit, good.tree), (commit.clone(), tree.clone()));
    for bad in [
        format!("commit {commit}\n"),
        format!("commit {commit}\ncommit {commit}\ntree {tree}\n"),
        format!("commit {}\ntree {tree}\n", &commit[..12]),
        format!("commit {}\ntree {tree}\n", "A".repeat(40)),
    ] {
        assert!(parse_pin(&bad).is_err(), "{bad}");
    }
}

#[test]
fn the_tree_id_is_gits_own() {
    let (root, corpus) = scratch("tree");
    let ours = hex(tree_id(&corpus).unwrap().unwrap());
    git(root.path(), &["init", "-q"]);
    git(root.path(), &["add", "."]);
    let whole = git(root.path(), &["write-tree"]);
    let theirs = git(root.path(), &["rev-parse", &format!("{whole}:conformance")]);
    assert_eq!(ours, theirs);
    // One byte of one file moves the id.
    std::fs::write(corpus.join("vectors/sdk/a.json"), "[1, 2, 4]\n").unwrap();
    assert_ne!(hex(tree_id(&corpus).unwrap().unwrap()), theirs);
}

#[test]
fn a_checkout_of_another_tree_is_refused_naming_both_commits_and_trees() {
    let (root, corpus) = scratch("checkout");
    git(root.path(), &["init", "-q"]);
    git(root.path(), &["add", "."]);
    git(root.path(), &["commit", "-q", "-m", "a corpus"]);
    let head = git(root.path(), &["rev-parse", "HEAD"]);
    let ours = git(root.path(), &["rev-parse", "HEAD:conformance"]);
    let seen = checkout(&corpus).expect("a checkout");
    assert_eq!(
        (seen.commit.as_str(), seen.tree.as_str()),
        (head.as_str(), ours.as_str())
    );

    let pinned = pin();
    let line = refusal(&corpus, &pinned).expect("another tree is refused");
    for name in [&head, &ours, &pinned.commit, &pinned.tree] {
        assert!(line.contains(name.as_str()), "{name}: {line}");
    }
    assert!(!line.contains('\n'), "{line}");

    // The same checkout under a pin of its own tree is taken, whatever commit the pin names:
    // a later commit whose corpus is the same is the pinned corpus.
    let own = Pin {
        commit: pinned.commit,
        tree: ours,
    };
    assert_eq!(refusal(&corpus, &own), None);
    std::fs::write(
        root.path().join("elsewhere.txt"),
        "a file outside the corpus\n",
    )
    .unwrap();
    git(root.path(), &["add", "."]);
    git(
        root.path(),
        &["commit", "-q", "-m", "a later commit, the corpus the same"],
    );
    assert_ne!(git(root.path(), &["rev-parse", "HEAD"]), head);
    assert_eq!(refusal(&corpus, &own), None);

    // A file of the corpus edited in place, or one added, is refused naming it.
    std::fs::write(corpus.join("vectors/sdk/a.json"), "[]\n").unwrap();
    let line = refusal(&corpus, &own).expect("an edit in place is refused");
    assert!(
        line.contains("vectors/sdk/a.json") && !line.contains('\n'),
        "{line}"
    );
    git(root.path(), &["checkout", "--", "."]);
    assert_eq!(refusal(&corpus, &own), None);
    std::fs::write(corpus.join("vectors/sdk/added.json"), "[]\n").unwrap();
    let line = refusal(&corpus, &own).expect("a file added in place is refused");
    assert!(line.contains("added.json"), "{line}");
}

#[cfg(unix)]
#[test]
fn a_relative_path_is_judged_as_the_folder_it_names() {
    let (_root, corpus) = scratch("relative");
    let ours = hex(tree_id(&corpus).unwrap().unwrap());
    let own = Pin {
        commit: pin().commit,
        tree: ours,
    };
    // cargo runs a test in the crate's folder: a relative path is read from there
    let here = std::env::current_dir().unwrap();
    let up = here
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count();
    let relative = PathBuf::from("../".repeat(up)).join(corpus.strip_prefix("/").unwrap());
    assert!(relative.is_relative(), "{}", relative.display());
    assert_eq!(refusal(&relative, &own), None);
    let line = refusal(&relative, &pin()).expect("another tree is refused");
    assert!(
        line.contains(&corpus.canonicalize().unwrap().display().to_string()),
        "{line}"
    );
}

#[test]
fn a_copy_outside_git_is_judged_by_its_tree() {
    let (_root, corpus) = scratch("copy");
    assert!(checkout(&corpus).is_none());
    let pinned = pin();
    let ours = hex(tree_id(&corpus).unwrap().unwrap());

    let line = refusal(&corpus, &pinned).expect("another tree is refused");
    assert!(
        line.contains(&ours) && line.contains(&pinned.tree) && line.contains(&pinned.commit),
        "{line}"
    );
    assert!(!line.contains('\n'), "{line}");

    // The same copy under a pin of its own tree is taken; one vector edited, refused again.
    let own = Pin {
        commit: pinned.commit,
        tree: ours,
    };
    assert_eq!(refusal(&corpus, &own), None);
    std::fs::write(corpus.join("vectors/sdk/a.json"), "[]\n").unwrap();
    assert!(refusal(&corpus, &own).is_some());
}

/// The corpus this run reads, when one is named, is the pinned one: the two conformance files
/// refuse it themselves, and this test says so in a run that reaches neither.
#[test]
fn the_corpus_this_run_reads_is_the_pinned_one() {
    let dir = match std::env::var("BSV_CONFORMANCE_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ts-stack/conformance"),
    };
    if !dir.join("META.json").is_file() {
        eprintln!("SKIP: conformance corpus not found at {}", dir.display());
        return;
    }
    if let Some(line) = refusal(&dir, &pin()) {
        panic!("{line}");
    }
}
