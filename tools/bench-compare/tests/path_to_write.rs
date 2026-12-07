//! A path the tool writes is never a flag: `--output` and `--baseline` refuse a value that begins
//! with `-` before anything runs, and `--help` prints the usage and writes nothing (a guard of
//! what the tool already did before #1317, kept beside the refusal).
#![allow(clippy::expect_used)] // checked fixtures for the gate itself

use std::path::Path;
use std::process::Command;

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("bench-compare-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a scratch folder");
    dir
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("the scratch folder reads")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn a_path_to_write_that_begins_with_a_dash_is_refused_and_nothing_is_written() {
    let dir = scratch("dash");
    for args in [
        &["--measure", "--output", "--help"][..],
        &["--measure", "--output", "-x"][..],
        &["--record", "--baseline", "-h"][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
            .current_dir(&dir)
            .args(args)
            .output()
            .expect("bench-compare runs");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("begins with `-`: a flag is no path to write"),
            "{args:?}: {stderr}"
        );
        assert!(
            entries(&dir).is_empty(),
            "{args:?} left {:?}",
            entries(&dir)
        );
    }
    std::fs::remove_dir_all(&dir).expect("the scratch folder is removed");
}

#[test]
fn help_prints_the_usage_and_writes_nothing() {
    let dir = scratch("help");
    for flag in ["--help", "-h"] {
        let out = Command::new(env!("CARGO_BIN_EXE_bench-compare"))
            .current_dir(&dir)
            .arg(flag)
            .output()
            .expect("bench-compare runs");
        assert!(out.status.success(), "{flag}");
        assert!(String::from_utf8_lossy(&out.stdout).starts_with("bench-compare [--record]"));
        assert!(entries(&dir).is_empty(), "{flag} left {:?}", entries(&dir));
    }
    std::fs::remove_dir_all(&dir).expect("the scratch folder is removed");
}
