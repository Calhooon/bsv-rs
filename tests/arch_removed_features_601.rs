//! The two unstable feature names 0.10 removes stay removed (#1520, #601), and the test arms
//! the CI cells of the second one built alone are still built.
//!
//! Each name did nothing by its end: no `cfg` read it, so a build with it compiled what the
//! same build without it compiles. Read at the string level, no network:
//!
//! - no `.rs` file or `Cargo.toml` of the tree names either in any spelling (a declaration, a
//!   `cfg`, a build script's variable, a feature list), and no workflow or script of CI does,
//!   so no cell builds a set the manifest cannot resolve;
//! - an integration test with code behind `internal-test-doors` is run by a step whose feature
//!   set carries that feature. The Test Suite's integration steps build without it, and the
//!   whole-suite job of the second name was once the one run that built the arm of
//!   `script_parse_on_cursor_601.rs`: with no such step the test passes, its arm compiled out.
//!
//! That job also ran, alone, the conformance corpus's inputs of `beef_two_readers_agree.rs` and
//! `merkle_path_two_readers_agree.rs`: `ci.yml`'s `vectors` step names both, the corpus present.
//! No test here holds that, since without the corpus the two pass on fewer inputs.
//!
//! The names are written in halves here, so this file does not name them either.
#![allow(clippy::expect_used)] // Source reads are test assertions.

use std::fs;
use std::path::Path;

/// The two names, each in its halves.
const REMOVED: [[&str; 2]; 2] = [["a8", "numbers"], ["a8", "read-in-place"]];

/// The feature of the crate's test doors.
const DOORS: &str = "internal-test-doors";

/// A file's path from the root, and its text.
type File = (String, String);

/// Every file under `dir` that `wanted` takes by its name, build output aside.
fn files_under(dir: &str, wanted: fn(&str) -> bool, out: &mut Vec<File>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for entry in fs::read_dir(root.join(dir)).expect("a folder of the tree") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let rel = format!("{dir}/{name}");
        if path.is_dir() {
            if name != "target" {
                files_under(&rel, wanted, out);
            }
        } else if wanted(&name) {
            out.push((rel, fs::read_to_string(&path).expect("read a source")));
        }
    }
}

fn is_source(name: &str) -> bool {
    name == "Cargo.toml"
        || Path::new(name)
            .extension()
            .is_some_and(|e| e == "rs" || e == "yml" || e == "py" || e == "sh")
}

fn tree() -> Vec<File> {
    let mut files = Vec::new();
    for dir in ["src", "tests", "benches", "examples", "fuzz", "tools"] {
        files_under(dir, is_source, &mut files);
    }
    for dir in [".github/workflows", ".github/scripts"] {
        files_under(dir, is_source, &mut files);
    }
    for file in ["build.rs", "Cargo.toml"] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
        files.push((
            file.to_owned(),
            fs::read_to_string(path).expect("read a root file"),
        ));
    }
    files
}

/// One line for each file that names a removed feature, in any of its spellings.
fn naming_a_removed_feature(files: &[File]) -> Vec<String> {
    let mut found = Vec::new();
    for halves in REMOVED {
        let name = halves.join("-");
        let snake = name.replace('-', "_");
        let spellings = [name.clone(), snake.clone(), snake.to_uppercase()];
        for (path, text) in files {
            if spellings.iter().any(|s| text.contains(s.as_str())) {
                found.push(format!("{path} names `{name}`, which 0.10 removed"));
            }
        }
    }
    found
}

/// Whether a line of `text` is a `cfg` attribute that turns code on by the test doors.
fn has_a_doors_arm(text: &str) -> bool {
    text.lines().map(str::trim_start).any(|line| {
        (line.starts_with("#[cfg(") || line.starts_with("#![cfg("))
            && line.contains(&format!("feature = \"{DOORS}\""))
            && !line.contains(&format!("not(feature = \"{DOORS}\")"))
    })
}

/// The integration tests with a doors arm that no command of a workflow runs by name on a
/// feature set carrying the doors.
fn doors_arms_no_step_runs(files: &[File]) -> Vec<String> {
    let commands: Vec<&str> = files
        .iter()
        .filter(|(path, _)| path.starts_with(".github/workflows/"))
        .flat_map(|(_, text)| text.lines())
        .map(|line| line.trim_start().trim_start_matches("run: "))
        .filter(|line| line.starts_with("cargo test ") || line.starts_with("cargo nextest run "))
        .filter(|line| line.contains("--all-features") || line.contains(DOORS))
        .collect();
    files
        .iter()
        .filter_map(|(path, text)| {
            let stem = path.strip_prefix("tests/")?.strip_suffix(".rs")?;
            let runs = |line: &&str| {
                let words: Vec<&str> = line.split_whitespace().collect();
                words.windows(2).any(|pair| pair == ["--test", stem])
            };
            (!stem.contains('/') && has_a_doors_arm(text) && !commands.iter().any(runs))
                .then(|| format!("no step runs `{path}` with `{DOORS}`: its arm is never built"))
        })
        .collect()
}

/// The tree with `from` replaced once by `to` in `path`.
fn planted(path: &str, from: &str, to: &str) -> Vec<File> {
    let mut files = tree();
    let (_, text) = files
        .iter_mut()
        .find(|(name, _)| name == path)
        .expect("the planted file");
    assert!(text.contains(from), "the plant found no `{from}` in {path}");
    *text = text.replacen(from, to, 1);
    files
}

#[test]
fn neither_removed_feature_is_named_by_a_manifest_a_source_or_a_workflow_1520_601() {
    let files = tree();
    for read in [
        "Cargo.toml",
        "fuzz/Cargo.toml",
        "src/lib.rs",
        ".github/workflows/ci.yml",
        ".github/workflows/features.yml",
        ".github/workflows/nightly.yml",
        ".github/scripts/nightly_mutants.py",
    ] {
        assert!(
            files.iter().any(|(path, _)| path == read),
            "the walk read no {read}"
        );
    }
    let found = naming_a_removed_feature(&files);
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn each_name_put_back_is_refused_1520_601() {
    for halves in REMOVED {
        let name = halves.join("-");
        let snake = name.replace('-', "_");
        let gate = format!("#[cfg(feature = \"{name}\")]\nmod planted;\n");
        let variable = format!("// CARGO_FEATURE_{}\n", snake.to_uppercase());
        let declared = format!("\n[features]\n{name} = [\"script\"]\n");
        let carried = format!("\nshipped = [\"bsv-rs/{name}\"]\n");
        let excluded = format!("--each-feature --exclude-features {name} ");
        let slice = format!("--features \"full,{name}\" -- -D warnings\n");
        for (path, from, to) in [
            ("Cargo.toml", "\n[features]\n", declared.as_str()),
            ("fuzz/Cargo.toml", "\nshipped = []\n", carried.as_str()),
            ("src/lib.rs", "", gate.as_str()),
            ("build.rs", "", variable.as_str()),
            (
                ".github/workflows/features.yml",
                "--each-feature ",
                excluded.as_str(),
            ),
            (".github/workflows/ci.yml", "", slice.as_str()),
        ] {
            assert_eq!(
                naming_a_removed_feature(&planted(path, from, to)),
                [format!("{path} names `{name}`, which 0.10 removed")],
                "{to}"
            );
        }
    }
}

#[test]
fn every_test_with_an_arm_behind_the_doors_runs_with_them_601() {
    let files = tree();
    let arms = files
        .iter()
        .filter(|(path, text)| {
            path.strip_prefix("tests/")
                .is_some_and(|p| !p.contains('/'))
                && has_a_doors_arm(text)
        })
        .count();
    assert!(arms > 0, "the reader found no test with an arm");
    assert_eq!(doors_arms_no_step_runs(&files), <[String; 0]>::default());
}

#[test]
fn a_doors_arm_left_out_of_every_doors_step_is_refused_601() {
    let ci = ".github/workflows/ci.yml";
    let refusal =
        "no step runs `tests/script_parse_on_cursor_601.rs` with `internal-test-doors`: its arm is never built";
    // the binary taken off the line, the line made a comment, and the line's set made one
    // without the doors
    let line = "cargo test --all-features --test conformance_beef ";
    for (from, to) in [
        (" --test script_parse_on_cursor_601", ""),
        (line, "# cargo test --all-features --test conformance_beef "),
        (line, "cargo test --features full --test conformance_beef "),
    ] {
        assert_eq!(
            doors_arms_no_step_runs(&planted(ci, from, to)),
            [refusal],
            "{to}"
        );
    }
}
