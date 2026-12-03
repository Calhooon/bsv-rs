//! Every test of a binary that reads a process-wide heap figure takes one
//! guard for its whole body.
//!
//! A `dhat` profiler counts the heap of the whole process. `cargo test` runs a
//! binary's tests as threads of one process, so a test that measures also
//! counts what its neighbours allocate and free meanwhile.
//! `a_locking_decline_holds_no_chunk_list_of_the_unlocking_script`
//! (`tests/script_chunk_materialisation_budget.rs`) took its guard around the
//! measured call alone, and a neighbour's setup, a 4,000,000-byte script built
//! before that neighbour asked for the guard, was counted into its live figure:
//! it failed by chance, most often with two test threads.
//!
//! The rule, held here lexically over `tests/*.rs` and `src/`: in a test file
//! that installs a `#[global_allocator]` and holds more than one `#[test]`,
//! the file declares `fn serial()` over a poison-tolerant lock and EVERY test
//! takes it as the opening statement of its body (`let _serial = serial();`
//! or `let serial = serial();`), the tests that only allocate included. A file
//! with one test has no neighbour and needs none; a second test added to it
//! brings it under the rule. No file under `src/` installs one: the unit
//! tests share one binary of thousands. The fuzz targets' counting allocator
//! (`fuzz/fuzz_targets/spend/mod.rs`) holds no `#[test]` and runs one input at a
//! time on one thread, outside the rule by design.
//!
//! A test is a function under `#[test]` or under an attribute whose path ends
//! in `::test` (`#[tokio::test]`, with or without arguments), declared `fn`,
//! `pub fn`, `async fn` or `pub async fn`.
//!
//! What it cannot see: a guard dropped before the body ends, a test declared
//! by a macro, a thread the test itself starts, and the harness's own small
//! allocations (its threads and captured output).
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Source reads are test assertions.

use std::fs;
use std::path::{Path, PathBuf};

/// The binaries the rule bound when it was written: the scan must find each,
/// so it cannot pass by finding nothing.
const KNOWN: &[&str] = &[
    "memory_profiling.rs",
    "script_budget_before_allocation_348.rs",
    "script_chunk_materialisation_budget.rs",
    "script_pushdrop_lock_one_allocation.rs",
];

const OPENINGS: &[&str] = &["let _serial = serial();", "let serial = serial();"];

fn installs_an_allocator(text: &str) -> bool {
    text.lines().any(|l| l.trim() == "#[global_allocator]")
}

/// Whether `line` is an attribute that declares a test: `#[test]`, or a path
/// ending in `::test` with or without arguments (`#[tokio::test]`).
fn is_a_test_attribute(line: &str) -> bool {
    let l = line.trim();
    l == "#[test]" || (l.starts_with("#[") && (l.ends_with("::test]") || l.contains("::test(")))
}

/// What follows `fn ` on a line that declares a function (`fn`, `pub fn`,
/// `async fn`, `pub async fn`), or `None` for any other line.
fn after_fn(line: &str) -> Option<&str> {
    let t = line.trim_start();
    let t = t.strip_prefix("pub ").unwrap_or(t);
    let t = t.strip_prefix("async ").unwrap_or(t);
    t.strip_prefix("fn ")
}

/// The names of the test functions of `text` whose body does not open with
/// the guard, and how many test functions it holds.
fn tests_without_the_guard(text: &str) -> (usize, Vec<String>) {
    let lines: Vec<&str> = text.lines().collect();
    let (mut count, mut missing) = (0, Vec::new());
    let mut i = 0;
    while i < lines.len() {
        if !is_a_test_attribute(lines[i]) {
            i += 1;
            continue;
        }
        count += 1;
        // The signature: from the `fn` line to the line that opens the body.
        while after_fn(lines[i]).is_none() {
            i += 1;
        }
        let name = after_fn(lines[i])
            .unwrap()
            .split('(')
            .next()
            .unwrap()
            .to_string();
        while !lines[i].trim_end().ends_with('{') {
            i += 1;
        }
        i += 1;
        // The opening statement: past blank lines, comments and `use` items.
        loop {
            let line = lines[i].trim();
            if line.is_empty() || line.starts_with("//") {
                i += 1;
            } else if line.starts_with("use ") {
                while !lines[i].trim_end().ends_with(';') {
                    i += 1;
                }
                i += 1;
            } else {
                break;
            }
        }
        if !OPENINGS.contains(&lines[i].trim()) {
            missing.push(name);
        }
    }
    (count, missing)
}

fn rust_files(dir: &Path, deep: bool, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a source directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            if deep {
                rust_files(&path, deep, out);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn every_test_beside_a_heap_measurement_takes_the_guard_for_its_whole_body() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("tests"), false, &mut files);
    files.sort();
    let (mut bound, mut refusals) = (Vec::new(), Vec::new());
    for path in &files {
        let text = fs::read_to_string(path).expect("a test file");
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if !installs_an_allocator(&text) {
            continue;
        }
        let (count, missing) = tests_without_the_guard(&text);
        if count < 2 {
            continue;
        }
        bound.push(name.clone());
        if !text.contains("fn serial() ->")
            || !text.contains("PROFILER.lock().unwrap_or_else(|e| e.into_inner())")
        {
            refusals.push(format!(
                "{name}: no `fn serial()` over a poison-tolerant `PROFILER` lock"
            ));
        }
        for test in missing {
            refusals.push(format!(
                "{name}: `{test}` does not open with `let _serial = serial();`"
            ));
        }
    }
    for known in KNOWN {
        assert!(
            bound.iter().any(|b| b == known),
            "the scan no longer finds {known} among {bound:?}"
        );
    }
    assert!(
        refusals.is_empty(),
        "a test that shares its process with a heap measurement allocates while it is read:\n{}",
        refusals.join("\n")
    );
}

#[test]
fn no_unit_test_binary_installs_a_counting_allocator() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), true, &mut files);
    assert!(files.len() > 100, "the scan read {} files", files.len());
    let found: Vec<_> = files
        .iter()
        .filter(|p| installs_an_allocator(&fs::read_to_string(p).expect("a source file")))
        .collect();
    assert!(found.is_empty(), "a global allocator under src/: {found:?}");
}

#[test]
fn the_scan_refuses_a_guard_taken_around_the_measured_call_alone() {
    // The form that failed: the helper locks, the test's setup runs outside.
    let planted = "#[global_allocator]\nstatic A: dhat::Alloc = dhat::Alloc;\n\
        #[test]\nfn guarded() {\n    // setup\n    use std::fmt;\n    let _serial = serial();\n}\n\
        #[test]\nfn wrapped(\n) {\n    let serial = serial();\n}\n\
        #[test]\nfn unguarded() {\n    let script = vec![0u8; 4_000_000];\n    measure(|| script.len());\n}\n\
        #[tokio::test]\nasync fn spawned() {\n    let x = 1;\n}\n\
        #[tokio::test(flavor = \"current_thread\")]\npub async fn flavoured() {\n    let _serial = serial();\n}\n\
        #[test]\npub fn public() {\n    let x = 1;\n}\n\
        #[test]\nfn last() {\n    let _serial = serial();\n}\n";
    assert!(installs_an_allocator(planted));
    assert_eq!(
        tests_without_the_guard(planted),
        (
            7,
            vec![
                "unguarded".to_string(),
                "spawned".to_string(),
                "public".to_string()
            ]
        )
    );
}
