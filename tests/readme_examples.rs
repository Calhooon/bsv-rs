//! The README's code blocks ARE the `examples/` files, byte for byte.
//!
//! Every `` ```rust `` block in `README.md` that opens with a `// examples/<name>.rs`
//! line must equal the body of that file (its doc block and lint attribute stripped),
//! and every example file is either shown so or linked from the README
//! (`](examples/<name>.rs)`). The quick start of the first screen is
//! `examples/quickstart.rs` in at most a dozen lines, the README's first Rust block, and
//! at most two examples are shown in full. The examples are compiled by
//! `cargo build --examples --all-features` (CI), so a README snippet can never drift from
//! something that builds. Edit the example file, then paste it into the README under its
//! marker line; this test names the first divergent line.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn readme_blocks(readme: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut lines = readme.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim_start() != "```rust" {
            continue;
        }
        let Some(first) = lines.peek() else { break };
        let Some(name) = first
            .trim()
            .strip_prefix("// examples/")
            .and_then(|s| s.strip_suffix(".rs"))
        else {
            continue;
        };
        let name = name.to_string();
        lines.next();
        let mut body = String::new();
        for l in lines.by_ref() {
            if l.trim_start() == "```" {
                break;
            }
            body.push_str(l);
            body.push('\n');
        }
        out.push((name, body));
    }
    out
}

/// An example file without its leading `//!` doc block, its crate lint attribute and the
/// blank line after them.
fn example_body(path: &Path) -> String {
    let src = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut lines = src.lines().peekable();
    while matches!(lines.peek(), Some(l) if l.starts_with("//!") || l.starts_with("#![")) {
        lines.next();
    }
    while matches!(lines.peek(), Some(l) if l.trim().is_empty()) {
        lines.next();
    }
    let mut body = lines.fold(String::new(), |mut out, l| {
        let _ = writeln!(out, "{l}");
        out
    });
    while body.ends_with("\n\n") {
        body.pop();
    }
    body
}

#[test]
fn every_readme_snippet_is_an_example_file_and_every_example_is_in_the_readme() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    let blocks = readme_blocks(&readme);
    assert!(
        !blocks.is_empty(),
        "the README carries no `// examples/<name>.rs` blocks"
    );

    let mut example_files: Vec<String> = fs::read_dir(root.join("examples"))
        .unwrap()
        .filter_map(std::result::Result::ok)
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| {
            std::path::Path::new(n)
                .extension()
                .is_some_and(|ext| ext == "rs")
        })
        .map(|n| n.trim_end_matches(".rs").to_string())
        .collect();
    example_files.sort();

    let mut seen = Vec::new();
    for (name, body) in &blocks {
        let path = root.join("examples").join(format!("{name}.rs"));
        assert!(
            path.exists(),
            "README block `{name}` names no examples/{name}.rs"
        );
        let expected = example_body(&path);
        if body != &expected {
            let (mut i, mut got, mut want) = (0usize, "", "");
            for (k, (a, b)) in body.lines().zip(expected.lines()).enumerate() {
                if a != b {
                    i = k + 1;
                    got = a;
                    want = b;
                    break;
                }
            }
            panic!(
                "README block `{name}` diverges from examples/{name}.rs at line {i}:\n  README:  {got}\n  example: {want}\n(edit the example, then paste it into the README under `// examples/{name}.rs`)"
            );
        }
        seen.push(name.clone());
    }
    let shown = seen.len();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), shown, "an example is shown twice in the README");
    for name in &example_files {
        let linked = readme.contains(&format!("](examples/{name}.rs)"));
        assert!(
            seen.contains(name) || linked,
            "examples/{name}.rs is neither shown nor linked in the README"
        );
    }
    assert!(
        shown <= SHOWN_IN_FULL,
        "the README shows {shown} examples in full; at most {SHOWN_IN_FULL}, the rest linked"
    );
}

/// How many examples the README shows in full: the quick start and one more.
const SHOWN_IN_FULL: usize = 2;
/// The quick start's bound, in lines of Rust.
const QUICK_START_LINES: usize = 12;

#[test]
fn the_quick_start_is_the_quickstart_example_in_at_most_a_dozen_lines() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = fs::read_to_string(root.join("README.md")).unwrap();
    let blocks = readme_blocks(&readme);
    let (name, body) = blocks.first().expect("the README shows no example");
    assert_eq!(
        name, "quickstart",
        "the README's first Rust block is examples/{name}.rs, not the quick start"
    );
    assert_eq!(
        body,
        &example_body(&root.join("examples/quickstart.rs")),
        "the quick start is not examples/quickstart.rs"
    );
    let lines = body.lines().count();
    assert!(
        lines <= QUICK_START_LINES,
        "the quick start is {lines} lines of Rust; at most {QUICK_START_LINES}"
    );
    let quick = readme
        .find("\n## Quick start\n")
        .expect("no `## Quick start`");
    let block = readme.find("// examples/quickstart.rs").unwrap();
    let next = readme[quick + 1..].find("\n## ").map(|e| e + quick + 1);
    assert!(
        block > quick && next.is_none_or(|n| block < n),
        "the quick start's block is not under `## Quick start`"
    );
}
