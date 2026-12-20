//! A fuzz target is hermetic and deterministic (#1215).
//!
//! The nightly of 2026-12-02 reported crashes of `fuzz_websocket_upgrade`
//! that no input caused: the target answered each input from a loopback
//! listener of its own, on a new port and a new thread, and under the
//! nightly's two processes the closed connections held every ephemeral port
//! of the host until a `bind` failed and the target's own `unwrap` aborted.
//! Rule 4 of the root `CLAUDE.md` (a test depends on no network, present or
//! absent) binds a fuzz target too: what it reports must be a function of
//! its input.
//!
//! This guard reads every Rust source under `fuzz/fuzz_targets/` and every
//! file one of them declares as a module from outside it, with the files
//! those declare in turn (the number targets' oracle,
//! `tests/support/number_oracle_514.rs`, and the file it declares); nothing
//! else, no network, no environment. A file outside the folder is named by
//! its path from the repository's root. It refuses, by file and word:
//!
//! - a socket (`TcpListener`, `TcpStream`, `UdpSocket`, `UnixListener`,
//!   `UnixStream`), a thread or task (`thread::spawn`, `thread::Builder`,
//!   `tokio::spawn`), a sleep (`sleep(`) or a clock
//!   (`Instant::now`, `SystemTime`) outside [`LISTED`], whose rows are the
//!   three targets that read an answer through `reqwest`, which reaches no
//!   reader without a socket: each binds ONE listener for the life of its
//!   process and answers on kept-alive connections, so a connection is reused
//!   while an answer is read to its end (an answer refused before its end, a
//!   declared length past the bound among them, costs one new connection). The
//!   list only shrinks: a row whose word has left its file fails
//!   until the row is removed;
//! - a runtime built inside the `fuzz_target!` body (`runtime::Builder`,
//!   `Runtime::new`), one an input.
//!
//! What it cannot see: a word reached through a `use` alias, a helper crate,
//! or a door of the library that opens a socket itself.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

const WORDS: &[&str] = &[
    "TcpListener",
    "TcpStream",
    "UdpSocket",
    "UnixListener",
    "UnixStream",
    "thread::spawn",
    "thread::Builder",
    "tokio::spawn",
    "sleep(",
    "Instant::now",
    "SystemTime",
];

/// `(file under fuzz/fuzz_targets/, word)`: the sites left, with the reason
/// in the module's header.
const LISTED: &[(&str, &str)] = &[
    ("fuzz_broadcast_answers.rs", "TcpListener"),
    ("fuzz_broadcast_answers.rs", "TcpStream"),
    ("fuzz_broadcast_answers.rs", "thread::spawn"),
    ("fuzz_http_json_responses.rs", "TcpListener"),
    ("fuzz_http_json_responses.rs", "TcpStream"),
    ("fuzz_http_json_responses.rs", "thread::spawn"),
    ("fuzz_lookup_answer.rs", "TcpListener"),
    ("fuzz_lookup_answer.rs", "TcpStream"),
    ("fuzz_lookup_answer.rs", "thread::spawn"),
];

fn sources(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            sources(&path, base, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let name = path
                .strip_prefix(base)
                .expect("under the base")
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
            out.push((name, text));
        }
    }
}

fn targets() -> Vec<(String, String)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let base = root.join("fuzz/fuzz_targets");
    let mut out = Vec::new();
    sources(&base, &base, &mut out);
    assert!(out.len() >= 40, "the fuzz targets are read: {}", out.len());
    declared_outside(&root, &base, &mut out);
    out
}

/// The files `text`, the source at `file`, declares as modules: each
/// `#[path = ".."]` read from the file's folder, and each `mod x;` without
/// one found beside the file (`x.rs` or `x/mod.rs`), the reach of the replay
/// planner's `target_files` (`.github/scripts/speed_guards.py`). Lexical: a
/// `#[path]` in a comment is followed too, which reads more, never less.
fn declared(file: &Path, text: &str) -> Vec<PathBuf> {
    let folder = file.parent().expect("a file stands in a folder");
    let mut out: Vec<PathBuf> = text
        .split("#[path = \"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .map(|literal| without_parents(&folder.join(literal)))
        .collect();
    for line in text.lines().map(str::trim) {
        let line = line.strip_prefix("pub ").unwrap_or(line);
        let Some(name) = line
            .strip_prefix("mod ")
            .and_then(|rest| rest.strip_suffix(';'))
        else {
            continue;
        };
        let beside = [
            folder.join(format!("{name}.rs")),
            folder.join(name).join("mod.rs"),
        ];
        out.extend(beside.into_iter().find(|candidate| candidate.is_file()));
    }
    out
}

/// Adds to `out` every file a source under `base` declares from outside it,
/// and the files those declare in turn, each named by its path from `root`:
/// a target's code wherever it stands.
fn declared_outside(root: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let mut todo: Vec<(PathBuf, String)> = out
        .iter()
        .map(|(name, text)| (base.join(name), text.clone()))
        .collect();
    let mut seen = BTreeSet::new();
    while let Some((file, text)) = todo.pop() {
        for found in declared(&file, &text) {
            if found.starts_with(base) || !seen.insert(found.clone()) {
                continue;
            }
            let name = found
                .strip_prefix(root)
                .expect("under the repository")
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let text = fs::read_to_string(&found).unwrap_or_else(|e| panic!("{name}: {e}"));
            out.push((name, text.clone()));
            todo.push((found, text));
        }
    }
}

/// `path` with each `..` taken with the component before it.
fn without_parents(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        if part == Component::ParentDir {
            out.pop();
        } else {
            out.push(part);
        }
    }
    out
}

/// The text less its comment lines (a doc may name what the code may not).
fn code(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The `(file, word)` sites of `WORDS` in `sources`.
fn sites(sources: &[(String, String)]) -> BTreeSet<(String, String)> {
    let mut found = BTreeSet::new();
    for (name, text) in sources {
        let code = code(text);
        for word in WORDS {
            if code.contains(word) {
                found.insert((name.clone(), (*word).to_string()));
            }
        }
    }
    found
}

/// The files of `sources` that build a runtime at or after their
/// `fuzz_target!` line, so one an input.
fn runtime_an_input(sources: &[(String, String)]) -> Vec<String> {
    sources
        .iter()
        .filter(|(_, text)| {
            let code = code(text);
            code.find("fuzz_target!(").is_some_and(|body| {
                code[body..].contains("runtime::Builder") || code[body..].contains("Runtime::new")
            })
        })
        .map(|(name, _)| name.clone())
        .collect()
}

#[test]
fn no_fuzz_target_opens_a_socket_starts_a_thread_sleeps_or_reads_the_clock_outside_the_listed_1215()
{
    let found = sites(&targets());
    let listed: BTreeSet<(String, String)> = LISTED
        .iter()
        .map(|(file, word)| ((*file).to_string(), (*word).to_string()))
        .collect();
    let unlisted: Vec<_> = found.difference(&listed).collect();
    assert!(
        unlisted.is_empty(),
        "a fuzz target's report is a function of its input: no socket, thread, sleep or clock \
         of its own (#1215): {unlisted:?}"
    );
    let gone: Vec<_> = listed.difference(&found).collect();
    assert!(
        gone.is_empty(),
        "the list only shrinks: remove the rows whose word has left its file: {gone:?}"
    );
}

#[test]
fn no_fuzz_target_builds_a_runtime_for_each_input_1215() {
    let built = runtime_an_input(&targets());
    assert!(
        built.is_empty(),
        "a runtime is built once for the process (a `thread_local!` or a `OnceLock` above \
         `fuzz_target!`), not for each input (#1215): {built:?}"
    );
}

/// A target's file outside `fuzz/fuzz_targets/` is read (#1520): the number
/// targets' oracle and the file it declares in turn, each once, and no file
/// under the folder a second time.
#[test]
fn a_file_a_target_declares_from_outside_the_folder_is_read_1520() {
    let read = targets();
    let outside: Vec<&str> = read
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| name.starts_with("tests/"))
        .collect();
    assert_eq!(
        outside,
        vec![
            "tests/support/number_oracle_514.rs",
            "tests/support/script_bytes_big_514.rs",
        ]
    );
    let names: BTreeSet<&str> = read.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names.len(), read.len(), "a file is read once");
    // the reader of declarations, on a probe: a `#[path]` is read from the
    // declaring file's folder, its `..` taken out
    assert_eq!(
        declared(
            Path::new("/r/fuzz/fuzz_targets/t.rs"),
            "#[path = \"../../tests/support/o.rs\"]\nmod oracle;\n"
        ),
        vec![PathBuf::from("/r/tests/support/o.rs")]
    );
}

/// The reader on a probe: the words are found in code and not in a comment,
/// and a runtime is judged by where it is built.
#[test]
fn the_hermetic_reader_judges_the_probe_1215() {
    let probe = vec![
        (
            "socket.rs".to_string(),
            "// a TcpStream in a comment\nfn f() { std::net::TcpListener::bind(\"127.0.0.1:0\"); }\n\
             fuzz_target!(|data: &[u8]| { std::thread::spawn(|| ()); });\n"
                .to_string(),
        ),
        (
            "runtime.rs".to_string(),
            "fuzz_target!(|data: &[u8]| {\n let rt = tokio::runtime::Builder::new_current_thread();\n});\n"
                .to_string(),
        ),
        (
            "runtime_new.rs".to_string(),
            "fuzz_target!(|data: &[u8]| { let rt = tokio::runtime::Runtime::new(); });\n"
                .to_string(),
        ),
        (
            "spawned.rs".to_string(),
            "fuzz_target!(|data: &[u8]| {\n tokio::spawn(async {});\n \
             std::thread::Builder::new().spawn(|| ());\n});\n"
                .to_string(),
        ),
        (
            "kept.rs".to_string(),
            "thread_local! { static RT: Runtime = tokio::runtime::Builder::new_current_thread(); }\n\
             fuzz_target!(|data: &[u8]| {});\n"
                .to_string(),
        ),
    ];
    let found: Vec<_> = sites(&probe).into_iter().collect();
    assert_eq!(
        found,
        vec![
            ("socket.rs".to_string(), "TcpListener".to_string()),
            ("socket.rs".to_string(), "thread::spawn".to_string()),
            ("spawned.rs".to_string(), "thread::Builder".to_string()),
            ("spawned.rs".to_string(), "tokio::spawn".to_string()),
        ]
    );
    assert_eq!(
        runtime_an_input(&probe),
        vec!["runtime.rs".to_string(), "runtime_new.rs".to_string()]
    );
}
