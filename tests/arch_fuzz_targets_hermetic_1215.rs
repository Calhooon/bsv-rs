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
//! This guard reads every Rust source under `fuzz/fuzz_targets/` (nothing
//! else; no network, no environment) and refuses, by file and word:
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
use std::path::{Path, PathBuf};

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
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fuzz/fuzz_targets");
    let mut out = Vec::new();
    sources(&base, &base, &mut out);
    assert!(out.len() >= 40, "the fuzz targets are read: {}", out.len());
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
