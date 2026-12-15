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
//! or `let serial = serial();`), the tests that only allocate included; a
//! `use`, a `const` or a nested `fn` before it is an item, which runs nothing,
//! and a `static` or any statement before it is refused. A file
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
//! The guard keeps a binary's own tests apart; it cannot keep out the
//! harness's own thread, which allocates the channel it waits on after it
//! starts the test's thread, and on a loaded host inside a count (three blocks
//! and 208 bytes; `support/heap_count.rs`). So the second rule: a test file
//! that installs a `#[global_allocator]` reads no `total_blocks` or
//! `total_bytes` itself but through `tests/support/heap_count.rs`, which takes
//! the least of several counts (another thread can only add to a count), the
//! file declaring that module; `BY_HAND` names the files that read the totals
//! and judge none of them exactly, each with its reason.
//!
//! The scan reads each file through the crate's one token reader
//! (`tests/arch_support/mod.rs`): a comment is blank and a literal (a string,
//! raw or byte string, or a character) is blank inside its quotes, so a `//`
//! or a `;` inside a literal is never read as code, and a form the scan
//! cannot read to its end is refused by its line instead of passing.
//!
//! What it cannot see: a guard dropped before the body ends, a test declared
//! by a macro, a thread the test itself starts, and an exact live or peak
//! figure (`curr_bytes`, `max_bytes`) judged by hand, which the peak tests
//! read with room of their own.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Source reads are test assertions.

mod arch_support;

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

/// The files that read the totals by hand and judge none of them exactly,
/// each with its reason; this list only shrinks.
const BY_HAND: &[(&str, &str)] = &[
    (
        "beef_link_refuse_order.rs",
        "judges a difference of totals against a margin of about 3 MiB, room of its own",
    ),
    (
        "memory_profiling.rs",
        "prints the totals of its allocation benchmarks; its judged figures are peaks with room",
    ),
];

/// The module declaration through which a heap count is read.
const HELPER: &str = "#[path = \"support/heap_count.rs\"]";

/// `text` as the compiler reads it, line for line and column for column: every comment
/// blank and the inside of every literal written as `_`, read through the crate's one token
/// reader. A literal that does not close is refused by its line.
fn code_of(text: &str) -> Result<String, String> {
    let mut code: Vec<u8> = text
        .bytes()
        .map(|b| if b == b'\n' { b'\n' } else { b' ' })
        .collect();
    let base = text.as_ptr().addr();
    for token in arch_support::raw_text_tokens(text) {
        let start = token.text.as_ptr().addr() - base;
        let span = &mut code[start..start + token.text.len()];
        span.copy_from_slice(token.text.as_bytes());
        if !token.literal {
            continue;
        }
        let open = token.text.find(['"', '\'']).expect("a literal has a quote");
        let quote = token.text.as_bytes()[open];
        let close = token.text.bytes().rposition(|b| b == quote).unwrap_or(open);
        if close == open {
            return Err(format!(
                "line {}: a literal the scan cannot close",
                token.line
            ));
        }
        for b in &mut span[open + 1..close] {
            if *b != b'\n' {
                *b = b'_';
            }
        }
    }
    Ok(String::from_utf8(code).expect("ASCII written over whole characters"))
}

/// Whether `code`, a file read by [`code_of`], reads a dhat total.
fn reads_a_total_by_hand(code: &str) -> bool {
    code.contains("total_blocks") || code.contains("total_bytes")
}

/// Why `text`, a test file, breaks the count rule, if it does.
fn count_refusal(name: &str, text: &str) -> Option<String> {
    if !installs_an_allocator(text) || BY_HAND.iter().any(|(n, _)| *n == name) {
        return None;
    }
    let code = match code_of(text) {
        Ok(code) => code,
        Err(why) => return Some(format!("{name}: {why}")),
    };
    if reads_a_total_by_hand(&code) {
        return Some(format!(
            "{name}: reads `total_blocks` or `total_bytes` by hand; read the count through \
             `support/heap_count.rs` (the least of several counts)"
        ));
    }
    if text.contains("heap_count::") && !text.contains(HELPER) {
        return Some(format!("{name}: names `heap_count` without `{HELPER}`"));
    }
    None
}

const OPENINGS: &[&str] = &["let _serial = serial();", "let serial = serial();"];

fn installs_an_allocator(text: &str) -> bool {
    text.lines().any(|l| l.trim() == "#[global_allocator]")
}

/// The two spellings of a lock taken whatever a panicking holder left in it: a closure, or the
/// method itself (what Clippy's `redundant_closure_for_method_calls` writes).
const POISON_TOLERANT: &[&str] = &[
    "PROFILER.lock().unwrap_or_else(|e|e.into_inner())",
    "PROFILER.lock().unwrap_or_else(std::sync::PoisonError::into_inner)",
];

/// Whether `text` takes the `PROFILER` lock poison-tolerantly, read with its whitespace
/// removed, so a call that rustfmt breaks over lines reads as the same call.
fn takes_the_lock_poison_tolerantly(text: &str) -> bool {
    let compact: String = text.split_whitespace().collect();
    POISON_TOLERANT.iter().any(|form| compact.contains(form))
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

/// Line `i` of `lines`, or the refusal of a form that opened on line `from` and runs past
/// the end of the file.
fn line_at<'a>(lines: &[&'a str], i: usize, from: usize, form: &str) -> Result<&'a str, String> {
    lines
        .get(i)
        .copied()
        .ok_or_else(|| format!("line {}: {form} the scan cannot read to its end", from + 1))
}

/// The names of the test functions of `text` whose body does not open with
/// the guard, and how many test functions it holds; a form the scan cannot
/// read is refused by its line.
fn tests_without_the_guard(text: &str) -> Result<(usize, Vec<String>), String> {
    let code = code_of(text)?;
    let lines: Vec<&str> = code.lines().collect();
    let (mut count, mut missing) = (0, Vec::new());
    let mut i = 0;
    while i < lines.len() {
        if !is_a_test_attribute(lines[i]) {
            i += 1;
            continue;
        }
        count += 1;
        let from = i;
        // The signature: from the `fn` line to the line that opens the body.
        while after_fn(line_at(&lines, i, from, "a test")?).is_none() {
            i += 1;
        }
        let name = after_fn(lines[i])
            .unwrap()
            .split('(')
            .next()
            .unwrap()
            .to_string();
        while !line_at(&lines, i, from, "a test's signature")?
            .trim_end()
            .ends_with('{')
        {
            i += 1;
        }
        i += 1;
        // The opening statement: past blank lines (a comment reads blank) and
        // items. An item runs nothing where it stands: a `use` or a `const` (to
        // its `;`), and a nested `fn` (to the `}` at its own indent, as rustfmt
        // writes it).
        loop {
            let line = line_at(&lines, i, from, "a test's body")?.trim();
            if line.is_empty() {
                i += 1;
            } else if line.starts_with("use ") || line.starts_with("const ") {
                let item = i;
                while !line_at(&lines, i, item, "an item")?
                    .trim_end()
                    .ends_with(';')
                {
                    i += 1;
                }
                i += 1;
            } else if line.starts_with("fn ") {
                let item = i;
                let indent = &lines[i][..lines[i].len() - lines[i].trim_start().len()];
                let close = format!("{indent}}}");
                if !line.ends_with('}') {
                    while line_at(&lines, i, item, "a nested `fn`")?.trim_end() != close {
                        i += 1;
                    }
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
    Ok((count, missing))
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
        let (count, missing) = match tests_without_the_guard(&text) {
            Ok(read) => read,
            Err(why) => {
                refusals.push(format!("{name}: {why}"));
                continue;
            }
        };
        if count < 2 {
            continue;
        }
        bound.push(name.clone());
        if !text.contains("fn serial() ->") || !takes_the_lock_poison_tolerantly(&text) {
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
        #[test]\nfn items_first() {\n    use std::fmt;\n    const M: [u8; 2] = [\n        1, 2,\n    ];\n    /// The peak.\n    fn peak(f: impl FnOnce()) -> u64 {\n        f();\n        0\n    }\n    fn one() {}\n    const N: usize = 3; // three\n    let _serial = serial();\n}\n\
        #[test]\nfn lock_in_a_helper() {\n    fn helper() {\n        let _serial = serial();\n    }\n    let script = vec![0u8; 8];\n}\n\
        #[test]\nfn const_then_setup() {\n    const N: usize = 3;\n    let script = vec![0u8; N];\n    let _serial = serial();\n}\n\
        #[test]\nfn static_first() {\n    static S: u8 = 0;\n    let _serial = serial();\n}\n\
        #[test]\nfn const_url_then_setup() {\n    const U: &str = \"https://example.invalid\";\n    let script = vec![0u8; 8];\n    let _serial = serial();\n}\n\
        #[test]\nfn raw_url_then_setup() {\n    const U: &str = r#\"https://example.invalid\"#;\n    let script = vec![0u8; 8];\n    let _serial = serial();\n}\n\
        #[test]\nfn bytes_then_setup() {\n    const B: &[u8] = b\"//\";\n    let script = vec![0u8; 8];\n    let _serial = serial();\n}\n\
        #[test]\nfn slash_pair_then_setup() {\n    const P: [char; 2] = ['/', '/'];\n    let script = vec![0u8; 8];\n    let _serial = serial();\n}\n\
        #[test]\nfn quote_char_then_url() {\n    const Q: (char, &str) = ('\"', \"//\");\n    let script = vec![0u8; 8];\n    let _serial = serial();\n}\n\
        #[test]\nfn guard_inside_a_string() {\n    const S: &str = \"a;\n    let _serial = serial();\n    \";\n    let script = vec![0u8; 8];\n    let _serial = serial();\n}\n\
        #[test]\nfn commented_items() {\n    /* a block; */ const N: usize = 3; // \"\n    let _serial = serial();\n}\n\
        #[test]\nfn last() {\n    let _serial = serial();\n}\n";
    assert!(installs_an_allocator(planted));
    assert_eq!(
        tests_without_the_guard(planted),
        Ok((
            18,
            vec![
                "unguarded".to_string(),
                "spawned".to_string(),
                "public".to_string(),
                "lock_in_a_helper".to_string(),
                "const_then_setup".to_string(),
                "static_first".to_string(),
                "const_url_then_setup".to_string(),
                "raw_url_then_setup".to_string(),
                "bytes_then_setup".to_string(),
                "slash_pair_then_setup".to_string(),
                "quote_char_then_url".to_string(),
                "guard_inside_a_string".to_string()
            ]
        ))
    );
}

#[test]
fn the_scan_refuses_by_its_line_a_form_it_cannot_read_1369() {
    let head = "#[global_allocator]\nstatic A: dhat::Alloc = dhat::Alloc;\n";
    // A `const` with no `;` before the file ends.
    let item = format!("{head}#[test]\nfn t() {{\n    const N: usize = 3\n}}\n");
    assert_eq!(
        tests_without_the_guard(&item),
        Err("line 5: an item the scan cannot read to its end".to_string())
    );
    // A nested `fn` whose `}` is not at its own indent.
    let nested = format!("{head}#[test]\nfn t() {{\n    fn f() {{\n}}\n");
    assert_eq!(
        tests_without_the_guard(&nested),
        Err("line 5: a nested `fn` the scan cannot read to its end".to_string())
    );
    // A test attribute with no function after it.
    assert_eq!(
        tests_without_the_guard(&format!("{head}#[test]\n")),
        Err("line 3: a test the scan cannot read to its end".to_string())
    );
    // A string that does not close, read for the guard and for a count alike.
    let open = format!("{head}#[test]\nfn t() {{\n    const U: &str = \"//;\n}}\n");
    assert_eq!(
        tests_without_the_guard(&open),
        Err("line 5: a literal the scan cannot close".to_string())
    );
    assert_eq!(
        count_refusal("planted.rs", &open),
        Some("planted.rs: line 5: a literal the scan cannot close".to_string())
    );
}

#[test]
fn a_total_is_read_past_a_string_holding_a_comment_and_never_inside_one_1369() {
    let head = "#[global_allocator]\nstatic A: dhat::Alloc = dhat::Alloc;\n";
    // A total read after a string holding `//` is read; a total inside a string is not.
    let after = format!("{head}fn f() {{ let u = \"https://x\"; s.total_blocks; }}\n");
    assert!(count_refusal("planted.rs", &after).is_some());
    let inside = format!("{head}fn f() {{ let u = \"total_blocks\"; }}\n");
    assert_eq!(count_refusal("planted.rs", &inside), None);
}

/// The files that count heap blocks or bytes when the rule was written: the
/// scan must find each reading through the helper.
const COUNTING: &[&str] = &[
    "bignumber_owned_arithmetic_heap.rs",
    "script_arithmetic_allocations_378.rs",
    "script_pushdrop_lock_one_allocation.rs",
    "transaction_held_output_alloc_1180.rs",
];

#[test]
fn every_heap_count_is_the_least_of_several_counts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("tests"), false, &mut files);
    files.sort();
    let mut refusals = Vec::new();
    let mut helped = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).expect("a test file");
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        refusals.extend(count_refusal(&name, &text));
        if installs_an_allocator(&text) && text.contains(HELPER) {
            helped.push(name);
        }
    }
    for counting in COUNTING {
        assert!(
            helped.iter().any(|h| h == counting),
            "the scan no longer finds {counting} reading through the helper among {helped:?}"
        );
    }
    for (name, reason) in BY_HAND {
        let text = fs::read_to_string(root.join("tests").join(name)).expect("a listed file");
        assert!(
            reads_a_total_by_hand(&code_of(&text).expect("a listed file the scan reads")),
            "{name} no longer reads a total ({reason}): take it off the list"
        );
    }
    assert!(
        refusals.is_empty(),
        "a heap count read once can hold another thread's blocks:\n{}",
        refusals.join("\n")
    );
}

#[test]
fn the_scan_refuses_a_count_read_once_by_hand() {
    // The form that failed one run in many: a count read once around the call.
    let old = "#[global_allocator]\nstatic A: dhat::Alloc = dhat::Alloc;\n\
        fn heap<T>(f: impl FnOnce() -> T) -> (u64, T) {\n\
            let before = dhat::HeapStats::get();\n    let value = f();\n\
            let after = dhat::HeapStats::get();\n\
            (after.total_blocks - before.total_blocks, value)\n}\n";
    assert!(count_refusal("planted.rs", old)
        .is_some_and(|r| r.contains("reads `total_blocks` or `total_bytes` by hand")));
    let bytes = "#[global_allocator]\nstatic A: dhat::Alloc = dhat::Alloc;\n\
        fn f() { assert_eq!(dhat::HeapStats::get().total_bytes, 5); }\n";
    assert!(count_refusal("planted.rs", bytes).is_some());
    // The helper named without its declaration.
    let undeclared = "#[global_allocator]\nstatic A: dhat::Alloc = dhat::Alloc;\n\
        fn f() { let (c, _) = heap_count::least_heap(|| (), |()| ()); }\n";
    assert!(count_refusal("planted.rs", undeclared).is_some());
    // The form the rule asks for, and a total named in a comment alone.
    let new = "#[global_allocator]\nstatic A: dhat::Alloc = dhat::Alloc;\n\
        #[path = \"support/heap_count.rs\"]\nmod heap_count;\n\
        // the old form read total_blocks once\n\
        fn f() { let (c, _) = heap_count::least_heap(|| (), |()| ()); assert_eq!(c.blocks, 0); }\n";
    assert_eq!(count_refusal("planted.rs", new), None);
    // A file with no counting allocator is not bound.
    assert_eq!(
        count_refusal("planted.rs", "fn f() { x.total_blocks; }\n"),
        None
    );
}

#[test]
fn the_lock_check_takes_either_spelling_and_refuses_any_other_1369() {
    assert!(takes_the_lock_poison_tolerantly(
        "PROFILER\n        .lock()\n        .unwrap_or_else(std::sync::PoisonError::into_inner)"
    ));
    assert!(takes_the_lock_poison_tolerantly(
        "PROFILER.lock().unwrap_or_else(|e| e.into_inner())"
    ));
    assert!(!takes_the_lock_poison_tolerantly(
        "PROFILER.lock().unwrap()"
    ));
    assert!(!takes_the_lock_poison_tolerantly(
        "PROFILER.lock().unwrap_or_else(|_| panic!())"
    ));
    assert!(!takes_the_lock_poison_tolerantly(
        "OTHER.lock().unwrap_or_else(std::sync::PoisonError::into_inner)"
    ));
}
