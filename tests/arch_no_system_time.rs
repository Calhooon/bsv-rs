//! Native time and threads cannot leak into code compiled for wasm32, and no code under
//! `src/block/` reads a clock on any target.
//!
//! The second rule (#1330): `check_proof_of_work` sees a hash, bits and a limit, and
//! `next_work_required` is given the new header's time as an argument, so a proof-of-work answer
//! depends only on its inputs. Every file under `src/block/` is read once as a native build and
//! once as a wasm32 build, and refused in it are a path segment `time` (a later member of a `use`
//! group is caught where it is used), a clock's name (`CLOCK_NAMES`) and every function
//! `src/util/time.rs` defines, read from that file. The bound: a clock reached through a function
//! of another module under another name is outside it.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

const ALLOWED: &[(&str, &str, usize)] = &[];

fn native_site(tokens: &[arch_support::Token<'_>], at: usize) -> bool {
    if tokens[at].literal {
        return false;
    }
    if tokens[at].text == "SystemTime" {
        return true;
    }
    if tokens[at].text != "thread" {
        return false;
    }
    // Reject the module at direct and grouped std imports too, so an alias
    // cannot hide a later spawn. An ordinary variable named thread is fine.
    let in_std_import = tokens[..at]
        .iter()
        .rposition(|t| matches!(t.text, "use" | ";"))
        .is_some_and(|start| {
            tokens[start].text == "use"
                && (tokens.get(start + 1).is_some_and(|t| t.text == "std")
                    || (tokens.get(start + 1).is_some_and(|t| t.text == "::")
                        && tokens.get(start + 2).is_some_and(|t| t.text == "std")))
        });
    in_std_import
        || (at >= 2 && tokens[at - 2].text == "std" && tokens[at - 1].text == "::")
        || (tokens.get(at + 1).is_some_and(|t| t.text == "::")
            && tokens.get(at + 2).is_some_and(|t| t.text == "spawn"))
}

#[test]
fn native_time_and_threads_stay_in_util_or_native_cfg() {
    let mut sites = Vec::new();
    for source in arch_support::sources() {
        if source.path.starts_with("src/util/") {
            continue;
        }
        let tokens = source.portable_tokens();
        for at in 0..tokens.len() {
            if native_site(&tokens, at) {
                sites.push((
                    source.path.clone(),
                    tokens[at].line,
                    source.line(tokens[at].line).to_owned(),
                ));
            }
        }
    }
    arch_support::check_sites(
        "native time/thread outside util or a native cfg",
        &sites,
        ALLOWED,
    );
    println!("native time/thread exceptions: {}", ALLOWED.len());
}

#[test]
fn native_cfg_covers_only_the_annotated_item_or_block() {
    let source = r#"
#[cfg(not(target_arch = "wasm32"))]
fn native() { std::thread::spawn(task); }
fn portable() { std::time::SystemTime::now(); }
#[cfg(all(feature = "http", not(target_arch = "wasm32")))]
fn native_http() { std::thread::spawn(task); }
#[cfg(any(feature = "http", not(target_arch = "wasm32")))]
fn could_be_wasm() { std::thread::spawn(task); }
fn block() {
    #[cfg(not(target_arch = "wasm32"))]
    { std::thread::spawn(task); }
    std::time::SystemTime::now();
}
"#;
    let tokens = arch_support::code_tokens(source, true);
    let lines: Vec<_> = (0..tokens.len())
        .filter(|at| native_site(&tokens, *at))
        .map(|at| tokens[at].line)
        .collect();
    assert_eq!(lines, [4, 8, 12]);
}

#[test]
fn grouped_thread_import_and_wasm_only_code_are_not_exempt() {
    for source in [
        "use std::{thread::{spawn as start}};",
        "#[cfg(target_arch = r#\"wasm32\"#)] fn f() { std::thread::spawn(task); }",
    ] {
        let tokens = arch_support::code_tokens(source, true);
        assert!((0..tokens.len()).any(|at| native_site(&tokens, at)));
    }
    let tokens = arch_support::code_tokens("fn f() { let thread = 1; drop(thread); }", true);
    assert!(!(0..tokens.len()).any(|at| native_site(&tokens, at)));
}

/// The module's folder.
const BLOCK: &str = "src/block/";

/// The crate's clock helpers, each a `fn` of this file.
const CLOCK_HELPERS: &str = "src/util/time.rs";

/// Names of a clock the module never holds.
const CLOCK_NAMES: [&str; 8] = [
    "SystemTime",
    "Instant",
    "UNIX_EPOCH",
    "now",
    "Date",
    "web_time",
    "chrono",
    "js_sys",
];

/// The files under `src/block/` the guard must read: a scan that finds fewer read nothing.
const AT_LEAST: usize = 8;

/// Every function name `src/util/time.rs` defines.
fn clock_helpers() -> Vec<String> {
    let text = arch_support::read(CLOCK_HELPERS);
    let tokens = arch_support::code_tokens(&text, false);
    let mut names: Vec<String> = tokens
        .windows(2)
        .filter(|pair| pair[0].text == "fn" && !pair[1].literal)
        .map(|pair| pair[1].text.to_string())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The refusals of one file's code tokens.
fn clock_reads(path: &str, tokens: &[arch_support::Token<'_>], helpers: &[String]) -> Vec<String> {
    let mut errors = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.literal {
            continue;
        }
        let before = at.checked_sub(1).and_then(|i| tokens.get(i));
        let after = tokens.get(at + 1);
        let path_segment = before.is_some_and(|t| t.text == "::" || t.text == "{")
            || after.is_some_and(|t| t.text == "::");
        let named = if token.text == "time" && path_segment {
            Some("a path through `time`")
        } else if CLOCK_NAMES.contains(&token.text) {
            Some("a clock's name")
        } else if helpers.iter().any(|h| h == token.text) {
            Some("a clock helper of `src/util/time.rs`")
        } else {
            None
        };
        if let Some(what) = named {
            errors.push(format!(
                "{path}:{}: `{}` is {what}: a proof-of-work answer depends only on its inputs",
                token.line, token.text
            ));
        }
    }
    errors
}

/// The refusals of one file's text, read as a native and as a wasm32 build.
fn file_errors(path: &str, text: &str, helpers: &[String]) -> Vec<String> {
    let mut errors = clock_reads(path, &arch_support::code_tokens(text, false), helpers);
    for error in clock_reads(path, &arch_support::code_tokens(text, true), helpers) {
        if !errors.contains(&error) {
            errors.push(error);
        }
    }
    errors
}

#[test]
fn no_file_under_src_block_reads_a_clock() {
    let helpers = clock_helpers();
    assert!(
        helpers.iter().any(|h| h == "current_time_ms"),
        "{CLOCK_HELPERS}: its helpers were not read ({helpers:?})"
    );
    let mut errors = Vec::new();
    let mut read = 0;
    for source in arch_support::sources() {
        let path = format!("src/{}", source.path.trim_start_matches("src/"));
        if !path.starts_with(BLOCK) {
            continue;
        }
        read += 1;
        errors.extend(file_errors(&path, &source.text, &helpers));
    }
    assert!(
        read >= AT_LEAST,
        "{BLOCK}: {read} files read, fewer than {AT_LEAST}: the scan read nothing"
    );
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn every_spelling_of_a_clock_read_is_refused() {
    let helpers = clock_helpers();
    let planted = [
        "fn f() -> std::time::SystemTime { std::time::SystemTime::now() }",
        "use std::time::Instant;\nfn f() { let _ = Instant::now(); }",
        "fn f() -> u64 { crate::util::time::current_time_secs() }",
        "use crate::util::{time};\nfn f() -> u64 { time::current_time_ms() }",
        "use crate::util::time::*;\nfn f() -> u64 { current_time_ms() }",
        "#[cfg(target_arch = \"wasm32\")]\nfn f() -> f64 { js_sys::Date::now() }",
        "use core::time as t;\nfn f() {}",
    ];
    for text in planted {
        assert!(
            !file_errors("src/block/planted.rs", text, &helpers).is_empty(),
            "a clock read passed the guard:\n{text}"
        );
    }
    let quiet = [
        "pub struct HeaderLink { pub time: u32 }\nfn f(l: &HeaderLink) -> u32 { l.time }",
        "// std::time::SystemTime::now() in a comment\nfn f() {}",
        "fn f() -> &'static str { \"Instant\" }",
        "#[cfg(test)]\nmod tests { fn f() { let _ = std::time::Instant::now(); } }",
    ];
    for text in quiet {
        let errors = file_errors("src/block/quiet.rs", text, &helpers);
        assert!(errors.is_empty(), "{text}\n{}", errors.join("\n"));
    }
}
