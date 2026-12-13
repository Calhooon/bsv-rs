//! Every Rust file under `src/` is compiled, and every unit-test file there
//! still holds a test (#1187).
//!
//! A file under `src/` that no `mod` line declares is not compiled: its tests
//! stop running and nothing fails. Each split of a long file moves unit tests
//! into files of their own, so this walk holds the whole tree at once, from
//! `src/lib.rs` along every module declaration, as the compiler resolves it:
//!
//! - `mod name;` in `lib.rs`, a `mod.rs` or a file loaded by `#[path]` is
//!   `name.rs` or `name/mod.rs` beside it; in any other file `a/b.rs` it is
//!   under `a/b/`; inside an inline `mod m { .. }` the folder `m/` is added;
//! - `#[path = "x"] mod name;` is `x` relative to the declaring file's folder,
//!   or, inside an inline module, to the folder `mod name;` would use there;
//! - a declaration under any `cfg` still declares (`#[cfg(test)]` included),
//!   since a file declared under a feature is compiled by the build that turns
//!   it on.
//!
//! A unit-test file is named as one: `*_tests.rs`, `tests.rs`, `tests_*.rs`,
//! `*_tests_*.rs`, or any file in a folder named `*_tests`. It holds a test
//! when it carries a `#[test]`, `#[tokio::test]` or `#[tokio::test(..)]`
//! attribute outside comments and literals. Its declaration stands under
//! `cfg(test)`: on itself, on an inline module around it, on the declaration
//! of a file above it, or as the file's own `#![cfg(test)]`; and under no
//! `cfg` but `test` and the few forms of `TEST_CFGS` (`test` with a feature
//! the tree names). A declaration under another `cfg` (`not(test)`, `any()`,
//! a feature alone) or under none fails, naming the file and the line.
//!
//! A form this walk does not resolve (a `mod` not followed by a name and `;`
//! or `{`, a `#[path]` on an inline module, a `path` inside `cfg_attr`, a path
//! with an escape, a `mod name;` matching no file or two) fails, naming the
//! file and the line. What it cannot see: a file `include!`d (none under
//! `src/` today; such a file would read as undeclared, which fails) and a
//! test written by a macro another file defines (a unit-test file holding
//! only such tests would read as holding none, which fails), and a `mod
//! name;` with a fixed name inside a `macro_rules!` body, read as declared
//! whether or not the macro is ever invoked. It reads files only: no cargo,
//! no network.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::rules;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The folder of a crate-relative path (`src/a/b.rs` is `src/a`).
fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// `a/./b/../c` is `a/c`; a `..` past the crate root is kept.
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

fn join(dir: &str, rest: &str) -> String {
    normalize(&format!("{dir}/{rest}"))
}

fn is_name(text: &str) -> bool {
    text.chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_')
        && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// The text of a string literal token, when it is a plain one with no escape.
fn literal_text(token: &str) -> Option<&str> {
    let body = token.strip_prefix('"')?.strip_suffix('"')?;
    (!body.contains('\\')).then_some(body)
}

/// One file's declarations, resolved: the files it declares (with the
/// declaring line) and the forms it could not resolve.
struct Declared {
    files: Vec<Decl>,
    refusals: Vec<String>,
}

/// One `mod name;` resolved: the file, its line, whether `#[path]` named it,
/// and every `cfg` it stands under in its own file (its own attributes and
/// those of each inline module around it), each as its inner text with no
/// space (`test`, `not(test)`, `all(test,feature="x")`).
struct Decl {
    file: String,
    line: usize,
    by_path: bool,
    cfgs: Vec<String>,
}

/// `path` is the declaring file, `mod_rs` whether its children sit beside it
/// (`lib.rs`, `mod.rs`, a file loaded by `#[path]`), `exists` the tree.
fn declarations(path: &str, text: &str, mod_rs: bool, exists: &dyn Fn(&str) -> bool) -> Declared {
    let tokens = arch_support::Source {
        path: path.to_owned(),
        text: text.to_owned(),
    }
    .raw_tokens()
    .into_iter()
    .map(|t| (t.text.to_owned(), t.line, t.literal))
    .collect::<Vec<_>>();
    let dir = folder(path);
    let stem = path
        .rsplit('/')
        .next()
        .and_then(|name| name.strip_suffix(".rs"))
        .unwrap_or_default();
    let own = if mod_rs {
        dir.to_owned()
    } else {
        format!("{dir}/{stem}")
    };
    let mut out = Declared {
        files: Vec::new(),
        refusals: Vec::new(),
    };
    // Each open brace: Some((name, its cfgs)) for an inline module, None
    // otherwise.
    let mut braces: Vec<Option<(String, Vec<String>)>> = Vec::new();
    let mut pending_path: Option<String> = None;
    let mut pending_cfgs: Vec<String> = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let (text, line, literal) = (&tokens[i].0, tokens[i].1, tokens[i].2);
        if literal {
            i += 1;
            continue;
        }
        match text.as_str() {
            "#" => {
                let inner = tokens.get(i + 1).is_some_and(|t| t.0 == "!");
                let open = i + 1 + usize::from(inner);
                if tokens.get(open).is_none_or(|t| t.0 != "[") {
                    i += 1;
                    continue;
                }
                let mut depth = 0usize;
                let mut end = open;
                while end < tokens.len() {
                    match tokens[end].0.as_str() {
                        "[" | "(" | "{" if !tokens[end].2 => depth += 1,
                        "]" | ")" | "}" if !tokens[end].2 => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    end += 1;
                }
                let attr = &tokens[open + 1..end.min(tokens.len())];
                let head = attr.first().map(|t| t.0.as_str());
                if head == Some("path") {
                    let value = (attr.len() == 3 && attr[1].0 == "=")
                        .then(|| literal_text(&attr[2].0))
                        .flatten();
                    match value {
                        Some(value) if !inner => pending_path = Some(value.to_owned()),
                        _ => out.refusals.push(format!(
                            "{path}:{line}: a `path` attribute this walk does not read"
                        )),
                    }
                } else if head == Some("cfg") && !inner {
                    let text: String = attr
                        .get(2..attr.len().saturating_sub(1))
                        .unwrap_or_default()
                        .iter()
                        .map(|t| t.0.as_str())
                        .collect();
                    pending_cfgs.push(text);
                } else if head == Some("cfg_attr") && attr.iter().any(|t| !t.2 && t.0 == "path") {
                    out.refusals.push(format!(
                        "{path}:{line}: a `path` inside `cfg_attr`, which this walk does not resolve"
                    ));
                }
                i = end + 1;
            }
            "mod" => {
                let name = tokens.get(i + 1).map(|t| t.0.clone()).unwrap_or_default();
                let after = tokens.get(i + 2).map(|t| t.0.as_str());
                if !is_name(&name) || !matches!(after, Some(";" | "{")) {
                    out.refusals
                        .push(format!("{path}:{line}: a `mod` this walk does not resolve"));
                    pending_path = None;
                    pending_cfgs.clear();
                    i += 1;
                    continue;
                }
                let inline: Vec<&str> = braces.iter().flatten().map(|b| b.0.as_str()).collect();
                let mut cfgs: Vec<String> = braces
                    .iter()
                    .flatten()
                    .flat_map(|b| b.1.iter().cloned())
                    .collect();
                cfgs.append(&mut pending_cfgs);
                let here = if inline.is_empty() {
                    own.clone()
                } else {
                    format!("{own}/{}", inline.join("/"))
                };
                if after == Some("{") {
                    if pending_path.take().is_some() {
                        out.refusals.push(format!(
                            "{path}:{line}: a `path` on the inline module `{name}`, which this walk does not resolve"
                        ));
                    }
                    braces.push(Some((name, cfgs)));
                    i += 3;
                    continue;
                }
                let candidates = match pending_path.take() {
                    Some(target) if inline.is_empty() => vec![join(dir, &target)],
                    Some(target) => vec![join(&here, &target)],
                    None => vec![
                        join(&here, &format!("{name}.rs")),
                        join(&here, &format!("{name}/mod.rs")),
                    ],
                };
                let found: Vec<&String> = candidates.iter().filter(|c| exists(c)).collect();
                match found.as_slice() {
                    [file] => out.files.push(Decl {
                        file: (*file).clone(),
                        line,
                        by_path: candidates.len() == 1,
                        cfgs,
                    }),
                    [] => out.refusals.push(format!(
                        "{path}:{line}: `mod {name};` names no file (looked for {})",
                        candidates.join(", ")
                    )),
                    _ => out.refusals.push(format!(
                        "{path}:{line}: `mod {name};` names two files ({})",
                        candidates.join(", ")
                    )),
                }
                i += 3;
            }
            "{" => {
                braces.push(None);
                pending_path = None;
                pending_cfgs.clear();
                i += 1;
            }
            "}" => {
                braces.pop();
                pending_path = None;
                pending_cfgs.clear();
                i += 1;
            }
            ";" => {
                pending_path = None;
                pending_cfgs.clear();
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

/// The `cfg` forms other than `test` a unit-test file's declaration may stand
/// under, each one the tree uses today and each turned on by a test build of
/// the features it names. Any other form (`not(test)`, `any()`, a feature
/// alone with no `test` above it) fails, so a declaration no test build
/// compiles is named.
const TEST_CFGS: &[&str] = &[
    "all(test,feature=\"http\")",
    "all(test,feature=\"websocket\")",
    "all(test,feature=\"a8-read-in-place\")",
    "all(test,feature=\"a8-numbers\")",
];

fn is_test_cfg(cfg: &str) -> bool {
    cfg == "test" || TEST_CFGS.contains(&cfg)
}

/// The inner `#![cfg(..)]` attributes a file carries at its top level, each
/// as its inner text with no space: a file's own `#![cfg(test)]` gates it as
/// a `#[cfg(test)]` on its declaration does.
fn inner_cfgs(path: &str, text: &str) -> Vec<String> {
    let source = arch_support::Source {
        path: path.to_owned(),
        text: text.to_owned(),
    };
    let tokens = source.raw_tokens();
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        if !t.literal {
            match t.text {
                "{" | "(" | "[" => depth += 1,
                "}" | ")" | "]" => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        let opens = depth == 0
            && !t.literal
            && t.text == "#"
            && tokens.get(i + 1).is_some_and(|n| n.text == "!")
            && tokens.get(i + 2).is_some_and(|n| n.text == "[")
            && tokens.get(i + 3).is_some_and(|n| n.text == "cfg")
            && tokens.get(i + 4).is_some_and(|n| n.text == "(");
        if opens {
            let mut inner = 0usize;
            let mut end = i + 4;
            while end < tokens.len() {
                if !tokens[end].literal {
                    match tokens[end].text {
                        "(" => inner += 1,
                        ")" => {
                            inner -= 1;
                            if inner == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                end += 1;
            }
            let body = tokens.get(i + 5..end).unwrap_or_default();
            out.push(body.iter().map(|t| t.text).collect());
            i = end;
            continue;
        }
        i += 1;
    }
    out
}

/// The walk from `src/lib.rs`: every file reached, and the forms refused.
/// A unit-test file's declaration must stand under `cfg(test)`, on itself,
/// on an inline module around it or on the declaration of a file above it,
/// and under no `cfg` but `test` and the forms of `TEST_CFGS`.
fn walk(read: &dyn Fn(&str) -> Option<String>) -> (BTreeSet<String>, Vec<String>) {
    let exists = |path: &str| read(path).is_some();
    let mut reached = BTreeSet::from(["src/lib.rs".to_owned()]);
    // Each file: whether a test build alone compiles it (a `cfg(test)` on
    // its declaration or above it).
    let mut queue = VecDeque::from([("src/lib.rs".to_owned(), true, false)]);
    let mut refusals = Vec::new();
    while let Some((path, mod_rs, gated)) = queue.pop_front() {
        let text = read(&path).expect("a reached file reads");
        let declared = declarations(&path, &text, mod_rs, &exists);
        refusals.extend(declared.refusals);
        for mut decl in declared.files {
            if let Some(child) = read(&decl.file) {
                decl.cfgs.extend(inner_cfgs(&decl.file, &child));
            }
            let child_gated = gated || decl.cfgs.iter().any(|c| is_test_cfg(c));
            if is_unit_test_file(&decl.file) {
                let line = decl.line;
                if let Some(off) = decl.cfgs.iter().find(|c| !is_test_cfg(c)) {
                    refusals.push(format!(
                        "{path}:{line}: the unit-test file {} is declared under `cfg({off})`, \
                         a `cfg` other than `test`, so a test build may not compile it",
                        decl.file
                    ));
                } else if !child_gated {
                    refusals.push(format!(
                        "{path}:{line}: the unit-test file {} is declared under no `cfg(test)`",
                        decl.file
                    ));
                }
            }
            if reached.insert(decl.file.clone()) {
                let child_mod_rs = decl.by_path || decl.file.ends_with("/mod.rs");
                queue.push_back((decl.file, child_mod_rs, child_gated));
            }
        }
    }
    (reached, refusals)
}

fn is_unit_test_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or_default();
    let Some(stem) = name.strip_suffix(".rs") else {
        return false;
    };
    stem.ends_with("_tests")
        || stem == "tests"
        || stem.starts_with("tests_")
        || stem.contains("_tests_")
        || folder(path)
            .rsplit('/')
            .next()
            .is_some_and(|d| d.ends_with("_tests"))
}

fn holds_a_test(path: &str, text: &str) -> bool {
    let source = arch_support::Source {
        path: path.to_owned(),
        text: text.to_owned(),
    };
    let tokens = source.raw_tokens();
    tokens.windows(3).enumerate().any(|(at, w)| {
        w[0].text == "#"
            && w[1].text == "["
            && !w.iter().any(|t| t.literal)
            && (w[2].text == "test" && tokens.get(at + 3).is_some_and(|t| t.text == "]")
                || w[2].text == "tokio"
                    && tokens.get(at + 3).is_some_and(|t| t.text == "::")
                    && tokens.get(at + 4).is_some_and(|t| t.text == "test")
                    && tokens
                        .get(at + 5)
                        .is_some_and(|t| matches!(t.text, "]" | "(")))
    })
}

/// Every failure of a tree: undeclared files, unit-test files with no test,
/// forms the walk refused. `files` is every `.rs` under `src/`.
fn failures(
    files: &BTreeMap<String, String>,
    read: &dyn Fn(&str) -> Option<String>,
) -> Vec<String> {
    let (reached, mut out) = walk(read);
    for (path, text) in files {
        if !reached.contains(path) {
            out.push(format!(
                "{path}: no `mod` line declares it, so it is not compiled"
            ));
        } else if is_unit_test_file(path) && !holds_a_test(path, text) {
            out.push(format!("{path}: a unit-test file that holds no test"));
        }
    }
    out
}

fn the_tree() -> BTreeMap<String, String> {
    arch_support::sources()
        .into_iter()
        .map(|source| (source.path, source.text))
        .collect()
}

#[test]
fn every_file_under_src_is_declared_and_every_unit_test_file_holds_a_test_1187() {
    let started = std::time::Instant::now();
    let files = the_tree();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |path: &str| {
        files.get(path).cloned().or_else(|| {
            std::fs::read_to_string(root.join(path))
                .ok()
                .map(|text| arch_support::normalize(&text))
        })
    };
    let failures = failures(&files, &read);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
    let tests = files.keys().filter(|p| is_unit_test_file(p)).count();
    assert!(
        files.len() > 500 && tests > 100,
        "{} files, {tests} unit-test files",
        files.len()
    );
    println!(
        "files under src: {}; unit-test files: {tests}; in {} ms",
        files.len(),
        started.elapsed().as_millis()
    );
}

/// A tree in memory: every path and its text.
fn tree(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect()
}

fn failures_of(entries: &[(&str, &str)]) -> Vec<String> {
    let files = tree(entries);
    let read = |path: &str| files.get(path).cloned();
    failures(&files, &read)
}

const TEST: &str = "#[test]\nfn it() {}\n";

#[test]
fn the_walk_resolves_each_form_the_tree_uses_1187() {
    let entries = [
        (
            "src/lib.rs",
            "pub mod a;\nmod b;\n#[cfg(feature = \"x\")]\nmod c;\n#[cfg(test)]\nmod tests {\n    mod inner;\n}\n",
        ),
        // `a.rs` is no mod-rs file: its children sit under `a/`.
        (
            "src/a.rs",
            "mod child;\n#[cfg(test)]\n#[path = \"a_tests.rs\"]\nmod unit;\n#[cfg(test)]\nmod t {\n    #[path = \"deep_tests.rs\"]\n    mod deep;\n}\n",
        ),
        ("src/a/child.rs", "// A string \"mod nothing;\" declares nothing.\n"),
        ("src/a_tests.rs", TEST),
        ("src/a/t/deep_tests.rs", "#[tokio::test(flavor = \"current_thread\")]\nasync fn it() {}\n"),
        // `b/mod.rs`: its children sit beside it.
        ("src/b/mod.rs", "#[path = \"loaded.rs\"]\npub(crate) mod loaded;\n"),
        // A file loaded by `#[path]` is read as a mod-rs file.
        ("src/b/loaded.rs", "mod sibling;\n"),
        ("src/b/sibling.rs", ""),
        ("src/c.rs", ""),
        ("src/tests/inner.rs", ""),
        ("src/b/cases_tests/one.rs", "#[tokio::test]\nasync fn it() {}\n"),
    ];
    let mut with_case = entries.to_vec();
    with_case[5].1 =
        "#[path = \"loaded.rs\"]\npub(crate) mod loaded;\n#[cfg(test)]\nmod cases_tests {\n    mod one;\n}\n";
    assert_eq!(failures_of(&with_case), Vec::<String>::new());
}

#[test]
fn each_planted_fault_is_named_by_its_file_1187() {
    let base = [
        (
            "src/lib.rs",
            "mod a;\n#[cfg(test)]\n#[path = \"a_tests.rs\"]\nmod unit;\n",
        ),
        ("src/a.rs", ""),
        ("src/a_tests.rs", TEST),
    ];
    assert_eq!(failures_of(&base), Vec::<String>::new());

    // A unit-test file's declaration dropped.
    let mut dropped = base;
    dropped[0].1 = "mod a;\n";
    assert_eq!(
        failures_of(&dropped),
        ["src/a_tests.rs: no `mod` line declares it, so it is not compiled"]
    );
    // A `#[path]` line dropped: `mod unit;` now names no file.
    let mut no_path = base;
    no_path[0].1 = "mod a;\n#[cfg(test)]\nmod unit;\n";
    let found = failures_of(&no_path);
    assert!(
        found[0].starts_with("src/lib.rs:3: `mod unit;` names no file"),
        "{found:?}"
    );
    assert!(
        found[1].starts_with("src/a_tests.rs: no `mod` line"),
        "{found:?}"
    );
    // A new file no line declares.
    let mut added = base.to_vec();
    added.push(("src/new.rs", ""));
    assert_eq!(
        failures_of(&added),
        ["src/new.rs: no `mod` line declares it, so it is not compiled"]
    );
    // A unit-test file emptied of its tests (a test in a comment or a string
    // is no test).
    let mut emptied = base;
    emptied[2].1 = "// #[test]\nconst S: &str = \"#[test]\";\n";
    assert_eq!(
        failures_of(&emptied),
        ["src/a_tests.rs: a unit-test file that holds no test"]
    );
    // The declaration under a `cfg(test)` block still declares.
    let mut gated = base;
    gated[0].1 = "#[cfg(test)]\nmod a;\n#[cfg(all(test, feature = \"http\"))]\n#[path = \"a_tests.rs\"]\nmod unit;\n";
    assert_eq!(failures_of(&gated), Vec::<String>::new());
    // A unit-test file gated by its own `#![cfg(test)]`, and one declared in
    // a file that a `cfg(test)` declaration loads, are gated.
    let mut inner = base;
    inner[0].1 = "mod a;\n#[path = \"a_tests.rs\"]\nmod unit;\n";
    inner[2].1 = "#![cfg(test)]\n#[test]\nfn it() {}\n";
    assert_eq!(failures_of(&inner), Vec::<String>::new());
    let mut above = base;
    above[0].1 = "#[cfg(test)]\nmod a;\n";
    above[1].1 = "#[path = \"a_tests.rs\"]\nmod unit;\n";
    assert_eq!(failures_of(&above), Vec::<String>::new());
    // A unit-test file's declaration under a `cfg` no test build turns on, or
    // under no `cfg(test)` at all, fails with its file and line.
    for (text, words) in [
        (
            "mod a;\n#[cfg(any())]\n#[path = \"a_tests.rs\"]\nmod unit;\n",
            "src/lib.rs:4: the unit-test file src/a_tests.rs is declared under `cfg(any())`",
        ),
        (
            "mod a;\n#[cfg(not(test))]\n#[path = \"a_tests.rs\"]\nmod unit;\n",
            "src/lib.rs:4: the unit-test file src/a_tests.rs is declared under `cfg(not(test))`",
        ),
        (
            "mod a;\n#[cfg(test)]\n#[cfg(feature = \"x\")]\n#[path = \"a_tests.rs\"]\nmod unit;\n",
            "src/lib.rs:5: the unit-test file src/a_tests.rs is declared under `cfg(feature=\"x\")`",
        ),
        (
            "mod a;\n#[cfg(not(test))]\nmod m {\n    #[cfg(test)]\n    #[path = \"../a_tests.rs\"]\n    mod unit;\n}\n",
            "src/lib.rs:6: the unit-test file src/a_tests.rs is declared under `cfg(not(test))`",
        ),
        (
            "mod a;\n#[path = \"a_tests.rs\"]\nmod unit;\n",
            "src/lib.rs:3: the unit-test file src/a_tests.rs is declared under no `cfg(test)`",
        ),
    ] {
        let mut off = base;
        off[0].1 = text;
        let found = failures_of(&off);
        assert!(
            found.len() == 1 && found[0].starts_with(words),
            "{text}: {found:?}"
        );
    }
    let mut own_off = base;
    own_off[0].1 = "mod a;\n#[path = \"a_tests.rs\"]\nmod unit;\n";
    own_off[2].1 = "#![cfg(any())]\n#[test]\nfn it() {}\n";
    let found = failures_of(&own_off);
    assert!(
        found.len() == 1 && found[0].contains("declared under `cfg(any())`"),
        "{found:?}"
    );
}

#[test]
fn a_form_the_walk_does_not_resolve_fails_with_its_line_1187() {
    for (text, words) in [
        (
            "macro_rules! m { ($n:ident) => { mod $n; } }\n",
            "a `mod` this walk does not resolve",
        ),
        (
            "#[cfg_attr(test, path = \"x.rs\")]\nmod x;\n",
            "a `path` inside `cfg_attr`",
        ),
        (
            "#[path = \"x\"]\nmod x {}\n",
            "a `path` on the inline module `x`",
        ),
        (
            "#[path = \"a\\\\b.rs\"]\nmod x;\n",
            "a `path` attribute this walk does not read",
        ),
        ("mod both;\n", "`mod both;` names two files"),
    ] {
        let found = failures_of(&[
            ("src/lib.rs", text),
            ("src/both.rs", ""),
            ("src/both/mod.rs", ""),
        ]);
        assert!(
            found
                .iter()
                .any(|f| f.starts_with("src/lib.rs:") && f.contains(words)),
            "{text}: {found:?}"
        );
    }
}

/// The first form or count where section 9 of `docs/ARCH-RULES.md` differs from `TEST_CFGS`:
/// the forms it lists in order, read with their spaces removed, then the count it states, or
/// `None`.
fn first_differing_rules_form(rules: &str) -> Option<String> {
    let section = rules::flatten(rules::section(rules, "9."));
    let listed: Vec<String> = rules::spans(rules::between(
        &section,
        "`TEST_CFGS`,",
        "the tree uses today",
    ))
    .iter()
    .map(|form| form.replace(' ', ""))
    .collect();
    let held: Vec<String> = TEST_CFGS.iter().map(|form| (*form).to_owned()).collect();
    let count = format!("`TEST_CFGS`, the {} forms", rules::words(TEST_CFGS.len()));
    rules::first_differing_row("9.", &listed, &held)
        .or_else(|| rules::first_missing_phrase("9.", &section, &[count]))
}

#[test]
fn the_rules_forms_of_a_test_cfg_equal_the_tests() {
    assert_eq!(first_differing_rules_form(&rules::document()), None);
}

#[test]
fn a_rules_form_of_a_test_cfg_that_differs_is_named() {
    let rules = rules::document();
    let form = "`all(test, feature = \"websocket\")`";
    assert!(rules.contains(form), "the plant found no websocket form");
    let changed = rules.replacen(form, "`all(test, feature = \"tracing\")`", 1);
    assert_eq!(
        first_differing_rules_form(&changed).as_deref(),
        Some("docs/ARCH-RULES.md section 9, row 2: the document reads all(test,feature=\"tracing\"), the test holds all(test,feature=\"websocket\")")
    );
}
