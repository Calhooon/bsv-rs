//! Every item of this crate the wasm32 size probe calls is public (#96).
//!
//! `tools/wasm-probe/` is a crate of its own, built by no pull request's run: a pull request
//! that renamed or removed an item one of its doors calls would leave the probe broken until
//! the next run of `features.yml`. This test reads the probe's source for every `bsv_rs::`
//! path it names (in an expression or a `use`, groups included) and every `Type::function`
//! call on a type it imported, and refuses one `docs/public-surface.txt` does not list: the
//! item declared or re-exported under the path's top-level module, a function in an `impl` or
//! a `trait` of its type. The surface is held to the sources by `arch_public_surface_843.rs`,
//! so a pull request that removes or renames such an item fails here on that pull request.
//! A method called on a value (`.verify(..)`) is not read: the probe's build is its judge.

use std::collections::BTreeMap;
use std::path::Path;

fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn is_path_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == ':'
}

/// The entries of a `{..}` group, nested groups expanded, each a path below the group.
fn group_entries(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0;
    let mut current = String::new();
    for c in text.chars() {
        match c {
            '{' => {
                depth += 1;
                current.push(c);
            }
            '}' => {
                depth -= 1;
                current.push(c);
            }
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut current));
            }
            _ => current.push(c),
        }
    }
    out.push(current);
    let mut paths = Vec::new();
    for entry in out {
        let entry: String = entry.chars().filter(|c| !c.is_whitespace()).collect();
        if entry.is_empty() {
            continue;
        }
        if let Some((head, rest)) = entry.split_once("::{") {
            let inner = rest.strip_suffix('}').unwrap_or(rest);
            for p in group_entries(inner) {
                paths.push(format!("{head}::{p}"));
            }
        } else {
            paths.push(entry);
        }
    }
    paths
}

/// Every `bsv_rs::` path the source names, each as its segments below `bsv_rs`, and the calls
/// `Name::function(` on a name a `use` of the crate brought in.
fn probe_paths(source: &str) -> Vec<Vec<String>> {
    let code: String = source
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut paths: Vec<String> = Vec::new();
    let mut imported: BTreeMap<String, String> = BTreeMap::new();
    let mut at = 0;
    while let Some(found) = code[at..].find("bsv_rs::") {
        let start = at + found + "bsv_rs::".len();
        let after_word = start - "bsv_rs::".len();
        let word_start =
            after_word == 0 || !is_path_char(code[..after_word].chars().last().unwrap_or(' '));
        let end = code[start..]
            .char_indices()
            .find(|(_, c)| !is_path_char(*c))
            .map_or(code.len(), |(i, _)| start + i);
        let mut path = code[start..end].to_string();
        at = end;
        if !word_start {
            continue;
        }
        let is_use = code[..after_word].trim_end().ends_with("use");
        let mut found_paths = Vec::new();
        if path.ends_with("::") && code[end..].starts_with('{') {
            path.truncate(path.len() - 2);
            let close = code[end..].find("};").map_or(code.len(), |i| end + i + 1);
            for entry in group_entries(&code[end + 1..close - 1]) {
                found_paths.push(format!("{path}::{entry}"));
            }
            at = close;
        } else {
            found_paths.push(path);
        }
        for p in found_paths {
            if is_use {
                if let Some(name) = p.rsplit("::").next() {
                    imported.insert(name.to_string(), p.clone());
                }
            }
            paths.push(p);
        }
    }
    for (name, path) in &imported {
        let call = format!("{name}::");
        let mut from = 0;
        while let Some(i) = code[from..].find(&call) {
            let start = from + i;
            from = start + call.len();
            let before = code[..start].chars().last().unwrap_or(' ');
            if is_path_char(before) {
                continue;
            }
            let rest = &code[from..];
            let len = rest
                .char_indices()
                .find(|(_, c)| !(c.is_ascii_alphanumeric() || *c == '_'))
                .map_or(rest.len(), |(i, _)| i);
            if len > 0 && rest[len..].starts_with('(') {
                paths.push(format!("{path}::{}", &rest[..len]));
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .map(|p| p.split("::").map(str::to_string).collect())
        .collect()
}

/// The surface's lines as `(file, container, item)`.
fn surface(text: &str) -> Vec<(String, String, String)> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let cells: Vec<&str> = l.split('\t').collect();
            (cells.len() == 4).then(|| {
                (
                    cells[0].to_string(),
                    cells[1].to_string(),
                    cells[3].to_string(),
                )
            })
        })
        .collect()
}

fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(i, _)| {
        let before = text[..i]
            .chars()
            .last()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        let after = text[i + word.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        before && after
    })
}

/// An item `name` declared or re-exported under the top-level module `root`.
fn declared(surface: &[(String, String, String)], root: &str, name: &str) -> bool {
    let kinds = [
        "struct", "enum", "trait", "fn", "async fn", "type", "const", "static", "mod",
    ];
    surface.iter().any(|(file, container, item)| {
        let under = file.starts_with(&format!("{root}/")) || file == &format!("{root}.rs");
        under
            && container.is_empty()
            && (kinds.iter().any(|k| {
                item.strip_prefix(&format!("pub {k} ")).is_some_and(|rest| {
                    rest.starts_with(name)
                        && !rest[name.len()..]
                            .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
            }) || (item.starts_with("pub use ") && has_word(item, name)))
    })
}

/// A function `function` of the type `ty`: in an `impl` of it, in a `trait` of that name, or
/// `default` where the type implements `Default`.
fn function_of(surface: &[(String, String, String)], ty: &str, function: &str) -> bool {
    surface.iter().any(|(_, container, item)| {
        // `impl<W: Bound> Type<W>` read as `impl Type<W>`
        let plain = match container.strip_prefix("impl<") {
            Some(rest) => {
                let mut depth = 1;
                let close = rest.char_indices().find_map(|(i, c)| {
                    match c {
                        '<' => depth += 1,
                        '>' => depth -= 1,
                        _ => {}
                    }
                    (depth == 0).then_some(i)
                });
                close.map_or_else(|| container.clone(), |i| format!("impl{}", &rest[i + 1..]))
            }
            None => container.clone(),
        };
        let container = &plain;
        let of_type = container == &format!("impl {ty}")
            || container.starts_with(&format!("impl {ty}<"))
            || container.ends_with(&format!(" for {ty}"))
            || container == &format!("trait {ty}")
            || container.starts_with(&format!("trait {ty}:"))
            || container.starts_with(&format!("trait {ty}<"));
        let named =
            item.contains(&format!("fn {function}(")) || item.contains(&format!("fn {function}<"));
        (of_type && named) || (function == "default" && item == &format!("impl Default for {ty}"))
    })
}

/// The paths of `source` that `surface` does not list, as text.
fn missing(source: &str, surface_text: &str) -> Vec<String> {
    let surface = surface(surface_text);
    let mut out = Vec::new();
    for path in probe_paths(source) {
        let text = path.join("::");
        let Some(root) = path.first() else { continue };
        let ty = path
            .iter()
            .position(|s| s.starts_with(|c: char| c.is_ascii_uppercase()));
        let ok = match ty {
            Some(i) => {
                declared(&surface, root, &path[i])
                    && match path.get(i + 1) {
                        Some(f) => path.len() == i + 2 && function_of(&surface, &path[i], f),
                        None => true,
                    }
            }
            None => {
                path.len() >= 2 && declared(&surface, root, path.last().map_or("", String::as_str))
            }
        };
        if !ok {
            out.push(text);
        }
    }
    out
}

#[test]
fn every_crate_item_the_probe_calls_is_in_the_public_surface() {
    let source = read("tools/wasm-probe/src/lib.rs");
    let paths = probe_paths(&source);
    assert!(
        paths.len() >= 30,
        "the reader found {} paths: {paths:?}",
        paths.len()
    );
    let missing = missing(&source, &read("docs/public-surface.txt"));
    assert!(
        missing.is_empty(),
        "the probe calls items the public surface does not list: {missing:?}"
    );
}

#[test]
fn a_planted_path_the_surface_does_not_list_is_refused() {
    let surface = read("docs/public-surface.txt");
    // The planted sources name the crate as `CRATE`, written out before they are read, so
    // this file's own source names no module of it.
    let crate_name = concat!("bsv", "_rs");
    let control = "fn a() { CRATE::transaction::Transaction::from_binary(&[]); }";
    assert_eq!(
        missing(&control.replace("CRATE", crate_name), &surface),
        <[std::string::String; 0]>::default()
    );
    for (source, path) in [
        ("fn a() { CRATE::transaction::NoSuchDoor::new(); }", "transaction::NoSuchDoor::new"),
        ("fn a() { CRATE::transaction::Transaction::from_nothing(&[]); }", "transaction::Transaction::from_nothing"),
        ("fn a() { CRATE::primitives::no_such_hash(&[]); }", "primitives::no_such_hash"),
        ("fn a() { CRATE::overlay::Transaction::from_binary(&[]); }", "overlay::Transaction::from_binary"),
        (
            "fn a() {\n    use CRATE::wallet::{\n        ProtoWallet, wire::NoSuchProcessor,\n    };\n}",
            "wallet::wire::NoSuchProcessor",
        ),
        (
            "fn a() { use CRATE::wallet::ProtoWallet; ProtoWallet::no_such_constructor(None); }",
            "wallet::ProtoWallet::no_such_constructor",
        ),
    ] {
        let source = source.replace("CRATE", crate_name);
        assert_eq!(missing(&source, &surface), vec![path.to_string()], "{source}");
    }
}
