//! This crate's own `[features]` table read from `Cargo.toml`, and the set of own features a
//! list enables, resolved as cargo resolves them. Shared by `arch_wasm32_consumer_cells.rs` and
//! `arch_wasm_slices.rs`, which compare a consumer's feature list with a wasm32 slice's by the
//! sets the two resolve to.

use std::collections::{BTreeMap, BTreeSet};

/// This crate's own features and the own features each enables (no `dep:` and no `a/b`).
pub(crate) fn features(manifest: &str) -> BTreeMap<String, Vec<String>> {
    let mut table = BTreeMap::new();
    let mut inside = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            inside = line == "[features]";
            continue;
        }
        if !inside || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once('=')
            .unwrap_or_else(|| panic!("[features]: not one line: {line}"));
        let value = value.split('#').next().unwrap_or("").trim();
        assert!(
            value.starts_with('[') && value.ends_with(']'),
            "[features]: `{}` is not a one-line array; this reader reads one line a feature",
            name.trim()
        );
        let own = value[1..value.len() - 1]
            .split(',')
            .map(|s| s.trim().trim_matches('"').to_string())
            .filter(|s| !s.is_empty() && !s.starts_with("dep:") && !s.contains('/'))
            .collect();
        table.insert(name.trim().to_string(), own);
    }
    assert!(
        table.contains_key("default"),
        "[features] holds no `default`"
    );
    table
}

/// The own features a comma-separated list enables, the list included, as cargo resolves them;
/// `default` adds the default features.
pub(crate) fn closure(
    table: &BTreeMap<String, Vec<String>>,
    list: &str,
    default: bool,
) -> BTreeSet<String> {
    let mut todo: Vec<String> = list
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if default {
        todo.push("default".to_string());
    }
    let mut seen = BTreeSet::new();
    while let Some(f) = todo.pop() {
        let next = table
            .get(&f)
            .unwrap_or_else(|| panic!("feature `{f}` is not in [features]"));
        if seen.insert(f) {
            todo.extend(next.iter().cloned());
        }
    }
    seen.remove("default");
    seen
}
