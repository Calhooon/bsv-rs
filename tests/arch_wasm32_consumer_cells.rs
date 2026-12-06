//! The wasm32 cells this repository builds hold exactly what the Workers link.
//!
//! Each consumer line of `docs/DEPENDENTS.md` ("The wasm32 cells and the lines they hold") is a
//! feature list a production manifest asks for, with or without default features. Each is held
//! by one wasm32 build: a cell of `features.yml`'s `wasm32-slices` matrix or the combined step of
//! `ci.yml`. These tests resolve both sides through `Cargo.toml`'s `[features]` table, as cargo
//! does for this crate's own features, and hold them equal; they hold the workflow's cells to
//! `CELLS`, and the two documents that list the cells to the same names and sets. The sets
//! themselves are data, `docs/wasm-budgets.json` (#96), which both workflows read through
//! `.github/scripts/wasm_sizes.py`: the matrix's names and the file's slices are held to
//! `CELLS` and `COMBINED` here.
//!
//! `default` adds nothing to a set that names `transaction` (`default_adds_nothing_to_a_set_that_names_transaction`):
//! were `default` to gain a feature `transaction` does not imply, a consumer with default
//! features on would link a set no cell builds, since every cell is built with them off.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// The cells of `features.yml`'s `wasm32-slices` job, in matrix order, with their sets.
const CELLS: &[(&str, &str)] = &[
    ("watchtower", "wallet,auth,transaction,wasm"),
    ("monitor", "transaction,wasm"),
    ("chaintracks", "block"),
    ("overlay", "overlay,wasm"),
    ("relay", "auth,socketio,wasm"),
    ("storage", "auth,wallet,transaction,overlay,wasm"),
];

/// The combined slice, a step of `ci.yml`'s `checks` on every event.
const COMBINED: &str = "auth,wallet,transaction,overlay,socketio,wasm";

/// The consumer lines as the manifests ask (received 2026-12-05): a label, whether default
/// features are on, the literal list and the cell that holds it on wasm32. The two library
/// crates ask `auth,wallet,transaction`; on wasm32 they are built inside the Workers, whose
/// `wasm` the list here carries, so their line is the Workers' set.
const LINES: &[(&str, bool, &str, &str)] = &[
    (
        "the auth and wallet Workers",
        true,
        "auth,wallet,transaction,wasm",
        "watchtower",
    ),
    (
        "the storage Worker",
        true,
        "auth,wallet,transaction,script,overlay,wasm",
        "storage",
    ),
    ("the chain tracker's Worker", false, "block", "chaintracks"),
    (
        "two library crates inside the Workers",
        true,
        "auth,wallet,transaction,wasm",
        "watchtower",
    ),
];

fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// This crate's own features and the own features each enables (no `dep:` and no `a/b`).
fn features(manifest: &str) -> BTreeMap<String, Vec<String>> {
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

/// The own features a list enables, the list included, as cargo resolves them.
fn closure(table: &BTreeMap<String, Vec<String>>, list: &str, default: bool) -> BTreeSet<String> {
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

/// The refusals of `default` against `transaction`, empty when it adds nothing.
fn default_errors(table: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let transaction = closure(table, "transaction", false);
    closure(table, "", true)
        .difference(&transaction)
        .map(|f| format!("`default` enables `{f}`, which `transaction` does not imply"))
        .collect()
}

/// The step of `features.yml` that reads a cell's set from `docs/wasm-budgets.json`.
const SELECT: &str =
    "features=$(python3 -B .github/scripts/wasm_sizes.py features \"$SLICE_NAME\")";

/// The line of `ci.yml`'s combined step that prints its size through the same script.
const MEASURE_COMBINED: &str = "python3 -B .github/scripts/wasm_sizes.py measure combined\n";

/// `docs/wasm-budgets.json`'s slices, `(name, features)` in file order.
fn budget_slices(budgets: &str) -> Vec<(String, String)> {
    let value: serde_json::Value =
        serde_json::from_str(budgets).expect("docs/wasm-budgets.json: not JSON");
    value["slices"]
        .as_array()
        .expect("docs/wasm-budgets.json: no `slices` list")
        .iter()
        .map(|s| {
            let field = |k: &str| {
                s[k].as_str()
                    .unwrap_or_else(|| panic!("docs/wasm-budgets.json: a slice without `{k}`"))
                    .to_string()
            };
            (field("name"), field("features"))
        })
        .collect()
}

/// `features.yml`'s cells as built: the matrix list, and each cell's set as the file gives it
/// (the combined slice is `ci.yml`'s, not a cell). A workflow that does not read the sets from
/// the file through the script, or that keeps a table of its own, is refused.
fn workflow_cells(workflow: &str, budgets: &str) -> (Vec<String>, Vec<(String, String)>) {
    let matrix = workflow
        .lines()
        .find_map(|l| l.trim().strip_prefix("consumer: ["))
        .and_then(|l| l.strip_suffix(']'))
        .expect("features.yml: no `consumer: [..]` matrix line");
    let matrix = matrix.split(',').map(|s| s.trim().to_string()).collect();
    let cases = budget_slices(budgets)
        .into_iter()
        .filter(|(n, _)| n != "combined")
        .collect();
    (matrix, cases)
}

fn workflow_errors(workflow: &str, budgets: &str) -> Vec<String> {
    let (matrix, cases) = workflow_cells(workflow, budgets);
    let want: Vec<(String, String)> = CELLS
        .iter()
        .map(|(n, f)| (n.to_string(), f.to_string()))
        .collect();
    let names: Vec<String> = want.iter().map(|(n, _)| n.clone()).collect();
    let mut errors = Vec::new();
    if matrix != names {
        errors.push(format!("matrix is {matrix:?}, the cells are {names:?}"));
    }
    if cases != want {
        errors.push(format!(
            "docs/wasm-budgets.json's cells are {cases:?}, the cells are {want:?}"
        ));
    }
    if !workflow.contains(SELECT) {
        errors.push(format!(
            "features.yml: no `{SELECT}`: the sets are not read from docs/wasm-budgets.json"
        ));
    }
    if workflow.lines().any(|l| l.contains(") features=")) {
        errors.push("features.yml: a case table of sets beside the file".to_string());
    }
    errors
}

fn line_errors(table: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut errors = Vec::new();
    for (label, default, list, cell) in LINES {
        let set = CELLS
            .iter()
            .find(|(n, _)| n == cell)
            .unwrap_or_else(|| panic!("no cell {cell}"))
            .1;
        let line = closure(table, list, *default);
        let held = closure(table, set, false);
        if line != held {
            errors.push(format!(
                "{label}: resolves to {line:?}, its cell `{cell}` to {held:?}"
            ));
        }
    }
    errors
}

#[test]
fn default_adds_nothing_to_a_set_that_names_transaction() {
    let table = features(&read("Cargo.toml"));
    assert_eq!(default_errors(&table), Vec::<String>::new());
}

#[test]
fn a_default_feature_transaction_does_not_imply_is_refused() {
    let manifest = read("Cargo.toml");
    let planted = manifest.replacen(
        "default = [\"primitives\", \"script\"]",
        "default = [\"primitives\", \"script\", \"compat\"]",
        1,
    );
    assert_ne!(planted, manifest, "the plant found no `default` line");
    let errors = default_errors(&features(&planted));
    assert_eq!(
        errors,
        vec!["`default` enables `compat`, which `transaction` does not imply".to_string()]
    );
    // The same plant moves every line that takes default features off its cell.
    assert_eq!(line_errors(&features(&planted)).len(), 3);
}

#[test]
fn each_consumer_line_resolves_to_the_set_of_its_cell() {
    let table = features(&read("Cargo.toml"));
    assert_eq!(line_errors(&table), Vec::<String>::new());
}

#[test]
fn the_features_workflow_builds_exactly_the_cells() {
    assert_eq!(
        workflow_errors(
            &read(".github/workflows/features.yml"),
            &read("docs/wasm-budgets.json")
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_cell_dropped_or_changed_in_the_workflow_or_the_file_is_refused() {
    let workflow = read(".github/workflows/features.yml");
    let budgets = read("docs/wasm-budgets.json");
    let dropped = workflow.replacen(", storage]", "]", 1);
    assert_ne!(dropped, workflow);
    let errors = workflow_errors(&dropped, &budgets);
    assert_eq!(errors.len(), 1, "{errors:?}");
    let changed = budgets.replacen(
        "\"storage\", \"features\": \"auth,wallet,transaction,overlay,wasm\"",
        "\"storage\", \"features\": \"auth,wallet,transaction,overlay,socketio,wasm\"",
        1,
    );
    assert_ne!(changed, budgets);
    let errors = workflow_errors(&workflow, &changed);
    assert_eq!(errors.len(), 1, "{errors:?}");
    let unread = workflow.replacen(SELECT, "features=block", 1);
    assert_ne!(unread, workflow);
    let errors = workflow_errors(&unread, &budgets);
    assert_eq!(errors.len(), 1, "{errors:?}");
    let table = workflow.replacen(
        SELECT,
        "case \"$SLICE_NAME\" in\n            storage) features=auth,wallet,transaction,overlay,wasm ;;\n          esac",
        1,
    );
    let errors = workflow_errors(&table, &budgets);
    assert_eq!(errors.len(), 2, "{errors:?}");
}

#[test]
fn the_combined_step_builds_its_set() {
    let ci = read(".github/workflows/ci.yml");
    assert!(
        ci.contains(&format!("SLICE_FEATURES: {COMBINED}\n")),
        "ci.yml: the combined wasm32 step's set is not `{COMBINED}`"
    );
    assert!(
        ci.contains(MEASURE_COMBINED),
        "ci.yml: the combined wasm32 step does not print its size through wasm_sizes.py"
    );
    let combined: Vec<String> = budget_slices(&read("docs/wasm-budgets.json"))
        .into_iter()
        .filter(|(n, _)| n == "combined")
        .map(|(_, f)| f)
        .collect();
    assert_eq!(combined, vec![COMBINED.to_string()]);
}

#[test]
fn the_documents_name_each_cell_with_its_set() {
    let rules = read("docs/ARCH-RULES.md");
    let dependents = read("docs/DEPENDENTS.md");
    let mut missing = Vec::new();
    for (name, set) in CELLS {
        let mut title = name.to_string();
        title[..1].make_ascii_uppercase();
        let row = format!("| {title} | `{set}` |");
        if !rules.contains(&row) {
            missing.push(format!("docs/ARCH-RULES.md: {row}"));
        }
        let held = format!("`wasm32 ({name})`");
        if !dependents.contains(&held) {
            missing.push(format!("docs/DEPENDENTS.md: {held}"));
        }
    }
    if !rules.contains(&format!("| Combined | `{COMBINED}` |")) {
        missing.push("docs/ARCH-RULES.md: the combined row".to_string());
    }
    for (_, _, list, cell) in LINES {
        let set = CELLS
            .iter()
            .find(|(n, _)| n == cell)
            .map(|c| c.1)
            .unwrap_or("");
        let held = format!("`wasm32 ({cell})`: `{set}`");
        if !dependents.contains(&held) {
            missing.push(format!("docs/DEPENDENTS.md: {held} (for `{list}`)"));
        }
    }
    assert_eq!(missing, Vec::<String>::new());
}
