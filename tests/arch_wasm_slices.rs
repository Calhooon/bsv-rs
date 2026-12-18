//! Every wasm32 build a dependent makes of this crate is one named slice (#96).
//!
//! The slices are `docs/wasm-budgets.json`. The dependents are the rows of `docs/dependents.lock`:
//! a row whose `targets` name `wasm32-unknown-unknown` builds this crate there with its
//! `sdk_features`, its `sdk_default_features`, and the features of this crate its own
//! `wasm_features` turn on, `wasm_sdk_features` (a row that names `wasm_features` and not
//! `wasm_sdk_features` is refused: the set it builds would be unknown). Each such row's set,
//! resolved through `Cargo.toml`'s `[features]` as cargo resolves it, is the set of exactly one
//! slice, built with default features off; and no two slices resolve to one set.
//!
//! The same slices are held where the workflows and the documents name them: the Clippy step's
//! slice loop lints each slice's set; the `deny` step's wasm32 graph is a slice whose set holds
//! every slice's, so its bans, licenses and sources cover each slice's dependencies; and the
//! table of `docs/ARCH-RULES.md` names exactly the file's slices with their sets. Read at the
//! string level; no network.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[path = "support/cargo_features.rs"]
mod cargo_features;
use cargo_features::{closure, features};

const WASM32: &str = "wasm32-unknown-unknown";

fn read(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// One `[[consumer]]` row of the lock, the keys this test reads.
#[derive(Debug, Default)]
struct Row {
    id: String,
    targets: Vec<String>,
    sdk_features: Vec<String>,
    sdk_default_features: Option<bool>,
    wasm_features: Option<Vec<String>>,
    wasm_sdk_features: Option<Vec<String>>,
}

/// A one-line TOML array of strings.
fn strings(key: &str, value: &str) -> Vec<String> {
    let value = value.trim();
    assert!(
        value.starts_with('[') && value.ends_with(']'),
        "docs/dependents.lock: `{key}` is not a one-line array; this reader reads one line a key"
    );
    value[1..value.len() - 1]
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// The lock's rows, in file order.
fn rows(lock: &str) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    for line in lock.lines() {
        let line = line.trim();
        if line == "[[consumer]]" {
            rows.push(Row::default());
            continue;
        }
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some(row) = rows.last_mut() else {
            continue;
        };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "id" => row.id = value.trim_matches('"').to_string(),
            "targets" => row.targets = strings(key, value),
            "sdk_features" => row.sdk_features = strings(key, value),
            "sdk_default_features" => {
                row.sdk_default_features = Some(match value {
                    "true" => true,
                    "false" => false,
                    other => panic!("docs/dependents.lock: `{key} = {other}` is no boolean"),
                });
            }
            "wasm_features" => row.wasm_features = Some(strings(key, value)),
            "wasm_sdk_features" => row.wasm_sdk_features = Some(strings(key, value)),
            _ => {}
        }
    }
    assert!(!rows.is_empty(), "docs/dependents.lock holds no row");
    rows
}

/// `docs/wasm-budgets.json`'s slices, `(name, features)` in file order.
fn slices(budgets: &str) -> Vec<(String, String)> {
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

/// Each slice's name with the set it resolves to, default features off as every slice builds.
fn resolved_slices(
    table: &BTreeMap<String, Vec<String>>,
    budgets: &str,
) -> Vec<(String, BTreeSet<String>)> {
    slices(budgets)
        .into_iter()
        .map(|(name, set)| (name, closure(table, &set, false)))
        .collect()
}

/// The refusals of the lock's wasm32 rows against the slices, and of two slices of one set.
fn lock_errors(manifest: &str, lock: &str, budgets: &str) -> Vec<String> {
    let table = features(manifest);
    let slices = resolved_slices(&table, budgets);
    let mut errors = Vec::new();
    for (i, (a, set_a)) in slices.iter().enumerate() {
        for (b, set_b) in &slices[i + 1..] {
            if set_a == set_b {
                errors.push(format!("the slices `{a}` and `{b}` resolve to one set"));
            }
        }
    }
    for row in rows(lock) {
        if !row.targets.iter().any(|t| t == WASM32) {
            continue;
        }
        let Some(default) = row.sdk_default_features else {
            errors.push(format!("{}: no `sdk_default_features`", row.id));
            continue;
        };
        if row.wasm_features.as_ref().is_some_and(|f| !f.is_empty())
            && row.wasm_sdk_features.is_none()
        {
            errors.push(format!(
                "{}: `wasm_features` with no `wasm_sdk_features`, so the set it builds on wasm32 is unknown",
                row.id
            ));
            continue;
        }
        let mut list = row.sdk_features.clone();
        list.extend(row.wasm_sdk_features.clone().unwrap_or_default());
        let set = closure(&table, &list.join(","), default);
        let held: Vec<&str> = slices
            .iter()
            .filter(|(_, s)| *s == set)
            .map(|(n, _)| n.as_str())
            .collect();
        if held.len() != 1 {
            errors.push(format!(
                "{}: builds {set:?} on wasm32, which {} slice{} of docs/wasm-budgets.json name{} ({held:?})",
                row.id,
                held.len(),
                if held.len() == 1 { "" } else { "s" },
                if held.len() == 1 { "s" } else { "" },
            ));
        }
    }
    errors
}

/// A step's text, from its `- name:` line to the next step.
fn step<'a>(workflow: &'a str, name: &str) -> &'a str {
    let head = format!("      - name: {name}\n");
    let rest = workflow
        .split(&head)
        .nth(1)
        .unwrap_or_else(|| panic!("ci.yml: no step named `{name}`"));
    rest.split("\n      - ").next().unwrap_or(rest)
}

/// The slice words of the Clippy step's `for slice in ...; do` loop.
fn clippy_words(ci: &str) -> Vec<String> {
    let step = step(ci, "Clippy");
    let start = step
        .find("for slice in ")
        .expect("ci.yml: the Clippy step loops over no slices")
        + "for slice in ".len();
    let end = step[start..]
        .find("; do")
        .expect("ci.yml: the Clippy loop's list does not end with `; do`")
        + start;
    step[start..end]
        .replace('\\', " ")
        .split_whitespace()
        .map(|w| w.trim_matches('"').to_string())
        .collect()
}

fn clippy_errors(manifest: &str, ci: &str, budgets: &str) -> Vec<String> {
    let table = features(manifest);
    let linted: Vec<BTreeSet<String>> = clippy_words(ci)
        .iter()
        .map(|w| closure(&table, w, false))
        .collect();
    resolved_slices(&table, budgets)
        .into_iter()
        .filter(|(_, set)| !linted.contains(set))
        .map(|(name, set)| format!("the Clippy loop lints no slice of `{name}`'s set {set:?}"))
        .collect()
}

/// The feature lists of the `deny` step's wasm32 graphs.
fn deny_wasm32_sets(ci: &str) -> Vec<String> {
    step(ci, "deny")
        .lines()
        .filter(|l| l.contains("cargo-deny") && l.contains(&format!("--target {WASM32}")))
        .map(|l| {
            l.split("--features \"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .unwrap_or_else(|| panic!("ci.yml: a wasm32 deny line with no `--features`: {l}"))
                .to_string()
        })
        .collect()
}

fn deny_errors(manifest: &str, ci: &str, budgets: &str) -> Vec<String> {
    let table = features(manifest);
    let slices = resolved_slices(&table, budgets);
    let graphs = deny_wasm32_sets(ci);
    let mut errors = Vec::new();
    if graphs.is_empty() {
        errors.push("ci.yml: the deny step reads no wasm32 graph".to_string());
    }
    let mut covered: BTreeSet<String> = BTreeSet::new();
    for graph in &graphs {
        let set = closure(&table, graph, false);
        if !slices.iter().any(|(_, s)| *s == set) {
            errors.push(format!(
                "ci.yml: the deny step's wasm32 graph `{graph}` is no slice of docs/wasm-budgets.json"
            ));
        }
        covered.extend(set);
    }
    for (name, set) in &slices {
        if !set.is_subset(&covered) {
            let missing: Vec<&String> = set.difference(&covered).collect();
            errors.push(format!(
                "the deny step's wasm32 graphs do not hold slice `{name}`: {missing:?} is outside them"
            ));
        }
    }
    errors
}

/// The rows of `docs/ARCH-RULES.md`'s slice table, `(name, features)` as written.
fn rules_rows(rules: &str) -> Vec<(String, String)> {
    let start = rules
        .find("| Consumer | Features |\n| --- | --- |\n")
        .expect("docs/ARCH-RULES.md: no `| Consumer | Features |` table");
    rules[start..]
        .lines()
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            let cells: Vec<&str> = l.trim_matches('|').split('|').map(str::trim).collect();
            assert_eq!(
                cells.len(),
                2,
                "docs/ARCH-RULES.md: not a row of two cells: {l}"
            );
            (cells[0].to_string(), cells[1].trim_matches('`').to_string())
        })
        .collect()
}

fn rules_errors(rules: &str, budgets: &str) -> Vec<String> {
    let want: BTreeSet<(String, String)> = slices(budgets)
        .into_iter()
        .map(|(name, set)| {
            let mut title = name;
            title[..1].make_ascii_uppercase();
            (title, set)
        })
        .collect();
    let have: BTreeSet<(String, String)> = rules_rows(rules).into_iter().collect();
    let mut errors: Vec<String> = want
        .difference(&have)
        .map(|(n, s)| format!("docs/ARCH-RULES.md: no row `| {n} | `{s}` |`"))
        .collect();
    errors.extend(
        have.difference(&want)
            .map(|(n, s)| format!("docs/ARCH-RULES.md: the row `| {n} | `{s}` |` is no slice")),
    );
    errors
}

#[test]
fn every_wasm32_row_of_the_lock_resolves_to_exactly_one_slice() {
    assert_eq!(
        lock_errors(
            &read("Cargo.toml"),
            &read("docs/dependents.lock"),
            &read("docs/wasm-budgets.json")
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_planted_lock_row_with_a_set_no_slice_names_is_refused() {
    let manifest = read("Cargo.toml");
    let budgets = read("docs/wasm-budgets.json");
    let planted = format!(
        "{}\n[[consumer]]\nid = \"planted\"\nsdk_features = [\"messages\", \"wasm\"]\nsdk_default_features = true\ntargets = [\"{WASM32}\"]\n",
        read("docs/dependents.lock")
    );
    let errors = lock_errors(&manifest, &planted, &budgets);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].starts_with("planted: builds "), "{errors:?}");
    // The same row natively is no wasm32 build and is not judged.
    let native = planted.replace(
        &format!("targets = [\"{WASM32}\"]\n"),
        "targets = [\"native\"]\n",
    );
    assert_eq!(
        lock_errors(&manifest, &native, &budgets),
        Vec::<String>::new()
    );
}

#[test]
fn a_row_whose_wasm_features_name_no_sdk_features_is_refused() {
    let planted = format!(
        "{}\n[[consumer]]\nid = \"planted\"\nsdk_features = [\"transaction\"]\nsdk_default_features = false\ntargets = [\"{WASM32}\"]\nwasm_features = [\"wasm\"]\n",
        read("docs/dependents.lock")
    );
    let errors = lock_errors(
        &read("Cargo.toml"),
        &planted,
        &read("docs/wasm-budgets.json"),
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("no `wasm_sdk_features`"), "{errors:?}");
}

#[test]
fn a_slice_dropped_or_doubled_in_the_file_is_refused() {
    let manifest = read("Cargo.toml");
    let lock = read("docs/dependents.lock");
    let budgets = read("docs/wasm-budgets.json");
    // Every wasm32 row the dropped slice held is named.
    let dropped = budgets.replacen(
        ",\n    { \"name\": \"app-layer\", \"features\": \"overlay\" }",
        "",
        1,
    );
    assert_ne!(dropped, budgets, "the plant found no `app-layer` slice");
    let errors = lock_errors(&manifest, &lock, &dropped);
    assert_ne!(errors, <[std::string::String; 0]>::default());
    assert!(
        errors.iter().all(|e| e.contains("which 0 slices")),
        "{errors:?}"
    );
    // A second slice of one set leaves no row with exactly one.
    let doubled = budgets.replacen(
        "{ \"name\": \"chaintracks\", \"features\": \"block\" },",
        "{ \"name\": \"chaintracks\", \"features\": \"block\" },\n    { \"name\": \"twin\", \"features\": \"block,primitives\" },",
        1,
    );
    assert_ne!(doubled, budgets);
    let errors = lock_errors(&manifest, &lock, &doubled);
    assert!(
        errors.contains(&"the slices `chaintracks` and `twin` resolve to one set".to_string()),
        "{errors:?}"
    );
    assert!(
        errors.iter().any(|e| e.contains("which 2 slices")),
        "{errors:?}"
    );
}

#[test]
fn the_clippy_loop_lints_every_slice() {
    assert_eq!(
        clippy_errors(
            &read("Cargo.toml"),
            &read(".github/workflows/ci.yml"),
            &read("docs/wasm-budgets.json")
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_slice_the_clippy_loop_drops_is_refused() {
    let ci = read(".github/workflows/ci.yml");
    let dropped = ci.replacen(" \"auth,socketio,wasm\"", "", 1);
    assert_ne!(
        dropped, ci,
        "the plant found no relay slice in the Clippy loop"
    );
    let errors = clippy_errors(
        &read("Cargo.toml"),
        &dropped,
        &read("docs/wasm-budgets.json"),
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("`relay`"), "{errors:?}");
}

#[test]
fn the_deny_steps_wasm32_graph_holds_every_slice() {
    assert_eq!(
        deny_errors(
            &read("Cargo.toml"),
            &read(".github/workflows/ci.yml"),
            &read("docs/wasm-budgets.json")
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_deny_graph_that_is_no_slice_or_leaves_one_out_is_refused() {
    let manifest = read("Cargo.toml");
    let budgets = read("docs/wasm-budgets.json");
    let ci = read(".github/workflows/ci.yml");
    let graph = "--features \"auth,wallet,transaction,overlay,socketio,wasm\" --target wasm32-unknown-unknown check bans";
    assert!(ci.contains(graph), "the plant found no wasm32 deny graph");
    // A slice's set, but one that holds neither `auth` nor `socketio`.
    let narrowed = ci.replacen(
        graph,
        "--features \"overlay,wasm\" --target wasm32-unknown-unknown check bans",
        1,
    );
    let errors = deny_errors(&manifest, &narrowed, &budgets);
    assert!(
        errors.iter().any(|e| e.contains("slice `relay`")),
        "{errors:?}"
    );
    assert!(
        !errors.iter().any(|e| e.contains("is no slice")),
        "{errors:?}"
    );
    // A set no slice names.
    let foreign = ci.replacen(
        graph,
        "--features \"full,wasm\" --target wasm32-unknown-unknown check bans",
        1,
    );
    let errors = deny_errors(&manifest, &foreign, &budgets);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("is no slice"), "{errors:?}");
}

#[test]
fn the_rules_table_names_exactly_the_slices() {
    assert_eq!(
        rules_errors(&read("docs/ARCH-RULES.md"), &read("docs/wasm-budgets.json")),
        Vec::<String>::new()
    );
}

#[test]
fn a_rules_row_missing_or_extra_is_refused() {
    let rules = read("docs/ARCH-RULES.md");
    let budgets = read("docs/wasm-budgets.json");
    let row = "| Relay | `auth,socketio,wasm` |\n";
    assert!(rules.contains(row), "the plant found no relay row");
    let errors = rules_errors(&rules.replacen(row, "", 1), &budgets);
    assert_eq!(errors.len(), 1, "{errors:?}");
    let extra = rules.replacen(row, &format!("{row}| Planted | `messages,wasm` |\n"), 1);
    let errors = rules_errors(&extra, &budgets);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("is no slice"), "{errors:?}");
}
