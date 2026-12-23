//! The contexts `ci.yml` reports that `main` requires, for the node oracle judge's own test alone.
//!
//! `tests/arch_ci_sibling_judge_97.rs` reads [`REQUIRED_ON_MAIN`] from this file's text and refuses
//! it naming the judge's own check. The judge's files land in a change of their own, so this file
//! holds the constant until that change removes both.
#![allow(clippy::expect_used)] // Source reads are test assertions.

/// `main`'s required contexts that `ci.yml` reports. The eighth, `sibling-judge`, is the App's.
const REQUIRED_ON_MAIN: &[&str] = &[
    "Test Suite (ubuntu-latest, stable)",
    "lint",
    "checks",
    "dependents",
    "semver",
    "tests (32-bit, affected)",
    "fuzz corpus replay",
];

#[test]
fn every_required_context_is_the_name_of_a_job_of_ci_yml() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let ci = std::fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("ci.yml");
    for context in REQUIRED_ON_MAIN {
        // GitHub writes a matrix job's cell as `name (values)`
        let name = context.split(" (ubuntu").next().unwrap_or(context);
        let named = format!("    name: {name}");
        assert!(ci.lines().any(|line| line == named), "no job `{name}`");
    }
}
