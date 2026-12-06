//! The extraction check of a function cut runs where the guide says it runs (#1317).
//!
//! `tools/extract-check` is its own crate, outside the library's workspace, so no test of the
//! library builds it: the `lint` job of `ci.yml` runs its format, its lints and its tests in the
//! `ratchet` step, and the `proof` job of `proof.yml` runs the check itself on a pull request
//! labelled `cut`. This file holds those lines on every pull request: a line taken out, moved
//! out of its step or commented out fails here by name. The tool's verdicts are its own tests'
//! (`tools/extract-check/tests/corpus.rs`, `lists.rs`, `rules.rs`, `cli.rs`, `property.rs`).
//! Read at the string level; no network, no environment.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::path::Path;

fn read(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A job of a workflow, from its `  <id>:` line to the next job's.
fn job<'a>(text: &'a str, id: &str) -> Option<&'a str> {
    let key = format!("\n  {id}:\n");
    let start = text.find(&key)? + 1;
    let body = start + key.len() - 1;
    let mut at = body;
    for line in text[body..].split_inclusive('\n') {
        let opens = line.len() > 2
            && line.starts_with("  ")
            && !line[2..].starts_with(' ')
            && !line[2..].starts_with('#')
            && line.trim() != "";
        if opens {
            break;
        }
        at += line.len();
    }
    Some(&text[start..at])
}

/// The step of a job named `name`, from its `      - ` line to the next.
fn step<'a>(job: &'a str, name: &str) -> Option<&'a str> {
    let mut starts: Vec<usize> = job
        .match_indices("\n      - ")
        .map(|(i, _)| i + 1)
        .collect();
    starts.push(job.len());
    starts
        .windows(2)
        .map(|pair| &job[pair[0]..pair[1]])
        .find(|s| s.contains(&format!("name: {name}\n")))
}

/// The lines of the `lint` job's `ratchet` step that judge the tool itself.
const LINT_LINES: [&str; 3] = [
    "          cargo +1.95.0 fmt --manifest-path tools/extract-check/Cargo.toml -- --check\n",
    "          cargo +1.95.0 clippy --locked --manifest-path tools/extract-check/Cargo.toml --all-targets -- -D warnings\n",
    "          cargo +1.95.0 test --locked --manifest-path tools/extract-check/Cargo.toml\n",
];

/// The step of the `proof` job that runs the check, and its command.
const PROOF_STEP: &str = "The extraction check";
const PROOF_IF: &str = "        if: ${{ !cancelled() && steps.plan.outputs.cut == 'true' }}\n";
const PROOF_RUN: &str = "          cargo run --locked --quiet --manifest-path tools/extract-check/Cargo.toml -- --base \"$BASE\" --head HEAD\n";

/// Why the two workflows do not run the tool where the guide says, or nothing.
fn refusals(ci: &str, proof: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let ratchet = job(ci, "lint").and_then(|lint| step(lint, "ratchet"));
    for line in LINT_LINES {
        if !ratchet.is_some_and(|s| s.contains(line)) {
            errors.push(format!(
                "ci.yml's lint job must run `{}` in its ratchet step",
                line.trim()
            ));
        }
    }
    match job(proof, "proof").and_then(|p| step(p, PROOF_STEP)) {
        None => errors.push(format!("proof.yml: no step `{PROOF_STEP}`")),
        Some(s) => {
            if !s.contains(PROOF_IF) {
                errors.push(format!(
                    "proof.yml: `{PROOF_STEP}` must run under the label `cut`"
                ));
            }
            if !s.contains(PROOF_RUN) {
                errors.push(format!(
                    "proof.yml: `{PROOF_STEP}` must run `{}`",
                    PROOF_RUN.trim()
                ));
            }
        }
    }
    errors
}

#[test]
fn the_lint_job_and_the_proof_job_run_the_extraction_check_1317() {
    let ci = read(".github/workflows/ci.yml");
    let proof = read(".github/workflows/proof.yml");
    let errors = refusals(&ci, &proof);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    for line in LINT_LINES {
        assert_eq!(ci.matches(line).count(), 1, "{line}");
    }
    assert_eq!(proof.matches(PROOF_RUN).count(), 1);
    // Planted: each line taken out, and each line commented out.
    for line in LINT_LINES {
        let indent = "          ";
        let commented = line.replacen(indent, &format!("{indent}# "), 1);
        for copy in [ci.replace(line, ""), ci.replace(line, &commented)] {
            let errors = refusals(&copy, &proof);
            assert!(
                errors.iter().any(|e| e.contains(line.trim())),
                "a plant of `{}` refused: {errors:?}",
                line.trim()
            );
        }
    }
    let renamed = proof.replace(&format!("name: {PROOF_STEP}\n"), "name: The other check\n");
    let unlabelled = proof.replace(PROOF_IF, "        if: ${{ !cancelled() }}\n");
    let commented = proof.replace(
        PROOF_RUN,
        &PROOF_RUN.replacen("          ", "          # ", 1),
    );
    for (copy, needle) in [
        (renamed, "no step"),
        (unlabelled, "under the label `cut`"),
        (commented, "must run `cargo run"),
    ] {
        let errors = refusals(&ci, &copy);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "a plant refused for `{needle}`: {errors:?}"
        );
    }
}
