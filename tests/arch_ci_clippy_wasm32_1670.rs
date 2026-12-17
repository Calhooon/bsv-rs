//! The lint job's Clippy step runs Clippy on the library of the wasm32 slice that holds every
//! module (#1670).
//!
//! Code under a wasm32 `cfg` is compiled by no host build, so a host Clippy run never meets it:
//! the one JSON reader's `disallowed_methods` and every other lint of `src/lib.rs` reach that
//! code through this line alone. This file pins that the Clippy step carries it as a command,
//! not a comment. Read at the string level from `ci.yml`; no network.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;

/// The command the Clippy step runs for the wasm32 slice.
const WASM32_CLIPPY: &str = "cargo clippy --lib --target wasm32-unknown-unknown \
                             --no-default-features --features \"full,wasm\" -- -D warnings";

/// The commands of the Clippy step: its lines up to the next step, trimmed, with comments and
/// blank lines left out.
fn clippy_commands(ci: &str) -> Vec<String> {
    let step = ci
        .split("      - name: Clippy\n")
        .nth(1)
        .expect("ci.yml has a Clippy step");
    let step = step.split("\n      - name: ").next().unwrap_or(step);
    step.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        // a command the step runs through `sets` (#1183) is the command
        .map(|l| l.strip_prefix("sets ").unwrap_or(l).to_owned())
        .collect()
}

#[test]
fn the_clippy_step_lints_the_wasm32_library_1670() {
    let ci = fs::read_to_string(".github/workflows/ci.yml").expect("read ci.yml");
    let commands = clippy_commands(&ci);
    assert!(
        commands.iter().any(|c| c == WASM32_CLIPPY),
        "the Clippy step does not run `{WASM32_CLIPPY}`: code under a wasm32 cfg meets no lint \
         (#1670)"
    );
}

#[test]
fn the_reader_refuses_a_step_without_the_wasm32_line_1670() {
    let with = format!(
        "      - name: Clippy\n        run: |\n          cargo clippy --all-targets -- -D warnings\n          {WASM32_CLIPPY}\n      - name: next\n        run: {WASM32_CLIPPY}\n"
    );
    assert!(clippy_commands(&with).iter().any(|c| c == WASM32_CLIPPY));
    // Commented out, or in the step after: not the Clippy step's command.
    for planted in [
        format!("      - name: Clippy\n        run: |\n          # {WASM32_CLIPPY}\n"),
        format!("      - name: Clippy\n        run: |\n          cargo clippy -- -D warnings\n      - name: next\n        run: {WASM32_CLIPPY}\n"),
    ] {
        assert!(
            !clippy_commands(&planted).iter().any(|c| c == WASM32_CLIPPY),
            "{planted}"
        );
    }
}
