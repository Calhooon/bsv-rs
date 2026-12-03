//! The lint job's Clippy step builds the `full` slice, the one slice that holds `storage`,
//! `registry`, `kvstore` and `identity` without `http` (#1121).
//!
//! #1121 imported a helper re-exported under `http` alone into `storage`, and `beta` stopped
//! compiling under `--no-default-features --features full`; no check a pull request runs built
//! that slice, so only a dispatch of `features.yml` and `msrv.yml` showed it. This file pins
//! that the Clippy step's slice loop lists `full`. Read at the string level; no network.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::fs;

/// The slice words of the Clippy step's `for slice in ...; do` loop.
fn clippy_slices(ci: &str) -> Vec<String> {
    let step = ci
        .split("      - name: Clippy\n")
        .nth(1)
        .expect("ci.yml has a Clippy step");
    let start = step
        .find("for slice in ")
        .expect("the Clippy step loops over slices")
        + 13;
    let end = step[start..]
        .find("; do")
        .expect("the loop ends its list with `; do`")
        + start;
    step[start..end]
        .replace('\\', " ")
        .split_whitespace()
        .map(|w| w.trim_matches('"').to_owned())
        .collect()
}

#[test]
fn the_clippy_step_builds_the_full_slice_without_http_1121() {
    let ci = fs::read_to_string(".github/workflows/ci.yml").expect("read ci.yml");
    let slices = clippy_slices(&ci);
    assert!(
        slices.iter().any(|s| s == "full"),
        "the Clippy step's slices {slices:?} do not list `full`, the one slice that builds \
         storage, registry, kvstore and identity without `http` (#1121)"
    );
    assert!(
        !slices.iter().any(|s| s.split(',').any(|f| f == "http")),
        "a Clippy slice names `http`: the loop is for slices without it"
    );
}

#[test]
fn the_reader_refuses_a_loop_without_full_1121() {
    let planted = "      - name: Clippy\n        run: |\n          for slice in primitives \
                   wallet \\\n                       \"overlay,wasm\"; do\n";
    let slices = clippy_slices(planted);
    assert_eq!(slices, ["primitives", "wallet", "overlay,wasm"]);
    assert!(!slices.iter().any(|s| s == "full"));
}
