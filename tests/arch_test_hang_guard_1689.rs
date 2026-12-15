//! The unit tests' hang guard stays under the shortest test timeout of a
//! mutation run, even for a test that waits on it twice (#1689).
//!
//! `crate::util::TEST_HANG_GUARD` (`src/util/mod.rs`) bounds how long a unit
//! test waits for an answer a fault could keep from coming. A mutation run
//! ends a test at its surface's floor, `MINIMUM_TEST_TIMEOUT` in
//! `.github/scripts/nightly_mutants.py`; a test still waiting then is read as
//! a timeout, and the fault that kept the answer away is never judged. This
//! test reads both figures from their sources and holds twice the guard under
//! the smallest floor. It is an integration test and not a unit test beside
//! the constant because the published package leaves `.github/` out, so a
//! unit test could not read the floor in every build.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::path::Path;

/// The guard's seconds, read from its one definition: the figure of its
/// `from_secs` call. `None` when the constant is not written that way.
fn guard_seconds(util_source: &str) -> Option<u64> {
    let after = util_source
        .split("pub(crate) const TEST_HANG_GUARD: std::time::Duration =")
        .nth(1)?;
    let figure = after
        .trim_start()
        .strip_prefix("std::time::Duration::from_secs(")?
        .split(')')
        .next()?;
    figure.trim().parse().ok()
}

/// The smallest floor of the table `MINIMUM_TEST_TIMEOUT = {"surface": seconds, ...}`.
/// `None` when the table is missing or holds no figure.
fn shortest_floor(script_source: &str) -> Option<u64> {
    let table = script_source
        .split("MINIMUM_TEST_TIMEOUT = {")
        .nth(1)?
        .split('}')
        .next()?;
    let mut floors = Vec::new();
    for entry in table.split(',') {
        let seconds = entry.split(':').nth(1)?;
        floors.push(seconds.trim().parse::<u64>().ok()?);
    }
    floors.into_iter().min()
}

/// Why a guard and a table fail the rule, or `None` when twice the guard
/// stays under the smallest floor.
fn refusal(util_source: &str, script_source: &str) -> Option<String> {
    let Some(guard) = guard_seconds(util_source) else {
        return Some("TEST_HANG_GUARD is not written as a from_secs figure".into());
    };
    let Some(floor) = shortest_floor(script_source) else {
        return Some("MINIMUM_TEST_TIMEOUT has no figure to read".into());
    };
    (guard * 2 >= floor).then(|| {
        format!("TEST_HANG_GUARD of {guard} s waited twice reaches the shortest floor of {floor} s")
    })
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(relative))
        .unwrap_or_else(|e| panic!("{relative}: {e}"))
}

#[test]
fn the_hang_guard_waited_twice_stays_under_the_shortest_mutation_timeout_1689() {
    let util = read("src/util/mod.rs");
    let script = read(".github/scripts/nightly_mutants.py");
    assert_eq!(refusal(&util, &script), None);
}

/// The judge refuses what it is for: a guard too long, a floor too short, and
/// a figure it cannot read; it passes the pair that holds.
#[test]
fn the_judge_refuses_a_long_guard_a_short_floor_and_an_unread_figure_1689() {
    let guard = |s: &str| {
        format!("pub(crate) const TEST_HANG_GUARD: std::time::Duration = std::time::Duration::from_secs({s});")
    };
    let table = |t: &str| format!("MINIMUM_TEST_TIMEOUT = {{{t}}}\nOTHER = {{\"x\": 1}}");
    let floors = table("\"script\": 120, \"beef\": 300");
    assert_eq!(refusal(&guard("30"), &floors), None);
    assert!(refusal(&guard("600"), &floors).is_some());
    assert!(refusal(&guard("60"), &floors).is_some());
    assert!(refusal(&guard("30"), &table("\"script\": 50, \"beef\": 300")).is_some());
    assert!(refusal("const TEST_HANG_GUARD: u64 = 30;", &floors).is_some());
    assert!(refusal(&guard("30"), "MINIMUM_TEST_TIMEOUT = 120").is_some());
}
