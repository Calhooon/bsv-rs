//! A test holds a claim of growth by a count of work, not by the machine's
//! clock.
//!
//! A test that pinned a door linear by the ratio of two timings (eight,
//! between linear's four and quadratic's sixteen) failed a cell of a release
//! tag's run at 8.2 on a slow hosted machine, with nothing quadratic in the
//! code: a timing moves with the host, its load and its caches. The form that
//! does not is a count of the operation the slow form repeats, read through a
//! counter that costs nothing in a normal build, its ratio checked by
//! `src/util/growth_tests.rs`'s `assert_count_grows_within`; and for a claim
//! no counter reaches, that file's `least_time_ratio`, the operation timed
//! beside a copy of the same input, so load slows both sides alike.
//!
//! The rule, held here lexically over every `.rs` file under `src/` and
//! `tests/`: a file that reads a duration off the clock (an `elapsed()` call)
//! or sets a deadline on it (`Instant::now()` plus a duration, a wait that
//! ends at an instant) is a row of [`CLOCK_READERS`], with the reason its reading stands: the
//! helper itself, library code, a test of a deadline the code keeps (a wait
//! a slow host only lengthens), a timing printed and judged by nothing, a
//! guard against a walk that never returns at thirty seconds or more, or a
//! timing left with room of its own, named. A new file that reads the clock
//! fails here until it either counts its work through the helper or is added
//! with its reason; a row whose file no longer reads the clock fails too, so
//! the list only follows the tree.
//!
//! What it cannot see: a duration read another way (`Instant::duration_since`,
//! a subtraction of two instants, a deadline built in two statements, a
//! timer of a crate, a timeout handed to a client), and a second timing added
//! to a file already listed. Those are a reviewer's matter.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// The call that reads a duration off the clock, spelled in two pieces so
/// this file's own text is not a reading.
fn clock_call() -> String {
    [".elapsed", "()"].concat()
}

/// A deadline set on the clock, an instant plus a duration, spelled in two
/// pieces for the same reason.
fn clock_deadline() -> String {
    ["Instant::now()", " +"].concat()
}

/// Whether a file's text reads the clock in either form.
fn reads_the_clock(text: &str) -> bool {
    text.contains(&clock_call()) || text.contains(&clock_deadline())
}

/// Every file under `src/` and `tests/` that reads the clock, with the reason
/// its reading stands; this list follows the tree.
const CLOCK_READERS: &[(&str, &str)] = &[
    (
        "src/util/growth_tests.rs",
        "the helper: least_time_ratio, the one clock form of a claim of growth no counter reaches",
    ),
    (
        "src/overlay/lookup_resolver/discovery.rs",
        "library code: a host's answer time recorded for its reputation",
    ),
    (
        "src/overlay/lookup_resolver/query.rs",
        "library code: a host's answer time recorded for its reputation",
    ),
    (
        "src/overlay/topic_broadcaster.rs",
        "library code: a host's answer time recorded for its reputation",
    ),
    (
        "src/transaction/fee_models/live_policy.rs",
        "library code: the age of the cached rate against its time to live",
    ),
    (
        "src/auth/transports/fetch_client_tests.rs",
        "a deadline test: a wait at least its timeout, or a stream paced by the clock",
    ),
    (
        "src/auth/transports/websocket_bounds_1338_tests.rs",
        "a deadline test: a guard of 600 s against an answer that never comes",
    ),
    (
        "src/auth/transports/websocket_transport_tests.rs",
        "a deadline test: a wait at least its deadline, and a guard of 600 s",
    ),
    (
        "src/storage/downloader_tests.rs",
        "a deadline test: a wait at least its timeout",
    ),
    (
        "src/storage/uploader_drain_tests.rs",
        "a deadline test: a wait at least its idle gap",
    ),
    (
        "src/storage/uploader_timeout_1162_tests.rs",
        "a deadline test: a wait at least its idle gap",
    ),
    (
        "src/util/idle_gap_tests.rs",
        "a deadline test: a wait at least its idle gap",
    ),
    (
        "src/wallet/substrates/runtime_client_tests.rs",
        "a settle wait of 30 s at most for an aborted task to be dropped, ended as soon \
         as the count settles; a slow host only lengthens it",
    ),
    (
        "src/util/wall_paced_clock_tests.rs",
        "a deadline test's clock: the paused clock held to the wall clock's pace",
    ),
    (
        "tests/auth_fetch_423_certificates.rs",
        "a deadline test: a wait at least its retry delay",
    ),
    (
        "tests/auth_fetch_payment_wait_1060.rs",
        "a deadline test: a wait a payment asks for taken or not taken, bounds of 20 s or more",
    ),
    (
        "tests/support/body_stub.rs",
        "a deadline test: an answer no earlier than the door's timeout",
    ),
    (
        "tests/lookup_limits_775.rs",
        "a deadline test: a refusal before the read's own timeout of 1,500 ms, \
         its bound twenty times the slowest hosted leg's time",
    ),
    (
        "tests/arch_src_files_declared_1187.rs",
        "printed and judged by nothing",
    ),
    ("tests/memory_profiling.rs", "printed and judged by nothing"),
    (
        "tests/script_work_budget.rs",
        "printed and judged by nothing",
    ),
    (
        "tests/wallet_http_json_boundary_603.rs",
        "printed and judged by nothing",
    ),
    (
        "tests/beef_stream_linear_spend.rs",
        "an ignored timing, run by hand in a release build, in no required suite",
    ),
    (
        "src/primitives/number/large/mul_tests.rs",
        "an ignored timing, `sweep_514_l2`, run by hand in a release build, in no required \
         suite: it prints each multiply rung's least time beside the rung below it, the \
         figures that set the thresholds, and asserts nothing of a time",
    ),
    (
        "tests/beef_cycle.rs",
        "a guard of 30 s against a reader that walks a ring forever",
    ),
    (
        "tests/beef_stream.rs",
        "a guard of 30 s against the walk once per leaf (no answer in 120 s)",
    ),
    (
        "tests/merkle_path_cost.rs",
        "a guard of 30 s against the walk once per leaf (no answer in 120 s)",
    ),
    (
        "tests/kvstore_tag_count_1076.rs",
        "a guard of 30 s against the quadratic scan of 120,000 tags (planted: 132.8 s \
         on an Apple M-series host, debug; the test under a second)",
    ),
    (
        "tests/transaction_identity_843.rs",
        "a budget of 300 s for the whole property run",
    ),
    (
        "tests/beef_stream_deep.rs",
        "a guard of 30 s against the walk once per leaf, and the time per element at \
         100,000 links under ten times its time at 1,000, plus 50 us (linear one, quadratic \
         a hundred); a scan of the entries held planted per element reads 39.2, and 300 \
         runs three at once at a load to 8.7 read 1.81 at worst",
    ),
    (
        "tests/beef_deep_chain.rs",
        "the reversed chain's ratio at sixteen times the links under 64 (linear 16, \
         quadratic 256; no counter reaches the held set's release), the two depths read in \
         turn and the least of each judged; a rescan planted in the sort reads 172.6, and 300 \
         runs three at once at a load of 5.6 to 25.4 read 35.1 at worst; every other timing \
         printed",
    ),
    (
        "tests/shamir_interpolation_880.rs",
        "the pairwise oracle at least five times the batched interpolation, the least of three \
         each, timed in turn; the oracle planted as the batched form reads 1.0, and 300 runs \
         three at once at a load to 12.6 read 74.9 at least",
    ),
    (
        "tests/wallet_http_json_linear_432.rs",
        "bodies of equal size timed in turn, the least of several rounds, each body's time at \
         most 2.5 times its size ratio to the smallest; no counter reaches the JSON reader's \
         walk; a walk that reads each subtree again reads 2.0 and 4.0, and 300 runs three at \
         once at a load to 19.9 read 1.24 at worst",
    ),
    (
        "tests/shamir_backup_refusals_854.rs",
        "a refusal before any decoding, in microseconds, under a bound of 1 s",
    ),
    (
        "tests/resource_limits.rs",
        "a refusal before the allocation, in microseconds, under a bound of 500 ms",
    ),
    (
        "tests/registry_definition_checks.rs",
        "a hostile definition refused in milliseconds, under a bound of 2 s",
    ),
    (
        "tests/script_script_603_a.rs",
        "a guard of 3 s on a child process, short so a looping mutant's memory stays bounded",
    ),
];

/// Every `.rs` file under `dir`, by its path from the crate root.
fn walk(root: &Path, dir: &str, files: &mut BTreeMap<String, String>) {
    let entries = fs::read_dir(root.join(dir)).expect("the folder reads");
    for entry in entries {
        let path = entry.expect("the entry reads").path();
        let relative = path
            .strip_prefix(root)
            .expect("under the root")
            .to_string_lossy()
            .replace('\\', "/");
        if path.is_dir() {
            walk(root, &relative, files);
        } else if std::path::Path::new(&relative)
            .extension()
            .is_some_and(|ext| ext == "rs")
        {
            files.insert(relative, fs::read_to_string(&path).expect("the file reads"));
        }
    }
}

/// The rule over a tree: each file reading the clock and listed by no row,
/// and each row whose file reads no clock.
fn failures(files: &BTreeMap<String, String>, listed: &[(&str, &str)]) -> Vec<String> {
    let mut failures = Vec::new();
    for (path, text) in files {
        if reads_the_clock(text) && !listed.iter().any(|(file, _)| file == path) {
            failures.push(format!(
                "{path}: reads the clock and is no row of CLOCK_READERS: hold its claim by a \
                 count through src/util/growth_tests.rs, or add the row with its reason"
            ));
        }
    }
    for (file, reason) in listed {
        assert!(!reason.is_empty(), "{file}: a row needs its reason");
        if !files.get(*file).is_some_and(|text| reads_the_clock(text)) {
            failures.push(format!(
                "{file}: a row of CLOCK_READERS whose file reads no clock"
            ));
        }
    }
    failures
}

#[test]
fn a_test_reads_the_clock_only_where_a_row_says_why() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = BTreeMap::new();
    walk(root, "src", &mut files);
    walk(root, "tests", &mut files);
    assert!(files.len() > 500, "{} files read", files.len());
    let failures = failures(&files, CLOCK_READERS);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// The rule refuses the form that failed a tag's run: a unit test timing two
/// merges with the clock and judging their ratio, in a file no row names.
#[test]
fn a_planted_ratio_of_two_timings_is_refused() {
    let planted = [
        "#[test]\nfn the_merge_is_linear() {\n",
        "    let started = std::time::Instant::now();\n    merge(512);\n",
        "    let small = started",
        &clock_call(),
        ";\n    let started = std::time::Instant::now();\n    merge(2048);\n",
        "    let big = started",
        &clock_call(),
        ";\n    assert!(big.as_secs_f64() / small.as_secs_f64() <= 8.0);\n}\n",
    ]
    .concat();
    let mut files = BTreeMap::new();
    files.insert("src/kvstore/planted_tests.rs".to_owned(), planted);
    files.insert("src/util/growth_tests.rs".to_owned(), clock_call());
    let listed = [("src/util/growth_tests.rs", "the helper")];
    assert_eq!(
        failures(&files, &listed),
        vec![
            "src/kvstore/planted_tests.rs: reads the clock and is no row of CLOCK_READERS: \
             hold its claim by a count through src/util/growth_tests.rs, or add the row with \
             its reason"
                .to_owned()
        ]
    );
    // A deadline set on the clock, a wait that ends at an instant, is a
    // reading too.
    let deadline = [
        "fn settled(want: usize) -> usize {\n    let until = std::time::",
        &clock_deadline(),
        " std::time::Duration::from_secs(5);\n    wait_until(until, want)\n}\n",
    ]
    .concat();
    let mut waits = BTreeMap::new();
    waits.insert("src/wallet/planted_tests.rs".to_owned(), deadline);
    waits.insert("src/util/growth_tests.rs".to_owned(), clock_call());
    assert_eq!(
        failures(&waits, &listed),
        vec![
            "src/wallet/planted_tests.rs: reads the clock and is no row of CLOCK_READERS: \
             hold its claim by a count through src/util/growth_tests.rs, or add the row with \
             its reason"
                .to_owned()
        ]
    );
    // A row whose file stopped reading the clock is refused too.
    let mut quiet = BTreeMap::new();
    quiet.insert("src/util/growth_tests.rs".to_owned(), String::new());
    assert_eq!(
        failures(&quiet, &listed),
        vec![
            "src/util/growth_tests.rs: a row of CLOCK_READERS whose file reads no clock".to_owned()
        ]
    );
}
