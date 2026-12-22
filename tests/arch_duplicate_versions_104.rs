//! The duplicate dependency versions are a counted list, and CI refuses one outside it (#104).
//!
//! `cargo deny` warns on a crate the graph holds in two versions and passes (`deny.toml`,
//! `multiple-versions = "warn"`, nothing skipped), so until #104's gate a change of the manifest
//! or a release under it could add one with every check green. The `deny` step of ci.yml's
//! `lint` job now runs `.github/scripts/duplicate_versions.py`, which reads each graph the
//! crate ships from the resolved lockfile and refuses a duplicate that
//! `docs/duplicate-versions.txt` does not hold (and a row whose pair moved or ended).
//!
//! This guard reads four files and nothing else (no cargo, no network, no environment), at
//! the string level, and names what it misses:
//!
//! - the list: every row four cells with a reason, the crates in name order (no space in a
//!   name), a crate's rows together, by their earliest graph and with no graph in two of them
//!   (`place_errors`, the script's rule), the graphs known and in order, the lines two or more, distinct and in order
//!   (the script's rule, written out below), and the totals pinned here (`ROWS`, `TOTALS`,
//!   `LINES`), so a row added, dropped, widened to another graph or widened by a line is a
//!   change of this file in the same diff;
//! - ci.yml: the `deny` step runs the script's tests and the script, each failing the step;
//! - `deny.toml`: duplicates still warn there and nothing is skipped, so the list is the one
//!   record of them;
//! - the script: it reads the list at this path and the wasm32 slice the `deny` step checks.
//!
//! The script's rule for a row's `lines` cell (`parse_rows`, `line_of`, `line_key`), which
//! `list_errors` mirrors: the cell is split on `,` and each text trimmed; a text is a line
//! when `line_of(text) == text`, and `line_of` cuts a version at its leftmost `-`, then at its
//! leftmost `+`, and keeps the parts up to the leftmost one that is not `0`. So the script
//! refuses, and `is_line` and `list_errors` refuse with it:
//!
//! - fewer than two lines (`0.10`, an empty cell);
//! - an empty line (`0.10, `, `0.10, , 0.11`);
//! - a line carrying `-`, a pre-release (`0.11-rc`, `0.11-`);
//! - a line carrying `+`, build metadata (`0.11+x`, `0.11+`);
//! - a line with a part after its leftmost part that is not `0`, a full version among them
//!   (`0.10.4`, `1.2`, `0..11`, `.11`);
//! - a line repeated (`0.10, 0.10`);
//! - lines out of `line_key`'s order, numeric by part (`0.11, 0.10`; `0.10, 0.9`).
//!
//! `REFUSED_LINES` plants each spelling and `READ_LINES` the spellings read; the script's
//! tests read both tables from this file and hold `parse_rows` to them
//! (`test_every_spelling_the_arch_test_refuses_is_refused_here`, `..._reads_is_read_here`),
//! so the two readers agree on the tables by a run on each side. Beyond the tables the
//! agreement is by reading, on a list of ASCII text whose line parts are numbers as cargo
//! writes them (no leading zero, within `u64`). Outside that the two can part and no test
//! holds them: two spellings of one number (`01, 1`: refused here, the script's answer its
//! set's order), a number past `u64` (text here, a number there), a digit outside ASCII, and
//! white space or line ends that Python's `strip` and `splitlines` take and Rust's `trim`
//! and `lines` do not.
//!
//! The rule for a crate's rows is held the same way: `REFUSED_ROWS` and `READ_ROWS` are read by
//! the script's tests too, and each side runs every pair of rows over the four graphs against
//! the rule in its plainest form. Which of a crate's two rows holds a graph's lines is the
//! script's to judge: this file reads no graph.
//!
//! The bound: the pinned totals say the list did not grow unseen; whether the graphs hold
//! what the list says is the script's run in CI, on the lockfile that run resolves (the crate
//! commits none), never this file's.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

const LIST: &str = "docs/duplicate-versions.txt";
const SCRIPT: &str = ".github/scripts/duplicate_versions.py";
const CI: &str = ".github/workflows/ci.yml";

/// The rows of the list: one a crate held in more than one version in some graph, and two for
/// `windows-sys`, whose graphs hold other lines since rustix 1.1.7 of 2026-12-22.
const ROWS: usize = 5;

/// The rows naming each graph, in the list's order of graphs: `cargo deny`'s duplicate
/// warnings on the same lockfile for `all`, `wasm32` and `default` (4, 1 and 3: 4 and 1 since
/// the `websocket` feature's `tokio-tungstenite` is on its 0.30 line, which shares the hashes
/// and the random source with the rest of the graph, and 3 in `default` since tokio 1.55.0 on
/// windows-link 0.101 of 2026-12-20), `native` (`full,http,websocket`) the same four as `all`.
const TOTALS: [(&str, usize); 4] = [("all", 4), ("native", 4), ("wasm32", 1), ("default", 3)];

/// The lines the rows hold, summed over the rows (four pairs and one of three): a row that
/// admits a third line moves this, so it cannot be widened in the list alone.
const LINES: usize = 11;

const RUN_TESTS: &str =
    "          python3 -B -m unittest discover -s .github/scripts -p 'test_duplicate_versions.py' || result=1\n";
const RUN_SCRIPT: &str = "          python3 -B .github/scripts/duplicate_versions.py || result=1\n";
const WASM32_DENY: &str = "          cargo-deny --locked --no-default-features --features \"auth,wallet,transaction,overlay,socketio,wasm\" --target wasm32-unknown-unknown check bans licenses sources || result=1\n";

/// A line's order, the script's `line_key`: numeric by part, a part that is no number after
/// every number.
fn line_key(line: &str) -> Vec<(bool, u64, &str)> {
    line.split('.')
        .map(|part| match part.parse::<u64>() {
            Ok(number) if part.bytes().all(|b| b.is_ascii_digit()) => (false, number, ""),
            _ => (true, 0, part),
        })
        .collect()
}

/// Whether a text is a semver-compatible line, the script's `v and line_of(v) == v`: no `-`
/// and no `+` (`line_of` cuts a version at either, so a text holding one is never its own
/// line), then zero parts, the leftmost part that is not `0` and nothing after it (`3`,
/// `0.22`, `0.0.4`), or all zeros.
fn is_line(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    !text.is_empty()
        && !text.contains(['-', '+'])
        && parts[..parts.len() - 1].iter().all(|part| *part == "0")
}

/// Every spelling of a row's `lines` cell the script refuses (the header's list), each one
/// fault: where a line carries `-` or `+` the lines are otherwise two, distinct and in order.
/// The script's tests read this table from this file and refuse each text too.
const REFUSED_LINES: [&str; 21] = [
    // fewer than two lines
    "0.10",
    "",
    // an empty line
    "0.10, ",
    ", 0.10",
    "0.10, , 0.11",
    // a pre-release
    "0.10, 0.11-rc",
    "0.10-rc, 0.11",
    "0.10, 0.11-",
    "0.10, 0.11-rc.1",
    // build metadata
    "0.10, 0.11+x",
    "0.10+x, 0.11",
    "0.10, 0.11+",
    "0.10, 0.11-rc+x",
    // a part after the leftmost part that is not `0`
    "0.10.4, 0.11",
    "0.10, 0.11.0",
    "1.2, 2",
    "0.10, 0..11",
    "0.10, .11",
    // repeated, and out of order
    "0.10, 0.10",
    "0.11, 0.10",
    "0.10, 0.9",
];

/// Spellings the script reads as two or more distinct lines in order, read here too.
const READ_LINES: [&str; 7] = [
    "0.10, 0.11",
    "0.9, 0.10",
    "2, 3",
    "2, 10",
    "0.0.4, 0.0.5",
    "0.0.0, 0.0.4, 0.4, 4",
    "0.10,0.11",
];

/// Rows of one crate the script refuses, each text the rows' `graphs` cells split on ` / `, each
/// one fault. The script's tests read this table from this file and refuse each text too.
const REFUSED_ROWS: [&str; 9] = [
    // a graph named by two rows
    "all / all",
    "all, native / native, default",
    "all, native / all, default",
    "all, default / native / default",
    // out of order
    "default / all, native",
    "native / all",
    "all / wasm32 / native",
    // a row that names no graph
    "all, native / ",
    "all, native / linux",
];

/// Rows of one crate the script reads, read here too.
const READ_ROWS: [&str; 5] = [
    "all, native, wasm32, default",
    "all, native / default",
    "all, default / native, wasm32",
    "all / native, default / wasm32",
    "all / native / wasm32 / default",
];

/// A row's place among its crate's, the script's `earliest_graph`: its earliest graph's place in
/// `TOTALS`, and after every graph for a row that names none.
fn earliest_graph(graphs: &[&str]) -> usize {
    TOTALS
        .iter()
        .position(|(graph, _)| graphs.contains(graph))
        .unwrap_or(TOTALS.len())
}

/// What is wrong with a row's place after the rows before it, the script's `place_errors`:
/// crates by name, the rows of one crate together and by their earliest graph, and no graph
/// named by two of them.
fn place_errors(before: &[(&str, Vec<&str>)], name: &str, graphs: &[&str]) -> Vec<String> {
    let mut errors = Vec::new();
    if let Some((last, held)) = before.last() {
        if name < *last {
            errors.push(format!(
                "`{name}` is not after `{last}` (by name, the rows of a crate together)"
            ));
        }
        if name == *last && earliest_graph(graphs) < earliest_graph(held) {
            errors.push(format!(
                "{name}: the crate's rows are not in the order of their earliest graphs"
            ));
        }
    }
    for (graph, _) in TOTALS {
        let named = before
            .iter()
            .any(|(other, held)| *other == name && held.contains(&graph));
        if named && graphs.contains(&graph) {
            errors.push(format!(
                "{name}: `{graph}` is named by two of the crate's rows"
            ));
        }
    }
    errors
}

/// What is wrong with the list's text: its form, then its totals against the pins.
fn list_errors(text: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut counts = [0usize; 4];
    let mut held_lines = 0usize;
    let mut rows: Vec<(&str, Vec<&str>)> = Vec::new();
    for (at, line) in text.lines().enumerate() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let number = at + 1;
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let [graphs, name, lines, reason] = cells[..] else {
            errors.push(format!(
                "{LIST}:{number}: {} cells, not `graphs | crate | lines | reason`",
                cells.len()
            ));
            continue;
        };
        let named: Vec<&str> = graphs.split(',').map(str::trim).collect();
        let ordered: Vec<&str> = TOTALS
            .iter()
            .map(|(graph, _)| *graph)
            .filter(|graph| named.contains(graph))
            .collect();
        if named != ordered {
            errors.push(format!(
                "{LIST}:{number}: {name}: `{graphs}` is not graphs of all, native, wasm32, default, each once in that order"
            ));
        }
        for (slot, (graph, _)) in TOTALS.iter().enumerate() {
            if named.contains(graph) {
                counts[slot] += 1;
            }
        }
        let held: Vec<&str> = lines.split(',').map(str::trim).collect();
        held_lines += held.len();
        if held.len() < 2
            || !held.iter().all(|line| is_line(line))
            || held
                .windows(2)
                .any(|pair| line_key(pair[0]) >= line_key(pair[1]))
        {
            errors.push(format!(
                "{LIST}:{number}: {name}: `{lines}` is not two or more distinct lines in order"
            ));
        }
        if reason.is_empty() {
            errors.push(format!("{LIST}:{number}: {name}: no reason"));
        }
        if name.is_empty() || name.contains(' ') {
            errors.push(format!("{LIST}:{number}: `{name}` is no crate name"));
        }
        for error in place_errors(&rows, name, &named) {
            errors.push(format!("{LIST}:{number}: {error}"));
        }
        rows.push((name, named));
    }
    let rows = rows.len();
    if rows != ROWS {
        errors.push(format!(
            "{LIST}: {rows} rows, pinned {ROWS}: a duplicate version added or ended is a finding; read it, then move ROWS in the same diff"
        ));
    }
    for (slot, (graph, pinned)) in TOTALS.iter().enumerate() {
        if counts[slot] != *pinned {
            errors.push(format!(
                "{LIST}: {} rows name `{graph}`, pinned {pinned}: read the change, then move TOTALS in the same diff",
                counts[slot]
            ));
        }
    }
    if held_lines != LINES {
        errors.push(format!(
            "{LIST}: {held_lines} lines over the rows, pinned {LINES}: a row widened or narrowed by a line is a finding; read it, then move LINES in the same diff"
        ));
    }
    errors
}

/// The `deny` step of ci.yml: from its `- name: deny` line to the next step.
fn deny_step(ci: &str) -> Option<&str> {
    let open = ci.find("      - name: deny\n        id: deny\n")?;
    let rest = &ci[open..];
    let end = rest[1..].find("\n      - ").map_or(rest.len(), |at| at + 2);
    Some(&rest[..end])
}

/// What the `deny` step no longer holds of the duplicate check.
fn ci_errors(ci: &str) -> Vec<String> {
    let Some(step) = deny_step(ci) else {
        return vec![format!("{CI}: no `deny` step with the id `deny`")];
    };
    let mut errors = Vec::new();
    for (line, what) in [
        (RUN_TESTS, "the duplicate check's own tests"),
        (RUN_SCRIPT, "the duplicate check"),
        (
            WASM32_DENY,
            "cargo-deny on the wasm32 slice the check reads",
        ),
    ] {
        if step.matches(line).count() != 1 {
            errors.push(format!(
                "{CI}: the `deny` step does not run {what} once, failing the step: `{}`",
                line.trim()
            ));
        }
    }
    let ends = step.trim_end().ends_with("          exit \"$result\"");
    let set = step.contains("          result=0\n");
    let reset = step
        .rfind(RUN_SCRIPT)
        .is_some_and(|last| step[last..].contains("result=0"));
    if !ends || !set || reset {
        errors.push(format!(
            "{CI}: the `deny` step does not end with `exit \"$result\"` over one `result=0` set before the checks"
        ));
    }
    if step.contains("continue-on-error") {
        errors.push(format!("{CI}: the `deny` step carries `continue-on-error`"));
    }
    errors
}

/// What `deny.toml` no longer says of duplicates: a warning, and nothing skipped.
fn deny_toml_errors(text: &str) -> Vec<String> {
    let settings: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .collect();
    let mut errors = Vec::new();
    let levels: Vec<&&str> = settings
        .iter()
        .filter(|l| l.starts_with("multiple-versions ") || l.starts_with("multiple-versions="))
        .collect();
    if levels != [&"multiple-versions = \"warn\""] {
        errors.push(
            "deny.toml: `multiple-versions = \"warn\"` is not its one setting: the refusal is the list's check, and cargo-deny still names every duplicate".to_owned(),
        );
    }
    for line in &settings {
        if line.starts_with("skip") {
            errors.push(format!(
                "deny.toml: `{line}`: a duplicate is recorded in {LIST} with its reason, never skipped here"
            ));
        }
    }
    errors
}

/// What the script no longer reads: the list at its path and the deny step's wasm32 slice.
fn script_errors(script: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for needle in [
        "LIST = \"docs/duplicate-versions.txt\"\n",
        "WASM32_SLICE = \"auth,wallet,transaction,overlay,socketio,wasm\"\n",
        "    \"all\": [\"--all-features\", \"--target\", \"all\"],\n",
        "    \"native\": [\"--features\", \"full,http,websocket\", \"--target\", \"all\"],\n",
        "    \"default\": [\"--target\", \"all\"],\n",
        "\"cargo\", \"tree\", \"--locked\"",
        "\"-e\", \"normal,build,dev\"",
    ] {
        if !script.contains(needle) {
            errors.push(format!("{SCRIPT}: no `{}`", needle.trim()));
        }
    }
    errors
}

fn assert_none(errors: &[String]) {
    assert!(
        errors.is_empty(),
        "{} refusals:\n{}",
        errors.len(),
        errors.join("\n")
    );
}

#[test]
fn the_duplicate_versions_list_holds_its_pinned_totals_104() {
    assert_none(&list_errors(&arch_support::read(LIST)));
}

#[test]
fn a_duplicate_row_added_dropped_or_widened_without_its_total_is_refused_104() {
    let list = arch_support::read(LIST);

    let added = format!("{list}all, native | zzz-new | 1, 2 | a reason\n");
    assert_eq!(
        list_errors(&added),
        [
            format!("{LIST}: 6 rows, pinned 5: a duplicate version added or ended is a finding; read it, then move ROWS in the same diff"),
            format!("{LIST}: 5 rows name `all`, pinned 4: read the change, then move TOTALS in the same diff"),
            format!("{LIST}: 5 rows name `native`, pinned 4: read the change, then move TOTALS in the same diff"),
            format!("{LIST}: 13 lines over the rows, pinned 11: a row widened or narrowed by a line is a finding; read it, then move LINES in the same diff"),
        ]
    );

    let row = "all, native, default | windows-link | 0.2, 0.101 | ";
    assert_eq!(list.matches(row).count(), 1, "the windows-link row");
    let at = list.find(row).expect("windows-link");
    let end = at + list[at..].find('\n').expect("the row's end") + 1;
    let dropped = format!("{}{}", &list[..at], &list[end..]);
    let errors = list_errors(&dropped);
    assert_eq!(errors.len(), 5, "{errors:?}");
    assert!(errors[0].contains("4 rows, pinned 5"), "{errors:?}");
    assert!(
        errors[3].contains("2 rows name `default`, pinned 3"),
        "{errors:?}"
    );
    assert!(
        errors[4].contains("9 lines over the rows, pinned 11"),
        "{errors:?}"
    );

    let widened = list.replace(
        row,
        "all, native, wasm32, default | windows-link | 0.2, 0.101 | ",
    );
    assert_eq!(
        list_errors(&widened),
        [format!(
            "{LIST}: 2 rows name `wasm32`, pinned 1: read the change, then move TOTALS in the same diff"
        )]
    );

    // widened by a line: no row and no graph total moves, the lines' total does
    let syn = "all, native, wasm32, default | syn | 2, 3 | ";
    assert_eq!(list.matches(syn).count(), 1, "the syn row");
    let by_a_line = list.replace(syn, "all, native, wasm32, default | syn | 1, 2, 3 | ");
    assert_eq!(
        list_errors(&by_a_line),
        [format!(
            "{LIST}: 12 lines over the rows, pinned 11: a row widened or narrowed by a line is a finding; read it, then move LINES in the same diff"
        )]
    );
}

#[test]
fn a_duplicate_row_without_a_reason_or_out_of_form_is_refused_104() {
    let list = arch_support::read(LIST);
    let row = "all, native, default | windows-link | 0.2, 0.101 | ";
    let at = list.find(row).expect("windows-link");
    let end = at + list[at..].find('\n').expect("the row's end");
    let with = |new: &str| format!("{}{new}{}", &list[..at], &list[end..]);
    let one = |text: String, needle: &str| {
        let errors = list_errors(&text);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "no `{needle}` in {errors:?}"
        );
    };
    one(
        with("all, native | windows-link | 0.10, 0.11 |"),
        "windows-link: no reason",
    );
    one(
        with("all, native | windows-link | 0.10, 0.11"),
        "3 cells, not",
    );
    one(
        with("native, all | windows-link | 0.10, 0.11 | r"),
        "each once in that order",
    );
    one(
        with("all, all, native | windows-link | 0.10, 0.11 | r"),
        "each once in that order",
    );
    one(
        with("all, linux | windows-link | 0.10, 0.11 | r"),
        "each once in that order",
    );
    let form = "is not two or more distinct lines in order";
    for lines in REFUSED_LINES {
        one(
            with(&format!("all, native | windows-link | {lines} | r")),
            form,
        );
    }
    for lines in READ_LINES {
        let errors = list_errors(&with(&format!("all, native | windows-link | {lines} | r")));
        assert!(
            !errors.iter().any(|e| e.contains(form)),
            "`{lines}` is refused: {errors:?}"
        );
    }
    one(
        with("all, native | sha 1 | 0.10, 0.11 | r"),
        "`sha 1` is no crate name",
    );
    one(
        with("all, native | base64 | 0.10, 0.11 | r"),
        "`base64` is not after `syn`",
    );
    one(
        with("all, native | aaa | 0.10, 0.11 | r"),
        "`aaa` is not after `syn`",
    );
}

/// `list_errors` on the rows of one crate, `cells` their `graphs` cells, without the totals'.
fn rows_errors(cells: &[&str]) -> Vec<String> {
    let rows: Vec<String> = cells
        .iter()
        .map(|graphs| format!("{graphs} | syn | 2, 3 | r\n"))
        .collect();
    let mut errors = list_errors(&rows.concat());
    errors.retain(|e| !e.contains(", pinned "));
    errors
}

#[test]
fn a_crate_holds_a_second_row_only_over_other_graphs_together_and_in_order_104() {
    for text in REFUSED_ROWS {
        let cells: Vec<&str> = text.split(" / ").collect();
        let errors = rows_errors(&cells);
        assert_eq!(errors.len(), 1, "`{text}`: {errors:?}");
    }
    for text in READ_ROWS {
        let cells: Vec<&str> = text.split(" / ").collect();
        assert_none(&rows_errors(&cells));
    }

    // Every pair of rows: read exactly when no graph is in both and the earlier row holds the
    // earliest graph of the two. Bit 0 is `all`, so that graph is the lowest bit of both.
    let sets: Vec<(usize, String)> = (1usize..16)
        .map(|bits| {
            let graphs: Vec<&str> = (0..4)
                .filter(|at| bits >> at & 1 == 1)
                .map(|at| TOTALS[at].0)
                .collect();
            (bits, graphs.join(", "))
        })
        .collect();
    let mut read = 0;
    for (one, before) in &sets {
        for (two, after) in &sets {
            let both = one | two;
            let fits = one & two == 0 && one & (both & both.wrapping_neg()) != 0;
            let errors = rows_errors(&[before, after]);
            assert_eq!(errors.is_empty(), fits, "{before} / {after}: {errors:?}");
            read += usize::from(fits);
        }
    }
    assert_eq!(read, 25, "the pairs of disjoint sets of four graphs");

    // rows of one crate apart, by either neighbour's name
    for between in ["aaa", "zzz"] {
        let errors = list_errors(&format!(
            "all | syn | 2, 3 | r\nall | {between} | 2, 3 | r\ndefault | syn | 2, 3 | r\n"
        ));
        let apart = errors.iter().filter(|e| e.contains("is not after")).count();
        assert_eq!(apart, 1, "{between}: {errors:?}");
    }
}

#[test]
fn the_deny_step_runs_the_duplicate_check_and_its_tests_104() {
    let ci = arch_support::read(CI);
    assert_none(&ci_errors(&ci));

    let one = |text: String, needle: &str| {
        let errors = ci_errors(&text);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "no `{needle}` in {errors:?}"
        );
    };
    one(
        ci.replace(RUN_SCRIPT, ""),
        "does not run the duplicate check once",
    );
    one(
        ci.replace(
            RUN_SCRIPT,
            "          python3 -B .github/scripts/duplicate_versions.py || true\n",
        ),
        "does not run the duplicate check once",
    );
    one(
        ci.replace(
            RUN_SCRIPT,
            "          python3 -B .github/scripts/duplicate_versions.py\n",
        ),
        "does not run the duplicate check once",
    );
    one(ci.replace(RUN_TESTS, ""), "the duplicate check's own tests");
    one(
        ci.replace(RUN_SCRIPT, &format!("{RUN_SCRIPT}          result=0\n")),
        "does not end with `exit \"$result\"`",
    );
    one(
        ci.replace(
            &format!("{RUN_SCRIPT}          exit \"$result\"\n"),
            &format!("{RUN_SCRIPT}          exit 0\n"),
        ),
        "does not end with `exit \"$result\"`",
    );
    one(
        ci.replace("--features \"auth,wallet,transaction,overlay,socketio,wasm\" --target wasm32-unknown-unknown check bans", "--features \"auth,wasm\" --target wasm32-unknown-unknown check bans"),
        "cargo-deny on the wasm32 slice the check reads",
    );
    // moved out of the gate: the lines in another step leave the `deny` step without them
    let moved = ci.replace(RUN_SCRIPT, "").replace(RUN_TESTS, "").replace(
        "      - name: ratchet\n",
        &format!(
            "      - name: other\n        run: |\n{RUN_TESTS}{RUN_SCRIPT}\n      - name: ratchet\n"
        ),
    );
    assert_eq!(ci_errors(&moved).len(), 2, "{:?}", ci_errors(&moved));
    one(
        ci.replace("        id: deny\n", "        id: deny-gone\n"),
        "no `deny` step",
    );
}

#[test]
fn deny_toml_warns_on_duplicates_and_skips_none_104() {
    let deny = arch_support::read("deny.toml");
    assert_none(&deny_toml_errors(&deny));

    let level = "multiple-versions = \"warn\"\n";
    for (text, needle) in [
        (
            deny.replace(level, "multiple-versions = \"allow\"\n"),
            "is not its one setting",
        ),
        (deny.replace(level, ""), "is not its one setting"),
        (
            deny.replace(
                level,
                &format!("{level}skip = [{{ crate = \"syn@2\", reason = \"r\" }}]\n"),
            ),
            "never skipped here",
        ),
        (
            deny.replace(
                level,
                &format!("{level}skip-tree = [{{ crate = \"reqwest\" }}]\n"),
            ),
            "never skipped here",
        ),
    ] {
        let errors = deny_toml_errors(&text);
        assert!(
            errors.iter().any(|e| e.contains(needle)),
            "no `{needle}` in {errors:?}"
        );
    }
}

#[test]
fn the_duplicate_check_reads_the_list_and_the_graphs_the_deny_step_checks_104() {
    let script = arch_support::read(SCRIPT);
    assert_none(&script_errors(&script));
    let narrowed = script.replace("socketio,wasm\"\n", "wasm\"\n");
    assert_eq!(script_errors(&narrowed).len(), 1);
    let unlocked = script.replace("\"tree\", \"--locked\"", "\"tree\"");
    assert_eq!(script_errors(&unlocked).len(), 1);
}
