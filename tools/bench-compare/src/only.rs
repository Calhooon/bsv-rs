//! `--measure --only ID` (repeatable, #1183): measure the named rows alone, so that an A/B of
//! one row is a few runs of seconds each and not of the whole nine benches. Each named id is
//! looked up in the tree's own inventory (Criterion's `--list` of the benches that can hold it)
//! and refused, with the ids near it, when no bench lists it; the benches that hold the named
//! rows then run with one anchored filter (`^(id|id)$`, the regex crate's meta characters
//! escaped) and the tool's own settings. The run's `only` member names the rows; such a run is
//! no whole run: it never enters the record, and `--ab` compares it only with runs narrowed to
//! the same rows.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};

use super::{Result, Run, Settings, BENCHES, CORPUS_BENCH, NUMBERS_MIB_BENCH, SKIPPABLE};

/// The benches whose ids carry no bench name as their prefix: an id of none of [`SKIPPABLE`]
/// is looked for in these.
const UNPREFIXED: [&str; 4] = [
    "hash_bench",
    "primitives_bench",
    "script_bench",
    "memory_bench",
];

/// How many near ids a refusal names at most.
const NEAR: usize = 5;

/// The id with the regex crate's meta characters escaped (`regex::escape`'s set); a space
/// stays a space.
pub(crate) fn escape(id: &str) -> String {
    let mut out = String::with_capacity(id.len());
    for c in id.chars() {
        if "\\.+*?()|[]{}^$#&-~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The anchored filter that matches the named ids and no other.
pub(crate) fn filter(only: &[String]) -> String {
    let ids: Vec<String> = only.iter().map(|id| escape(id)).collect();
    format!("^({})$", ids.join("|"))
}

/// The ids a Criterion binary prints under `--list` (`<id>: benchmark`): Criterion 0.5 prints the
/// title, which is the id up to 100 bytes (longer ids end `...`, and a repeated title gains
/// ` #2`), so such an id is not in the inventory, and its title, named, matches no row and the run is refused.
pub(crate) fn listed(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| line.strip_suffix(": benchmark"))
        .map(str::to_owned)
        .collect()
}

/// The benches that can hold `id`: its prefix's bench (and, for a row of `numbers`, the bench
/// that holds its 1 MiB rows under that prefix), or the four whose ids carry none.
pub(crate) fn candidates(id: &str) -> Vec<&'static str> {
    match SKIPPABLE
        .iter()
        .find(|b| id.strip_prefix(**b).is_some_and(|r| r.starts_with('/')))
    {
        Some(&"numbers") => vec!["numbers", NUMBERS_MIB_BENCH],
        Some(bench) => vec![*bench],
        None => UNPREFIXED.to_vec(),
    }
}

/// Where a bench runs in a whole run: its place in [`BENCHES`], [`NUMBERS_MIB_BENCH`] at
/// `numbers`' place (a stable sort leaves it after `numbers`).
fn run_order(bench: &str) -> Option<usize> {
    let listed = if bench == NUMBERS_MIB_BENCH {
        "numbers"
    } else {
        bench
    };
    BENCHES.iter().position(|x| *x == listed)
}

fn distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut previous = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let here = row[j + 1];
            row[j + 1] = (previous + usize::from(ca != cb))
                .min(row[j] + 1)
                .min(here + 1);
            previous = here;
        }
    }
    row[b.len()]
}

/// The ids of the inventory nearest `id`: by edit distance over lower case, ties by the id.
pub(crate) fn near<'a>(id: &str, inventory: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let wanted = id.to_lowercase();
    let mut scored: Vec<(usize, &String)> = inventory
        .into_iter()
        .map(|other| (distance(&wanted, &other.to_lowercase()), other))
        .collect();
    scored.sort();
    scored
        .into_iter()
        .take(NEAR)
        .map(|(_, id)| id.clone())
        .collect()
}

/// The benches to run for the named ids, given each listed bench's inventory: every id found
/// in one of its candidate benches, else refused with the ids near it.
pub(crate) fn benches_for(
    only: &[String],
    inventory: &BTreeMap<&'static str, Vec<String>>,
) -> Result<Vec<&'static str>> {
    let mut benches = Vec::new();
    for id in only {
        let held = candidates(id)
            .into_iter()
            .find(|bench| inventory.get(bench).is_some_and(|ids| ids.contains(id)));
        let Some(bench) = held else {
            let pool: Vec<&String> = candidates(id)
                .iter()
                .filter_map(|bench| inventory.get(bench))
                .flatten()
                .collect();
            let near = near(id, pool);
            return Err(format!(
                "--only {id}: no bench of this tree lists such a row; the ids near it: {}",
                if near.is_empty() {
                    "none (no bench that could hold it listed a row)".to_string()
                } else {
                    near.join(", ")
                }
            )
            .into());
        };
        if !benches.contains(&bench) {
            benches.push(bench);
        }
    }
    // In the order the whole run runs them.
    if let Some(at) = benches.iter().position(|b| *b == NUMBERS_MIB_BENCH) {
        // After `numbers` where both are named, whichever id was named earlier.
        let mib = benches.remove(at);
        benches.push(mib);
    }
    benches.sort_by_key(|b| run_order(b));
    Ok(benches)
}

/// The arguments `cargo bench` is given: the benches, then Criterion's settings, then the
/// anchored filter where the run is narrowed. A whole run's are those the tool always gave.
pub(crate) fn bench_args(targets: &[&str], settings: &Settings, only: &[String]) -> Vec<String> {
    let mut args: Vec<String> = [
        "bench",
        "--locked",
        "--features",
        &settings.cargo_features(),
    ]
    .map(str::to_owned)
    .to_vec();
    for bench in targets {
        args.push("--bench".into());
        args.push((*bench).into());
    }
    args.extend(
        [
            "--",
            "--noplot",
            "--sample-size",
            &settings.sample_size.to_string(),
            "--warm-up-time",
            &settings.warm_up_seconds.to_string(),
            "--measurement-time",
            &settings.measurement_seconds.to_string(),
        ]
        .map(str::to_owned),
    );
    if !only.is_empty() {
        args.push(filter(only));
    }
    args
}

/// The file of a `--measure` run's output folder that holds the arguments its `cargo bench`
/// was given, a JSON array of strings in order (#1346): `tools/layouts/measure.py` asks cargo
/// for the bench executables of that same build by them, never a guessed folder.
pub(crate) const CARGO_ARGS_FILE: &str = "cargo.json";

/// Writes `args` as [`CARGO_ARGS_FILE`] in `output`.
pub(crate) fn record_args(output: &Path, args: &[String]) -> Result<()> {
    std::fs::write(output.join(CARGO_ARGS_FILE), serde_json::to_vec(args)?)?;
    Ok(())
}

/// Each candidate bench's inventory, listed by its own binary (`-- --list`), one bench a call
/// so each id is known by the bench that holds it. Its own memory lines are not kept: a
/// narrowed run judges times alone. A bench whose file the tree lacks lists
/// nothing.
pub(crate) fn inventory(
    repo: &Path,
    target: &Path,
    output: &Path,
    only: &[String],
    settings: &Settings,
) -> Result<BTreeMap<&'static str, Vec<String>>> {
    let mut wanted: Vec<&'static str> = Vec::new();
    for id in only {
        for bench in candidates(id) {
            if !wanted.contains(&bench) {
                wanted.push(bench);
            }
        }
    }
    let mut inventory = BTreeMap::new();
    for bench in wanted {
        if !repo.join("benches").join(format!("{bench}.rs")).is_file() {
            inventory.insert(bench, Vec::new());
            continue;
        }
        let out = Command::new("cargo")
            .current_dir(repo)
            .args([
                "bench",
                "--locked",
                "--features",
                &settings.cargo_features(),
                "--bench",
                bench,
            ])
            .args(["--", "--list"])
            .env("CARGO_TARGET_DIR", target)
            .env("CRITERION_HOME", output.join("criterion-list"))
            .env("BSV_BENCH_ARTIFACT_DIR", output)
            .stderr(Stdio::inherit())
            .output()?;
        if !out.status.success() {
            return Err(format!("listing the rows of {bench} failed").into());
        }
        inventory.insert(bench, listed(&String::from_utf8(out.stdout)?));
    }
    Ok(inventory)
}

/// The named ids as a run holds them: sorted, each once; an empty id refused.
pub(crate) fn normalized(only: &[String]) -> Result<Vec<String>> {
    if only.iter().any(String::is_empty) {
        return Err("--only needs a row id".into());
    }
    let mut ids = only.to_vec();
    ids.sort();
    ids.dedup();
    Ok(ids)
}

/// What a narrowed run holds: the named rows and no other, no skip, no memory row, and the
/// script corpus reported where it names a row of [`CORPUS_BENCH`].
pub(crate) fn validate_narrowed(run: &Run) -> Result<()> {
    if run.only.is_empty() {
        return Err("not a run narrowed by --only".into());
    }
    if normalized(&run.only)? != run.only {
        return Err("a narrowed run's only list must be sorted, each id once".into());
    }
    if !run.skipped.is_empty() {
        return Err("a narrowed run skips no bench".into());
    }
    if !run.memory.is_empty() {
        return Err("a narrowed run holds no memory row".into());
    }
    if !run.benchmarks.keys().eq(run.only.iter()) {
        let missing: Vec<&String> = run
            .only
            .iter()
            .filter(|id| !run.benchmarks.contains_key(*id))
            .collect();
        let extra: Vec<&String> = run
            .benchmarks
            .keys()
            .filter(|id| !run.only.contains(id))
            .collect();
        return Err(format!(
            "a narrowed run must hold the named rows alone; missing {missing:?}, not named {extra:?}"
        )
        .into());
    }
    let corpus = run.only.iter().any(|id| {
        id.strip_prefix(CORPUS_BENCH)
            .is_some_and(|r| r.starts_with('/'))
    });
    if corpus
        && (run.corpus["sha256"].as_str().is_none_or(|s| s.len() != 64)
            || run.corpus["rows"].as_u64().unwrap_or(0) == 0)
    {
        return Err("script corpus was absent or its provenance was not reported".into());
    }
    Ok(())
}

/// The line an A/B over narrowed runs prints after its verdict.
pub(crate) fn narrowed_line(only: &[String]) -> String {
    format!(
        "NARROWED to {} rows (--only): {}; no other row was measured, neither a pass nor a regression",
        only.len(),
        only.join(", ")
    )
}
