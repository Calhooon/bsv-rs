//! Every heavy run on the runners holds the slots of its window: forty of the account's
//! sixty inside its own, twenty outside, so twenty are always left to pull requests.
//!
//! The figures since 2026-12-02, when the account went from twenty hosted slots to sixty
//! (fourteen, six and an input's bound of twenty until then): a heavy run takes at most
//! [`ACCOUNT_SLOTS`] less [`RESERVED_SLOTS`], inside this crate's window that forty, inside
//! another repository's window and by day twenty, the dispatch input's bound 1 to 40. A
//! literal on a matrix that does not read the plan stays at most [`LITERAL_MAX_PARALLEL`].
//!
//! The heavy-run cap by window (#791, the owner's word of 2026-11-04 17:1xZ through the
//! keeper, amending the fleet's runner cap of six of 10:0xZ 2026-11-03, `docs/lanes/ci-speed-7.md`,
//! "The fleet's runner cap"): the account's hosted runners are one pool across bsv-rs,
//! the CLI, the toolbox and the stack; a heavy hosted run (a complete mutation run, a nightly)
//! takes up to [`WINDOW_MAX_PARALLEL`] inside its own window when no other heavy run of the
//! account is scheduled there, [`SHARED_MAX_PARALLEL`] otherwise, and a dispatch input
//! overrides it for one run inside [`INPUT_MAX_PARALLEL`]. GitHub reads no `env` in
//! `strategy`, so the nightly's two heavy matrices (the mutant shards, the fuzz targets) read
//! the mutation plan's output, whose figure is `heavy_max_parallel` over `HEAVY_WINDOWS` in
//! `.github/scripts/nightly_mutants.py` (its owner loop four's #675); a heavy matrix of any
//! other workflow writes a literal at most six. This guard reads every
//! `.github/workflows/*.yml` and that script (nothing else; no network, no environment) at the
//! string level and refuses, naming it: a heavy matrix without `max-parallel`, a literal on
//! the nightly's two matrices or above six elsewhere, a reading of anything but the plan's
//! output, a plan whose figures pass forty, twenty or forty or that does not hand out
//! `heavy_max_parallel`, and the two heavy jobs gone from the nightly (so the guard cannot pass
//! by finding nothing). `ci.yml`'s two matrices (the Test
//! Suite cells, the dependents) are not heavy on a pull request, but the nightly dispatches the
//! whole file on the line: they carry `max-parallel` at most 6 too, and the nightly dispatches
//! main's run alone, `main` the only line since the 0.9.0 release (#1357; it dispatched beta's
//! run, waited for it, then main's, by #682's second fold). A job that dispatches any workflow
//! is a heavy job of the nightly (#683: the weekly bench dispatched `bench.yml` beside the
//! opening wave of shards), ordered by `needs:` with every other, and one that another job runs
//! after waits for the run it dispatched (#682's rule): the run waited for is the one it
//! dispatched, its conclusion read (#682's third fold), and a failed watch other than the
//! give-up fails the job (#682's fourth fold). The speed guards' fuzz matrix (#1183), a heavy
//! run dispatched by hand at any hour, writes the shared figure as its literal,
//! [`GUARDS_FUZZ_MAX_PARALLEL`], and no other: removed, above it, or the six of before is
//! refused, and the job must be found.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/grown_909.rs"]
mod grown;
#[path = "arch_support/rules.rs"]
mod rules;

use std::fs;
use std::path::PathBuf;

/// The account's hosted slots since 2026-12-02 (twenty until then).
const ACCOUNT_SLOTS: u32 = 60;

/// The slots a heavy run always leaves to the pull requests of every repository of the account.
const RESERVED_SLOTS: u32 = 20;

/// Inside its own window a heavy run holds at most forty of the sixty runners (#791; fourteen
/// of twenty until 2026-12-02).
const WINDOW_MAX_PARALLEL: u32 = ACCOUNT_SLOTS - RESERVED_SLOTS;

/// Outside it (another repository's window, the day) at most twenty (six until 2026-12-02).
const SHARED_MAX_PARALLEL: u32 = 20;

/// The dispatch input's bound: the forty a heavy run may take (twenty until 2026-12-02).
const INPUT_MAX_PARALLEL: u32 = ACCOUNT_SLOTS - RESERVED_SLOTS;

/// On every matrix that does not read the plan, a literal at most six, as before the account
/// grew: the figure of `ci.yml`'s matrices under a dispatch and of every other workflow's.
const LITERAL_MAX_PARALLEL: u32 = 6;

const _: () = assert!(SHARED_MAX_PARALLEL <= WINDOW_MAX_PARALLEL);

/// The speed guards' fuzz targets (#1183) run at the figure a heavy run takes outside its own
/// window, twenty, so a guards run of fifty-one targets of about thirteen minutes each takes
/// three waves, not nine behind a cap of six, and twenty slots are still left to pull requests.
const GUARDS_FUZZ_MAX_PARALLEL: u32 = SHARED_MAX_PARALLEL;

/// The heavy matrices whose literal is a named figure, each held to it exactly (#1183).
const LITERAL_MATRICES: [(&str, u32); 1] = [("speed-guards.yml fuzz", GUARDS_FUZZ_MAX_PARALLEL)];

/// The heavy matrices that must read the plan, never a literal, each with the one reading of
/// the plan it may make (#791): the window's waves, the tail after them at the shared figure (#791's fold,
/// the keeper's word of 2026-11-04 18:0xZ) and the fuzz stage after the last shard.
const PLAN_MATRICES: [(&str, &str); 3] = [
    ("nightly.yml mutants", PLAN_READING),
    ("nightly.yml mutants-tail", TAIL_READING),
    ("nightly.yml fuzz", FUZZ_READING),
];

/// The reading of the window's figure.
const PLAN_READING: &str = "${{ fromJSON(needs.source.outputs.max_parallel) }}";

/// The reading of the tail's figure (#791's fold).
const TAIL_READING: &str = "${{ fromJSON(needs.source.outputs.max_parallel_tail) }}";

/// The reading of the fuzz stage's figure: the window's, six after a tail (#791's fold).
const FUZZ_READING: &str = "${{ fromJSON(needs.source.outputs.max_parallel_fuzz) }}";

/// The plan's line that hands out the window's figure and its reason (#791).
const PLAN_LINE: &str =
    "result[\"max_parallel\"], result[\"max_parallel_reason\"] = heavy_max_parallel(";

/// The plan's lines that split the waves past the window into the tail, and set the tail's
/// figure to the shared six (#791's fold).
const TAIL_LINES: [&str; 2] = [
    "window, tail, result[\"max_parallel\"], result[\"max_parallel_reason\"] = split_tail(",
    "result[\"shards_tail\"], result[\"max_parallel_tail\"] = len(tail), SHARED_PARALLEL",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(path: &str) -> String {
    // A Windows checkout converts the workflows to CRLF; the needles are written with `\n`.
    let text = fs::read_to_string(root().join(path))
        .unwrap_or_else(|e| panic!("read {path}: {e}"))
        .replace("\r\n", "\n");
    // A text `grown::growing` put in the file's place on this thread is read for it (#909).
    grown::or_grown(path, text)
}

/// Every workflow's file name and text, by name.
fn workflows() -> Vec<(String, String)> {
    let dir = root().join(".github/workflows");
    let mut names: Vec<String> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("workflow entry").file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| {
            std::path::Path::new(name)
                .extension()
                .is_some_and(|ext| ext == "yml")
                || std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext == "yaml")
        })
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let text = read(&format!(".github/workflows/{name}"));
            (name, text)
        })
        .collect()
}

/// The jobs of a workflow: each key at two spaces under `jobs:`, with its lines.
fn jobs(text: &str) -> Vec<(String, Vec<&str>)> {
    let mut out: Vec<(String, Vec<&str>)> = Vec::new();
    let mut in_jobs = false;
    for line in text.lines() {
        if !line.starts_with(' ') && !line.starts_with('#') && !line.trim().is_empty() {
            in_jobs = line.trim_end() == "jobs:";
            continue;
        }
        if !in_jobs {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let key = line.trim();
        if indent == 2 && key.ends_with(':') && !key.starts_with('#') {
            out.push((key.trim_end_matches(':').to_owned(), Vec::new()));
        } else if let Some((_, lines)) = out.last_mut() {
            lines.push(line);
        }
    }
    out
}

/// A job is a heavy run when a line of it (not a comment) runs mutants or fuzzes.
fn is_heavy(lines: &[&str]) -> bool {
    lines.iter().map(|line| line.trim()).any(|line| {
        !line.starts_with('#')
            && (line.contains("nightly_mutants.py run")
                || line.contains("cargo fuzz run")
                || (line.contains("cargo mutants") && !line.contains("--list")))
    })
}

/// The plan's `NAME = <integer>` constant.
fn constant(plan: &str, name: &str) -> Option<u32> {
    plan.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} = ")))
        .and_then(|value| value.trim().parse().ok())
}

/// The plan's `PARALLEL_BOUNDS = (low, high)`.
fn bounds(plan: &str) -> Option<(u32, u32)> {
    let value = plan
        .lines()
        .find_map(|line| line.strip_prefix("PARALLEL_BOUNDS = "))?;
    let (low, high) = value
        .trim()
        .strip_prefix('(')?
        .strip_suffix(')')?
        .split_once(',')?;
    Some((low.trim().parse().ok()?, high.trim().parse().ok()?))
}

/// What is wrong with the plan's cap: its figures and the line that hands it out.
fn plan_errors(plan: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (name, cap) in [
        ("WINDOW_PARALLEL", WINDOW_MAX_PARALLEL),
        ("SHARED_PARALLEL", SHARED_MAX_PARALLEL),
    ] {
        match constant(plan, name) {
            Some(n) if (1..=cap).contains(&n) => {}
            Some(n) => errors.push(format!(
                "nightly_mutants.py: {name} = {n}, above the window rule's {cap} (#791)"
            )),
            None => errors.push(format!("nightly_mutants.py: no `{name} = <integer>`")),
        }
    }
    // The plan states the account's slots and the reserve its figures are read against.
    for (name, figure) in [
        ("ACCOUNT_SLOTS", ACCOUNT_SLOTS),
        ("RESERVED_SLOTS", RESERVED_SLOTS),
    ] {
        match constant(plan, name) {
            Some(n) if n == figure => {}
            Some(n) => errors.push(format!(
                "nightly_mutants.py: {name} = {n}, not the account's {figure}"
            )),
            None => errors.push(format!("nightly_mutants.py: no `{name} = <integer>`")),
        }
    }
    match bounds(plan) {
        Some((1, high)) if (1..=INPUT_MAX_PARALLEL).contains(&high) => {}
        Some((low, high)) => errors.push(format!(
            "nightly_mutants.py: PARALLEL_BOUNDS = ({low}, {high}), outside 1 to {INPUT_MAX_PARALLEL}, the account's {ACCOUNT_SLOTS} less the {RESERVED_SLOTS} left to pull requests"
        )),
        None => errors.push("nightly_mutants.py: no `PARALLEL_BOUNDS = (<low>, <high>)`".to_owned()),
    }
    if !plan.lines().any(|line| line.trim() == PLAN_LINE) {
        errors.push(format!(
            "nightly_mutants.py: the plan does not hand out the cap: no `{PLAN_LINE}`"
        ));
    }
    for line in TAIL_LINES {
        if !plan.lines().any(|have| have.trim() == line) {
            errors.push(format!(
                "nightly_mutants.py: the plan does not split the tail at the shared figure: no `{line}`"
            ));
        }
    }
    errors
}

/// What is wrong with the workflows' heavy matrices; `plan` is the mutation plan's script.
fn cap_errors(workflows: &[(String, String)], plan: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut heavy = Vec::new();
    let mut reads_plan = false;
    for (file, text) in workflows {
        for (job, lines) in jobs(text) {
            if !is_heavy(&lines)
                || !lines
                    .iter()
                    .any(|line| line.trim() == "matrix:" || line.trim().starts_with("matrix: "))
            {
                continue;
            }
            heavy.push(format!("{file} {job}"));
            let values: Vec<&str> = lines
                .iter()
                .map(|line| line.trim())
                .filter(|line| !line.starts_with('#'))
                .filter_map(|line| line.strip_prefix("max-parallel:"))
                .map(str::trim)
                .collect();
            let name = format!("{file} {job}");
            let reads = PLAN_MATRICES
                .iter()
                .find(|(matrix, _)| *matrix == name)
                .map(|(_, reading)| *reading);
            let named = LITERAL_MATRICES
                .iter()
                .find(|(matrix, _)| *matrix == name)
                .map(|(_, figure)| *figure);
            match values.as_slice() {
                [] => errors.push(format!("{file} {job}: a heavy matrix without `max-parallel`")),
                [value] if named.is_some_and(|figure| value.parse() == Ok(figure)) => {}
                [value] if named.is_some() => errors.push(format!(
                    "{file} {job}: max-parallel `{value}`, not its named figure {} (#1183)",
                    named.unwrap_or_default()
                )),
                [value] if Some(*value) == reads => reads_plan = true,
                [value] if reads.is_some() => errors.push(format!(
                    "{file} {job}: max-parallel `{value}`, not the plan's window figure `{}` (#791)",
                    reads.unwrap_or_default()
                )),
                [value] => match value.parse::<u32>() {
                    Ok(n) if (1..=LITERAL_MAX_PARALLEL).contains(&n) => {},
                    Ok(n) => errors.push(format!(
                        "{file} {job}: max-parallel {n}, above the shared cap of {LITERAL_MAX_PARALLEL}"
                    )),
                    Err(_) => errors.push(format!(
                        "{file} {job}: max-parallel `{value}` is neither a literal nor `{PLAN_READING}`"
                    )),
                },
                _ => errors.push(format!("{file} {job}: more than one `max-parallel`")),
            }
        }
    }
    for job in PLAN_MATRICES
        .iter()
        .map(|(job, _)| *job)
        .chain(LITERAL_MATRICES.iter().map(|(job, _)| *job))
    {
        if !heavy.iter().any(|found| found == job) {
            errors.push(format!(
                "{job}: not found as a heavy matrix (found {heavy:?})"
            ));
        }
    }
    if reads_plan {
        errors.extend(plan_errors(plan));
    }
    errors
}

/// The workflows with `speed-guards.yml`'s fuzz job edited by `edit`.
fn with_guards_fuzz(edit: impl Fn(&str) -> String) -> Vec<(String, String)> {
    workflows()
        .into_iter()
        .map(|(name, text)| {
            let text = if name == "speed-guards.yml" {
                grown::in_job_by(&text, "fuzz", &edit)
            } else {
                text
            };
            (name, text)
        })
        .collect()
}

#[test]
fn the_guards_fuzz_targets_run_twenty_at_a_time_1183() {
    let plan = read(".github/scripts/nightly_mutants.py");
    let guards = read(".github/workflows/speed-guards.yml");
    let line = format!("      max-parallel: {GUARDS_FUZZ_MAX_PARALLEL}\n");
    assert!(grown::job_text(&guards, "fuzz").contains(&line));
    assert_eq!(cap_errors(&workflows(), &plan), Vec::<String>::new());
    let refused = |edit: &dyn Fn(&str) -> String| cap_errors(&with_guards_fuzz(edit), &plan);
    // The cap removed.
    assert_eq!(
        refused(&|job| job.replacen(&line, "", 1)),
        ["speed-guards.yml fuzz: a heavy matrix without `max-parallel`"]
    );
    // Above the figure, the six of before, the old comment's figure under another spelling,
    // and an expression in the literal's place.
    for value in [
        "21",
        "40",
        "6",
        "06",
        "${{ 20 }}",
        "${{ fromJSON(needs.plan.outputs.max_parallel) }}",
    ] {
        let to = format!("      max-parallel: {value}\n");
        assert_eq!(
            refused(&|job| job.replacen(&line, &to, 1)),
            [format!(
                "speed-guards.yml fuzz: max-parallel `{value}`, not its named figure {GUARDS_FUZZ_MAX_PARALLEL} (#1183)"
            )],
            "{value}"
        );
    }
    // A second cap beside it.
    let twice = format!("{line}      max-parallel: 6\n");
    assert_eq!(
        refused(&|job| job.replacen(&line, &twice, 1)),
        ["speed-guards.yml fuzz: more than one `max-parallel`"]
    );
    // The job renamed: the six would pass there as any other heavy matrix's literal, and the
    // twenty is refused there as above it, so the named job must be found.
    for (value, owed) in [("6", 1), ("20", 2)] {
        let renamed: Vec<(String, String)> = workflows()
            .into_iter()
            .map(|(name, text)| {
                let text = if name == "speed-guards.yml" {
                    let text = text.replacen("\n  fuzz:\n", "\n  fuzz-targets:\n", 1);
                    grown::in_job(
                        &text,
                        "fuzz-targets",
                        &line,
                        &format!("      max-parallel: {value}\n"),
                    )
                } else {
                    text
                };
                (name, text)
            })
            .collect();
        let errors = cap_errors(&renamed, &plan);
        assert_eq!(errors.len(), owed, "{value}: {errors:?}");
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with("speed-guards.yml fuzz: not found as a heavy matrix")),
            "{errors:?}"
        );
        if owed == 2 {
            assert!(errors.contains(&format!(
                "speed-guards.yml fuzz-targets: max-parallel 20, above the shared cap of {LITERAL_MAX_PARALLEL}"
            )), "{errors:?}");
        }
    }
}

/// The nightly's edges that keep its heavy work in sequence, `(job, the job it needs)`:
/// fuzz after the shards (14 + 14 inside the window would be twenty-eight), the score job after
/// them, the weekly bench after both (#683), and main's dispatch of `ci.yml` after the bench
/// (#682's second fold, its decision (a)), so after the shards and the fuzz targets too.
/// The dispatched run asks for up to 22 jobs (main's `ci.yml`: six cells, nine gates and the
/// plan, 16, then the seven dependents after the plan); since the 0.9.0 release no leg
/// dispatches `beta`'s (#1357). A `max-parallel` caps one matrix, not the sum of a run's
/// singleton jobs: main's run stays above 14 for about a minute and a half
/// (`docs/lanes/ci-speed-7.md`, "The fleet's runner cap", the residual).
const HEAVY_EDGES: [(&str, &str); 8] = [
    ("fuzz", "mutants"),
    ("mutants-tail", "mutants"),
    ("fuzz", "mutants-tail"),
    ("mutation-score", "mutants"),
    ("mutation-score", "mutants-tail"),
    ("bench", "mutants"),
    ("bench", "fuzz"),
    ("ci-full-main", "bench"),
];

/// The workflow a job dispatches (`gh workflow run <file>`), from a line that is not a comment.
fn dispatched_workflow(lines: &[&str]) -> Option<String> {
    lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once("gh workflow run ").map(|(_, rest)| rest))
        .find_map(|rest| rest.split_whitespace().next().map(str::to_owned))
}

/// A heavy job of the nightly: a heavy matrix, or a job that dispatches any workflow (a whole
/// run on the runners: `ci.yml`'s 9 or 22, `bench.yml`'s two and its scoreboard; #683).
fn is_heavy_job(lines: &[&str]) -> bool {
    is_heavy(lines) || dispatched_workflow(lines).is_some()
}

/// A job's `needs:` (a name or a flow list), at four spaces.
fn needs(lines: &[&str]) -> Vec<String> {
    let value = lines
        .iter()
        .filter(|line| line.len() - line.trim_start().len() == 4)
        .find_map(|line| line.trim().strip_prefix("needs:"))
        .map_or("", str::trim);
    value
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Whether `job` reaches `ancestor` through `needs:` edges.
fn reaches(graph: &[(String, Vec<String>)], job: &str, ancestor: &str) -> bool {
    let mut stack = vec![job.to_owned()];
    let mut seen = Vec::new();
    while let Some(next) = stack.pop() {
        if seen.contains(&next) {
            continue;
        }
        let parents = graph.iter().find(|(name, _)| *name == next).map(|(_, p)| p);
        for parent in parents.into_iter().flatten() {
            if parent == ancestor {
                return true;
            }
            stack.push(parent.clone());
        }
        seen.push(next);
    }
    false
}

/// What is wrong with the order of the nightly's heavy work: an edge of [`HEAVY_EDGES`]
/// missing, or two heavy jobs (a heavy matrix, a dispatch of any workflow) with no `needs:`
/// path between them, so the two can hold the runners at once.
fn edge_errors(nightly: &str) -> Vec<String> {
    let parsed = jobs(nightly);
    let graph: Vec<(String, Vec<String>)> = parsed
        .iter()
        .map(|(name, lines)| (name.clone(), needs(lines)))
        .collect();
    let mut errors = Vec::new();
    for (job, parent) in HEAVY_EDGES {
        match graph.iter().find(|(name, _)| name == job) {
            None => errors.push(format!("nightly.yml {job}: not found")),
            Some((_, have)) if !have.iter().any(|name| name == parent) => errors.push(format!(
                "nightly.yml {job} and {parent} can overlap: no `needs: {parent}` edge on {job} (its needs: {have:?})"
            )),
            Some(_) => {}
        }
    }
    let heavy: Vec<&String> = parsed
        .iter()
        .filter(|(_, lines)| is_heavy_job(lines))
        .map(|(name, _)| name)
        .collect();
    for (i, a) in heavy.iter().enumerate() {
        for b in &heavy[i + 1..] {
            if !reaches(&graph, a, b) && !reaches(&graph, b, a) {
                errors.push(format!(
                    "nightly.yml {a} and {b} can overlap: no `needs:` path between them"
                ));
            }
        }
    }
    errors
}

/// The nightly with `edit` applied to its text, the other workflows as they are.
fn with_nightly(edit: impl Fn(&str) -> String) -> Vec<(String, String)> {
    workflows()
        .into_iter()
        .map(|(name, text)| {
            let text = if name == "nightly.yml" {
                edit(&text)
            } else {
                text
            };
            (name, text)
        })
        .collect()
}

/// The job a [`PLAN_MATRICES`] entry names (`nightly.yml <job>`).
fn plan_job(matrix: &str) -> &str {
    matrix
        .strip_prefix("nightly.yml ")
        .expect("a matrix of the nightly")
}

#[test]
fn every_heavy_matrix_reads_the_plans_window_figure_791() {
    let plan = read(".github/scripts/nightly_mutants.py");
    assert_eq!(cap_errors(&workflows(), &plan), Vec::<String>::new());
    assert_eq!(
        constant(&plan, "WINDOW_PARALLEL"),
        Some(WINDOW_MAX_PARALLEL)
    );
    assert_eq!(
        constant(&plan, "SHARED_PARALLEL"),
        Some(SHARED_MAX_PARALLEL)
    );
    assert_eq!(bounds(&plan), Some((1, INPUT_MAX_PARALLEL)));
    let nightly = read(".github/workflows/nightly.yml");
    // Each of the three matrices carries its reading in its own job (#909: a count of the
    // line in the whole file failed when a matrix that is not heavy read the plan too).
    for (matrix, reading) in PLAN_MATRICES {
        let line = format!("      max-parallel: {reading}\n");
        assert!(
            grown::job_text(&nightly, plan_job(matrix)).contains(&line),
            "{matrix}: {reading}"
        );
    }
    // The dispatch input reaches the plan (#791).
    assert!(nightly.contains("      heavy_max_parallel:\n"));
    assert!(nightly.contains("HEAVY_MAX_PARALLEL: ${{ inputs.heavy_max_parallel }}"));
    assert!(nightly.contains("--max-parallel \"$HEAVY_MAX_PARALLEL\""));
}

#[test]
fn a_literal_cap_or_the_line_removed_is_refused_791() {
    let plan = read(".github/scripts/nightly_mutants.py");
    // The three matrices (the window's waves, the tail, the fuzz stage) refuse the line
    // removed, a literal (the old six included) and another matrix's reading.
    for (job, reading) in PLAN_MATRICES {
        let line = format!("      max-parallel: {reading}\n");
        // The plants stand in the matrix's own job, wherever else the line is read (#909).
        let gone = with_nightly(|text| grown::in_job(text, plan_job(job), &line, ""));
        let errors = cap_errors(&gone, &plan);
        assert_eq!(errors.len(), 1, "{job}: {errors:?}");
        let others = PLAN_MATRICES
            .iter()
            .filter(|(_, other)| *other != reading)
            .map(|(_, other)| other.to_string());
        for literal in ["6", "14", "20", "40"]
            .map(str::to_owned)
            .into_iter()
            .chain(others)
        {
            let edited = with_nightly(|text| {
                grown::in_job(
                    text,
                    plan_job(job),
                    &line,
                    &format!("      max-parallel: {literal}\n"),
                )
            });
            let errors = cap_errors(&edited, &plan);
            assert_eq!(errors.len(), 1, "{job} {literal}: {errors:?}");
            assert!(
                errors[0].contains("not the plan's window figure"),
                "{errors:?}"
            );
        }
    }
    for (from, to) in [
        // RED on the base: 14, 6 and (1, 20), the figures of the account's twenty slots.
        ("WINDOW_PARALLEL = 40\n", "WINDOW_PARALLEL = 41\n"),
        ("SHARED_PARALLEL = 20\n", "SHARED_PARALLEL = 21\n"),
        ("PARALLEL_BOUNDS = (1, 40)\n", "PARALLEL_BOUNDS = (1, 41)\n"),
        // A run that could take all sixty, or one that reserves fewer than twenty.
        ("PARALLEL_BOUNDS = (1, 40)\n", "PARALLEL_BOUNDS = (1, 60)\n"),
        ("ACCOUNT_SLOTS = 60\n", "ACCOUNT_SLOTS = 80\n"),
        ("RESERVED_SLOTS = 20\n", "RESERVED_SLOTS = 0\n"),
    ] {
        let raised = plan.replacen(from, to, 1);
        assert_ne!(raised, plan, "{from}");
        assert_eq!(cap_errors(&workflows(), &raised).len(), 1, "{to}");
    }
    let slots = plan.replacen(PLAN_LINE, "result[\"max_parallel\"] = SLOT_LIMIT  # ", 1);
    assert_ne!(slots, plan);
    assert_eq!(cap_errors(&workflows(), &slots).len(), 1);
    // The tail's figure at the window's, or the split gone (#791's fold).
    for (from, to) in [
        (
            TAIL_LINES[1],
            "result[\"shards_tail\"], result[\"max_parallel_tail\"] = len(tail), WINDOW_PARALLEL",
        ),
        (TAIL_LINES[0], "window, tail = result[\"matrix\"], []  # "),
    ] {
        let edited = plan.replacen(from, to, 1);
        assert_ne!(edited, plan, "{from}");
        let errors = cap_errors(&workflows(), &edited);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains("does not split the tail at the shared figure"),
            "{errors:?}"
        );
    }
}

/// A job's lines from its `env:` to its end: the steps the tail must share with the window's.
fn from_env<'a>(jobs: &'a [(String, Vec<&'a str>)], job: &str) -> Option<&'a [&'a str]> {
    let (_, lines) = jobs.iter().find(|(name, _)| name == job)?;
    let at = lines.iter().position(|line| *line == "    env:")?;
    // The comment above the next job is read into this one's lines: not a step.
    let end = lines.len()
        - lines
            .iter()
            .rev()
            .take_while(|line| line.trim().is_empty() || line.starts_with("  #"))
            .count();
    lines.get(at..end)
}

/// What is wrong with the tail job (#791's fold): gone, or its env and steps not the
/// window's job's byte for byte (so a step fixed in one is fixed in both).
fn tail_errors(nightly: &str) -> Vec<String> {
    let parsed = jobs(nightly);
    match (
        from_env(&parsed, "mutants"),
        from_env(&parsed, "mutants-tail"),
    ) {
        (Some(window), Some(tail)) if window == tail => Vec::new(),
        (Some(_), Some(_)) => {
            vec!["nightly.yml mutants-tail: its env and steps are not the mutants job's".to_owned()]
        }
        _ => vec!["nightly.yml: no mutants and mutants-tail jobs with an `env:`".to_owned()],
    }
}

#[test]
fn the_waves_past_the_window_run_in_a_tail_matrix_at_six_791() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(tail_errors(&nightly), Vec::<String>::new());
    // The tail's own job is read for its edges, its condition and its matrix, and the shared
    // step is planted in the window's job (#909: adjoining lines, a count of the step in the
    // whole file and the earliest copy of it failed on a nightly that gained a job).
    let tail = grown::job_text(&nightly, "mutants-tail");
    let tail_needs = grown::needs_in(&nightly, "mutants-tail");
    for need in ["source", "mutants"] {
        assert!(tail_needs.iter().any(|n| n == need), "{tail_needs:?}");
    }
    assert!(tail.contains("    if: ${{ !cancelled() && needs.source.result == 'success' && needs.source.outputs.shards_tail != '0' && needs.source.outputs.probe_skip != 'true' }}\n"));
    assert!(tail.contains("        include: ${{ fromJSON(needs.source.outputs.matrix_tail) }}\n"));
    let step = "          python3 .github/scripts/nightly_mutants.py run \\\n";
    assert!(tail.contains(step));
    let drifted = grown::in_job(
        &nightly,
        "mutants",
        step,
        "          python3 .github/scripts/nightly_mutants.py  run \\\n",
    );
    assert_eq!(
        tail_errors(&drifted),
        ["nightly.yml mutants-tail: its env and steps are not the mutants job's"]
    );
    let gone = nightly.replacen("  mutants-tail:\n", "  mutants-later:\n", 1);
    assert_eq!(
        tail_errors(&gone),
        ["nightly.yml: no mutants and mutants-tail jobs with an `env:`"]
    );
}

#[test]
fn no_two_heavy_jobs_of_the_nightly_hold_the_runners_at_once() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(edge_errors(&nightly), Vec::<String>::new());
    // Each plant takes an edge out of a job's `needs:`, whatever else the list holds, and asks
    // for the refusals the edge's loss owes, whichever other jobs stand behind it (#909: the
    // needs lines of the day, a list of seven refusals and a count of five failed when the
    // nightly gained a heavy job).
    let its_needs = |text: &str, job: &str| format!("{:?}", grown::needs_in(text, job));
    let fuzz_free = grown::without_need(
        &grown::without_need(&nightly, "fuzz", "mutants"),
        "fuzz",
        "mutants-tail",
    );
    let errors = edge_errors(&fuzz_free);
    let kept = its_needs(&fuzz_free, "fuzz");
    for expected in [
        format!("nightly.yml fuzz and mutants can overlap: no `needs: mutants` edge on fuzz (its needs: {kept})"),
        format!("nightly.yml fuzz and mutants-tail can overlap: no `needs: mutants-tail` edge on fuzz (its needs: {kept})"),
        // The dispatches reach the tail only through the fuzz stage.
        "nightly.yml ci-full-main and mutants-tail can overlap: no `needs:` path between them".to_owned(),
        "nightly.yml bench and mutants-tail can overlap: no `needs:` path between them".to_owned(),
        "nightly.yml mutants and fuzz can overlap: no `needs:` path between them".to_owned(),
        "nightly.yml mutants-tail and fuzz can overlap: no `needs:` path between them".to_owned(),
    ] {
        assert!(errors.contains(&expected), "{expected} not in {errors:?}");
    }
    assert!(
        errors
            .iter()
            .all(|e| e.contains(" fuzz ") || e.contains(" mutants-tail ")),
        "{errors:?}"
    );
    let main_free = grown::with_needs(&nightly, "ci-full-main", &[]);
    let errors = edge_errors(&main_free);
    assert!(
        errors.contains(&"nightly.yml ci-full-main and bench can overlap: no `needs: bench` edge on ci-full-main (its needs: [])".to_owned()),
        "{errors:?}"
    );
}

/// A job runs a matrix when it has a `strategy:` (a job's `outputs` may name a `matrix` too).
fn has_strategy(lines: &[&str]) -> bool {
    lines.iter().any(|line| line.starts_with("    strategy:"))
}

/// The `--ref` a dispatch of `ci.yml` names, from a job's lines.
fn dispatched_lines(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once("gh workflow run ci.yml"))
        .filter_map(|(_, rest)| rest.split_once("--ref ").map(|(_, r)| r))
        .map(|r| {
            r.split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches('"')
                .to_owned()
        })
        .collect()
}

/// What is wrong with the nightly's dispatches of `ci.yml`: a dispatch job with a matrix (its
/// cells would start the runs at once), a job dispatching anything but the line, `main`, or the
/// line not dispatched by [`HEAVY_EDGES`]' job.
fn dispatch_errors(nightly: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (job, lines) in jobs(nightly) {
        let refs = dispatched_lines(&lines);
        if refs.is_empty() {
            continue;
        }
        if has_strategy(&lines) {
            errors.push(format!(
                "nightly.yml {job}: a dispatch of ci.yml in a matrix, its cells at once"
            ));
        }
        let expected = match job.as_str() {
            "ci-full-main" => "main",
            _ => "",
        };
        if refs != [expected] {
            errors.push(format!(
                "nightly.yml {job}: dispatches ci.yml on {refs:?}, not on its one line"
            ));
        }
    }
    if !jobs(nightly)
        .iter()
        .any(|(name, lines)| name == "ci-full-main" && !dispatched_lines(lines).is_empty())
    {
        errors.push("nightly.yml ci-full-main: not found as a dispatch of ci.yml".to_owned());
    }
    errors
}

/// The matrices of `ci.yml` the guard must find (the Test Suite cells and the dependents).
const CI_MATRICES: [&str; 2] = ["test", "dependent-check"];

/// What is wrong with `ci.yml`'s matrices under a dispatch: one without `max-parallel`, or
/// with a literal above the cap (or an expression whose dispatch value is above it).
fn ci_matrix_errors(ci: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut found = Vec::new();
    for (job, lines) in jobs(ci) {
        if !has_strategy(&lines) {
            continue;
        }
        found.push(job.clone());
        let value = lines
            .iter()
            .map(|line| line.trim())
            .filter(|line| !line.starts_with('#'))
            .find_map(|line| line.strip_prefix("max-parallel:"))
            .map(str::trim);
        let dispatch = value.map(|v| {
            v.strip_prefix("${{ github.event_name == 'workflow_dispatch' && ")
                .and_then(|rest| rest.split_once(" ||").map(|(n, _)| n))
                .unwrap_or(v)
        });
        match dispatch.map(str::parse::<u32>) {
            None => errors.push(format!("ci.yml {job}: a matrix without `max-parallel`")),
            Some(Ok(n)) if (1..=LITERAL_MAX_PARALLEL).contains(&n) => {}
            Some(Ok(n)) => errors.push(format!(
                "ci.yml {job}: max-parallel {n} on a dispatch, above the shared cap of {LITERAL_MAX_PARALLEL}"
            )),
            Some(Err(_)) => errors.push(format!("ci.yml {job}: max-parallel `{}` unread", value.unwrap_or(""))),
        }
    }
    for job in CI_MATRICES {
        if !found.iter().any(|name| name == job) {
            errors.push(format!(
                "ci.yml {job}: not found as a matrix (found {found:?})"
            ));
        }
    }
    errors
}

/// The one line of `nightly.yml` that may name the branch `beta`: the comment that states the
/// removal of its leg (#1357). Every other line of the workflow speaks of `main`, the only line.
const NIGHTLY_BETA_LINES_1357: [&str; 1] = ["  # and no leg dispatches `beta`'s (#1357)."];

/// Each line of `nightly.yml` that names the word `beta` and is not the removal's statement.
fn second_line_remnants(nightly: &str) -> Vec<String> {
    nightly
        .lines()
        .filter(|line| {
            line.match_indices("beta").any(|(at, _)| {
                let before = line[..at].chars().next_back();
                let after = line[at + 4..].chars().next();
                !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            })
        })
        .filter(|line| !NIGHTLY_BETA_LINES_1357.contains(line))
        .map(|line| format!("nightly.yml names the second line: `{}`", line.trim()))
        .collect()
}

/// One line (#1357): no input, comment or step of the nightly names `beta`, save the comment
/// that says its leg is removed; the old forms of the probe's example, the record's comment and
/// the crash filing's comment are each refused.
#[test]
fn the_nightly_names_no_second_line_1357() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(second_line_remnants(&nightly), Vec::<String>::new());
    for line in NIGHTLY_BETA_LINES_1357 {
        assert!(nightly.lines().any(|held| held == line), "{line}");
    }
    for (now, old) in [
        (
            "(`origin/main` for a pull request into main;",
            "(`origin/beta` for a pull request into beta;",
        ),
        (
            "no write permission on the line,",
            "no write permission on beta,",
        ),
        (
            "          # one is given, else $GITHUB_SHA (#629).\n",
            "          # default branch's, not beta's.\n",
        ),
    ] {
        let planted = nightly.replacen(now, old, 1);
        assert_ne!(planted, nightly, "{now}");
        assert_eq!(second_line_remnants(&planted).len(), 1, "{old}");
    }
    assert_eq!(
        second_line_remnants("toolchain: alphabeta_x\n"),
        <[std::string::String; 0]>::default()
    );
}

#[test]
fn the_dispatched_ci_run_is_on_main_alone_each_matrix_capped_1357() {
    let nightly = read(".github/workflows/nightly.yml");
    let ci = read(".github/workflows/ci.yml");
    assert_eq!(dispatch_errors(&nightly), Vec::<String>::new());
    assert_eq!(ci_matrix_errors(&ci), Vec::<String>::new());
    // The plants stand in the job each names (#909: counts of a line in the whole file and
    // the earliest copy of it failed when a workflow gained a job carrying the line).
    let one_job = nightly.replacen(
        "    name: CI full set (main)\n",
        "    name: CI full set (main)\n    strategy:\n      matrix:\n        line: [main]\n",
        1,
    );
    assert_ne!(one_job, nightly);
    assert_eq!(
        dispatch_errors(&one_job).len(),
        1,
        "{:?}",
        dispatch_errors(&one_job)
    );
    // a dispatch of beta's full set (#1357): `main` is the only line
    let on_beta = grown::in_job(&nightly, "ci-full-main", "--ref main", "--ref beta");
    assert_eq!(
        dispatch_errors(&on_beta),
        ["nightly.yml ci-full-main: dispatches ci.yml on [\"beta\"], not on its one line"]
    );
    let cap = "      max-parallel: 6\n";
    for matrix in CI_MATRICES {
        assert!(grown::job_text(&ci, matrix).contains(cap), "{matrix}");
    }
    let uncapped = grown::in_job(&ci, "test", cap, "");
    assert_eq!(
        ci_matrix_errors(&uncapped).len(),
        1,
        "{:?}",
        ci_matrix_errors(&uncapped)
    );
    let raised = grown::in_job(&ci, "test", cap, "      max-parallel: 14\n");
    assert_eq!(
        ci_matrix_errors(&raised).len(),
        1,
        "{:?}",
        ci_matrix_errors(&raised)
    );
    let expression = grown::in_job(
        &ci,
        "test",
        cap,
        "      max-parallel: ${{ github.event_name == 'workflow_dispatch' && 6 || 4 }}\n",
    );
    assert_eq!(ci_matrix_errors(&expression), Vec::<String>::new());
    let expression_raised = grown::in_job(&expression, "test", "&& 6 ||", "&& 7 ||");
    assert_eq!(ci_matrix_errors(&expression_raised).len(), 1);
}

/// The bot's identity: a dispatch by the nightly's token is `github-actions[bot]`'s.
const BOT_FILTER: &str = "--user 'github-actions[bot]'";

/// What is wrong with a waiting dispatch's wait (#682's third fold): the run watched must be
/// the one it dispatched, so the lookup lists the runs before the dispatch and takes only
/// a new one, and only the bot's (a hand dispatch of `ci.yml` in the same minute, taken by a
/// newest-run lookup, was watched in its place, and cancelled by ours); and the run's
/// conclusion is read after the watch, a `failure` failing the job, so the night shows the
/// run's verdict (`gh run watch` alone ends 0 on a red run).
fn wait_errors(nightly: &str, job: &str) -> Vec<String> {
    let Some((_, lines)) = jobs(nightly).into_iter().find(|(name, _)| name == job) else {
        return vec![format!("nightly.yml {job}: not found")];
    };
    let what = job.strip_prefix("ci-full-").unwrap_or(job);
    let code: Vec<&str> = lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.starts_with('#'))
        .collect();
    let at = |needle: &str| code.iter().position(|line| line.contains(needle));
    let dispatch = at("gh workflow run ").unwrap_or(usize::MAX);
    let watch = at("gh run watch").unwrap_or(usize::MAX);
    let mut errors = Vec::new();
    let listed_before = at("before=").is_some_and(|i| i < dispatch)
        && code
            .iter()
            .skip(dispatch)
            .any(|line| line.contains("$before"));
    if !listed_before {
        errors.push(format!("nightly.yml {job}: no list of the runs before the dispatch, so a run that existed before it can be watched"));
    }
    if at(BOT_FILTER).is_none() {
        errors.push(format!("nightly.yml {job}: the lookup keeps no actor ({BOT_FILTER}), so a hand dispatch can be watched"));
    }
    let read = code
        .iter()
        .skip(watch)
        .any(|line| line.contains("--json conclusion"));
    let failing = code
        .windows(3)
        .any(|w| w[0].starts_with("failure") && w.iter().any(|line| line.contains("exit 1")));
    if !read || !failing {
        errors.push(format!("nightly.yml {job}: the run's conclusion is not read after the watch with a failure failing the job, so a red {what} run leaves the night green"));
    }
    errors
}

#[test]
fn the_bench_wait_watches_the_run_it_dispatched_and_fails_on_its_failure() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(wait_errors(&nightly, "bench"), Vec::<String>::new());

    // Every plant stands in `bench` (#909: the earliest copy of a line in the whole file
    // was another job's on a nightly that gained one ahead of it).
    let in_bench = |from: &str, to: &str| grown::in_job(&nightly, "bench", from, to);
    let no_actor = in_bench(&format!(" {BOT_FILTER}"), "");
    assert_eq!(
        wait_errors(&no_actor, "bench"),
        ["nightly.yml bench: the lookup keeps no actor (--user 'github-actions[bot]'), so a hand dispatch can be watched"]
    );

    let no_before = in_bench("          before=\"$(list)\"\n", "");
    assert_eq!(
        wait_errors(&no_before, "bench"),
        ["nightly.yml bench: no list of the runs before the dispatch, so a run that existed before it can be watched"]
    );

    let unread = in_bench(
        "--json conclusion --jq .conclusion",
        "--json status --jq .status",
    );
    let green = in_bench("            failure | timed_out", "            timed_out");
    for text in [unread, green] {
        assert_eq!(
            wait_errors(&text, "bench"),
            ["nightly.yml bench: the run's conclusion is not read after the watch with a failure failing the job, so a red bench run leaves the night green"]
        );
    }
}

/// What is wrong with how a waiting dispatch reads its watch's exit (#682's fourth fold): the
/// step runs under `set -euo pipefail`, so a failing `list | jq` in the poll is an error,
/// not an empty count; after the watch, 124 (the give-up) is the one exit warned and let
/// through to the conclusion read, and any other non-zero exit (the API, the network) is
/// `exit 1`, with no `exit 0` before the read (the swallow: every failed watch was warned
/// and the night left green without the run's verdict).
fn watch_exit_errors(nightly: &str, job: &str) -> Vec<String> {
    let Some((_, lines)) = jobs(nightly).into_iter().find(|(name, _)| name == job) else {
        return vec![format!("nightly.yml {job}: not found")];
    };
    let code: Vec<&str> = lines
        .iter()
        .map(|line| line.trim())
        .filter(|line| !line.starts_with('#'))
        .collect();
    let at = |needle: &str| code.iter().position(|line| line.contains(needle));
    let mut errors = Vec::new();
    if at("set -euo pipefail").is_none() {
        errors.push(format!("nightly.yml {job}: the step is not under set -euo pipefail, so a failing poll reads as no new run"));
    }
    let watch = at("gh run watch").unwrap_or(code.len());
    let read = at("--json conclusion").unwrap_or(code.len());
    let arms = code.get(watch..read).unwrap_or_default();
    let give_up = arms.iter().any(|line| line.starts_with("124)"));
    let other = arms
        .windows(3)
        .any(|w| w[0].starts_with("*)") && w.iter().any(|line| line.contains("exit 1")));
    let swallow = arms.iter().any(|line| line.contains("exit 0"));
    if !give_up || !other || swallow {
        errors.push(format!("nightly.yml {job}: the watch's exit is not read as 124 the give-up and any other failure exit 1, so a failed watch leaves the night green"));
    }
    errors
}

#[test]
fn a_failed_watch_other_than_the_give_up_fails_the_bench_job() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(watch_exit_errors(&nightly, "bench"), Vec::<String>::new());

    let arm = "            *)\n              echo \"::error::watching the bench's run $run failed (exit $watched)\"\n              exit 1 ;;\n";
    // Every plant stands in `bench` (#909).
    let in_bench = |from: &str, to: &str| grown::in_job(&nightly, "bench", from, to);
    let swallowed = in_bench(
        arm,
        "            *)\n              echo \"::warning::stopped waiting for the bench's run $run (exit $watched)\"\n              exit 0 ;;\n",
    );
    let unarmed = in_bench(arm, "");
    let no_give_up = in_bench("            124) echo", "            125) echo");
    for text in [swallowed, unarmed, no_give_up] {
        assert_eq!(
            watch_exit_errors(&text, "bench"),
            ["nightly.yml bench: the watch's exit is not read as 124 the give-up and any other failure exit 1, so a failed watch leaves the night green"]
        );
    }

    let lax = in_bench("          set -euo pipefail\n", "");
    assert_eq!(
        watch_exit_errors(&lax, "bench"),
        ["nightly.yml bench: the step is not under set -euo pipefail, so a failing poll reads as no new run"]
    );
}

/// The dispatch jobs another job of the nightly runs after: each must wait for the run it
/// dispatched (#683), or the job after it starts beside that run.
fn waiting_dispatches(nightly: &str) -> Vec<String> {
    let parsed = jobs(nightly);
    let graph: Vec<(String, Vec<String>)> = parsed
        .iter()
        .map(|(name, lines)| (name.clone(), needs(lines)))
        .collect();
    parsed
        .iter()
        .filter(|(_, lines)| dispatched_workflow(lines).is_some())
        .map(|(name, _)| name)
        .filter(|name| graph.iter().any(|(other, _)| reaches(&graph, other, name)))
        .cloned()
        .collect()
}

#[test]
fn the_weekly_bench_runs_after_the_shards_and_fuzz_and_waits_for_its_run_683() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(edge_errors(&nightly), Vec::<String>::new());
    // The wait this test plants in is among the waiting dispatches, whatever else is
    // (#909: a list of the dispatch jobs of the day failed when the nightly gained one).
    assert!(
        waiting_dispatches(&nightly)
            .iter()
            .any(|name| name == "bench"),
        "bench"
    );
    for job in waiting_dispatches(&nightly) {
        assert_eq!(wait_errors(&nightly, &job), Vec::<String>::new(), "{job}");
        assert_eq!(
            watch_exit_errors(&nightly, &job),
            Vec::<String>::new(),
            "{job}"
        );
    }

    // The bench as it was before #683: no edge, so it dispatched beside the opening wave.
    // Each plant edits the job's `needs:` whatever the list holds, and every refusal it owes
    // names the bench (#909: the needs lines of the day and counts of seven and two failed
    // when the nightly gained a heavy job after the bench).
    let bench_free = grown::with_needs(&nightly, "bench", &[]);
    let errors = edge_errors(&bench_free);
    for expected in [
        "nightly.yml bench and mutants can overlap: no `needs: mutants` edge on bench (its needs: [])",
        "nightly.yml bench and fuzz can overlap: no `needs: fuzz` edge on bench (its needs: [])",
        "nightly.yml bench and mutants can overlap: no `needs:` path between them",
        "nightly.yml bench and mutants-tail can overlap: no `needs:` path between them",
        "nightly.yml bench and fuzz can overlap: no `needs:` path between them",
    ] {
        assert!(errors.contains(&expected.to_owned()), "{expected} not in {errors:?}");
    }
    // main's dispatch reaches the shards and the fuzz targets through the bench alone
    assert!(
        errors
            .iter()
            .all(|e| e.contains(" bench ") || e.starts_with("nightly.yml ci-full-main ")),
        "{errors:?}"
    );

    // Main's dispatch no longer after the bench: the bench's run and main's 22 at once.
    let main_beside = grown::without_need(&nightly, "ci-full-main", "bench");
    let errors = edge_errors(&main_beside);
    assert_eq!(
        errors.first(),
        Some(&format!(
            "nightly.yml ci-full-main and bench can overlap: no `needs: bench` edge on ci-full-main (its needs: {:?})",
            grown::needs_in(&main_beside, "ci-full-main")
        ))
    );
    // main's dispatch reaches the shards and the fuzz targets through the bench alone, so each
    // refusal names main's dispatch
    assert!(
        errors
            .iter()
            .all(|e| e.starts_with("nightly.yml ci-full-main and ")),
        "{errors:?}"
    );

    // A new job that dispatches a workflow, named by no list, is refused by its name.
    let extra = nightly.replacen(
        "  source:\n",
        "  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh workflow run msrv.yml --ref beta\n\n  source:\n",
        1,
    );
    assert_ne!(extra, nightly);
    let errors = edge_errors(&extra);
    assert!(
        errors.contains(
            &"nightly.yml bench and extra can overlap: no `needs:` path between them".to_owned()
        ),
        "{errors:?}"
    );
    assert!(errors.iter().all(|e| e.contains(" extra ")), "{errors:?}");

    // The bench's wait removed: main's dispatch would follow the dispatch, not the run.
    let no_wait = grown::in_job(
        &nightly,
        "bench",
        " gh run watch \"$run\"",
        " true \"$run\"",
    );
    assert_eq!(
        watch_exit_errors(&no_wait, "bench"),
        ["nightly.yml bench: the watch's exit is not read as 124 the give-up and any other failure exit 1, so a failed watch leaves the night green"]
    );
    assert_eq!(
        wait_errors(&no_wait, "bench"),
        ["nightly.yml bench: the run's conclusion is not read after the watch with a failure failing the job, so a red bench run leaves the night green"]
    );

    // The bench's lookup without the actor: a hand dispatch of bench.yml could be watched.
    let no_actor = grown::in_job(&nightly, "bench", &format!(" {BOT_FILTER}"), "");
    assert_eq!(
        wait_errors(&no_actor, "bench"),
        ["nightly.yml bench: the lookup keeps no actor (--user 'github-actions[bot]'), so a hand dispatch can be watched"]
    );
}

/// The probe's refusals (#705): the `probe_file` dispatch input, off by default, reaches the
/// plan, and every heavy job after the shards that a probe must not start (the fuzz stage,
/// the full-set dispatch on `main`) skips on it, so a probe is its one shard and the score.
fn probe_errors(nightly: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if !nightly.contains("      probe_file:\n        description: ") {
        errors.push("nightly.yml: no `probe_file` dispatch input".to_owned());
    }
    let input = nightly
        .find("      probe_file:\n")
        .map(|at| &nightly[at..])
        .and_then(|rest| rest.split_once("\n\n").map(|(head, _)| head))
        .unwrap_or("");
    if !input.contains("        required: false\n        default: ''") {
        errors.push("nightly.yml: the `probe_file` input is not off by default".to_owned());
    }
    for line in [
        "PROBE_FILE: ${{ inputs.probe_file }}",
        "--probe \"$PROBE_FILE\"",
    ] {
        if !nightly.contains(line) {
            errors.push(format!("nightly.yml: the plan step lacks `{line}`"));
        }
    }
    for (name, lines) in jobs(nightly) {
        if !["fuzz", "ci-full-main"].contains(&name.as_str()) {
            continue;
        }
        let gated = lines.iter().any(|line| {
            line.starts_with("    if: ") && line.contains("&& inputs.probe_file == ''")
        });
        if !gated {
            errors.push(format!(
                "nightly.yml {name}: runs on a probe (no `inputs.probe_file == ''` in its `if:`)"
            ));
        }
    }
    errors
}

#[test]
fn a_probe_runs_one_staged_shard_and_no_heavy_job_after_it_705() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(probe_errors(&nightly), Vec::<String>::new());
    let plan = read(".github/scripts/nightly_mutants.py");
    assert!(plan.contains("planner.add_argument(\"--probe\""));
    // #1183's fold: a probe of a file is cut into shards by its mutants, listed as a diff's.
    assert!(plan
        .contains("        entries = {s: probe_entries(repo, s, f, result[\"surface_tests\"][s],"));
    let gone = nightly.replacen("      probe_file:\n", "      probe:\n", 1);
    assert!(probe_errors(&gone).contains(&"nightly.yml: no `probe_file` dispatch input".to_owned()));
    let on = nightly.replacen(
        "      probe_file:\n        description: A probe of the two-stage confirmation (#705) - one measured file (a mutant the tool lists twice judged once) in as many shards as end each one's stage one within 30 minutes of its 60-minute job by the worst recorded stage-one costs, every mutant judged in stage one before stage two or a lone re-run starts and each confirmation run only where it fits before the shard's 50-minute stop (a survivor it leaves SURVIVED STAGE ONE, NOT CONFIRMED, a timeout TIMEOUT, NOT RE-RUN, each red and named), at most 12 runner-hours of shards by the minutes its surfaces' shards measured (a surface none measured at its job's 60 a shard) unless probe_runner_hours raises it, 12 at once (past the bound every shard of the money groups - the interpreter, the BEEF and Merkle readers, the wire, the substrates, the numbers - and a share of each other surface's shards, every mutant left out named as not judged with the dispatch that runs the file whole, the probe red; a bound the money groups alone pass is refused with the hours that hold them; a file is judged by its floor and runs whole, so probe_shards with it is refused), a shard that does not finish red and named (#1183), with the incremental mode, judged by the score job and recorded nowhere; no fuzz target and no full-set dispatch runs (empty for none)\n        required: false\n        default: ''",
        "      probe_file:\n        description: A probe of the two-stage confirmation (#705) - one measured file (a mutant the tool lists twice judged once) in as many shards as end each one's stage one within 30 minutes of its 60-minute job by the worst recorded stage-one costs, every mutant judged in stage one before stage two or a lone re-run starts and each confirmation run only where it fits before the shard's 50-minute stop (a survivor it leaves SURVIVED STAGE ONE, NOT CONFIRMED, a timeout TIMEOUT, NOT RE-RUN, each red and named), at most 12 runner-hours of shards by the minutes its surfaces' shards measured (a surface none measured at its job's 60 a shard) unless probe_runner_hours raises it, 12 at once (past the bound every shard of the money groups - the interpreter, the BEEF and Merkle readers, the wire, the substrates, the numbers - and a share of each other surface's shards, every mutant left out named as not judged with the dispatch that runs the file whole, the probe red; a bound the money groups alone pass is refused with the hours that hold them; a file is judged by its floor and runs whole, so probe_shards with it is refused), a shard that does not finish red and named (#1183), with the incremental mode, judged by the score job and recorded nowhere; no fuzz target and no full-set dispatch runs (empty for none)\n        required: false\n        default: 'src/script/script.rs'",
        1,
    );
    assert_eq!(
        probe_errors(&on),
        ["nightly.yml: the `probe_file` input is not off by default"]
    );
    let unread = nightly.replacen(" --probe \"$PROBE_FILE\"", "", 1);
    assert_eq!(
        probe_errors(&unread),
        ["nightly.yml: the plan step lacks `--probe \"$PROBE_FILE\"`"]
    );
    for (job, from) in [
        (
            "fuzz",
            "needs.source.result == 'success' && inputs.probe_file == ''",
        ),
        (
            "ci-full-main",
            "inputs.allow_complete_on_branch) && inputs.probe_file == ''",
        ),
    ] {
        let at = nightly.find(&format!("\n  {job}:\n")).expect("the job");
        let end = at + nightly[at..].find("    steps:").expect("its steps");
        let edited = nightly[at..end].replacen(
            from,
            &from.replacen(" && inputs.probe_file == ''", "", 1),
            1,
        );
        assert_ne!(edited, nightly[at..end], "{job}");
        let ungated = format!("{}{edited}{}", &nightly[..at], &nightly[end..]);
        assert_eq!(
            probe_errors(&ungated),
            [format!(
                "nightly.yml {job}: runs on a probe (no `inputs.probe_file == ''` in its `if:`)"
            )]
        );
    }
}

/// The source job's steps after its diff read (`id: diff`), each as its lines.
fn steps_after_diff<'a>(lines: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut steps: Vec<Vec<&str>> = Vec::new();
    for line in lines {
        if line.starts_with("      - ") {
            steps.push(vec![line]);
        } else if let Some(step) = steps.last_mut() {
            step.push(line);
        }
    }
    let at = steps
        .iter()
        .position(|step| step.iter().any(|line| line.trim() == "id: diff"));
    at.map_or_else(Vec::new, |at| steps.split_off(at + 1))
}

/// The probe of a diff's refusals (#705): the `probe_base` dispatch input, off by default,
/// read by the source job's step after the pin (`probe-diff`, which says a diff that
/// changes no file a probe measures (#1187) and skips every later step of the job, so
/// such a run ends green in the pin job, unbuilt) and by the plan (`--probe-base`); every
/// heavy job after the shards (the fuzz stage, the full-set dispatch on `main`, the bench)
/// skips on the input, and the shards and the score skip on the skip. The plan step runs
/// with the built cargo-mutants on its path, which counts a diff's mutants a surface (#1183).
fn probe_base_errors(nightly: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let input = nightly
        .find("      probe_base:\n        description: ")
        .map(|at| &nightly[at..])
        .and_then(|rest| rest.split_once("\n\n").map(|(head, _)| head));
    match input {
        None => errors.push("nightly.yml: no `probe_base` dispatch input".to_owned()),
        Some(input) if !input.contains("        required: false\n        default: ''") => {
            errors.push("nightly.yml: the `probe_base` input is not off by default".to_owned());
        }
        Some(_) => {}
    }
    for line in [
        "PROBE_BASE: ${{ inputs.probe_base }}",
        "--probe-base \"$PROBE_BASE\"",
        "nightly_mutants.py probe-diff --base \"$PROBE_BASE\" --commit \"$COMMIT\"",
        "probe_skip: ${{ steps.diff.outputs.skip }}",
        // #1183: the plan counts a diff's mutants with the cargo-mutants the job built.
        "export PATH=\"$RUNNER_TEMP/tools/bin:$PATH\"\n          python3 .github/scripts/nightly_mutants.py plan",
    ] {
        if !nightly.contains(line) {
            errors.push(format!("nightly.yml: the source job lacks `{line}`"));
        }
    }
    let all = jobs(nightly);
    for (name, lines) in &all {
        let condition = lines
            .iter()
            .find(|line| line.starts_with("    if: "))
            .copied()
            .unwrap_or("");
        if ["fuzz", "ci-full-main", "bench"].contains(&name.as_str())
            && !condition.contains("&& inputs.probe_base == ''")
        {
            errors.push(format!(
                "nightly.yml {name}: runs on a probe of a diff (no `inputs.probe_base == ''` in its `if:`)"
            ));
        }
        if ["mutants", "mutants-tail", "mutation-score"].contains(&name.as_str())
            && !condition.contains("&& needs.source.outputs.probe_skip != 'true'")
        {
            errors.push(format!(
                "nightly.yml {name}: runs on a diff that measures nothing (no `needs.source.outputs.probe_skip != 'true'` in its `if:`)"
            ));
        }
        if name == "source" {
            let after = steps_after_diff(lines);
            if after.is_empty() {
                errors.push("nightly.yml source: no step after the diff read".to_owned());
            }
            for step in after {
                let skipped = step.iter().any(|line| {
                    line.trim_start().starts_with("if: ")
                        && line.contains("steps.diff.outputs.skip != 'true'")
                });
                if !skipped {
                    errors.push(format!(
                        "nightly.yml source: `{}` runs on a diff that measures nothing",
                        step[0].trim()
                    ));
                }
            }
        }
    }
    errors
}

#[test]
fn a_probe_of_a_diff_runs_its_shards_alone_and_an_unmeasured_diff_nothing_705() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(probe_base_errors(&nightly), Vec::<String>::new());
    let plan = read(".github/scripts/nightly_mutants.py");
    assert!(plan.contains("planner.add_argument(\"--probe-base\""));
    assert!(plan.contains("probe_base, not both"));
    let at = nightly.find("      probe_base:\n").expect("the input");
    let on = format!(
        "{}{}",
        &nightly[..at],
        nightly[at..].replacen("        default: ''", "        default: 'origin/beta'", 1)
    );
    assert!(probe_base_errors(&on)
        .contains(&"nightly.yml: the `probe_base` input is not off by default".to_owned()));
    let unread = nightly.replacen(" --probe-base \"$PROBE_BASE\"", "", 1);
    assert_eq!(
        probe_base_errors(&unread),
        ["nightly.yml: the source job lacks `--probe-base \"$PROBE_BASE\"`"]
    );
    for job in ["fuzz", "ci-full-main", "bench"] {
        let at = nightly.find(&format!("\n  {job}:\n")).expect("the job");
        let end = at + nightly[at..].find("    steps:").expect("its steps");
        let edited = nightly[at..end].replacen(" && inputs.probe_base == ''", "", 1);
        assert_ne!(edited, nightly[at..end], "{job}");
        let ungated = format!("{}{edited}{}", &nightly[..at], &nightly[end..]);
        assert_eq!(
            probe_base_errors(&ungated),
            [format!(
                "nightly.yml {job}: runs on a probe of a diff (no `inputs.probe_base == ''` in its `if:`)"
            )]
        );
    }
    for job in ["mutants", "mutants-tail", "mutation-score"] {
        let at = nightly.find(&format!("\n  {job}:\n")).expect("the job");
        let end = at + nightly[at..].find("    steps:").expect("its steps");
        let edited =
            nightly[at..end].replacen(" && needs.source.outputs.probe_skip != 'true'", "", 1);
        assert_ne!(edited, nightly[at..end], "{job}");
        let ungated = format!("{}{edited}{}", &nightly[..at], &nightly[end..]);
        assert_eq!(
            probe_base_errors(&ungated),
            [format!(
                "nightly.yml {job}: runs on a diff that measures nothing (no `needs.source.outputs.probe_skip != 'true'` in its `if:`)"
            )]
        );
    }
    let built = nightly.replacen(
        "        if: ${{ steps.diff.outputs.skip != 'true' }}\n        uses: dtolnay/rust-toolchain",
        "        uses: dtolnay/rust-toolchain",
        1,
    );
    assert_ne!(built, nightly);
    assert_eq!(
        probe_base_errors(&built),
        ["nightly.yml source: `- name: Install Rust # zizmor: ignore[superfluous-actions] the one pinned action that installs Rust, its toolchain input read by the tests` runs on a diff that measures nothing"]
    );
}

/// The probe's matrix line (#1183's fold): the plan writes the shards it plans as one line
/// of the step's output, `matrix=` and the window's entries as compact JSON (each entry's
/// `surface`, `shard`, `label`, `mutants`, `estimated_minutes` and `budget_minutes`; its
/// form pinned by `test_the_matrix_line_the_job_reads_has_one_form_1183` in
/// `.github/scripts/test_nightly_mutants.py`), beside `shards=`; the pin job hands both on as
/// its outputs, and the mutants job reads that line and no other as its matrix, gated on a
/// count of none, so a probe of no shard runs no job.
fn probe_matrix_reader_errors(nightly: &str, plan: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for (line, whose) in [
        (
            "output.write(f\"matrix={json.dumps(result['matrix_window'], separators=(',', ':'))}\\n\")",
            "nightly_mutants.py: the plan",
        ),
        (
            "output.write(f\"shards={result['shards']}\\n\")",
            "nightly_mutants.py: the plan",
        ),
    ] {
        if !plan.contains(line) {
            errors.push(format!("{whose} does not write `{line}`"));
        }
    }
    let source = grown::job_text(nightly, "source");
    for line in [
        "      matrix: ${{ steps.plan.outputs.matrix }}\n",
        "      shards: ${{ steps.plan.outputs.shards }}\n",
    ] {
        if !source.contains(line) {
            errors.push(format!("nightly.yml source: no output `{}`", line.trim()));
        }
    }
    let mutants = grown::job_text(nightly, "mutants");
    for line in [
        "        include: ${{ fromJSON(needs.source.outputs.matrix) }}\n",
        "    if: ${{ needs.source.outputs.shards != '0' && needs.source.outputs.probe_skip != 'true' }}\n",
    ] {
        if !mutants.contains(line) {
            errors.push(format!("nightly.yml mutants: does not read `{}`", line.trim()));
        }
    }
    errors
}

#[test]
fn the_mutants_job_reads_the_plan_s_matrix_line_1183() {
    let nightly = read(".github/workflows/nightly.yml");
    let plan = read(".github/scripts/nightly_mutants.py");
    assert_eq!(
        probe_matrix_reader_errors(&nightly, &plan),
        Vec::<String>::new()
    );
    let unread = grown::in_job_by(&nightly, "mutants", |job| {
        job.replacen(
            "include: ${{ fromJSON(needs.source.outputs.matrix) }}",
            "include: ${{ fromJSON(needs.source.outputs.matrix_tail) }}",
            1,
        )
    });
    assert_eq!(
        probe_matrix_reader_errors(&unread, &plan),
        ["nightly.yml mutants: does not read `include: ${{ fromJSON(needs.source.outputs.matrix) }}`"]
    );
    let unwritten = plan.replacen("separators=(',', ':'))}", "indent=1)}", 1);
    assert_eq!(probe_matrix_reader_errors(&nightly, &unwritten).len(), 1);
    let unpassed = nightly.replacen("      matrix: ${{ steps.plan.outputs.matrix }}\n", "", 1);
    assert_eq!(
        probe_matrix_reader_errors(&unpassed, &plan),
        ["nightly.yml source: no output `matrix: ${{ steps.plan.outputs.matrix }}`"]
    );
}

/// The steps of a job, each as its lines (a step opens at `      - `).
fn job_steps<'a>(lines: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut steps: Vec<Vec<&str>> = Vec::new();
    let mut open = false;
    for line in lines {
        if line.starts_with("    steps:") {
            open = true;
        } else if open && line.starts_with("      - ") {
            steps.push(vec![line]);
        } else if open && line.starts_with("    ") && !line.starts_with("     ") {
            open = false;
        } else if let Some(step) = steps.last_mut().filter(|_| open) {
            step.push(line);
        }
    }
    steps
}

/// A probe of an open pull request's head from the dispatched commit's copy of the workflow
/// (#705, `probe_head`): the input off by default and handed to the pin, which pins the head
/// in the commit's place; every job that checks out the pinned commit (the pin job, the shards,
/// their tail and the score) runs the dispatched commit's `.github/scripts`, put in place of
/// the head's before any step reads them; the nightly names no repository secret, and no step
/// of those jobs holding a token runs under a probe.
fn probe_head_errors(nightly: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let input = nightly
        .find("      probe_head:\n        description: ")
        .map(|at| &nightly[at..])
        .and_then(|rest| rest.split_once("\n\n").map(|(head, _)| head));
    match input {
        None => errors.push("nightly.yml: no `probe_head` dispatch input".to_owned()),
        Some(input) if !input.contains("        required: false\n        default: ''") => {
            errors.push("nightly.yml: the `probe_head` input is not off by default".to_owned());
        }
        Some(_) => {}
    }
    for line in [
        "PROBE_HEAD: ${{ inputs.probe_head }}",
        "--head \"$PROBE_HEAD\" --requested \"$REQUESTED\" --probe-base \"$DIFF_BASE\"",
    ] {
        if !nightly.contains(line) {
            errors.push(format!("nightly.yml: the pin step lacks `{line}`"));
        }
    }
    if nightly.contains("secrets.") {
        errors.push("nightly.yml: names a repository secret".to_owned());
    }
    for (name, lines) in &jobs(nightly) {
        if !["source", "mutants", "mutants-tail", "mutation-score"].contains(&name.as_str()) {
            continue;
        }
        let steps = job_steps(lines);
        let reads = |step: &Vec<&str>| {
            step.iter().any(|line| {
                let line = line.trim_start();
                !line.starts_with('#') && line.contains(".github/scripts/")
            })
        };
        let gated = |step: &Vec<&str>| {
            step.iter()
                .any(|line| line.trim_start() == "if: ${{ inputs.probe_head != '' }}")
        };
        let first_read = steps.iter().position(reads);
        let put = if name == "source" {
            steps.iter().position(|step| {
                gated(step)
                    && step.iter().any(|line| {
                        line.contains(
                        "git -c advice.detachedHead=false checkout --quiet --detach \"$COMMIT\"",
                    )
                    })
                    && step.iter().any(|line| {
                        line.contains("cp -R \"$RUNNER_TEMP/dispatched-scripts\" .github/scripts")
                    })
            })
        } else {
            let fetched = steps.iter().position(|step| {
                gated(step)
                    && step
                        .iter()
                        .any(|line| line.trim() == "ref: ${{ github.sha }}")
                    && step
                        .iter()
                        .any(|line| line.trim() == "sparse-checkout: .github/scripts")
            });
            let placed = steps.iter().position(|step| {
                gated(step)
                    && step.iter().any(|line| {
                        line.trim() == "mv .nightly-scripts/.github/scripts .github/scripts"
                    })
            });
            match (fetched, placed) {
                (Some(f), Some(p)) if f < p => Some(p),
                _ => None,
            }
        };
        let diff = steps
            .iter()
            .position(|step| step.iter().any(|line| line.trim() == "id: diff"));
        match put {
            None => errors.push(format!(
                "nightly.yml {name}: a probe's head would run its own scripts (no step puts the dispatched commit's in their place)"
            )),
            Some(at) if name == "source" && diff.is_none_or(|d| at > d) => errors.push(format!(
                "nightly.yml {name}: the probe's head is checked out after its diff is read"
            )),
            Some(at) if name != "source" && first_read.is_none_or(|r| at > r) => {
                errors.push(format!(
                    "nightly.yml {name}: a script runs before the dispatched scripts are in place"
                ));
            }
            Some(_) => {}
        }
        for step in &steps {
            let holds = step.iter().any(|line| {
                line.contains("GH_TOKEN")
                    || line.contains("github.token")
                    || line.contains("token:")
            });
            let skipped = step.iter().any(|line| {
                line.trim_start().starts_with("if: ")
                    && line.contains("inputs.probe_file == '' && inputs.probe_base == ''")
            });
            if holds && !skipped {
                errors.push(format!(
                    "nightly.yml {name}: `{}` holds a token under a probe",
                    step[0].trim()
                ));
            }
        }
    }
    errors
}

#[test]
fn a_probe_of_a_pull_requests_head_runs_the_dispatched_scripts_and_holds_no_token_705() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(probe_head_errors(&nightly), Vec::<String>::new());
    let plan = read(".github/scripts/nightly_mutants.py");
    assert!(plan.contains("(a head from another repository is refused) (#705)"));
    assert!(plan.contains("pinner.add_argument(\"--head\""));
    let at = nightly.find("      probe_head:\n").expect("the input");
    let on = format!(
        "{}{}",
        &nightly[..at],
        nightly[at..].replacen("        default: ''", "        default: 'beta'", 1)
    );
    assert_eq!(
        probe_head_errors(&on),
        ["nightly.yml: the `probe_head` input is not off by default"]
    );
    let unread = nightly.replacen(
        "\n          --head \"$PROBE_HEAD\" --requested \"$REQUESTED\" --probe-base \"$DIFF_BASE\"",
        "",
        1,
    );
    assert_eq!(
        probe_head_errors(&unread),
        ["nightly.yml: the pin step lacks `--head \"$PROBE_HEAD\" --requested \"$REQUESTED\" --probe-base \"$DIFF_BASE\"`"]
    );
    let secret = nightly.replacen("${{ github.token }}", "${{ secrets.ANY }}", 1);
    assert!(
        probe_head_errors(&secret).contains(&"nightly.yml: names a repository secret".to_owned())
    );
    // the record step, the one step of these jobs holding a token, run under a probe
    let record = nightly.replacen(
        "inputs.mode != 'complete' && inputs.probe_file == '' && inputs.probe_base == '' && ",
        "inputs.mode != 'complete' && ",
        1,
    );
    assert_ne!(record, nightly);
    assert_eq!(
        probe_head_errors(&record),
        ["nightly.yml source: `- name: Find the record the night carries from` holds a token under a probe"]
    );
    // the head checked out without the scripts put back
    let own = nightly.replacen(
        "          cp -R \"$RUNNER_TEMP/dispatched-scripts\" .github/scripts\n",
        "",
        1,
    );
    assert_eq!(
        probe_head_errors(&own),
        ["nightly.yml source: a probe's head would run its own scripts (no step puts the dispatched commit's in their place)"]
    );
    for job in ["mutants", "mutants-tail", "mutation-score"] {
        let at = nightly.find(&format!("\n  {job}:\n")).expect("the job");
        // the job ends at the next job's line (two spaces, then a key)
        let end = nightly[at + 1..]
            .match_indices("\n  ")
            .find(|(i, _)| !nightly[at + 1 + i + 3..].starts_with(' '))
            .map_or(nightly.len(), |(i, _)| at + 1 + i);
        let cut = nightly[at..end].replacen(
            "          mv .nightly-scripts/.github/scripts .github/scripts\n",
            "",
            1,
        );
        assert_ne!(cut, nightly[at..end], "{job}");
        let ungated = format!("{}{cut}{}", &nightly[..at], &nightly[end..]);
        assert_eq!(
            probe_head_errors(&ungated),
            [format!("nightly.yml {job}: a probe's head would run its own scripts (no step puts the dispatched commit's in their place)")],
            "{job}"
        );
    }
    // the scripts put in place after the score's first script
    let at = nightly.find("\n  mutation-score:\n").expect("the score");
    let late = format!(
        "{}{}",
        &nightly[..at],
        nightly[at..].replacen(
            "    steps:\n",
            "    steps:\n      - run: python3 .github/scripts/nightly_mutants.py report\n",
            1
        )
    );
    assert_eq!(
        probe_head_errors(&late),
        ["nightly.yml mutation-score: a script runs before the dispatched scripts are in place"]
    );
}

/// The step that takes root from the job's user under `probe_head` (#705), comments aside:
/// the probed head's build scripts and tests run as that user, so before any of them runs
/// the other doors to root are shut, the sudo rule removed, and each proven shut.
const DROP_ROOT_STEP: &[&str] = &[
    "      - name: Drop root before the probe's head is built",
    "        if: ${{ inputs.probe_head != '' }}",
    "        run: |",
    "          user=\"$(id -un)\"",
    "          sudo sh -euc '",
    "            if [ \"$(cat /proc/sys/kernel/yama/ptrace_scope)\" = 0 ]; then echo 1 > /proc/sys/kernel/yama/ptrace_scope; fi",
    "            if [ -S /var/run/docker.sock ]; then chown root:root /var/run/docker.sock; chmod 0600 /var/run/docker.sock; fi",
    "            for group in sudo admin docker; do gpasswd -d \"$1\" \"$group\" > /dev/null 2>&1 || true; done",
    "            rm -f \"/etc/sudoers.d/$1\"",
    "          ' sh \"$user\"",
    "          sudo -k",
    "          if sudo -n true 2> /dev/null; then echo \"::error::sudo is still held under a probe's head\"; exit 1; fi",
    "          if [ -w /var/run/docker.sock ]; then echo \"::error::the container socket is still open under a probe's head\"; exit 1; fi",
    "          case \"$(cat /proc/sys/kernel/yama/ptrace_scope)\" in",
    "            1|2|3) ;;",
    "            *) echo \"::error::another process of the user can still be attached to under a probe's head\"; exit 1 ;;",
    "          esac",
];

/// Under `probe_head` (#705) each job that builds or runs the probed head's code (the pin job,
/// the shards and their tail) drops root before any of that code runs: the step right after
/// the one that puts the dispatched scripts in place is `DROP_ROOT_STEP`, line for line, and
/// no step ahead of it runs cargo or installs a toolchain.
fn drop_root_errors(nightly: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let mut found = 0;
    for (name, lines) in &jobs(nightly) {
        if !["source", "mutants", "mutants-tail"].contains(&name.as_str()) {
            continue;
        }
        found += 1;
        let steps = job_steps(lines);
        let code = |step: &Vec<&str>| -> Vec<String> {
            step.iter()
                .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
                .map(|line| line.trim_end().to_owned())
                .collect()
        };
        let put = steps.iter().position(|step| {
            step.iter().any(|line| {
                line.trim() == "mv .nightly-scripts/.github/scripts .github/scripts"
                    || line.trim() == "cp -R \"$RUNNER_TEMP/dispatched-scripts\" .github/scripts"
            })
        });
        let drop = steps.iter().position(|step| code(step) == DROP_ROOT_STEP);
        match (put, drop) {
            (_, None) => errors.push(format!(
                "nightly.yml {name}: a probe's head would be built with root in reach (no step equal to DROP_ROOT_STEP)"
            )),
            (Some(p), Some(d)) if d != p + 1 => errors.push(format!(
                "nightly.yml {name}: root is not dropped right after the dispatched scripts are in place"
            )),
            (None, Some(_)) => errors.push(format!(
                "nightly.yml {name}: root is dropped with no dispatched scripts in place"
            )),
            (Some(_), Some(_)) => {}
        }
        let builds = steps.iter().position(|step| {
            code(step).iter().any(|line| {
                let line = line.trim_start();
                line.starts_with("cargo ")
                    || line.contains(" cargo ")
                    || line.contains("rust-toolchain@")
            })
        });
        if let (Some(d), Some(b)) = (drop, builds) {
            if b < d {
                errors.push(format!(
                    "nightly.yml {name}: `{}` builds before root is dropped",
                    steps[b][0].trim()
                ));
            }
        }
    }
    if found != 3 {
        errors.push("nightly.yml: no source, mutants and mutants-tail jobs".to_owned());
    }
    errors
}

#[test]
fn a_probe_of_a_pull_requests_head_is_built_and_run_without_root_705() {
    let nightly = read(".github/workflows/nightly.yml");
    assert_eq!(drop_root_errors(&nightly), Vec::<String>::new());
    let job_text = |job: &str| {
        let at = nightly.find(&format!("\n  {job}:\n")).expect("the job");
        let end = nightly[at + 1..]
            .match_indices("\n  ")
            .find(|(i, _)| !nightly[at + 1 + i + 3..].starts_with(' '))
            .map_or(nightly.len(), |(i, _)| at + 1 + i);
        (at, end)
    };
    for job in ["source", "mutants", "mutants-tail"] {
        let (at, end) = job_text(job);
        let planted = |from: &str, to: &str| {
            let cut = nightly[at..end].replacen(from, to, 1);
            assert_ne!(cut, nightly[at..end], "{job}: {from}");
            format!("{}{cut}{}", &nightly[..at], &nightly[end..])
        };
        let missing = format!(
            "nightly.yml {job}: a probe's head would be built with root in reach (no step equal to DROP_ROOT_STEP)"
        );
        // the sudo rule kept, the proof softened, the proof gone, the step run on every dispatch
        // but a probe's, the container socket left open, the attach left open
        for (from, to) in [
            ("            rm -f \"/etc/sudoers.d/$1\"\n", ""),
            (
                "then echo \"::error::sudo is still held under a probe's head\"; exit 1; fi",
                "then echo \"::warning::sudo is still held under a probe's head\"; fi",
            ),
            ("          sudo -k\n          if sudo -n true 2> /dev/null; then echo \"::error::sudo is still held under a probe's head\"; exit 1; fi\n", ""),
            (
                "      - name: Drop root before the probe's head is built\n        if: ${{ inputs.probe_head != '' }}\n",
                "      - name: Drop root before the probe's head is built\n        if: ${{ inputs.probe_head == '' }}\n",
            ),
            ("chown root:root /var/run/docker.sock; chmod 0600 /var/run/docker.sock; ", ""),
            ("            1|2|3) ;;\n", "            0|1|2|3) ;;\n"),
        ] {
            assert_eq!(
                drop_root_errors(&planted(from, to)),
                std::slice::from_ref(&missing),
                "{job}: {from}"
            );
        }
        // the step moved behind the toolchain's install
        let (step_at, step_end) = {
            let text = &nightly[at..end];
            let a = text
                .find("      - name: Drop root before the probe's head is built\n")
                .expect("the step");
            let e =
                a + text[a..].find("          esac\n").expect("its end") + "          esac\n".len();
            (at + a, at + e)
        };
        let step = &nightly[step_at..step_end];
        let without = format!("{}{}", &nightly[..step_at], &nightly[step_end..]);
        let install = without[at..]
            .find("      - name: Install Rust # zizmor: ignore[superfluous-actions] the one pinned action that installs Rust, its toolchain input read by the tests\n")
            .map(|i| at + i)
            .expect("the install");
        let after = install + without[install..].find("\n\n").expect("the install's end") + 1;
        let late = format!("{}\n{step}{}", &without[..after], &without[after..]);
        assert_eq!(
            drop_root_errors(&late),
            [
                format!("nightly.yml {job}: root is not dropped right after the dispatched scripts are in place"),
                format!("nightly.yml {job}: `- name: Install Rust # zizmor: ignore[superfluous-actions] the one pinned action that installs Rust, its toolchain input read by the tests` builds before root is dropped"),
            ],
            "{job}"
        );
    }
}

/// A matrix of `ci.yml` under the shared cap, ahead of every job: no part of the Test Suite
/// or the dependents, and allowed by the rule (a matrix at most six under a dispatch).
const CAPPED_MATRIX: &str = "  cells-909:
    name: A matrix the cap allows (#909)
    runs-on: ubuntu-latest
    strategy:
      max-parallel: 6
      matrix:
        cell: [one, two]
    steps:
      - run: echo \"${{ matrix.cell }}\"

";

/// The guard's tests hold on workflows that gained what its rules allow (#909): the nightly a
/// light job of two cells ahead of every job (it reads the plan's window figure and repeats
/// lines the heavy jobs carry) and a second weekly dispatch after the bench, its wait and
/// figures the bench's; `ci.yml` a third matrix under the shared cap. Until #909 the tests
/// counted a line's copies in a workflow, replaced the earliest copy of a line wherever it
/// stood and compared a rule's answer with the jobs of the day.
#[test]
fn the_guards_tests_hold_on_workflows_that_gained_what_the_rules_allow_909() {
    let nightly = grown::nightly_grown(&read(".github/workflows/nightly.yml"));
    let ci = grown::with_job_ahead(&read(".github/workflows/ci.yml"), CAPPED_MATRIX);
    grown::growing(vec![("nightly.yml", nightly), ("ci.yml", ci)], || {
        let names: Vec<String> = jobs(&read(".github/workflows/nightly.yml"))
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert!(
            names.contains(&"note-909".to_owned()) && names.contains(&"bench-909".to_owned()),
            "the grown nightly is not the one read: {names:?}"
        );
        assert!(jobs(&read(".github/workflows/ci.yml"))
            .iter()
            .any(|(name, _)| name == "cells-909"));
        grown::holding(&[
            ("every_heavy_matrix_reads_the_plans_window_figure_791", every_heavy_matrix_reads_the_plans_window_figure_791),
            ("a_literal_cap_or_the_line_removed_is_refused_791", a_literal_cap_or_the_line_removed_is_refused_791),
            ("the_waves_past_the_window_run_in_a_tail_matrix_at_six_791", the_waves_past_the_window_run_in_a_tail_matrix_at_six_791),
            ("no_two_heavy_jobs_of_the_nightly_hold_the_runners_at_once", no_two_heavy_jobs_of_the_nightly_hold_the_runners_at_once),
            ("the_dispatched_ci_run_is_on_main_alone_each_matrix_capped_1357", the_dispatched_ci_run_is_on_main_alone_each_matrix_capped_1357),
            ("the_bench_wait_watches_the_run_it_dispatched_and_fails_on_its_failure", the_bench_wait_watches_the_run_it_dispatched_and_fails_on_its_failure),
            ("a_failed_watch_other_than_the_give_up_fails_the_bench_job", a_failed_watch_other_than_the_give_up_fails_the_bench_job),
            ("the_weekly_bench_runs_after_the_shards_and_fuzz_and_waits_for_its_run_683", the_weekly_bench_runs_after_the_shards_and_fuzz_and_waits_for_its_run_683),
            ("a_probe_runs_one_staged_shard_and_no_heavy_job_after_it_705", a_probe_runs_one_staged_shard_and_no_heavy_job_after_it_705),
            ("a_probe_of_a_diff_runs_its_shards_alone_and_an_unmeasured_diff_nothing_705", a_probe_of_a_diff_runs_its_shards_alone_and_an_unmeasured_diff_nothing_705),
            ("a_probe_of_a_pull_requests_head_runs_the_dispatched_scripts_and_holds_no_token_705", a_probe_of_a_pull_requests_head_runs_the_dispatched_scripts_and_holds_no_token_705),
            ("a_probe_of_a_pull_requests_head_is_built_and_run_without_root_705", a_probe_of_a_pull_requests_head_is_built_and_run_without_root_705),
            ("the_guards_fuzz_targets_run_twenty_at_a_time_1183", the_guards_fuzz_targets_run_twenty_at_a_time_1183),
        ]);
    });
}

/// The jobs that do not run beside one surface of the complete run alone (the dispatch's
/// `surface` input): the fuzz targets, the full-set dispatch and the bench.
const NOT_BESIDE_ONE_SURFACE: [&str; 3] = ["fuzz", "ci-full-main", "bench"];

/// What is wrong with the nightly's reading of its `surface` input.
fn surface_errors(nightly: &str, plan: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for needle in [
        "      surface:\n",
        "          ONE_SURFACE: ${{ inputs.surface }}\n",
        "            --surface \"$ONE_SURFACE\"\n",
    ] {
        if !nightly.contains(needle) {
            errors.push(format!("nightly.yml: no `{}`", needle.trim()));
        }
    }
    if !plan.contains("    planner.add_argument(\"--surface\", default=None,\n") {
        errors.push("nightly_mutants.py: the plan takes no `--surface`".to_owned());
    }
    for (name, lines) in jobs(nightly) {
        if !NOT_BESIDE_ONE_SURFACE.contains(&name.as_str()) {
            continue;
        }
        let gated = lines
            .iter()
            .any(|line| line.starts_with("    if: ") && line.contains("&& inputs.surface == ''"));
        if !gated {
            errors.push(format!(
                "nightly.yml {name}: runs beside one surface alone (no `inputs.surface == ''` in its `if:`)"
            ));
        }
    }
    errors
}

#[test]
fn one_surface_alone_runs_its_shards_and_no_heavy_job_after_them() {
    let nightly = read(".github/workflows/nightly.yml");
    let plan = read(".github/scripts/nightly_mutants.py");
    assert_eq!(surface_errors(&nightly, &plan), Vec::<String>::new());
    // The shards, their tail and the score job read no `surface`: they run what the plan gives.
    for job in ["mutants", "mutants-tail", "mutation-score"] {
        assert!(
            !grown::job_text(&nightly, job).contains("inputs.surface"),
            "{job}"
        );
    }
    for job in NOT_BESIDE_ONE_SURFACE {
        let text = grown::job_text(&nightly, job);
        let open = grown::in_job(
            &nightly,
            job,
            text,
            &text.replacen(" && inputs.surface == ''", "", 1),
        );
        assert_ne!(open, nightly, "{job}");
        assert_eq!(
            surface_errors(&open, &plan),
            [format!(
                "nightly.yml {job}: runs beside one surface alone (no `inputs.surface == ''` in its `if:`)"
            )]
        );
    }
    let unread = nightly.replacen("            --surface \"$ONE_SURFACE\"\n", "", 1);
    assert_eq!(surface_errors(&unread, &plan).len(), 1);
    let deaf = plan.replacen(
        "planner.add_argument(\"--surface\"",
        "planner.add_argument(\"--area\"",
        1,
    );
    assert_eq!(surface_errors(&nightly, &deaf).len(), 1);
}

/// The figures section 8 of `docs/ARCH-RULES.md` states of the account's runners, written from
/// the constants that hold them.
fn rules_figures() -> Vec<String> {
    let words = |n: u32| rules::words(n as usize);
    vec![
        format!("at the account's {} slots", words(ACCOUNT_SLOTS)),
        format!(
            "{} of the {} inside the run's own window",
            words(WINDOW_MAX_PARALLEL),
            words(ACCOUNT_SLOTS)
        ),
        format!("{} otherwise", words(SHARED_MAX_PARALLEL)),
        format!(
            "so {} are always left to pull requests",
            words(RESERVED_SLOTS)
        ),
        format!("over both, 1 to {INPUT_MAX_PARALLEL}"),
        format!("any other a literal at most {LITERAL_MAX_PARALLEL}"),
        format!("carry `max-parallel` at most {LITERAL_MAX_PARALLEL}"),
        format!(
            "the speed guards' fuzz targets {} at a time",
            words(GUARDS_FUZZ_MAX_PARALLEL)
        ),
    ]
}

#[test]
fn the_rules_figures_of_the_runners_equal_the_tests() {
    let rules = rules::document();
    let section = rules::section(&rules, "8.");
    assert_eq!(
        rules::first_missing_phrase("8.", section, &rules_figures()),
        None
    );
}

#[test]
fn a_rules_figure_of_the_runners_that_differs_is_named() {
    let rules = rules::document();
    let section = rules::section(&rules, "8.");
    let held = format!("over both, 1 to {INPUT_MAX_PARALLEL}");
    let planted = rules::flatten(section).replacen(&held, "over both, 1 to 41", 1);
    assert_eq!(
        rules::first_missing_phrase("8.", &planted, &rules_figures()),
        Some(format!(
            "docs/ARCH-RULES.md section 8: the document does not read `{held}`"
        ))
    );
}
