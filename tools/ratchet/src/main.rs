//! Deterministic, read-only code-health measurements for the library.

mod allowances;
mod compiler;
mod details;
mod floors;
mod model;
mod record;
mod source;
mod tree;

use floors::Kept;
use model::Snapshot;
use record::Record;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const TOOLCHAIN: &str = "1.95.0";
const HELP: &str = "Usage: tools/ratchet/run [--check [--base COMMIT] [--summary FILE]]\n\
    [--revision COMMIT] [--details DIR]\n\
    No mode: print one JSON measurement of the working tree (the tree's part and\n\
    every module's).\n\
    --check: fail on any site of a counter held at its hard limit of 0, on more\n\
    duplicate windows than the ceiling docs/ratchets/tree.json records (or none\n\
    recorded), and on a mutation floor there out of its rule.\n\
    --base: with --check, also measure the commit COMMIT and refuse a total (each\n\
    counter summed over the modules) above its total there, a mutation floor it\n\
    holds that is lowered or removed, and a duplicate ceiling above the one it\n\
    records (its own count where it records none); each total that falls is\n\
    printed. No file holds a counted number, so no two changes can both edit one.\n\
    --summary: with --check, also append the figures as a Markdown table to FILE\n\
    (the job's summary in CI).\n\
    --revision: measure a Git commit instead of the working tree.\n\
    --details: also write the sites behind each counter, one JSON file per\n\
    counter, into DIR (outside the checkout); the counts are unchanged.\n\
    Build output requires CARGO_TARGET_DIR outside the checkout.\n\
    Temporary files require TMPDIR (or RUNNER_TEMP) outside the checkout.";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Measure,
    Check,
}

struct Arguments {
    mode: Mode,
    revision: Option<String>,
    base: Option<String>,
    details: Option<PathBuf>,
    summary: Option<PathBuf>,
}

fn arguments() -> Result<Arguments> {
    arguments_from(std::env::args().skip(1))
}

/// The arguments read from `args`, the program's name left out.
fn arguments_from(mut args: impl Iterator<Item = String>) -> Result<Arguments> {
    let mut mode = Mode::Measure;
    let mut revision = None;
    let mut base = None;
    let mut details = None;
    let mut summary = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" if mode == Mode::Measure => mode = Mode::Check,
            "--revision" if revision.is_none() => {
                revision = Some(args.next().ok_or("--revision needs a commit")?);
            }
            "--base" if base.is_none() => {
                base = Some(args.next().ok_or("--base needs a commit")?);
            }
            "--summary" if summary.is_none() => {
                summary = Some(PathBuf::from(args.next().ok_or("--summary needs a file")?));
            }
            "--details" if details.is_none() => {
                let dir = args.next().ok_or("--details needs a directory")?;
                // A flag taken for the directory (`--details --help`) is never a folder to write.
                if dir.starts_with('-') {
                    return Err(format!(
                        "--details {dir:?} begins with `-`: a flag is no directory to write \
                         (write ./{dir} to mean a directory of that name)"
                    )
                    .into());
                }
                details = Some(PathBuf::from(dir));
            }
            "--help" | "-h" => {
                println!("{HELP}");
                std::process::exit(0);
            }
            _ => return Err(format!("unknown or repeated argument: {arg}\n{HELP}").into()),
        }
    }
    if (base.is_some() || summary.is_some()) && mode != Mode::Check {
        return Err("--base and --summary require --check".into());
    }
    Ok(Arguments {
        mode,
        revision,
        base,
        details,
        summary,
    })
}

fn run() -> Result<bool> {
    let arguments = arguments()?;
    run_in(
        arguments,
        &tree::root()?,
        &std::env::current_dir()?,
        measure,
        read_kept,
    )
}

/// The measurement of the checkout at `root` (its working tree, or the commit `revision`): the
/// counters by module and the sites behind each counter.
fn measure(root: &Path, revision: Option<&str>) -> Result<(Record, details::Details)> {
    let measured = tree::materialize(root, revision)?;
    eprintln!("ratchet: source counters at {}", measured.commit);
    let mut details = details::Details::default();
    let allowances = allowances::Allowances::read(&measured.path)?;
    let mut record = source::measure_with_details(&measured.path, &allowances, &mut details)?;
    compiler::measure(&measured.path, root, &allowances, &mut record, &mut details)?;
    Ok((record, details))
}

/// Whose kept limits a run reads: the head's (the working tree, or a commit), or the base's.
enum Side<'a> {
    Head(Option<&'a str>),
    Base(&'a str),
}

/// The kept limits of `side` in the checkout at `root`: the head's in their strict form, the
/// base's in either form of the file.
fn read_kept(root: &Path, side: Side<'_>) -> Result<Kept> {
    match side {
        Side::Head(revision) => floors::at_head(root, revision),
        Side::Base(base) => floors::at_base(root, base),
    }
}

/// The run of `arguments` over the checkout at `root` from `cwd`, the tree measured by
/// `measure` and the kept limits read by `kept`: whether it passes. Nothing is written but the
/// details and the summary asked for.
fn run_in(
    arguments: Arguments,
    root: &Path,
    cwd: &Path,
    mut measure: impl FnMut(&Path, Option<&str>) -> Result<(Record, details::Details)>,
    mut kept: impl FnMut(&Path, Side<'_>) -> Result<Kept>,
) -> Result<bool> {
    let Arguments {
        mode,
        revision,
        base,
        details: details_dir,
        summary,
    } = arguments;
    // Resolved and refused before any measurement, so a bad directory costs no build.
    let details_dir = resolve_details_dir(details_dir, root, cwd)?;
    // Read before any measurement too: a file of limits out of its form costs no build.
    let at_head = if mode == Mode::Check {
        kept(root, Side::Head(revision.as_deref()))?
    } else {
        Kept::default()
    };
    let (measured, details) = measure(root, revision.as_deref())?;
    let totals = with_kept(measured.totals(), at_head);
    write_details(details_dir.as_deref(), &details, &totals)?;
    print!("{}", serde_json::to_string_pretty(&measured)? + "\n");
    if mode == Mode::Measure {
        return Ok(true);
    }
    let hard = details.hard_limit_failures(&totals.metrics);
    let at_base = match &base {
        Some(base) => {
            let (at_base, _) = measure(root, Some(base))?;
            let limits = kept(root, Side::Base(base))?;
            Some((base.as_str(), with_kept(at_base.totals(), limits)))
        }
        None => None,
    };
    let base_view = at_base.as_ref().map(|(name, totals)| (*name, totals));
    let (lines, passed) = judge(&totals, base_view, hard);
    for line in &lines {
        eprintln!("ratchet: {line}");
    }
    if let Some(summary) = summary {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&summary)
            .map_err(|error| format!("cannot open {}: {error}", summary.display()))?;
        file.write_all(summary_table(&totals, base_view, &lines, passed).as_bytes())?;
    }
    Ok(passed)
}

/// The totals of one commit with the limits it keeps.
fn with_kept(mut totals: Snapshot, kept: Kept) -> Snapshot {
    totals.mutation_floors = kept.mutation_floors;
    totals.duplicate_ceiling = kept.duplicate_ceiling;
    totals
}

/// The words `--check` prints: the hard-limit failures `hard` and what stands against the
/// duplicate ceiling; with a base (its name and its totals), each total of `measured` above the
/// base's and each floor of the base lowered or removed, then each total that fell; and whether
/// the check passes.
fn judge(
    measured: &Snapshot,
    base: Option<(&str, &Snapshot)>,
    hard: Vec<String>,
) -> (Vec<String>, bool) {
    let mut failures = hard;
    failures.extend(measured.ceiling_failures(base.map(|(_, at_base)| at_base)));
    let Some((name, at_base)) = base else {
        if failures.is_empty() {
            return (vec![passed_without_base(measured)], true);
        }
        return (failures, false);
    };
    failures.extend(
        measured
            .increases(at_base)
            .into_iter()
            .chain(measured.lowered_floors(at_base))
            .map(|failure| format!("against the base {name}: {failure}")),
    );
    let falls = measured
        .metrics
        .counters()
        .into_iter()
        .zip(at_base.metrics.counters())
        .filter(|((_, now), (_, then))| now < then)
        .map(|((counter, now), (_, then))| {
            format!(
                "{counter}: {then} at the base {name}, {now} here (-{})",
                then - now
            )
        });
    if !failures.is_empty() {
        failures.extend(falls);
        return (failures, false);
    }
    let mut lines: Vec<String> = falls.collect();
    lines.push(format!(
        "no total stands above the base {name}, no mutation floor of it is lowered or \
         removed, the duplicate windows are within their ceiling, and the hard limits read 0"
    ));
    (lines, true)
}

/// The pass line of `--check` with no base: what it judged, and what it could not.
fn passed_without_base(measured: &Snapshot) -> String {
    format!(
        "the hard limits read 0, the duplicate windows are within their ceiling and the {} \
         mutation floors are in their rule; with no base, no total was compared",
        measured.mutation_floors.len()
    )
}

/// The Markdown the step appends to the job's summary: each counter's total at the head (and at
/// the base, with the change), the floors' count, the duplicate ceiling, and the verdict's lines.
fn summary_table(
    measured: &Snapshot,
    base: Option<(&str, &Snapshot)>,
    lines: &[String],
    passed: bool,
) -> String {
    let verdict = if passed { "passed" } else { "FAILED" };
    let mut out = format!("### ratchet: {verdict}\n\n");
    let floors = measured.mutation_floors.len();
    let ceiling = |of: &Snapshot| {
        of.duplicate_ceiling
            .map_or_else(|| "none".to_string(), |ceiling| ceiling.to_string())
    };
    match base {
        Some((name, at_base)) => {
            out.push_str(&format!(
                "| counter | the base `{name}` | this tree | change |\n|---|---:|---:|---:|\n"
            ));
            for ((counter, now), (_, then)) in measured
                .metrics
                .counters()
                .into_iter()
                .zip(at_base.metrics.counters())
            {
                out.push_str(&format!(
                    "| {counter} | {then} | {now} | {} |\n",
                    signed_change(then, now)
                ));
            }
            let then = at_base.mutation_floors.len();
            out.push_str(&format!(
                "| mutation floors (files) | {then} | {floors} | {} |\n",
                signed_change(then, floors)
            ));
            out.push_str(&format!(
                "| duplicate_windows_40, the ceiling | {} | {} | |\n",
                ceiling(at_base),
                ceiling(measured)
            ));
        }
        None => {
            out.push_str("| counter | this tree |\n|---|---:|\n");
            for (counter, now) in measured.metrics.counters() {
                out.push_str(&format!("| {counter} | {now} |\n"));
            }
            out.push_str(&format!("| mutation floors (files) | {floors} |\n"));
            out.push_str(&format!(
                "| duplicate_windows_40, the ceiling | {} |\n",
                ceiling(measured)
            ));
        }
    }
    out.push('\n');
    for line in lines {
        out.push_str(&format!("- {line}\n"));
    }
    out.push('\n');
    out
}

/// `now - then` with its sign: `0`, `+n` or `-n`.
fn signed_change(then: usize, now: usize) -> String {
    match now.cmp(&then) {
        std::cmp::Ordering::Equal => "0".into(),
        std::cmp::Ordering::Greater => format!("+{}", now - then),
        std::cmp::Ordering::Less => format!("-{}", then - now),
    }
}

/// The `--details` directory made absolute against `cwd`, created, and refused when it lies
/// inside the checkout at `root`; `None` without the flag.
fn resolve_details_dir(dir: Option<PathBuf>, root: &Path, cwd: &Path) -> Result<Option<PathBuf>> {
    match dir {
        Some(dir) if dir.is_absolute() => Ok(Some(tree::outside_checkout(&dir, root)?)),
        Some(dir) => Ok(Some(tree::outside_checkout(&cwd.join(dir), root)?)),
        None => Ok(None),
    }
}

/// `--details DIR`: the sites behind each counter, one file per counter, written into the
/// directory already resolved and refused inside the checkout; nothing without the flag.
fn write_details(
    dir: Option<&Path>,
    details: &details::Details,
    snapshot: &Snapshot,
) -> Result<()> {
    if let Some(dir) = dir {
        details.write(dir, snapshot)?;
        eprintln!(
            "ratchet: wrote the sites behind each counter to {}",
            dir.display()
        );
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::from(1),
        Err(error) => {
            eprintln!("ratchet: {error}");
            std::process::ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod test_support {
    use crate::{tree::Tree, Result};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FOLDER: AtomicU64 = AtomicU64::new(0);

    /// A new empty folder under TMPDIR (or RUNNER_TEMP), named by the process id and
    /// a process-wide counter, never by the clock: two calls never meet, and a folder
    /// left by an earlier process of the same id is passed over.
    pub fn folder(prefix: &str) -> Result<PathBuf> {
        let base = std::env::var_os("TMPDIR")
            .or_else(|| std::env::var_os("RUNNER_TEMP"))
            .ok_or("tests require TMPDIR or RUNNER_TEMP")?;
        loop {
            let path = PathBuf::from(&base).join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                NEXT_FOLDER.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(path.canonicalize()?),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    pub fn fixture() -> Result<Tree> {
        let tree = Tree {
            path: folder("ratchet-test")?,
            commit: "a".repeat(40),
        };
        std::fs::create_dir(tree.path.join("src"))?;
        Ok(tree)
    }
}

#[cfg(test)]
#[path = "run_tests.rs"]
mod run_tests;

#[cfg(test)]
mod tests {
    use crate::{
        arguments_from, details::Details, model::Snapshot, resolve_details_dir, write_details,
        Result,
    };
    use std::path::Path;

    fn read(args: &[&str]) -> Result<crate::Arguments> {
        arguments_from(args.iter().map(|arg| (*arg).to_string()))
    }

    #[test]
    fn the_base_and_summary_flags_are_read_with_check_alone() -> Result<()> {
        let read_in = read(&["--check", "--base", "origin/main", "--summary", "/s.md"])?;
        assert_eq!(read_in.base.as_deref(), Some("origin/main"));
        assert_eq!(read_in.summary.as_deref(), Some(Path::new("/s.md")));
        for args in [
            &["--base", "origin/main"][..],
            &["--summary", "/s.md"],
            &["--check", "--base"],
            &["--check", "--summary"],
            &["--check", "--base", "a", "--base", "b"],
            // The record's modes are gone: no file holds a counted number to write or read.
            &["--record"],
            &["--check", "--against", "HEAD"],
            &["--record", "--uncommitted"],
        ] {
            assert!(read(args).is_err(), "{args:?} was read");
        }
        Ok(())
    }

    #[test]
    fn the_details_flag_is_read_into_the_arguments() -> Result<()> {
        assert!(read(&[])?.details.is_none());
        let with = read(&["--check", "--details", "/x"])?;
        assert_eq!(with.details.as_deref(), Some(Path::new("/x")));
        assert!(with.mode == crate::Mode::Check);
        assert!(
            read(&["--details"]).is_err(),
            "a flag without a directory was read"
        );
        assert!(
            read(&["--details", "/x", "--details", "/y"]).is_err(),
            "a repeated flag was read"
        );
        Ok(())
    }

    #[test]
    fn a_details_directory_that_begins_with_a_dash_is_refused_in_words() -> Result<()> {
        for dir in ["--help", "-h", "-x"] {
            let refused = read(&["--details", dir])
                .err()
                .map(|error| error.to_string());
            let words = refused.unwrap_or_else(|| format!("--details {dir} was read"));
            assert!(
                words.contains("begins with `-`: a flag is no directory to write"),
                "{words}"
            );
        }
        assert!(read(&["--details", "./-x"])?.details.is_some());
        Ok(())
    }

    #[test]
    fn the_details_directory_is_resolved_outside_the_checkout_alone() -> Result<()> {
        let root = crate::test_support::folder("ratchet-details-root")?;
        let outside = crate::test_support::folder("ratchet-details-outside")?;
        assert!(resolve_details_dir(None, &root, &root)?.is_none());
        assert!(
            resolve_details_dir(Some("inside".into()), &root, &root).is_err(),
            "a relative directory inside the checkout was taken"
        );
        assert!(
            resolve_details_dir(Some(root.join("inside")), &root, &outside).is_err(),
            "an absolute directory inside the checkout was taken"
        );
        let relative = resolve_details_dir(Some("d".into()), &root, &outside)?;
        assert_eq!(relative.as_deref(), Some(outside.join("d").as_path()));
        assert!(outside.join("d").is_dir(), "the directory was not made");
        std::fs::remove_dir_all(&root)?;
        std::fs::remove_dir_all(&outside)?;
        Ok(())
    }

    #[test]
    fn the_details_flag_writes_one_file_per_counter() -> Result<()> {
        let dir = crate::test_support::folder("ratchet-details-flag")?;
        let snapshot = Snapshot::new();
        write_details(None, &Details::default(), &snapshot)?;
        assert!(
            std::fs::read_dir(&dir)?.next().is_none(),
            "a file was written without the flag"
        );
        write_details(Some(&dir), &Details::default(), &snapshot)?;
        let mut names = std::fs::read_dir(&dir)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        assert_eq!(
            names,
            [
                "cognitive_complexity_over_25.json",
                "duplicate_windows_40.json",
                "files_over_800.json",
                "functions_over_60.json",
                "missing_docs.json",
                "pedantic_allowed.json",
                "pedantic_no_allowance.json",
                "unwrap_expect_allowed.json",
                "unwrap_expect_no_allowance.json",
            ]
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
