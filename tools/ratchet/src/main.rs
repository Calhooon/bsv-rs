//! Deterministic, read-only code-health measurements for the library.

mod compiler;
mod details;
mod model;
mod source;
mod tree;

use model::Snapshot;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const TOOLCHAIN: &str = "1.95.0";
const HELP: &str = "Usage: tools/ratchet/run [--check | --record [--uncommitted] [--line REF]]\n\
    [--revision COMMIT] [--against COMMIT] [--details DIR]\n\
    No mode: print one JSON measurement of the working tree.\n\
    --check: fail on increases against docs/ratchets.json and on a record that\n\
    stands above the measurement, and refuse a record whose source_commit is not\n\
    in the checked commit's history.\n\
    --record: deliberately replace docs/ratchets.json; in every form it names the\n\
    newest commit of the line that the measured commit contains (their merge base)\n\
    as the record's source_commit, a commit the line holds, and it is refused when\n\
    the line cannot be read.\n\
    --uncommitted: with --record and no --revision, measure the working tree's\n\
    uncommitted sources, which stand on HEAD (a change re-makes the record in its\n\
    own commit this way).\n\
    --line: with --record, the line's branch to read (origin/main by default).\n\
    --revision: measure a Git commit instead of the working tree.\n\
    --against: with --check, also refuse increases to the recorded baseline\n\
    and a mutation floor lowered or removed from it.\n\
    --details: also write the sites behind each counter, one JSON file per\n\
    counter, into DIR (outside the checkout); the counts are unchanged.\n\
    Build output requires CARGO_TARGET_DIR outside the checkout.\n\
    Temporary files require TMPDIR (or RUNNER_TEMP) outside the checkout.";

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Measure,
    Check,
    Record,
}

struct Arguments {
    mode: Mode,
    revision: Option<String>,
    against: Option<String>,
    details: Option<PathBuf>,
    uncommitted: bool,
    line: Option<String>,
}

fn arguments() -> Result<Arguments> {
    arguments_from(std::env::args().skip(1))
}

/// The arguments read from `args`, the program's name left out.
fn arguments_from(mut args: impl Iterator<Item = String>) -> Result<Arguments> {
    let mut mode = Mode::Measure;
    let mut revision = None;
    let mut against = None;
    let mut details = None;
    let mut uncommitted = false;
    let mut line = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" | "--record" if mode == Mode::Measure => {
                mode = if arg == "--check" {
                    Mode::Check
                } else {
                    Mode::Record
                };
            }
            "--revision" if revision.is_none() => {
                revision = Some(args.next().ok_or("--revision needs a commit")?);
            }
            "--uncommitted" if !uncommitted => uncommitted = true,
            "--line" if line.is_none() => {
                line = Some(args.next().ok_or("--line needs a branch")?);
            }
            "--against" if against.is_none() => {
                against = Some(args.next().ok_or("--against needs a commit")?);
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
    if against.is_some() && mode != Mode::Check {
        return Err("--against requires --check".into());
    }
    if uncommitted && (mode != Mode::Record || revision.is_some()) {
        return Err("--uncommitted requires --record and no --revision".into());
    }
    if line.is_some() && mode != Mode::Record {
        return Err("--line requires --record".into());
    }
    Ok(Arguments {
        mode,
        revision,
        against,
        details,
        uncommitted,
        line,
    })
}

fn run() -> Result<bool> {
    let Arguments {
        mode,
        revision,
        against,
        details: details_dir,
        uncommitted,
        line,
    } = arguments()?;
    let root = tree::root()?;
    // Resolved and refused before any measurement, so a bad directory costs no build.
    let details_dir = resolve_details_dir(details_dir, &root, &std::env::current_dir()?)?;
    let baseline_path: PathBuf = root.join("docs/ratchets.json");
    let baseline = if mode == Mode::Check {
        let baseline: Snapshot = serde_json::from_slice(&std::fs::read(&baseline_path)?)?;
        baseline.validate()?;
        let checked = tree::commit_of(&root, revision.as_deref())?;
        if let Some(line) = tree::source_in_history(&root, &baseline.source_commit, &checked)? {
            eprintln!("ratchet: {line}");
        }
        Some(baseline)
    } else {
        None
    };
    let mut previous = None;
    if let (Some(revision), Some(_)) = (against, &baseline) {
        if let Some(older) = tree::baseline_at(&root, &revision)? {
            older.validate()?;
            previous = Some(older);
        } else {
            eprintln!("ratchet: no older baseline at {revision}; checking the bootstrap baseline");
        }
    }
    if needs_clean_sources(mode, revision.as_deref(), uncommitted) {
        tree::require_clean_sources(&root)?;
    }
    // The floors are the nightly's record, never measured here: a recording
    // carries the recorded member over unchanged (#602).
    let recorded_floors = if mode == Mode::Record && baseline_path.try_exists()? {
        serde_json::from_slice::<Snapshot>(&std::fs::read(&baseline_path)?)?.mutation_floors
    } else {
        Default::default()
    };
    // Read before any measurement, so a line that cannot be read costs no build.
    let line_source = record_source(&root, mode, revision.as_deref(), line.as_deref())?.map(
        |(commit, sentence)| {
            eprintln!("ratchet: {sentence}");
            commit
        },
    );
    let mut measured = tree::materialize(&root, revision.as_deref())?;
    measured.commit = recorded_commit(std::mem::take(&mut measured.commit), line_source);
    eprintln!("ratchet: source counters");
    let mut details = details::Details::default();
    let mut snapshot =
        source::measure_with_details(&measured.path, &measured.commit, &mut details)?;
    compiler::measure(&measured.path, &root, &mut snapshot.metrics, &mut details)?;
    snapshot.mutation_floors = recorded_floors;
    write_details(details_dir.as_deref(), &details, &snapshot)?;
    let json = serde_json::to_string_pretty(&snapshot)? + "\n";
    if mode == Mode::Record {
        std::fs::write(&baseline_path, &json)?;
        eprintln!(
            "ratchet: recorded docs/ratchets.json from {}",
            measured.commit
        );
    }
    print!("{json}");
    if let Some(baseline) = baseline {
        let (lines, passed) = judge(&snapshot, &baseline, previous.as_ref());
        for line in &lines {
            eprintln!("ratchet: {line}");
        }
        return Ok(passed);
    }
    Ok(true)
}

/// The commit a record names as its `source_commit`, with the sentence saying why: one rule
/// for every form of `--record` (committed sources at `HEAD`, `--uncommitted` over `HEAD`,
/// `--revision REV`), the newest commit of the line that the measured commit contains.
/// `None` for a measurement or a check, which name the measured commit.
fn record_source(
    root: &Path,
    mode: Mode,
    revision: Option<&str>,
    line: Option<&str>,
) -> Result<Option<(String, String)>> {
    if mode != Mode::Record {
        return Ok(None);
    }
    let measured = tree::commit_of(root, revision)?;
    tree::line_base(root, &measured, line.unwrap_or(tree::DEFAULT_LINE)).map(Some)
}

/// The commit the snapshot names: the line's commit `record_source` gave, over the commit
/// `materialized` that was measured.
fn recorded_commit(materialized: String, line_source: Option<String>) -> String {
    line_source.unwrap_or(materialized)
}

/// `--record` reads committed sources alone, unless `--revision` names a commit or
/// `--uncommitted` measures the working tree's sources over `HEAD`.
fn needs_clean_sources(mode: Mode, revision: Option<&str>, uncommitted: bool) -> bool {
    mode == Mode::Record && revision.is_none() && !uncommitted
}

/// The words `--check` prints for the measurement `snapshot` against `record` (and, with
/// `--against`, the line's `previous` record), and whether the check passes.
fn judge(
    snapshot: &Snapshot,
    record: &Snapshot,
    previous: Option<&Snapshot>,
) -> (Vec<String>, bool) {
    let failures = snapshot.verdict(record, previous);
    if failures.is_empty() {
        (vec![PASSED.to_string()], true)
    } else {
        (failures, false)
    }
}

const PASSED: &str =
    "all 7 counters and oversized-file limits stand at the record, and the mutation floors pass";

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
    fn the_help_names_the_refusal_of_a_record_outside_the_history() {
        assert!(
            crate::HELP.contains(
                "--check: fail on increases against docs/ratchets.json and on a record that\n\
                 stands above the measurement, and refuse a record whose source_commit is not\n\
                 in the checked commit's history."
            ),
            "{}",
            crate::HELP
        );
    }

    #[test]
    fn a_record_names_the_source_of_the_line_over_the_measured_commit() {
        assert_eq!(
            crate::recorded_commit("head".into(), Some("line".into())),
            "line"
        );
        assert_eq!(crate::recorded_commit("head".into(), None), "head");
    }

    #[test]
    fn the_uncommitted_flag_is_read_with_record_alone() -> Result<()> {
        assert!(!read(&["--record"])?.uncommitted);
        assert!(read(&["--record", "--uncommitted"])?.uncommitted);
        assert!(read(&["--uncommitted", "--record"])?.uncommitted);
        assert!(read(&["--record", "--uncommitted"])?.line.is_none());
        let named = read(&["--record", "--uncommitted", "--line", "upstream/main"])?;
        assert_eq!(named.line.as_deref(), Some("upstream/main"));
        let named = read(&["--record", "--line", "upstream/main"])?;
        assert_eq!(named.line.as_deref(), Some("upstream/main"));
        let named = read(&["--record", "--revision", "HEAD", "--line", "upstream/main"])?;
        assert_eq!(named.line.as_deref(), Some("upstream/main"));
        for refused in [
            &["--uncommitted"][..],
            &["--check", "--uncommitted"],
            &["--record", "--uncommitted", "--revision", "HEAD"],
            &["--record", "--uncommitted", "--uncommitted"],
            &["--line", "origin/main"],
            &["--check", "--line", "origin/main"],
            &["--record", "--uncommitted", "--line"],
            &["--record", "--uncommitted", "--line", "a", "--line", "b"],
        ] {
            assert!(read(refused).is_err(), "{refused:?} was read");
        }
        Ok(())
    }

    #[test]
    fn a_record_of_uncommitted_sources_needs_no_clean_tree() {
        use crate::{needs_clean_sources, Mode};
        assert!(needs_clean_sources(Mode::Record, None, false));
        assert!(!needs_clean_sources(Mode::Record, None, true));
        assert!(!needs_clean_sources(Mode::Record, Some("HEAD"), false));
        assert!(!needs_clean_sources(Mode::Check, None, false));
        assert!(!needs_clean_sources(Mode::Measure, None, false));
    }

    /// A record whose `pedantic_warnings` counter reads `value`, every other counter 0.
    fn pedantic(value: usize) -> Snapshot {
        let mut snapshot = Snapshot::new(&"a".repeat(40));
        snapshot.metrics.pedantic_warnings = value;
        snapshot
    }

    #[test]
    fn the_check_prints_and_fails_on_room_under_the_record() {
        let (lines, passed) = crate::judge(&pedantic(4), &pedantic(5), None);
        assert!(!passed);
        assert_eq!(
            lines,
            [
                "pedantic_warnings: the record 5 stands above the measured 4 (-1); lower the \
                 record to what the tree measures"
            ]
        );
    }

    #[test]
    fn the_check_reads_the_lines_record_with_against() {
        let (lines, passed) = crate::judge(&pedantic(6), &pedantic(6), Some(&pedantic(5)));
        assert!(!passed);
        assert_eq!(lines, ["recorded baseline: pedantic_warnings: 6 > 5 (+1)"]);
        let (lines, passed) = crate::judge(&pedantic(5), &pedantic(5), Some(&pedantic(5)));
        assert!(passed);
        assert_eq!(lines, [crate::PASSED]);
        assert!(
            crate::PASSED.contains("stand at the record"),
            "{}",
            crate::PASSED
        );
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
        let snapshot = Snapshot::new(&"a".repeat(40));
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
                "pedantic_warnings.json",
                "unwrap_expect.json",
            ]
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
