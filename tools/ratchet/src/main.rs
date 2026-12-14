//! Deterministic, read-only code-health measurements for the library.

mod compiler;
mod details;
mod model;
mod record;
mod source;
mod tree;

use model::Snapshot;
use record::Record;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const TOOLCHAIN: &str = "1.95.0";
const HELP: &str = "Usage: tools/ratchet/run [--check | --record [--uncommitted]]\n\
    [--revision COMMIT] [--against COMMIT] [--details DIR]\n\
    No mode: print one JSON measurement of the working tree (the record's form:\n\
    the tree's part and every module's).\n\
    --check: fail unless every module's file under docs/ratchets/modules/ equals\n\
    what the tree measures for that module, and the cross-module number in\n\
    docs/ratchets/tree.json equals its measurement; and fail on any site of a\n\
    counter held at its hard limit of 0, whatever the record holds.\n\
    --record: deliberately write the record under docs/ratchets/, rewriting only\n\
    the files whose numbers changed (and removing the file of a module the tree\n\
    no longer holds); refused, writing nothing, while a hard limit has a site.\n\
    --uncommitted: with --record and no --revision, measure the working tree's\n\
    uncommitted sources (a change re-makes the record in its own commit this way).\n\
    --revision: measure a Git commit instead of the working tree.\n\
    --against: with --check, also refuse a total (each counter summed over the\n\
    modules) above the record COMMIT holds, in any of its forms, and a mutation\n\
    floor lowered or removed from it.\n\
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
    Ok(Arguments {
        mode,
        revision,
        against,
        details,
        uncommitted,
    })
}

fn run() -> Result<bool> {
    let arguments = arguments()?;
    run_in(
        arguments,
        &tree::root()?,
        &std::env::current_dir()?,
        measure,
    )
}

/// The measurement of the checkout at `root` (its working tree, or the commit `revision`): the
/// record and the sites behind each counter.
fn measure(root: &Path, revision: Option<&str>) -> Result<(Record, details::Details)> {
    let measured = tree::materialize(root, revision)?;
    eprintln!("ratchet: source counters at {}", measured.commit);
    let mut details = details::Details::default();
    let mut record = source::measure_with_details(&measured.path, &mut details)?;
    compiler::measure(&measured.path, root, &mut record, &mut details)?;
    Ok((record, details))
}

/// The run of `arguments` over the checkout at `root` from `cwd`, the tree measured by
/// `measure`: whether it passes. The hard limits are judged here, before a record is written.
fn run_in(
    arguments: Arguments,
    root: &Path,
    cwd: &Path,
    measure: impl FnOnce(&Path, Option<&str>) -> Result<(Record, details::Details)>,
) -> Result<bool> {
    let Arguments {
        mode,
        revision,
        against,
        details: details_dir,
        uncommitted,
    } = arguments;
    let root = root.to_path_buf();
    // Resolved and refused before any measurement, so a bad directory costs no build.
    let details_dir = resolve_details_dir(details_dir, &root, cwd)?;
    let record_dir: PathBuf = root.join(record::DIR);
    let baseline = if mode == Mode::Check {
        let baseline = Record::read(&record_dir)?;
        baseline.validate()?;
        Some(baseline)
    } else {
        None
    };
    let mut previous = None;
    if let (Some(revision), Some(_)) = (against, &baseline) {
        if let Some(older) = tree::baseline_at(&root, &revision)? {
            previous = Some(older);
        } else {
            eprintln!("ratchet: no older baseline at {revision}; checking the bootstrap baseline");
        }
    }
    if needs_clean_sources(mode, revision.as_deref(), uncommitted) {
        tree::require_clean_sources(&root)?;
    }
    // The floors are the nightly's record, never measured here: a recording carries the
    // recorded member over unchanged (#602).
    let recorded_floors = if mode == Mode::Record {
        recorded_floors(&root)?
    } else {
        Default::default()
    };
    let (mut record, details) = measure(&root, revision.as_deref())?;
    carry_floors(&mut record, recorded_floors);
    let totals = record.totals();
    write_details(details_dir.as_deref(), &details, &totals)?;
    let hard = details.hard_limit_failures(&totals.metrics);
    if mode == Mode::Record && !write_record(&record, &hard, &record_dir)? {
        return Ok(false);
    }
    print!("{}", serde_json::to_string_pretty(&record)? + "\n");
    if let Some(baseline) = baseline {
        let (lines, passed) = judge(&record, &baseline, previous.as_ref(), hard);
        for line in &lines {
            eprintln!("ratchet: {line}");
        }
        return Ok(passed);
    }
    Ok(true)
}

/// The floors a recording carries over: the record's under `docs/ratchets/`, or, before the
/// record was split by module, the one file's.
fn recorded_floors(
    root: &Path,
) -> Result<std::collections::BTreeMap<String, model::MutationFloor>> {
    let dir = root.join(record::DIR);
    if dir.join(record::TREE_FILE).try_exists()? {
        return Ok(Record::read(&dir)?.tree.mutation_floors);
    }
    let legacy = root.join(record::LEGACY_FILE);
    if legacy.try_exists()? {
        return Ok(record::legacy_totals(&std::fs::read(legacy)?)?.mutation_floors);
    }
    Ok(Default::default())
}

/// The measurement `record` with the recorded floors in place: a floor is never measured, so a
/// recording keeps what the record held.
fn carry_floors(
    record: &mut Record,
    floors: std::collections::BTreeMap<String, model::MutationFloor>,
) {
    record.tree.mutation_floors = floors;
}

/// `--record` reads committed sources alone, unless `--revision` names a commit or
/// `--uncommitted` measures the working tree's sources over `HEAD`.
fn needs_clean_sources(mode: Mode, revision: Option<&str>, uncommitted: bool) -> bool {
    mode == Mode::Record && revision.is_none() && !uncommitted
}

/// `--record`: the measurement `record` written into `dir` (the files whose text changes alone),
/// and `true`; or, while `hard` (the measurement's hard-limit failures) names a site, nothing
/// written, each failure printed, and `false`.
fn write_record(record: &Record, hard: &[String], dir: &Path) -> Result<bool> {
    if !hard.is_empty() {
        for line in hard {
            eprintln!("ratchet: {line}");
        }
        eprintln!(
            "ratchet: the record under {} was not written: a hard limit is at 0 in every record",
            record::DIR
        );
        return Ok(false);
    }
    let changed = record.write(dir)?;
    if changed.is_empty() {
        eprintln!(
            "ratchet: the record under {} already holds the measurement",
            record::DIR
        );
    }
    for path in changed {
        eprintln!("ratchet: wrote {}/{path}", record::DIR);
    }
    Ok(true)
}

/// The words `--check` prints: the measurement's hard-limit failures `hard`, then the
/// measurement `measured` against `record` (and, with `--against`, the totals of the line's
/// `previous` record); and whether the check passes.
fn judge(
    measured: &Record,
    record: &Record,
    previous: Option<&Snapshot>,
    hard: Vec<String>,
) -> (Vec<String>, bool) {
    let mut failures = hard;
    failures.extend(measured.verdict(record, previous));
    if failures.is_empty() {
        (vec![PASSED.to_string()], true)
    } else {
        (failures, false)
    }
}

const PASSED: &str = "every module's 7 counters and the cross-module duplicate number stand at \
    the record, the hard limits read 0, and the totals and the mutation floors pass";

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
        arguments_from, details::Details, model::Snapshot, record::Record, resolve_details_dir,
        write_details, Result,
    };
    use std::path::Path;

    fn read(args: &[&str]) -> Result<crate::Arguments> {
        arguments_from(args.iter().map(|arg| (*arg).to_string()))
    }

    #[test]
    fn the_help_names_the_record_by_module() {
        assert!(
            crate::HELP.contains(
                "--check: fail unless every module's file under docs/ratchets/modules/ equals\n\
                 what the tree measures for that module"
            ),
            "{}",
            crate::HELP
        );
        assert!(!crate::HELP.contains("source_commit"), "{}", crate::HELP);
    }

    #[test]
    fn the_uncommitted_flag_is_read_with_record_alone() -> Result<()> {
        assert!(!read(&["--record"])?.uncommitted);
        assert!(read(&["--record", "--uncommitted"])?.uncommitted);
        assert!(read(&["--uncommitted", "--record"])?.uncommitted);
        for refused in [
            &["--uncommitted"][..],
            &["--check", "--uncommitted"],
            &["--record", "--uncommitted", "--revision", "HEAD"],
            &["--record", "--uncommitted", "--uncommitted"],
            // The record names no commit, so there is no line to name.
            &["--record", "--line", "origin/main"],
        ] {
            assert!(read(refused).is_err(), "{refused:?} was read");
        }
        Ok(())
    }

    #[test]
    fn a_recording_carries_the_floors_of_either_form() -> Result<()> {
        use crate::{carry_floors, model::MutationFloor, record, recorded_floors};
        let floor = MutationFloor {
            percent: 90,
            issue: "https://github.com/Calhooon/bsv-rs/issues/602".into(),
        };
        let floors = std::collections::BTreeMap::from([("src/a.rs".to_string(), floor.clone())]);

        // The files by module, the floors in the tree file.
        let by_module = crate::test_support::folder("ratchet-floors-by-module")?;
        let mut held = Record::default();
        held.module("crate");
        held.tree.mutation_floors = floors.clone();
        held.write(&by_module.join(record::DIR))?;
        let mut measured = Record::default();
        carry_floors(&mut measured, recorded_floors(&by_module)?);
        assert_eq!(measured.tree.mutation_floors, floors);

        // The one file of before, with its floors.
        let one_file = crate::test_support::folder("ratchet-floors-one-file")?;
        std::fs::create_dir(one_file.join("docs"))?;
        let legacy = serde_json::json!({
            "schema": 1,
            "source_commit": "a".repeat(40),
            "toolchain": crate::TOOLCHAIN,
            "metrics": serde_json::to_value(crate::model::Metrics::default())?,
            "files_over_800": [],
            "mutation_floors": serde_json::to_value(&floors)?,
        });
        std::fs::write(one_file.join(record::LEGACY_FILE), legacy.to_string())?;
        let mut measured = Record::default();
        carry_floors(&mut measured, recorded_floors(&one_file)?);
        assert_eq!(measured.tree.mutation_floors, floors);

        // No record: no floor.
        let empty = crate::test_support::folder("ratchet-floors-none")?;
        assert!(recorded_floors(&empty)?.is_empty());
        for folder in [by_module, one_file, empty] {
            std::fs::remove_dir_all(folder)?;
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

    /// A record whose module `crate` has `pedantic_warnings` at `value`, every other counter 0.
    fn pedantic(value: usize) -> Record {
        let mut record = Record::default();
        record.module("crate").metrics.pedantic_warnings = value;
        record
    }

    #[test]
    fn the_check_prints_and_fails_on_room_under_the_record() {
        let (lines, passed) = crate::judge(&pedantic(4), &pedantic(5), None, Vec::new());
        assert!(!passed);
        assert_eq!(
            lines,
            [
                "module crate: pedantic_warnings: the record 5 stands above the measured 4 (-1); \
                 lower the record to what the tree measures"
            ]
        );
    }

    #[test]
    fn the_check_reads_the_lines_record_with_against() {
        let (lines, passed) = crate::judge(
            &pedantic(6),
            &pedantic(6),
            Some(&pedantic(5).totals()),
            Vec::new(),
        );
        assert!(!passed);
        assert_eq!(lines, ["recorded baseline: pedantic_warnings: 6 > 5 (+1)"]);
        let (lines, passed) = crate::judge(
            &pedantic(5),
            &pedantic(5),
            Some(&pedantic(5).totals()),
            Vec::new(),
        );
        assert!(passed);
        assert_eq!(lines, [crate::PASSED]);
        assert!(
            crate::PASSED.contains("stand at the record"),
            "{}",
            crate::PASSED
        );
    }

    /// A tree with a file of `lines` lines in the module `util`, measured as `run` measures its
    /// sources: the record, and the hard-limit failures `run` derives from its details.
    fn tree_with_a_file_of(lines: usize) -> Result<(Record, Vec<String>)> {
        let fixture = crate::test_support::fixture()?;
        let src = fixture.path.join("src");
        std::fs::write(src.join("lib.rs"), "mod util;\n")?;
        std::fs::create_dir(src.join("util"))?;
        std::fs::write(src.join("util/mod.rs"), "mod planted;\n")?;
        std::fs::write(src.join("util/planted.rs"), "// line\n".repeat(lines))?;
        let mut details = Details::default();
        let record = crate::source::measure_with_details(&fixture.path, &mut details)?;
        let hard = details.hard_limit_failures(&record.totals().metrics);
        Ok((record, hard))
    }

    /// The hole this closes: a file over 800 lines written into the record by `--record` passed
    /// `--check` after. Now the check fails and the recording writes nothing, whatever the
    /// record (or the line's record) holds, and 800 lines pass both.
    #[test]
    fn an_801_line_file_fails_the_check_and_the_recording_whatever_the_record_holds() -> Result<()>
    {
        let (measured, hard) = tree_with_a_file_of(801)?;
        assert_eq!(measured.modules["util"].metrics.files_over_800, 1);
        let expected = [
            "files_over_800: 1 > 0 (+1); a hard limit, which no record can raise",
            "files_over_800: src/util/planted.rs: 801 lines > 800",
        ];
        assert_eq!(hard, expected);
        // The record holds the measurement, and the line's record holds it too.
        let (lines, passed) =
            crate::judge(&measured, &measured, Some(&measured.totals()), hard.clone());
        assert!(!passed);
        assert_eq!(lines, expected);
        let dir = crate::test_support::folder("ratchet-hard-record")?;
        assert!(!crate::write_record(&measured, &hard, &dir)?);
        assert!(
            std::fs::read_dir(&dir)?.next().is_none(),
            "a record was written"
        );

        let (measured, hard) = tree_with_a_file_of(800)?;
        assert!(hard.is_empty(), "{hard:?}");
        let (lines, passed) = crate::judge(&measured, &measured, None, hard.clone());
        assert!(passed, "{lines:?}");
        assert!(crate::write_record(&measured, &hard, &dir)?);
        assert_eq!(Record::read(&dir)?, measured);
        std::fs::remove_dir_all(&dir)?;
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
                "pedantic_warnings.json",
                "unwrap_expect.json",
            ]
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
