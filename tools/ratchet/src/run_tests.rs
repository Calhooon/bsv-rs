//! `run_in`, the whole run but the build, over a planted tree in each mode: the hard limits are
//! judged by the run itself, so a site of any of them fails `--check` though the record holds it,
//! and refuses `--record` before a file is written.

use crate::details::{Details, Diagnostic};
use crate::model::HARD_LIMITS;
use crate::record::{self, Record};
use crate::{run_in, Arguments, Mode, Result};
use std::path::Path;

/// The measurement of a tree with one site of the hard limit `plant` (none for `None`): a file
/// of 801 lines measured by the source counters, or a compiler site filed as the compiler's
/// measurement files it.
fn planted(plant: Option<&str>) -> Result<(Record, Details)> {
    let fixture = crate::test_support::fixture()?;
    let src = fixture.path.join("src");
    let lines = if plant == Some("files_over_800") {
        801
    } else {
        800
    };
    std::fs::write(src.join("lib.rs"), "mod util;\n")?;
    std::fs::create_dir(src.join("util"))?;
    std::fs::write(src.join("util/mod.rs"), "mod planted;\n")?;
    std::fs::write(src.join("util/planted.rs"), "// line\n".repeat(lines))?;
    let mut details = Details::default();
    let mut record = crate::source::measure_with_details(&fixture.path, &mut details)?;
    let site = |lint: &str| Diagnostic {
        lint: lint.into(),
        file: "src/util/planted.rs".into(),
        line: 1,
        column: 1,
        message: "planted".into(),
    };
    let metrics = &mut record.module("util").metrics;
    match plant {
        Some("cognitive_complexity_over_25") => {
            metrics.cognitive_complexity_over_25 += 1;
            details
                .cognitive_complexity_over_25
                .push(site("clippy::cognitive_complexity"));
        }
        Some("missing_docs") => {
            metrics.missing_docs += 1;
            details.missing_docs.push(site("missing_docs"));
        }
        _ => {}
    }
    assert!(details.disagreements(&record.totals().metrics).is_empty());
    Ok((record, details))
}

/// `run_in` in `mode` over a checkout at a new folder whose record under `docs/ratchets/` is
/// `held` (none for `None`), measuring `plant`'s tree: the run's verdict and the files the
/// record's folder holds after it.
fn run(mode: Mode, held: Option<&Record>, plant: Option<&str>) -> Result<(bool, Vec<String>)> {
    let root = crate::test_support::folder("ratchet-run")?;
    let dir = root.join(record::DIR);
    std::fs::create_dir_all(&dir)?;
    if let Some(held) = held {
        held.write(&dir)?;
    }
    let before = files(&dir)?;
    let arguments = Arguments {
        mode,
        revision: None,
        against: None,
        details: None,
        // A recording of the working tree's sources: the folder is no Git checkout.
        uncommitted: mode == Mode::Record,
    };
    let passed = run_in(arguments, &root, &root, |measured_root: &Path, revision| {
        assert_eq!((measured_root, revision), (root.as_path(), None));
        planted(plant)
    })?;
    let after = files(&dir)?;
    std::fs::remove_dir_all(&root)?;
    if held.is_some() || !passed {
        assert_eq!(after, before, "the record's files moved");
    }
    Ok((passed, after))
}

/// Every file under `dir`, by its path from it, each with its text.
fn files(dir: &Path) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut folders = vec![dir.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder)? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
            } else {
                let name = path.strip_prefix(dir)?.display().to_string();
                found.push(format!("{name}\n{}", std::fs::read_to_string(&path)?));
            }
        }
    }
    found.sort();
    Ok(found)
}

#[test]
fn a_site_of_each_hard_limit_fails_the_run_in_check_and_record_modes() -> Result<()> {
    // The tree with no site passes both: the check against its own record, and the recording,
    // which writes the record.
    let (clean, _) = planted(None)?;
    assert_eq!(
        run(Mode::Check, Some(&clean), None)?,
        (true, files_of(&clean)?)
    );
    let (passed, written) = run(Mode::Record, None, None)?;
    assert!(passed);
    assert_eq!(written, files_of(&clean)?);

    for plant in HARD_LIMITS {
        let (measured, _) = planted(Some(plant))?;
        assert_eq!(
            measured
                .totals()
                .metrics
                .counters()
                .into_iter()
                .find(|(name, _)| *name == plant),
            Some((plant, 1)),
        );
        // The record holds the site, as `--record` once wrote it: the check still fails.
        assert!(
            !run(Mode::Check, Some(&measured), Some(plant))?.0,
            "{plant}: --check"
        );
        // The recording fails and writes nothing, over an empty folder or the clean record.
        let (passed, written) = run(Mode::Record, None, Some(plant))?;
        assert!(
            !passed && written.is_empty(),
            "{plant}: --record wrote {written:?}"
        );
        assert!(
            !run(Mode::Record, Some(&clean), Some(plant))?.0,
            "{plant}: --record"
        );
    }
    Ok(())
}

/// The files `record` writes, as `files` reads them.
fn files_of(record: &Record) -> Result<Vec<String>> {
    let dir = crate::test_support::folder("ratchet-run-files")?;
    record.write(&dir)?;
    let found = files(&dir)?;
    std::fs::remove_dir_all(&dir)?;
    Ok(found)
}
