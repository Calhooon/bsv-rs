//! `run_in`, the whole run but the build, over planted measurements: `--check --base` refuses
//! every total that rises against the base's own measurement, a count moved between modules
//! only when the total rises, a hard limit's site and a duplicate window above the ceiling
//! whatever the base holds, a floor lowered or removed, and a ceiling raised; a fall passes and
//! is printed. No record is read or written.

use crate::details::{Details, Diagnostic};
use crate::floors::{Floors, Kept};
use crate::model::{Metrics, MutationFloor, HARD_LIMITS};
use crate::record::Record;
use crate::{run_in, Arguments, Mode, Result, Side};
use std::path::Path;

/// The nine counters' slots of `metrics`, in the order `Metrics::counters` names them.
fn slot(metrics: &mut Metrics, index: usize) -> &mut usize {
    match index {
        0 => &mut metrics.files_over_800,
        1 => &mut metrics.unwrap_expect_no_allowance,
        2 => &mut metrics.unwrap_expect_allowed,
        3 => &mut metrics.functions_over_60,
        4 => &mut metrics.cognitive_complexity_over_25,
        5 => &mut metrics.missing_docs,
        6 => &mut metrics.duplicate_windows_40,
        7 => &mut metrics.pedantic_no_allowance,
        _ => &mut metrics.pedantic_allowed,
    }
}

/// The modules `auth` and `wallet`, each counter at 10 in each (those of `HARD_LIMITS` at 0), then
/// `edit` applied; and the details that agree with it, a site per count.
fn measured(edit: impl FnOnce(&mut Record)) -> (Record, Details) {
    let mut record = Record::default();
    for module in ["auth", "wallet"] {
        let metrics = &mut record.module(module).metrics;
        for (index, (name, _)) in Metrics::default().counters().into_iter().enumerate() {
            *slot(metrics, index) = if HARD_LIMITS.contains(&name) { 0 } else { 10 };
        }
    }
    edit(&mut record);
    let totals = record.totals().metrics;
    let site = |lint: &str, line: usize| Diagnostic {
        lint: lint.into(),
        file: "src/auth/planted.rs".into(),
        line,
        column: 1,
        message: "planted".into(),
    };
    let sites = |lint: &str, count: usize| (1..=count).map(|line| site(lint, line)).collect();
    let details = Details {
        cognitive_complexity_over_25: sites(
            "clippy::cognitive_complexity",
            totals.cognitive_complexity_over_25,
        ),
        missing_docs: sites("missing_docs", totals.missing_docs),
        files_over_800: (0..totals.files_over_800)
            .map(|index| crate::model::LargeFile {
                path: format!("src/auth/big{index}.rs"),
                lines: 801,
            })
            .collect(),
        functions_over_60: (1..=totals.functions_over_60)
            .map(|line| crate::details::Function {
                path: "src/auth/planted.rs".into(),
                name: format!("long{line}"),
                line,
                lines: 61,
            })
            .collect(),
        ..Details::default()
    };
    (record, details)
}

fn floors(percent: u32) -> Floors {
    Floors::from([(
        "src/auth/a.rs".to_string(),
        MutationFloor {
            percent,
            issue: "https://github.com/Calhooon/bsv-rs/issues/602".into(),
        },
    )])
}

/// The limits a commit keeps: `mutation_floors`, and the ceiling at the unedited tree's count.
fn kept(mutation_floors: Floors) -> Kept {
    Kept {
        mutation_floors,
        duplicate_ceiling: Some(20),
    }
}

/// `by_base_kept` with the head's floors `head_floors` and the ceiling unmoved.
fn by_base(head: impl FnOnce(&mut Record), head_floors: Floors) -> Result<(bool, String)> {
    by_base_kept(head, kept(head_floors))
}

/// `--check --base BASE` with the head measured as `head` (its limits `head_kept`) and the base
/// as the unedited tree (its floors at 80%, its ceiling at its count): the verdict and the lines
/// printed into the summary file. No record is read or written: the folder is empty before and
/// after.
fn by_base_kept(head: impl FnOnce(&mut Record), head_kept: Kept) -> Result<(bool, String)> {
    let root = crate::test_support::folder("ratchet-base")?;
    let summary = crate::test_support::folder("ratchet-summary")?.join("summary.md");
    let arguments = Arguments {
        mode: Mode::Check,
        revision: None,
        base: Some("BASE".into()),
        details: None,
        summary: Some(summary.clone()),
    };
    let mut head = Some(head);
    let mut asked = Vec::new();
    let passed = run_in(
        arguments,
        &root,
        &root,
        |measured_root: &Path, revision| {
            assert_eq!(measured_root, root.as_path());
            asked.push(revision.map(str::to_string));
            Ok(match (revision, head.take()) {
                (None, Some(edit)) => measured(edit),
                _ => measured(|_| {}),
            })
        },
        |_, side| {
            Ok(match side {
                Side::Head(None) => head_kept.clone(),
                Side::Base("BASE") => kept(floors(80)),
                _ => unreachable!("no other limits are read"),
            })
        },
    )?;
    assert_eq!(asked, [None, Some("BASE".to_string())]);
    assert!(
        std::fs::read_dir(&root)?.next().is_none(),
        "a file was written into the checkout"
    );
    let words = std::fs::read_to_string(&summary)?;
    std::fs::remove_dir_all(&root)?;
    std::fs::remove_dir_all(summary.parent().ok_or("no folder")?)?;
    Ok((passed, words))
}

#[test]
fn a_rise_of_each_counter_in_one_module_fails_against_the_base() -> Result<()> {
    for index in 0..9 {
        let name = Metrics::default().counters()[index].0;
        let (passed, words) = by_base(
            |r| *slot(&mut r.module("wallet").metrics, index) += 1,
            floors(80),
        )?;
        assert!(!passed, "{name}: a rise passed");
        let total = if HARD_LIMITS.contains(&name) { 0 } else { 20 };
        assert!(
            words.contains(&format!(
                "against the base BASE: {name}: {} > {total} (+1)",
                total + 1
            )),
            "{name}: {words}"
        );
        assert!(
            words.contains(&format!("| {name} | {total} | {} | +1 |", total + 1)),
            "{words}"
        );
    }
    Ok(())
}

#[test]
fn a_count_moved_between_modules_passes_and_a_higher_total_fails() -> Result<()> {
    let (passed, words) = by_base(
        |r| {
            r.module("auth").metrics.pedantic_allowed -= 3;
            r.module("wallet").metrics.pedantic_allowed += 3;
        },
        floors(80),
    )?;
    assert!(passed, "{words}");
    let (passed, words) = by_base(
        |r| {
            r.module("auth").metrics.pedantic_allowed -= 3;
            r.module("wallet").metrics.pedantic_allowed += 4;
        },
        floors(80),
    )?;
    assert!(!passed);
    assert!(words.contains("pedantic_allowed: 21 > 20 (+1)"), "{words}");
    Ok(())
}

#[test]
fn a_site_of_each_hard_limit_fails_whatever_the_base_holds() -> Result<()> {
    for plant in HARD_LIMITS {
        let index = Metrics::default()
            .counters()
            .iter()
            .position(|(name, _)| *name == plant)
            .ok_or("no such counter")?;
        let (passed, words) = by_base(
            |r| *slot(&mut r.module("auth").metrics, index) = 1,
            floors(80),
        )?;
        assert!(!passed, "{plant}");
        assert!(words.contains("a hard limit"), "{plant}: {words}");
    }
    Ok(())
}

#[test]
fn a_mutation_floor_lowered_or_removed_fails_and_a_raised_one_passes() -> Result<()> {
    let (passed, words) = by_base(|_| {}, floors(79))?;
    assert!(!passed);
    assert!(
        words.contains("mutation floor lowered: src/auth/a.rs: 79% < 80%"),
        "{words}"
    );
    let (passed, words) = by_base(|_| {}, Floors::new())?;
    assert!(!passed);
    assert!(
        words.contains("mutation floor removed: src/auth/a.rs was 80%"),
        "{words}"
    );
    assert!(by_base(|_| {}, floors(81))?.0);
    Ok(())
}

/// The run itself judges the ceiling: a window above it, a ceiling raised to let that window in
/// and a ceiling taken out each fail; a ceiling lowered with its count passes.
#[test]
fn a_window_above_the_ceiling_or_a_ceiling_raised_or_removed_fails_1332() -> Result<()> {
    let run = |count: usize, ceiling: Option<usize>| {
        by_base_kept(
            |r| r.module("wallet").metrics.duplicate_windows_40 = count - 10,
            Kept {
                mutation_floors: floors(80),
                duplicate_ceiling: ceiling,
            },
        )
    };
    for (count, ceiling, words) in [
        (
            21,
            Some(20),
            "duplicate_windows_40: 21 > 20 (+1); the ceiling",
        ),
        (20, Some(21), "duplicate ceiling raised: 21 > 20 (+1;"),
        (20, None, "records no `duplicate_windows_40_ceiling`"),
    ] {
        let (passed, said) = run(count, ceiling)?;
        assert!(!passed, "{count} under {ceiling:?} passed");
        assert!(said.contains(words), "{said}");
    }
    let (passed, said) = run(19, Some(19))?;
    assert!(passed, "{said}");
    assert!(
        said.contains("| duplicate_windows_40, the ceiling | 20 | 19 | |"),
        "{said}"
    );
    Ok(())
}

#[test]
fn a_fall_passes_and_is_printed_with_no_file_written() -> Result<()> {
    let (passed, words) = by_base(
        |r| r.module("auth").metrics.pedantic_allowed -= 2,
        floors(80),
    )?;
    assert!(passed, "{words}");
    assert!(
        words.contains("pedantic_allowed: 20 at the base BASE, 18 here (-2)"),
        "{words}"
    );
    assert!(
        words.contains("| pedantic_allowed | 20 | 18 | -2 |"),
        "{words}"
    );
    assert!(words.starts_with("### ratchet: passed"), "{words}");
    let (passed, words) = by_base(|_| {}, floors(80))?;
    assert!(passed, "{words}");
    Ok(())
}

#[test]
fn with_no_base_the_hard_limits_the_ceiling_and_the_floors_are_judged() -> Result<()> {
    let run = |missing_docs: usize, ceiling: Option<usize>| -> Result<bool> {
        let root = crate::test_support::folder("ratchet-no-base")?;
        let arguments = Arguments {
            mode: Mode::Check,
            revision: None,
            base: None,
            details: None,
            summary: None,
        };
        let passed = run_in(
            arguments,
            &root,
            &root,
            |_: &Path, revision| {
                assert!(revision.is_none(), "a base was measured");
                Ok(measured(|r| {
                    r.module("auth").metrics.missing_docs = missing_docs
                }))
            },
            |_, side| match side {
                Side::Head(None) => Ok(Kept {
                    mutation_floors: floors(80),
                    duplicate_ceiling: ceiling,
                }),
                _ => Err("no base's limits are read".into()),
            },
        )?;
        std::fs::remove_dir_all(&root)?;
        Ok(passed)
    };
    assert!(run(0, Some(20))?);
    assert!(!run(1, Some(20))?);
    assert!(!run(0, Some(19))?, "a count above the ceiling passed");
    assert!(!run(0, None)?, "a head with no ceiling passed");
    // A file of limits out of its form at the head stops the run before any build.
    let root = crate::test_support::folder("ratchet-bad-floors")?;
    std::fs::create_dir_all(root.join("docs/ratchets"))?;
    std::fs::write(
        root.join(crate::floors::FILE),
        r#"{"duplicate_windows_40_across_modules": 1}"#,
    )?;
    let arguments = Arguments {
        mode: Mode::Check,
        revision: None,
        base: None,
        details: None,
        summary: None,
    };
    let refused = run_in(
        arguments,
        &root,
        &root,
        |_: &Path, _| Err("measured".into()),
        crate::read_kept,
    );
    let words = refused.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(words.contains("unknown field"), "{words}");
    std::fs::remove_dir_all(&root)?;
    Ok(())
}

/// A tree whose `src/lib.rs` holds one function of `lines` lines, braces included, measured by
/// the source walk: `--check` with no base, then against a base that holds the same function.
/// Whether each passes, and the words of the second.
fn a_function_of(lines: usize) -> Result<(bool, bool, String)> {
    let fixture = crate::test_support::fixture()?;
    let body = "\n".repeat(lines - 2);
    std::fs::write(
        fixture.path.join("src/lib.rs"),
        format!("pub fn planted() {{\n{body}}}\n"),
    )?;
    let measure = |root: &Path, _: Option<&str>| {
        let mut details = Details::default();
        let record = crate::source::measure_with_details(
            root,
            &crate::allowances::Allowances::read(root)?,
            &mut details,
        )?;
        Ok((record, details))
    };
    let mut verdicts = Vec::new();
    let summary = crate::test_support::folder("ratchet-summary")?.join("summary.md");
    for base in [None, Some("BASE".to_string())] {
        let arguments = Arguments {
            mode: Mode::Check,
            revision: None,
            base,
            details: None,
            summary: Some(summary.clone()),
        };
        verdicts.push(run_in(
            arguments,
            &fixture.path,
            &fixture.path,
            measure,
            |_, _| Ok(kept(Floors::new())),
        )?);
    }
    let words = std::fs::read_to_string(&summary)?;
    std::fs::remove_dir_all(&fixture.path)?;
    std::fs::remove_dir_all(summary.parent().ok_or("no folder")?)?;
    Ok((verdicts[0], verdicts[1], words))
}

/// A function of 61 lines, counted by the source walk over a real tree, fails with no base and
/// under a base that holds it, named by its path, name, line and length; one of 60 passes both.
#[test]
fn a_61_line_function_fails_whatever_the_base_holds() -> Result<()> {
    let (alone, by_base, words) = a_function_of(61)?;
    assert!(!alone, "{words}");
    assert!(!by_base, "{words}");
    assert!(
        words.contains(
            "functions_over_60: 1 > 0 (+1); a hard limit, held at 0 whatever the base holds"
        ),
        "{words}"
    );
    assert!(
        words.contains("functions_over_60: src/lib.rs:1: planted: 61 lines > 60"),
        "{words}"
    );
    let (alone, by_base, words) = a_function_of(60)?;
    assert!(alone && by_base, "{words}");
    assert!(!words.contains("functions_over_60:"), "{words}");
    Ok(())
}
