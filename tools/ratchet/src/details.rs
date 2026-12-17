//! The sites behind each counter, written by `--details <dir>`.
//!
//! Every counter of the snapshot is a count of sites; this module holds the sites as the
//! measurement found them and writes one JSON file per counter. The lists are collected beside
//! the counts, by the same walks, and never feed them: a measurement with `--details` prints
//! the same snapshot as one without. Before anything is written each list's length is compared
//! with its counter, and a difference is a tool error (exit 2), so a list that drops, repeats or
//! adds a site cannot be written.
//!
//! What the lists do NOT prove: that a site is a defect (a pedantic warning is the lint's
//! claim), nor that two sites in two trees are the same site (a line moves when code above it
//! moves; the per-lint cell check reads (lint, file) cells for that reason, never lines).

use crate::model::{LargeFile, Metrics, Snapshot, HARD_LIMITS};
use crate::Result;
use serde::Serialize;
use std::path::Path;

/// A function whose body spans more than 60 physical lines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Function {
    pub path: String,
    pub name: String,
    pub line: usize,
    pub lines: usize,
}

/// One counted `unwrap` or `expect` call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Call {
    pub path: String,
    pub line: usize,
    pub call: String,
}

/// One excess 40-token window: where it starts, and where its earliest occurrence starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Repeat {
    pub path: String,
    pub line: usize,
    pub first_path: String,
    pub first_line: usize,
}

/// One distinct compiler diagnostic, at its first primary span.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Diagnostic {
    pub lint: String,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct Details {
    pub files_over_800: Vec<LargeFile>,
    pub functions_over_60: Vec<Function>,
    pub unwrap_expect_no_allowance: Vec<Call>,
    pub unwrap_expect_allowed: Vec<Call>,
    pub duplicate_windows_40: Vec<Repeat>,
    pub pedantic_no_allowance: Vec<Diagnostic>,
    pub pedantic_allowed: Vec<Diagnostic>,
    pub cognitive_complexity_over_25: Vec<Diagnostic>,
    pub missing_docs: Vec<Diagnostic>,
}

impl Details {
    /// Each list's length against its counter; every difference named.
    pub fn disagreements(&self, metrics: &Metrics) -> Vec<String> {
        let pairs = [
            (
                "files_over_800",
                self.files_over_800.len(),
                metrics.files_over_800,
            ),
            (
                "functions_over_60",
                self.functions_over_60.len(),
                metrics.functions_over_60,
            ),
            (
                "unwrap_expect_no_allowance",
                self.unwrap_expect_no_allowance.len(),
                metrics.unwrap_expect_no_allowance,
            ),
            (
                "unwrap_expect_allowed",
                self.unwrap_expect_allowed.len(),
                metrics.unwrap_expect_allowed,
            ),
            (
                "duplicate_windows_40",
                self.duplicate_windows_40.len(),
                metrics.duplicate_windows_40,
            ),
            (
                "pedantic_no_allowance",
                self.pedantic_no_allowance.len(),
                metrics.pedantic_no_allowance,
            ),
            (
                "pedantic_allowed",
                self.pedantic_allowed.len(),
                metrics.pedantic_allowed,
            ),
            (
                "cognitive_complexity_over_25",
                self.cognitive_complexity_over_25.len(),
                metrics.cognitive_complexity_over_25,
            ),
            (
                "missing_docs",
                self.missing_docs.len(),
                metrics.missing_docs,
            ),
        ];
        pairs
            .into_iter()
            .filter(|(_, listed, counted)| listed != counted)
            .map(|(name, listed, counted)| {
                format!("details: {name} lists {listed} sites but counts {counted}")
            })
            .collect()
    }

    /// One `<counter>.json` per counter in `dir`, after the lengths are checked.
    pub fn write(&self, dir: &Path, snapshot: &Snapshot) -> Result<()> {
        let disagreements = self.disagreements(&snapshot.metrics);
        if !disagreements.is_empty() {
            return Err(disagreements.join("\n").into());
        }
        let write = |name: &str, value: serde_json::Value| -> Result<()> {
            let text = serde_json::to_string_pretty(&value)? + "\n";
            std::fs::write(dir.join(format!("{name}.json")), text)?;
            Ok(())
        };
        write(
            "files_over_800",
            serde_json::to_value(&self.files_over_800)?,
        )?;
        write(
            "functions_over_60",
            serde_json::to_value(&self.functions_over_60)?,
        )?;
        write(
            "unwrap_expect_no_allowance",
            serde_json::to_value(&self.unwrap_expect_no_allowance)?,
        )?;
        write(
            "unwrap_expect_allowed",
            serde_json::to_value(&self.unwrap_expect_allowed)?,
        )?;
        write(
            "duplicate_windows_40",
            serde_json::to_value(&self.duplicate_windows_40)?,
        )?;
        write(
            "pedantic_no_allowance",
            serde_json::to_value(&self.pedantic_no_allowance)?,
        )?;
        write(
            "pedantic_allowed",
            serde_json::to_value(&self.pedantic_allowed)?,
        )?;
        write(
            "cognitive_complexity_over_25",
            serde_json::to_value(&self.cognitive_complexity_over_25)?,
        )?;
        write("missing_docs", serde_json::to_value(&self.missing_docs)?)?;
        Ok(())
    }

    /// The refusal of a counter on the hard list (`HARD_LIMITS`) above 0 in `metrics`: for each
    /// such counter its count, then each of its sites by path and line. Read from the count, so
    /// a count with no site listed is refused too. Empty when every hard counter reads 0.
    pub fn hard_limit_failures(&self, metrics: &Metrics) -> Vec<String> {
        let mut failures = Vec::new();
        for (name, count) in metrics.counters() {
            if count == 0 || !HARD_LIMITS.contains(&name) {
                continue;
            }
            failures.push(format!(
                "{name}: {count} > 0 (+{count}); a hard limit, held at 0 whatever the base holds"
            ));
            failures.extend(
                self.hard_sites(name)
                    .into_iter()
                    .map(|site| format!("{name}: {site}")),
            );
        }
        failures
    }

    /// The sites of the hard counter `name`, each by its path and line.
    fn hard_sites(&self, name: &str) -> Vec<String> {
        let diagnostics = |sites: &[Diagnostic]| {
            sites
                .iter()
                .map(|site| {
                    format!(
                        "{}:{}:{}: {}: {}",
                        site.file, site.line, site.column, site.lint, site.message
                    )
                })
                .collect()
        };
        match name {
            "files_over_800" => self
                .files_over_800
                .iter()
                .map(|file| format!("{}: {} lines > 800", file.path, file.lines))
                .collect(),
            "functions_over_60" => self
                .functions_over_60
                .iter()
                .map(|function| {
                    format!(
                        "{}:{}: {}: {} lines > 60",
                        function.path, function.line, function.name, function.lines
                    )
                })
                .collect(),
            "unwrap_expect_no_allowance" => self
                .unwrap_expect_no_allowance
                .iter()
                .map(|call| {
                    format!(
                        "{}:{}: {} under no allowance that states its reason",
                        call.path, call.line, call.call
                    )
                })
                .collect(),
            "cognitive_complexity_over_25" => diagnostics(&self.cognitive_complexity_over_25),
            "pedantic_no_allowance" => diagnostics(&self.pedantic_no_allowance),
            "missing_docs" => diagnostics(&self.missing_docs),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_shorter_or_longer_than_its_counter_is_refused_before_writing() -> Result<()> {
        let dir = crate::test_support::folder("ratchet-details")?;
        let mut snapshot = Snapshot::new();
        let mut details = Details::default();
        snapshot.metrics.unwrap_expect_allowed = 1;
        let refused = details.write(&dir, &snapshot);
        assert!(refused.is_err(), "a missing site was written");
        assert!(
            std::fs::read_dir(&dir)?.next().is_none(),
            "a file was written"
        );
        details.unwrap_expect_allowed.push(Call {
            path: "src/lib.rs".into(),
            line: 1,
            call: "unwrap".into(),
        });
        details.write(&dir, &snapshot)?;
        details
            .unwrap_expect_allowed
            .push(details.unwrap_expect_allowed[0].clone());
        assert!(
            details.write(&dir, &snapshot).is_err(),
            "a repeated site was written"
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }

    /// Details holding one site of every counter, with `metrics` counting each.
    fn one_site_each() -> (Details, Metrics) {
        let diagnostic = |lint: &str| Diagnostic {
            lint: lint.into(),
            file: "src/a.rs".into(),
            line: 3,
            column: 1,
            message: "words".into(),
        };
        let details = Details {
            files_over_800: vec![LargeFile {
                path: "src/a.rs".into(),
                lines: 801,
            }],
            functions_over_60: vec![Function {
                path: "src/a.rs".into(),
                name: "f".into(),
                line: 1,
                lines: 61,
            }],
            unwrap_expect_no_allowance: vec![Call {
                path: "src/a.rs".into(),
                line: 2,
                call: "unwrap".into(),
            }],
            unwrap_expect_allowed: vec![Call {
                path: "src/a.rs".into(),
                line: 5,
                call: "expect".into(),
            }],
            duplicate_windows_40: vec![Repeat {
                path: "src/a.rs".into(),
                line: 4,
                first_path: "src/b.rs".into(),
                first_line: 1,
            }],
            pedantic_no_allowance: vec![diagnostic("clippy::cast_sign_loss")],
            pedantic_allowed: vec![diagnostic("clippy::wildcard_imports")],
            cognitive_complexity_over_25: vec![diagnostic("clippy::cognitive_complexity")],
            missing_docs: vec![diagnostic("missing_docs")],
        };
        let metrics = Metrics {
            files_over_800: 1,
            unwrap_expect_no_allowance: 1,
            unwrap_expect_allowed: 1,
            functions_over_60: 1,
            cognitive_complexity_over_25: 1,
            missing_docs: 1,
            duplicate_windows_40: 1,
            pedantic_no_allowance: 1,
            pedantic_allowed: 1,
        };
        assert!(details.disagreements(&metrics).is_empty());
        (details, metrics)
    }

    /// Each counter of the hard list is refused by its count and named by its site; a counter
    /// off the list is not refused here (`--check --base` holds it).
    #[test]
    fn a_hard_counter_above_zero_is_refused_naming_each_site() {
        let (details, metrics) = one_site_each();
        let failures = details.hard_limit_failures(&metrics);
        for name in HARD_LIMITS {
            let words: Vec<&String> = failures
                .iter()
                .filter(|line| line.starts_with(&format!("{name}: ")))
                .collect();
            assert_eq!(words.len(), 2, "{name}: count and site: {failures:?}");
            assert_eq!(
                *words[0],
                format!("{name}: 1 > 0 (+1); a hard limit, held at 0 whatever the base holds")
            );
            assert!(words[1].contains("src/a.rs"), "{}", words[1]);
        }
        assert_eq!(failures.len(), 2 * HARD_LIMITS.len(), "{failures:?}");
        assert!(details.hard_limit_failures(&Metrics::default()).is_empty());
    }

    /// A count with no site listed (a walk that dropped it) is still refused by its count.
    #[test]
    fn a_hard_count_without_its_site_is_refused_by_the_count() {
        let metrics = Metrics {
            missing_docs: 2,
            ..Metrics::default()
        };
        assert_eq!(
            Details::default().hard_limit_failures(&metrics),
            ["missing_docs: 2 > 0 (+2); a hard limit, held at 0 whatever the base holds"]
        );
    }
}
