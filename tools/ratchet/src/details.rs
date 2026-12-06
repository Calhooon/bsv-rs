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

use crate::model::{Metrics, Snapshot};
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
    pub functions_over_60: Vec<Function>,
    pub unwrap_expect: Vec<Call>,
    pub duplicate_windows_40: Vec<Repeat>,
    pub pedantic_warnings: Vec<Diagnostic>,
    pub cognitive_complexity_over_25: Vec<Diagnostic>,
    pub missing_docs: Vec<Diagnostic>,
}

impl Details {
    /// Each list's length against its counter; every difference named.
    pub fn disagreements(&self, metrics: &Metrics) -> Vec<String> {
        let pairs = [
            (
                "functions_over_60",
                self.functions_over_60.len(),
                metrics.functions_over_60,
            ),
            (
                "unwrap_expect",
                self.unwrap_expect.len(),
                metrics.unwrap_expect,
            ),
            (
                "duplicate_windows_40",
                self.duplicate_windows_40.len(),
                metrics.duplicate_windows_40,
            ),
            (
                "pedantic_warnings",
                self.pedantic_warnings.len(),
                metrics.pedantic_warnings,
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
        let mut disagreements = self.disagreements(&snapshot.metrics);
        if snapshot.files_over_800.len() != snapshot.metrics.files_over_800 {
            disagreements.push(format!(
                "details: files_over_800 lists {} files but counts {}",
                snapshot.files_over_800.len(),
                snapshot.metrics.files_over_800
            ));
        }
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
            serde_json::to_value(&snapshot.files_over_800)?,
        )?;
        write(
            "functions_over_60",
            serde_json::to_value(&self.functions_over_60)?,
        )?;
        write("unwrap_expect", serde_json::to_value(&self.unwrap_expect)?)?;
        write(
            "duplicate_windows_40",
            serde_json::to_value(&self.duplicate_windows_40)?,
        )?;
        write(
            "pedantic_warnings",
            serde_json::to_value(&self.pedantic_warnings)?,
        )?;
        write(
            "cognitive_complexity_over_25",
            serde_json::to_value(&self.cognitive_complexity_over_25)?,
        )?;
        write("missing_docs", serde_json::to_value(&self.missing_docs)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_shorter_or_longer_than_its_counter_is_refused_before_writing() -> Result<()> {
        let dir = crate::test_support::folder("ratchet-details")?;
        let mut snapshot = Snapshot::new(&"a".repeat(40));
        let mut details = Details::default();
        snapshot.metrics.unwrap_expect = 1;
        let refused = details.write(&dir, &snapshot);
        assert!(refused.is_err(), "a missing site was written");
        assert!(
            std::fs::read_dir(&dir)?.next().is_none(),
            "a file was written"
        );
        details.unwrap_expect.push(Call {
            path: "src/lib.rs".into(),
            line: 1,
            call: "unwrap".into(),
        });
        details.write(&dir, &snapshot)?;
        details.unwrap_expect.push(details.unwrap_expect[0].clone());
        assert!(
            details.write(&dir, &snapshot).is_err(),
            "a repeated site was written"
        );
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
