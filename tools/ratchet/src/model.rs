use crate::{Result, TOOLCHAIN};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub files_over_800: usize,
    pub unwrap_expect: usize,
    pub functions_over_60: usize,
    pub cognitive_complexity_over_25: usize,
    pub missing_docs: usize,
    pub duplicate_windows_40: usize,
    pub pedantic_warnings: usize,
}

impl Metrics {
    fn counters(&self) -> [(&'static str, usize); 7] {
        [
            ("files_over_800", self.files_over_800),
            ("unwrap_expect", self.unwrap_expect),
            ("functions_over_60", self.functions_over_60),
            (
                "cognitive_complexity_over_25",
                self.cognitive_complexity_over_25,
            ),
            ("missing_docs", self.missing_docs),
            ("duplicate_windows_40", self.duplicate_windows_40),
            ("pedantic_warnings", self.pedantic_warnings),
        ]
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LargeFile {
    pub path: String,
    pub lines: usize,
}

/// A file's mutation floor outside the gate paths (#602): the measured
/// percentage caught, rounded down, and the issue that raises it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MutationFloor {
    pub percent: u32,
    pub issue: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema: u32,
    pub source_commit: String,
    pub toolchain: String,
    pub metrics: Metrics,
    pub files_over_800: Vec<LargeFile>,
    /// Read by the nightly's score job; never measured, so `--record` carries
    /// the recorded member over unchanged and `--against` refuses a lowered one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mutation_floors: BTreeMap<String, MutationFloor>,
}

impl Snapshot {
    pub fn new(commit: &str) -> Self {
        Self {
            schema: 1,
            source_commit: commit.into(),
            toolchain: TOOLCHAIN.into(),
            metrics: Metrics::default(),
            files_over_800: Vec::new(),
            mutation_floors: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != 1 || self.toolchain != TOOLCHAIN {
            return Err("baseline schema/toolchain differs; review the measurement change".into());
        }
        if self.source_commit.len() != 40
            || !self
                .source_commit
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            || self.metrics.files_over_800 != self.files_over_800.len()
            || self.files_over_800.iter().any(|file| {
                file.lines <= 800 || !file.path.starts_with("src/") || !file.path.ends_with(".rs")
            })
            || self
                .files_over_800
                .windows(2)
                .any(|pair| pair[0].path >= pair[1].path)
        {
            return Err("invalid baseline provenance or oversized-file inventory".into());
        }
        if self.mutation_floors.iter().any(|(path, floor)| {
            floor.percent > 100
                || !path.starts_with("src/")
                || !path.ends_with(".rs")
                || !floor
                    .issue
                    .starts_with("https://github.com/Calhooon/bsv-rs/issues/")
        }) {
            return Err("invalid mutation floor: a src/**.rs path, 0 to 100, an issue URL".into());
        }
        Ok(())
    }

    /// Every floor of `base` this record lowers or removes (#602); a raised
    /// floor or a new entry passes.
    pub fn lowered_floors(&self, base: &Self) -> Vec<String> {
        let mut failures = Vec::new();
        for (path, old) in &base.mutation_floors {
            match self.mutation_floors.get(path) {
                None => failures.push(format!(
                    "mutation floor removed: {path} was {}% (a floor is never lowered)",
                    old.percent
                )),
                Some(new) if new.percent < old.percent => failures.push(format!(
                    "mutation floor lowered: {path}: {}% < {}% (-{}; a floor is never lowered)",
                    new.percent,
                    old.percent,
                    old.percent - new.percent
                )),
                Some(_) => {}
            }
        }
        failures
    }

    /// Every counter, and every oversized file, whose record in `record` stands above what
    /// `self` (the measurement) reads. The record holds what the tree measures: room under it
    /// would let a counter grow back unseen, so room is refused as an increase is.
    pub fn room(&self, record: &Self) -> Vec<String> {
        let mut failures = Vec::new();
        for ((name, measured), (_, recorded)) in self
            .metrics
            .counters()
            .into_iter()
            .zip(record.metrics.counters())
        {
            if recorded > measured {
                failures.push(format!(
                    "{name}: the record {recorded} stands above the measured {measured} \
                     (-{}); lower the record to what the tree measures",
                    recorded - measured
                ));
            }
        }
        for old in &record.files_over_800 {
            let measured = self
                .files_over_800
                .iter()
                .find(|file| file.path == old.path)
                .map(|file| file.lines);
            match measured {
                Some(lines) if lines >= old.lines => {}
                Some(lines) => failures.push(format!(
                    "{}: the record {} lines stands above the measured {lines} (-{}); lower \
                     the record to what the tree measures",
                    old.path,
                    old.lines,
                    old.lines - lines
                )),
                None => failures.push(format!(
                    "{}: the record {} lines stands above the measured 800 or fewer; lower \
                     the record to what the tree measures",
                    old.path, old.lines
                )),
            }
        }
        failures
    }

    /// The verdict of `--check`: the measurement `self` against `record` (no increase and no
    /// room), and with `--against`, `record` against the line's `previous` record (no counter
    /// raised, no floor lowered). Empty when the check passes.
    pub fn verdict(&self, record: &Self, previous: Option<&Self>) -> Vec<String> {
        let mut failures = self.increases(record);
        failures.extend(self.room(record));
        if let Some(previous) = previous {
            failures.extend(
                record
                    .increases(previous)
                    .into_iter()
                    .chain(record.lowered_floors(previous))
                    .map(|failure| format!("recorded baseline: {failure}")),
            );
        }
        failures
    }

    pub fn increases(&self, baseline: &Self) -> Vec<String> {
        let mut failures = Vec::new();
        for ((name, current), (_, limit)) in self
            .metrics
            .counters()
            .into_iter()
            .zip(baseline.metrics.counters())
        {
            if current > limit {
                failures.push(format!(
                    "{name}: {current} > {limit} (+{})",
                    current - limit
                ));
            }
        }
        for file in &self.files_over_800 {
            let limit = baseline
                .files_over_800
                .iter()
                .find(|old| old.path == file.path)
                .map_or(800, |old| old.lines);
            if file.lines > limit {
                failures.push(format!(
                    "{}: {} lines > {limit} (+{})",
                    file.path,
                    file.lines,
                    file.lines - limit
                ));
            }
        }
        failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_counter_and_each_file_has_an_independent_limit() {
        let mut current = Snapshot::new(&"a".repeat(40));
        current.metrics = Metrics {
            files_over_800: 1,
            unwrap_expect: 1,
            functions_over_60: 1,
            cognitive_complexity_over_25: 1,
            missing_docs: 1,
            duplicate_windows_40: 1,
            pedantic_warnings: 1,
        };
        current.files_over_800.push(LargeFile {
            path: "src/example.rs".into(),
            lines: 801,
        });
        let baseline = Snapshot::new(&"a".repeat(40));
        let failures = current.increases(&baseline);
        assert_eq!(failures.len(), 8);
        assert!(failures.iter().all(|failure| failure.ends_with("(+1)")));
        assert!(baseline.increases(&current).is_empty());
        assert!(current.increases(&current).is_empty());
    }

    #[test]
    fn replacing_an_oversized_file_cannot_hide_behind_a_flat_count() {
        let mut baseline = Snapshot::new(&"a".repeat(40));
        baseline.metrics.files_over_800 = 1;
        baseline.files_over_800.push(LargeFile {
            path: "src/old.rs".into(),
            lines: 900,
        });
        let mut current = Snapshot::new(&"a".repeat(40));
        current.metrics.files_over_800 = 1;
        current.files_over_800.push(LargeFile {
            path: "src/new.rs".into(),
            lines: 850,
        });
        assert_eq!(
            current.increases(&baseline),
            ["src/new.rs: 850 lines > 800 (+50)"]
        );
    }

    /// A snapshot whose counter `index` (in the order `counters` gives) reads `value`, every
    /// other counter 0; `files_over_800` comes with as many oversized files as it counts.
    fn one_counter(index: usize, value: usize) -> Snapshot {
        let mut snapshot = Snapshot::new(&"a".repeat(40));
        let metrics = &mut snapshot.metrics;
        let slot = [
            &mut metrics.files_over_800,
            &mut metrics.unwrap_expect,
            &mut metrics.functions_over_60,
            &mut metrics.cognitive_complexity_over_25,
            &mut metrics.missing_docs,
            &mut metrics.duplicate_windows_40,
            &mut metrics.pedantic_warnings,
        ];
        *slot.into_iter().nth(index).expect("seven counters") = value;
        if index == 0 {
            snapshot.files_over_800 = (0..value)
                .map(|n| LargeFile {
                    path: format!("src/file_{n}.rs"),
                    lines: 900,
                })
                .collect();
        }
        snapshot
    }

    #[test]
    fn a_record_one_above_the_measurement_is_refused_for_every_counter() {
        for index in 0..7 {
            let measured = one_counter(index, 5);
            let record = one_counter(index, 6);
            let name = measured.metrics.counters()[index].0;
            let failures = measured.verdict(&record, None);
            let expected = format!(
                "{name}: the record 6 stands above the measured 5 (-1); lower the record to \
                 what the tree measures"
            );
            assert!(failures.contains(&expected), "{name}: {failures:?}");
            // An oversized file the record lists and the tree no longer holds is named too.
            let files = usize::from(index == 0);
            assert_eq!(failures.len(), 1 + files, "{name}: {failures:?}");
        }
    }

    #[test]
    fn a_record_equal_to_the_measurement_passes_for_every_counter() {
        for index in 0..7 {
            let measured = one_counter(index, 5);
            let record = one_counter(index, 5);
            assert!(measured.verdict(&record, None).is_empty(), "{index}");
            assert!(
                measured.verdict(&record, Some(&record)).is_empty(),
                "{index}"
            );
        }
    }

    #[test]
    fn a_measurement_above_the_record_is_refused_as_before_for_every_counter() {
        for index in 0..7 {
            let measured = one_counter(index, 6);
            let record = one_counter(index, 5);
            let name = measured.metrics.counters()[index].0;
            let failures = measured.verdict(&record, None);
            assert!(
                failures.contains(&format!("{name}: 6 > 5 (+1)")),
                "{name}: {failures:?}"
            );
            assert!(
                failures
                    .iter()
                    .all(|failure| !failure.contains("stands above")),
                "{name}: {failures:?}"
            );
        }
    }

    #[test]
    fn a_file_recorded_above_its_measured_lines_is_refused() {
        let mut record = Snapshot::new(&"a".repeat(40));
        record.metrics.files_over_800 = 1;
        record.files_over_800.push(LargeFile {
            path: "src/big.rs".into(),
            lines: 900,
        });
        let mut measured = Snapshot::new(&"a".repeat(40));
        measured.metrics.files_over_800 = 1;
        measured.files_over_800.push(LargeFile {
            path: "src/big.rs".into(),
            lines: 899,
        });
        assert_eq!(
            measured.verdict(&record, None),
            [
                "src/big.rs: the record 900 lines stands above the measured 899 (-1); lower the \
              record to what the tree measures"
            ]
        );
        measured.files_over_800[0].lines = 900;
        assert!(measured.verdict(&record, None).is_empty());
    }

    #[test]
    fn the_check_against_the_line_keeps_its_rule_and_refuses_the_same_room() {
        let line = one_counter(6, 5);
        // A record raised above the line's is refused against the line, and as room.
        let measured = one_counter(6, 5);
        let raised = one_counter(6, 6);
        let failures = measured.verdict(&raised, Some(&line));
        assert!(
            failures.contains(&"recorded baseline: pedantic_warnings: 6 > 5 (+1)".to_string()),
            "{failures:?}"
        );
        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("stands above")),
            "{failures:?}"
        );
        // A tree that fell under a record the line already held is refused for its room.
        let fallen = one_counter(6, 4);
        let failures = fallen.verdict(&line, Some(&line));
        assert_eq!(
            failures,
            [
                "pedantic_warnings: the record 5 stands above the measured 4 (-1); lower the \
              record to what the tree measures"
            ]
        );
        // The record lowered with the tree passes against the line.
        assert!(fallen.verdict(&fallen, Some(&line)).is_empty());
    }

    fn floors(entries: &[(&str, u32)]) -> Snapshot {
        let mut snapshot = Snapshot::new(&"a".repeat(40));
        for (path, percent) in entries {
            snapshot.mutation_floors.insert(
                (*path).into(),
                MutationFloor {
                    percent: *percent,
                    issue: "https://github.com/Calhooon/bsv-rs/issues/602".into(),
                },
            );
        }
        snapshot
    }

    #[test]
    fn a_lowered_or_removed_mutation_floor_is_refused_602() {
        let base = floors(&[
            ("src/wallet/wire/mod.rs", 60),
            ("src/wallet/wire/reader.rs", 72),
        ]);
        let lowered = floors(&[
            ("src/wallet/wire/mod.rs", 59),
            ("src/wallet/wire/reader.rs", 72),
        ]);
        assert_eq!(
            lowered.lowered_floors(&base),
            ["mutation floor lowered: src/wallet/wire/mod.rs: 59% < 60% (-1; a floor is never lowered)"]
        );
        let removed = floors(&[("src/wallet/wire/mod.rs", 60)]);
        assert_eq!(
            removed.lowered_floors(&base),
            ["mutation floor removed: src/wallet/wire/reader.rs was 72% (a floor is never lowered)"]
        );
        let raised = floors(&[
            ("src/wallet/wire/mod.rs", 61),
            ("src/wallet/wire/reader.rs", 72),
            ("src/wallet/wire/linkage.rs", 0),
        ]);
        assert!(raised.lowered_floors(&base).is_empty());
        assert!(base
            .lowered_floors(&Snapshot::new(&"a".repeat(40)))
            .is_empty());
    }

    #[test]
    fn a_record_without_floors_is_written_as_before_and_floors_round_trip() -> Result<()> {
        let empty = serde_json::to_string_pretty(&Snapshot::new(&"a".repeat(40)))?;
        assert!(!empty.contains("mutation_floors"));
        let record = floors(&[("src/wallet/wire/mod.rs", 60)]);
        let text = serde_json::to_string_pretty(&record)?;
        let read: Snapshot = serde_json::from_str(&text)?;
        read.validate()?;
        assert_eq!(read.mutation_floors["src/wallet/wire/mod.rs"].percent, 60);
        let mut bad = floors(&[("src/wallet/wire/mod.rs", 101)]);
        assert!(bad.validate().is_err());
        bad = floors(&[("docs/x.rs", 1)]);
        assert!(bad.validate().is_err());
        Ok(())
    }

    #[test]
    fn baseline_rejects_incomplete_or_inconsistent_measurements() {
        assert!(serde_json::from_str::<Metrics>("{}").is_err());
        let mut baseline = Snapshot::new(&"a".repeat(40));
        assert!(baseline.validate().is_ok());
        baseline.metrics.files_over_800 = 1;
        assert!(baseline.validate().is_err());
    }
}
