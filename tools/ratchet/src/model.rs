use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub files_over_800: usize,
    /// The `unwrap` and `expect` calls under no allowance that states its reason: held at 0.
    pub unwrap_expect_no_allowance: usize,
    /// The `unwrap` and `expect` calls under an allowance that states its reason: only falling.
    pub unwrap_expect_allowed: usize,
    pub functions_over_60: usize,
    pub cognitive_complexity_over_25: usize,
    pub missing_docs: usize,
    pub duplicate_windows_40: usize,
    /// The pedantic sites under no allowance that states its reason: held at 0.
    pub pedantic_no_allowance: usize,
    /// The pedantic sites under an allowance that states its reason (a local attribute's, or
    /// `Cargo.toml`'s table's): only falling.
    pub pedantic_allowed: usize,
}

impl Metrics {
    /// Each counter of `other` added to this one's.
    pub fn add(&mut self, other: &Self) {
        self.files_over_800 += other.files_over_800;
        self.unwrap_expect_no_allowance += other.unwrap_expect_no_allowance;
        self.unwrap_expect_allowed += other.unwrap_expect_allowed;
        self.functions_over_60 += other.functions_over_60;
        self.cognitive_complexity_over_25 += other.cognitive_complexity_over_25;
        self.missing_docs += other.missing_docs;
        self.duplicate_windows_40 += other.duplicate_windows_40;
        self.pedantic_no_allowance += other.pedantic_no_allowance;
        self.pedantic_allowed += other.pedantic_allowed;
    }

    pub fn counters(&self) -> [(&'static str, usize); 9] {
        [
            ("files_over_800", self.files_over_800),
            (
                "unwrap_expect_no_allowance",
                self.unwrap_expect_no_allowance,
            ),
            ("unwrap_expect_allowed", self.unwrap_expect_allowed),
            ("functions_over_60", self.functions_over_60),
            (
                "cognitive_complexity_over_25",
                self.cognitive_complexity_over_25,
            ),
            ("missing_docs", self.missing_docs),
            ("duplicate_windows_40", self.duplicate_windows_40),
            ("pedantic_no_allowance", self.pedantic_no_allowance),
            ("pedantic_allowed", self.pedantic_allowed),
        ]
    }
}

/// The counters held at their target of 0: a site of any of them fails `--check`, with or
/// without a base, whatever the base holds. A counter joins this list
/// when its target is reached.
pub const HARD_LIMITS: [&str; 6] = [
    "files_over_800",
    "unwrap_expect_no_allowance",
    "functions_over_60",
    "cognitive_complexity_over_25",
    "missing_docs",
    "pedantic_no_allowance",
];

/// A file over 800 lines: a site of `files_over_800`, written by `--details`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LargeFile {
    pub path: String,
    pub lines: usize,
}

/// A file's mutation floor outside the gate paths (#602): the measured
/// percentage caught, rounded down, and the issue that raises it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MutationFloor {
    pub percent: u32,
    pub issue: String,
}

/// The whole tree's numbers: every counter summed over the modules (the duplicate windows with
/// the cross-module part added), and the two limits kept in a file (`crate::floors`): the mutation
/// floors and the duplicate counter's ceiling; `--check --base` compares the head's with the
/// base's.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub metrics: Metrics,
    pub mutation_floors: BTreeMap<String, MutationFloor>,
    pub duplicate_ceiling: Option<usize>,
}

impl Snapshot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every floor of `base` these floors lower or remove (#602); a raised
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

    /// What stands against the duplicate counter's ceiling (#1332): none recorded, a count above
    /// it whatever the base holds, or, with a base, a ceiling above the one it records (above its
    /// own count where it records none).
    pub fn ceiling_failures(&self, base: Option<&Self>) -> Vec<String> {
        let file = crate::floors::FILE;
        let Some(ceiling) = self.duplicate_ceiling else {
            return vec![format!(
                "duplicate_windows_40: {file} records no `duplicate_windows_40_ceiling`"
            )];
        };
        let mut failures = Vec::new();
        let count = self.metrics.duplicate_windows_40;
        if count > ceiling {
            failures.push(format!(
                "duplicate_windows_40: {count} > {ceiling} (+{}); the ceiling {file} records, \
                 held whatever the base holds (`--details DIR` lists the windows)",
                count - ceiling
            ));
        }
        let held = |base: &Self| {
            base.duplicate_ceiling
                .unwrap_or(base.metrics.duplicate_windows_40)
        };
        if let Some(old) = base.map(held) {
            if ceiling > old {
                failures.push(format!(
                    "duplicate ceiling raised: {ceiling} > {old} (+{}; the ceiling is never \
                     raised)",
                    ceiling - old
                ));
            }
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
        failures
    }
}

/// Each floor a `src/**.rs` path, 0 to 100, with an issue URL.
pub fn validate_floors(floors: &BTreeMap<String, MutationFloor>) -> Result<()> {
    if floors.iter().any(|(path, floor)| {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_counter_has_an_independent_limit() {
        let mut current = Snapshot::new();
        current.metrics = Metrics {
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
        let baseline = Snapshot::new();
        let failures = current.increases(&baseline);
        assert_eq!(failures.len(), 9);
        assert!(failures.iter().all(|failure| failure.ends_with("(+1)")));
        assert!(baseline.increases(&current).is_empty());
        assert!(current.increases(&current).is_empty());
    }

    fn floors(entries: &[(&str, u32)]) -> Snapshot {
        let mut snapshot = Snapshot::new();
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
        assert!(base.lowered_floors(&Snapshot::new()).is_empty());
    }

    /// One window above the ceiling, a ceiling raised by one and no ceiling each fail; a count at
    /// the ceiling and a ceiling lowered pass. A base that records none holds the ceiling to its
    /// own count, so a member renamed in the tool and the file together lets no higher one in.
    #[test]
    fn the_duplicate_ceiling_only_falls_and_no_count_passes_it_1332() {
        let at = |count: usize, ceiling: Option<usize>| {
            let mut snapshot = Snapshot::new();
            snapshot.metrics.duplicate_windows_40 = count;
            snapshot.duplicate_ceiling = ceiling;
            snapshot
        };
        let base = at(7, Some(7));
        assert!(at(7, Some(7)).ceiling_failures(None).is_empty());
        assert!(at(7, Some(7)).ceiling_failures(Some(&base)).is_empty());
        assert!(at(6, Some(6)).ceiling_failures(Some(&base)).is_empty());
        // Windows removed with the ceiling left where it stands.
        assert!(at(6, Some(7)).ceiling_failures(Some(&base)).is_empty());
        let unrecorded = at(7, None);
        assert!(at(7, Some(7))
            .ceiling_failures(Some(&unrecorded))
            .is_empty());
        assert_eq!(
            at(7, Some(8)).ceiling_failures(Some(&unrecorded)),
            ["duplicate ceiling raised: 8 > 7 (+1; the ceiling is never raised)"]
        );
        for base in [None, Some(&base)] {
            let above = at(8, Some(7)).ceiling_failures(base);
            assert_eq!(above.len(), 1, "{above:?}");
            assert!(above[0].starts_with("duplicate_windows_40: 8 > 7 (+1); the ceiling"));
            let none = at(0, None).ceiling_failures(base);
            assert_eq!(none.len(), 1, "{none:?}");
            assert!(none[0].contains("records no `duplicate_windows_40_ceiling`"));
        }
        assert_eq!(
            at(8, Some(8)).ceiling_failures(Some(&base)),
            ["duplicate ceiling raised: 8 > 7 (+1; the ceiling is never raised)"]
        );
    }

    #[test]
    fn a_floor_outside_its_rule_is_refused() -> Result<()> {
        validate_floors(&floors(&[("src/wallet/wire/mod.rs", 60)]).mutation_floors)?;
        assert!(
            validate_floors(&floors(&[("src/wallet/wire/mod.rs", 101)]).mutation_floors).is_err()
        );
        assert!(validate_floors(&floors(&[("docs/x.rs", 1)]).mutation_floors).is_err());
        Ok(())
    }

    /// Every name of the hard list is a counter's, so no entry is a dead letter.
    #[test]
    fn every_hard_limit_names_a_counter() {
        let names = Metrics::default().counters().map(|(name, _)| name);
        for hard in HARD_LIMITS {
            assert!(names.contains(&hard), "{hard} is no counter");
        }
    }
}
