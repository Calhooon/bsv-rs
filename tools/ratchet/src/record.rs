//! The measurement's form, by top-level module of `src/`: what `tools/ratchet/run` prints and
//! what `--check --base` sums. No file holds it: the check measures the base commit as well.
//!
//! A module is the directory directly under `src/` that holds a file, and `crate` (a name no
//! module directory can take, `crate` being a keyword) holds the files directly in `src/`.
//!
//! The duplicate counter is split by an exact identity. A 40-token window that occurs `k_m`
//! times in module `m`, over `M` modules, adds `(sum of k_m) - 1` to the tree's count; that is
//! `sum of (k_m - 1)`, each module's own part, plus `M - 1`, the cross-module part. So the tree's
//! count is the sum of the modules' numbers and the cross-module number, for every tree.

use crate::model::{Metrics, Snapshot};
use crate::{Result, TOOLCHAIN};
use serde::Serialize;
use std::collections::BTreeMap;

/// The module of the files directly in `src/`.
pub const CRATE_MODULE: &str = "crate";
/// The measurement's form, printed with it.
const SCHEMA: u32 = 4;

/// What belongs to no module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TreeRecord {
    pub schema: u32,
    pub toolchain: String,
    /// For every window, the number of modules it occurs in less one, summed.
    pub duplicate_windows_40_across_modules: usize,
}

impl Default for TreeRecord {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            toolchain: TOOLCHAIN.into(),
            duplicate_windows_40_across_modules: 0,
        }
    }
}

/// One module's counters (the duplicate windows its own part).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ModuleRecord {
    pub module: String,
    pub metrics: Metrics,
}

/// The whole measurement: the tree's part and every module's, by module name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Record {
    pub tree: TreeRecord,
    pub modules: BTreeMap<String, ModuleRecord>,
}

/// The module that holds `path`, a path from the checkout's root under `src/`.
pub fn module_of(path: &str) -> Result<String> {
    let rest = path
        .strip_prefix("src/")
        .ok_or_else(|| format!("{path} is not under src/, so it belongs to no module"))?;
    match rest.split_once('/') {
        Some((module, _)) if !module.is_empty() => Ok(module.into()),
        Some(_) => Err(format!("{path} names no module").into()),
        None if rest.is_empty() => Err(format!("{path} names no file").into()),
        None => Ok(CRATE_MODULE.into()),
    }
}

impl Record {
    /// The module's measurement, made empty when there is none.
    pub fn module(&mut self, module: &str) -> &mut ModuleRecord {
        self.modules
            .entry(module.into())
            .or_insert_with(|| ModuleRecord {
                module: module.into(),
                ..ModuleRecord::default()
            })
    }

    /// The whole tree's numbers: each counter summed over the modules, the cross-module
    /// duplicate part added. The floors are no measurement (`crate::floors`).
    pub fn totals(&self) -> Snapshot {
        let mut totals = Snapshot::new();
        for module in self.modules.values() {
            totals.metrics.add(&module.metrics);
        }
        totals.metrics.duplicate_windows_40 += self.tree.duplicate_windows_40_across_modules;
        totals
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_totals_sum_the_modules_and_add_the_cross_module_part() {
        let mut record = Record::default();
        record.module("auth").metrics.duplicate_windows_40 = 2;
        record.module("wallet").metrics.duplicate_windows_40 = 3;
        record.module("wallet").metrics.unwrap_expect_allowed = 1;
        record.tree.duplicate_windows_40_across_modules = 4;
        let totals = record.totals();
        assert_eq!(totals.metrics.duplicate_windows_40, 9);
        assert_eq!(totals.metrics.unwrap_expect_allowed, 1);
    }

    #[test]
    fn every_path_is_filed_under_its_top_level_module() -> Result<()> {
        assert_eq!(module_of("src/lib.rs")?, CRATE_MODULE);
        assert_eq!(module_of("src/error.rs")?, CRATE_MODULE);
        assert_eq!(module_of("src/error/decline.rs")?, "error");
        assert_eq!(module_of("src/wallet/wire/reader.rs")?, "wallet");
        for path in ["tests/x.rs", "src/", "src//x.rs", "/abs/src/x.rs"] {
            assert!(module_of(path).is_err(), "{path}");
        }
        Ok(())
    }
}
