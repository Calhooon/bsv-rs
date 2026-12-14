//! The record, one file per top-level module of `src/` and one file for the tree.
//!
//! `docs/ratchets/modules/<module>.json` holds a module's counters: the module is the directory
//! directly under `src/` that holds a file, and `crate` (a name no module directory can take,
//! `crate` being a keyword) holds the files directly in `src/`. A counter on the hard list
//! (`crate::model::HARD_LIMITS`) reads 0 in every file, so no file names a site: the record of
//! schema 2 also listed every file over 800 lines, and is still read at the line by `--against`.
//! `docs/ratchets/tree.json` holds what belongs to no module: the schema, the toolchain, the
//! cross-module part of the duplicate counter and the mutation floors.
//!
//! The duplicate counter is split by an exact identity. A 40-token window that occurs `k_m`
//! times in module `m`, over `M` modules, adds `(sum of k_m) - 1` to the tree's count; that is
//! `sum of (k_m - 1)`, each module's own part, plus `M - 1`, the cross-module part. So the tree's
//! count is the sum of the modules' numbers and the tree file's number, for every tree.
//!
//! A change inside one module moves that module's file alone (and the tree file when a window
//! it repeats or stops repeating lies in another module), so two changes in two modules edit
//! two files.

use crate::model::{
    validate_floors, validate_inventory, LargeFile, Metrics, MutationFloor, Snapshot,
};
use crate::{Result, TOOLCHAIN};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The record's folder, from the checkout's root.
pub const DIR: &str = "docs/ratchets";
/// The tree file, inside `DIR`.
pub const TREE_FILE: &str = "tree.json";
/// The module files' folder, inside `DIR`.
pub const MODULES_DIR: &str = "modules";
/// The record of one file that the tool wrote until the record was split by module; still read
/// by `--check --against` on a commit that holds it, and for the floors by the record that
/// replaces it.
pub const LEGACY_FILE: &str = "docs/ratchets.json";
/// The module of the files directly in `src/`.
pub const CRATE_MODULE: &str = "crate";
const SCHEMA: u32 = 3;
/// The schema before this one, whose module files also listed every file over 800 lines; read
/// at the line by `--against` for its totals, never written.
const SCHEMA_WITH_INVENTORY: u32 = 2;

/// What belongs to no module.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TreeRecord {
    pub schema: u32,
    pub toolchain: String,
    /// For every window, the number of modules it occurs in less one, summed.
    pub duplicate_windows_40_across_modules: usize,
    /// Read by the nightly's score job; never measured, so `--record` carries the recorded
    /// member over unchanged and `--against` refuses a lowered one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mutation_floors: BTreeMap<String, MutationFloor>,
}

impl Default for TreeRecord {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            toolchain: TOOLCHAIN.into(),
            duplicate_windows_40_across_modules: 0,
            mutation_floors: BTreeMap::new(),
        }
    }
}

/// One module's counters (the duplicate windows its own part).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleRecord {
    pub module: String,
    pub metrics: Metrics,
}

impl ModuleRecord {
    fn snapshot(&self) -> Snapshot {
        Snapshot {
            metrics: self.metrics.clone(),
            mutation_floors: BTreeMap::new(),
        }
    }
}

/// A module file of schema 2: the counters and the module's files over 800 lines.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleRecordWithInventory {
    module: String,
    metrics: Metrics,
    files_over_800: Vec<LargeFile>,
}

impl ModuleRecordWithInventory {
    /// The counters, once the inventory is found well formed: counted, over 800 lines, in path
    /// order, and every file in the module `name`.
    fn counters(self, name: &str) -> Result<ModuleRecord> {
        validate_inventory(self.metrics.files_over_800, &self.files_over_800)?;
        if let Some(file) = self
            .files_over_800
            .iter()
            .find(|file| module_of(&file.path).ok().as_deref() != Some(name))
        {
            return Err(format!("{} is no file of the module {name}", file.path).into());
        }
        Ok(ModuleRecord {
            module: self.module,
            metrics: self.metrics,
        })
    }
}

/// The whole record: the tree file and every module's file, by module name.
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
    /// The module's record, made empty when the record has none.
    pub fn module(&mut self, module: &str) -> &mut ModuleRecord {
        self.modules
            .entry(module.into())
            .or_insert_with(|| ModuleRecord {
                module: module.into(),
                ..ModuleRecord::default()
            })
    }

    /// The whole tree's numbers: each counter summed over the modules, the cross-module
    /// duplicate part added, and the floors.
    pub fn totals(&self) -> Snapshot {
        let mut totals = Snapshot::new();
        for module in self.modules.values() {
            totals.metrics.add(&module.metrics);
        }
        totals.metrics.duplicate_windows_40 += self.tree.duplicate_windows_40_across_modules;
        totals.mutation_floors = self.tree.mutation_floors.clone();
        totals
    }

    /// The schema and toolchain of this tool, and every module file well formed: named as its
    /// module, with floors in their rule.
    pub fn validate(&self) -> Result<()> {
        self.validate_in(&[SCHEMA])
    }

    /// As `validate`, also reading a record of schema 2 (its inventory already found well
    /// formed as it was read): the form a commit of the line may hold for `--against`.
    pub fn validate_at_line(&self) -> Result<()> {
        self.validate_in(&[SCHEMA_WITH_INVENTORY, SCHEMA])
    }

    fn validate_in(&self, schemas: &[u32]) -> Result<()> {
        if !schemas.contains(&self.tree.schema) || self.tree.toolchain != TOOLCHAIN {
            return Err("record schema/toolchain differs; review the measurement change".into());
        }
        validate_floors(&self.tree.mutation_floors)?;
        for (name, module) in &self.modules {
            if module.module != *name || name.is_empty() || name.contains(['/', '\\', '.']) {
                return Err(
                    format!("the record's module file {name}.json names another module").into(),
                );
            }
        }
        Ok(())
    }

    /// The verdict of `--check` by the record: every module's record equal to what the tree
    /// measures for that module (no counter above, none below, no module only on one side), the
    /// cross-module number equal to its measurement, and, with `--against`, the record's totals
    /// against the totals of the line's `previous` record (no counter raised, no floor lowered).
    /// Empty when the check passes. The hard limits are judged apart, on the measurement alone
    /// (`Details::hard_limit_failures`).
    pub fn verdict(&self, record: &Self, previous: Option<&Snapshot>) -> Vec<String> {
        let mut failures = Vec::new();
        let empty = ModuleRecord::default();
        let names: BTreeSet<&String> = self.modules.keys().chain(record.modules.keys()).collect();
        for name in names {
            let measured = self.modules.get(name);
            let recorded = record.modules.get(name);
            match (measured, recorded) {
                (Some(_), None) => failures.push(format!(
                    "module {name}: the tree holds the module and the record has no file for it; \
                     write the record again"
                )),
                (None, Some(_)) => failures.push(format!(
                    "module {name}: the record has a file for a module the tree does not hold; \
                     write the record again"
                )),
                _ => {}
            }
            let measured = measured.unwrap_or(&empty).snapshot();
            let recorded = recorded.unwrap_or(&empty).snapshot();
            failures.extend(
                measured
                    .increases(&recorded)
                    .into_iter()
                    .chain(measured.room(&recorded))
                    .map(|failure| format!("module {name}: {failure}")),
            );
        }
        let (measured, recorded) = (
            self.tree.duplicate_windows_40_across_modules,
            record.tree.duplicate_windows_40_across_modules,
        );
        if measured > recorded {
            failures.push(format!(
                "duplicate_windows_40_across_modules: {measured} > {recorded} (+{})",
                measured - recorded
            ));
        } else if recorded > measured {
            failures.push(format!(
                "duplicate_windows_40_across_modules: the record {recorded} stands above the \
                 measured {measured} (-{}); lower the record to what the tree measures",
                recorded - measured
            ));
        }
        if let Some(previous) = previous {
            let totals = record.totals();
            failures.extend(
                totals
                    .increases(previous)
                    .into_iter()
                    .chain(totals.lowered_floors(previous))
                    .map(|failure| format!("recorded baseline: {failure}")),
            );
        }
        failures
    }

    /// The record's files as `(path from DIR, text)`, in path order: the tree file, then one
    /// file per module.
    pub fn files(&self) -> Result<Vec<(String, String)>> {
        let mut files = vec![(
            TREE_FILE.to_string(),
            serde_json::to_string_pretty(&self.tree)? + "\n",
        )];
        for (name, module) in &self.modules {
            files.push((
                format!("{MODULES_DIR}/{name}.json"),
                serde_json::to_string_pretty(module)? + "\n",
            ));
        }
        Ok(files)
    }

    /// Writes the record into `dir`, touching only the files whose text changes: a file whose
    /// bytes are already the record's is left alone, a module file the record no longer has is
    /// removed. Returns the paths (from `dir`) written or removed, in path order.
    pub fn write(&self, dir: &Path) -> Result<Vec<String>> {
        let modules = dir.join(MODULES_DIR);
        std::fs::create_dir_all(&modules)?;
        let mut changed = Vec::new();
        let files = self.files()?;
        for (path, text) in &files {
            let target = dir.join(path);
            match std::fs::read(&target) {
                Ok(bytes) if bytes == text.as_bytes() => continue,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
            std::fs::write(&target, text)?;
            changed.push(path.clone());
        }
        let kept: BTreeSet<&String> = files.iter().map(|(path, _)| path).collect();
        for entry in std::fs::read_dir(&modules)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = format!("{MODULES_DIR}/{name}");
            if !ignored(&name) && !kept.contains(&path) {
                std::fs::remove_file(entry.path())?;
                changed.push(path);
            }
        }
        changed.sort();
        Ok(changed)
    }

    /// The record held in `dir` (the tree file and every module file). A name that starts with
    /// a dot is passed over (a file a desktop writes beside others); any other file that is not
    /// the record's is refused, naming it.
    pub fn read(dir: &Path) -> Result<Self> {
        for entry in std::fs::read_dir(dir)
            .map_err(|error| format!("cannot read {}: {error}", dir.display()))?
        {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if !ignored(&name) && name != TREE_FILE && name != MODULES_DIR {
                return Err(format!(
                    "{DIR}/{name} is no file of the record, which holds {TREE_FILE} and \
                     {MODULES_DIR}/ alone"
                )
                .into());
            }
        }
        let tree = std::fs::read(dir.join(TREE_FILE))
            .map_err(|error| format!("cannot read {}: {error}", dir.join(TREE_FILE).display()))?;
        let mut contents = Vec::new();
        for entry in std::fs::read_dir(dir.join(MODULES_DIR))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if ignored(&name) {
                continue;
            }
            if !entry.file_type()?.is_file() {
                return Err(
                    format!("{DIR}/{MODULES_DIR}/{name} is no module file (*.json)").into(),
                );
            }
            let path: PathBuf = entry.path();
            contents.push((name, std::fs::read(&path)?));
        }
        Self::from_contents(&tree, contents)
    }

    /// The record from the tree file's bytes and each module file's `(file name, bytes)`. Under
    /// a tree file of schema 2 each module file is read in that schema's form, its inventory of
    /// files over 800 lines found well formed and set aside.
    pub fn from_contents(tree: &[u8], modules: Vec<(String, Vec<u8>)>) -> Result<Self> {
        let mut record = Self {
            tree: serde_json::from_slice(tree)?,
            modules: BTreeMap::new(),
        };
        let with_inventory = record.tree.schema == SCHEMA_WITH_INVENTORY;
        for (file, bytes) in modules {
            if ignored(&file) {
                continue;
            }
            let name = file
                .strip_suffix(".json")
                .ok_or_else(|| format!("{DIR}/{MODULES_DIR}/{file} is no module file (*.json)"))?;
            let module = if with_inventory {
                serde_json::from_slice::<ModuleRecordWithInventory>(&bytes)
                    .map_err(Into::into)
                    .and_then(|module| module.counters(name))
            } else {
                serde_json::from_slice::<ModuleRecord>(&bytes).map_err(Into::into)
            }
            .map_err(|error: Box<dyn std::error::Error>| {
                format!("{MODULES_DIR}/{file}: {error}")
            })?;
            record.modules.insert(name.into(), module);
        }
        Ok(record)
    }
}

/// Whether a file of the record's folders is passed over: a name that starts with a dot.
fn ignored(name: &str) -> bool {
    name.starts_with('.')
}

/// The one-file record the tool wrote before the record was split by module.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRecord {
    schema: u32,
    #[allow(dead_code)]
    source_commit: String,
    toolchain: String,
    metrics: Metrics,
    files_over_800: Vec<LargeFile>,
    #[serde(default)]
    mutation_floors: BTreeMap<String, MutationFloor>,
}

/// The totals of a one-file record's bytes (its `source_commit` read and set aside).
pub fn legacy_totals(bytes: &[u8]) -> Result<Snapshot> {
    let legacy: LegacyRecord = serde_json::from_slice(bytes)?;
    if legacy.schema != 1 || legacy.toolchain != TOOLCHAIN {
        return Err("baseline schema/toolchain differs; review the measurement change".into());
    }
    validate_inventory(legacy.metrics.files_over_800, &legacy.files_over_800)?;
    let totals = Snapshot {
        metrics: legacy.metrics,
        mutation_floors: legacy.mutation_floors,
    };
    totals.validate()?;
    Ok(totals)
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;
