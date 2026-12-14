//! The mutation floors (#602), the one number of the ratchet no run can measure from a tree:
//! the nightly's score job raises them by `mutants_record.py floors --write`, and `--check`
//! refuses a floor lowered or removed against the base. They live in `docs/ratchets/tree.json`,
//! the path the nightly reads at every commit it scores, as `{"mutation_floors": {...}}` alone.

use crate::model::{validate_floors, MutationFloor};
use crate::{tree, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// The floors' file, from the checkout's root.
pub const FILE: &str = "docs/ratchets/tree.json";

pub type Floors = BTreeMap<String, MutationFloor>;

/// The file's form at the head: the floors and nothing else, so no counted number returns.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Strict {
    #[serde(default)]
    mutation_floors: Floors,
}

/// The file's form at a base: its `mutation_floors` member alone, the other members of an older
/// form (the counters' record of before) set aside.
#[derive(Deserialize)]
struct AtBase {
    #[serde(default)]
    mutation_floors: Floors,
}

/// The floors the head holds (the working tree, or the commit `revision`), each in its rule; a
/// head with no file holds none.
pub fn at_head(root: &Path, revision: Option<&str>) -> Result<Floors> {
    let bytes = match revision {
        Some(revision) => tree::file_at(root, revision, FILE)?,
        None => match std::fs::read(root.join(FILE)) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        },
    };
    let Some(bytes) = bytes else {
        return Ok(Floors::new());
    };
    let read: Strict =
        serde_json::from_slice(&bytes).map_err(|error| format!("{FILE}: {error}"))?;
    validate_floors(&read.mutation_floors).map_err(|error| format!("{FILE}: {error}"))?;
    Ok(read.mutation_floors)
}

/// The floors the commit `base` holds, in either form of the file; none when it has no file.
pub fn at_base(root: &Path, base: &str) -> Result<Floors> {
    let Some(bytes) = tree::file_at(root, base, FILE)? else {
        return Ok(Floors::new());
    };
    let read: AtBase = serde_json::from_slice(&bytes)
        .map_err(|error| format!("{FILE} at the base {base}: {error}"))?;
    Ok(read.mutation_floors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_head_file_holds_the_floors_alone_and_a_base_file_of_either_form_is_read() -> Result<()> {
        let floors = r#"{"src/a.rs": {"percent": 90, "issue": "https://github.com/Calhooon/bsv-rs/issues/602"}}"#;
        let strict: Strict = serde_json::from_str(&format!(r#"{{"mutation_floors": {floors}}}"#))?;
        assert_eq!(strict.mutation_floors["src/a.rs"].percent, 90);
        // A counted number at the head is refused: no file holds one.
        let counted =
            format!(r#"{{"duplicate_windows_40_across_modules": 1, "mutation_floors": {floors}}}"#);
        assert!(serde_json::from_str::<Strict>(&counted).is_err());
        // The base may hold the record of before; its floors are read, the rest set aside.
        let old = format!(
            r#"{{"schema": 3, "toolchain": "1.95.0", "duplicate_windows_40_across_modules": 256, "mutation_floors": {floors}}}"#
        );
        let read: AtBase = serde_json::from_str(&old)?;
        assert_eq!(read.mutation_floors["src/a.rs"].percent, 90);
        Ok(())
    }
}
