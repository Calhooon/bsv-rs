//! What the ratchet keeps in a file, `docs/ratchets/tree.json`: two limits no run can measure
//! from a tree, and no count.
//!
//! - The duplicate counter's ceiling (#1332), `duplicate_windows_40_ceiling`: `--check` refuses a
//!   count above it, a head that records none, and one raised against the base.
//! - The mutation floors (#602), `mutation_floors`: the nightly's score job raises them by
//!   `mutants_record.py floors --write`, and `--check` refuses a floor lowered or removed against
//!   the base. The nightly reads this path at every commit it scores.

use crate::model::{validate_floors, MutationFloor};
use crate::{tree, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// The file of the kept limits, from the checkout's root.
pub const FILE: &str = "docs/ratchets/tree.json";

pub type Floors = BTreeMap<String, MutationFloor>;

/// The kept limits of one commit; a commit with no file keeps none.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    pub mutation_floors: Floors,
    pub duplicate_ceiling: Option<usize>,
}

/// The file's form at the head: the two limits and nothing else, so no counted number returns.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Strict {
    duplicate_windows_40_ceiling: Option<usize>,
    #[serde(default)]
    mutation_floors: Floors,
}

/// The file's form at a base: the two limits alone, the other members of an older form (the
/// counters' record of before) set aside.
#[derive(Deserialize)]
struct AtBase {
    duplicate_windows_40_ceiling: Option<usize>,
    #[serde(default)]
    mutation_floors: Floors,
}

/// The limits the head keeps (the working tree, or the commit `revision`), each floor in its
/// rule.
pub fn at_head(root: &Path, revision: Option<&str>) -> Result<Kept> {
    let bytes = match revision {
        Some(revision) => tree::file_at(root, revision, FILE)?,
        None => match std::fs::read(root.join(FILE)) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        },
    };
    let Some(bytes) = bytes else {
        return Ok(Kept::default());
    };
    let read: Strict =
        serde_json::from_slice(&bytes).map_err(|error| format!("{FILE}: {error}"))?;
    validate_floors(&read.mutation_floors).map_err(|error| format!("{FILE}: {error}"))?;
    Ok(Kept {
        mutation_floors: read.mutation_floors,
        duplicate_ceiling: read.duplicate_windows_40_ceiling,
    })
}

/// The limits the commit `base` keeps, in either form of the file.
pub fn at_base(root: &Path, base: &str) -> Result<Kept> {
    let Some(bytes) = tree::file_at(root, base, FILE)? else {
        return Ok(Kept::default());
    };
    let read: AtBase = serde_json::from_slice(&bytes)
        .map_err(|error| format!("{FILE} at the base {base}: {error}"))?;
    Ok(Kept {
        mutation_floors: read.mutation_floors,
        duplicate_ceiling: read.duplicate_windows_40_ceiling,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_head_file_holds_the_two_limits_alone_and_a_base_file_of_either_form_is_read(
    ) -> Result<()> {
        let floors = r#"{"src/a.rs": {"percent": 90, "issue": "https://github.com/Calhooon/bsv-rs/issues/602"}}"#;
        let strict: Strict = serde_json::from_str(&format!(
            r#"{{"duplicate_windows_40_ceiling": 7, "mutation_floors": {floors}}}"#
        ))?;
        assert_eq!(strict.mutation_floors["src/a.rs"].percent, 90);
        assert_eq!(strict.duplicate_windows_40_ceiling, Some(7));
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
        assert_eq!(read.duplicate_windows_40_ceiling, None);
        Ok(())
    }

    /// Both readers hand the recorded ceiling on, from a real file and a real commit.
    #[test]
    fn the_ceiling_is_read_from_the_working_tree_and_from_a_commit_1332() -> Result<()> {
        let root = crate::test_support::folder("ratchet-kept")?;
        let git = |args: &[&str]| -> Result<()> {
            let done = std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args(args)
                .output()?;
            assert!(done.status.success(), "git {args:?}: {done:?}");
            Ok(())
        };
        let write = |ceiling: usize| {
            std::fs::write(
                root.join(FILE),
                format!(r#"{{"duplicate_windows_40_ceiling": {ceiling}}}"#),
            )
        };
        std::fs::create_dir_all(root.join("docs/ratchets"))?;
        write(9)?;
        git(&["init", "-q"])?;
        git(&["add", "."])?;
        git(&["commit", "-qm", "base"])?;
        write(8)?;
        assert_eq!(at_head(&root, None)?.duplicate_ceiling, Some(8));
        assert_eq!(at_head(&root, Some("HEAD"))?.duplicate_ceiling, Some(9));
        assert_eq!(at_base(&root, "HEAD")?.duplicate_ceiling, Some(9));
        std::fs::remove_dir_all(&root)?;
        Ok(())
    }
}
