//! The services' reader files deny `clippy::indexing_slicing` outside their
//! unit tests (#1335), so the required Clippy step, run with `-D warnings`,
//! refuses an index that can panic there. The rule: a file of the identity,
//! key-value store, overlay, registry or storage modules that reads outside
//! bytes by position carries the attribute. The compiler holds each file that
//! carries it; this test holds that the attribute stays: every file of
//! `DENYING` carries it as one line of its own, no file of the five modules
//! carries it without a row here, and no file under them lowers the lint by
//! an `allow(..)` or an `expect(..)` naming it. The list only grows until the
//! crate root denies the lint for the whole library. Read at the string level.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// The attribute, as each listed file writes it on a line of its own.
const ATTRIBUTE: &str = "#![cfg_attr(not(test), deny(clippy::indexing_slicing))]";

/// The modules whose reader files deny the lint.
const MODULES: &[&str] = &["identity", "kvstore", "overlay", "registry", "storage"];

/// Every file that carries the attribute, relative to `src/`.
const DENYING: &[&str] = &[
    "identity/client_token.rs",
    "identity/contacts.rs",
    "identity/contacts_actions.rs",
    "identity/contacts_auth.rs",
    "identity/contacts_legacy.rs",
    "identity/contacts_record.rs",
    "identity/contacts_spend.rs",
    "identity/revoke.rs",
    "identity/token_envelope.rs",
    "kvstore/bound/action.rs",
    "kvstore/bound/checks.rs",
    "kvstore/global_query.rs",
    "kvstore/interpreter.rs",
    "kvstore/local.rs",
    "kvstore/local_lookup.rs",
    "kvstore/token_spends.rs",
    "kvstore/token_validation.rs",
    "overlay/admin_token_validation.rs",
    "overlay/lookup_resolver/query.rs",
    "registry/definition_checks.rs",
    "registry/token.rs",
    "registry/types/definitions.rs",
    "storage/advertisement.rs",
    "storage/utils.rs",
];

fn src() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Every `.rs` file under `dir`, relative to `src/`, with `/` between parts.
fn rust_files(dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.expect("a directory entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let relative = path
                .strip_prefix(src())
                .expect("under src/")
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((relative, path));
        }
    }
}

fn module_files() -> Vec<(String, PathBuf)> {
    let mut files = Vec::new();
    for module in MODULES {
        rust_files(&src().join(module), &mut files);
    }
    files
}

#[test]
fn every_listed_reader_file_denies_indexing_that_can_panic_1335() {
    for path in DENYING {
        let text = read(&src().join(path));
        assert!(
            text.lines().any(|line| line == ATTRIBUTE),
            "src/{path} no longer denies clippy::indexing_slicing outside its unit tests"
        );
    }
}

#[test]
fn every_file_of_the_services_that_denies_the_lint_is_listed_1335() {
    let listed: BTreeSet<&str> = DENYING.iter().copied().collect();
    assert_eq!(listed.len(), DENYING.len(), "a file listed twice");
    for (relative, path) in module_files() {
        if read(&path).lines().any(|line| line == ATTRIBUTE) {
            assert!(
                listed.contains(relative.as_str()),
                "src/{relative} denies clippy::indexing_slicing and is no row of DENYING"
            );
        }
    }
}

#[test]
fn no_file_of_the_services_lowers_the_denial_1335() {
    for (relative, path) in module_files() {
        for (number, line) in read(&path).lines().enumerate() {
            let lowers = (line.contains("allow(") || line.contains("expect("))
                && line.contains("indexing_slicing");
            assert!(
                !lowers,
                "src/{relative}:{}: lowers clippy::indexing_slicing: {line}",
                number + 1
            );
        }
    }
}
