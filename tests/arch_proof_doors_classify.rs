//! The one shared point every bump-index proof door reads, so no door forgets
//! to judge a proof claim's consistency BEFORE the ambiguous-length rule sets
//! a 64-byte entry aside (CVE-2017-12842; ruling: the false claim is refused
//! again at every proof door, in the words every version used). This search is
//! written down so it can be repeated: a new bump-index proof door that does
//! not route its claim through `classify_proof_claim` is the failure this pins.
//!
//! It also pins the LINK half (the GHSA-jjhc residue, the link-door patch): the
//! door that builds a `Transaction` from a bundle assigns a merkle path only
//! behind the `is_ambiguous_merkle_leaf` rule, and a COUNTED ALLOWLIST over all
//! of `src/` names every production site that assigns a transaction's path from
//! a bundle or reads the as-written bump index — so a NEW such site, in any
//! module, fails this test until it is added here by name (the escape the
//! strength read named: the rule rides for free only on callers that read the
//! rule-applied public words, not on a new door that reads the raw index or the
//! raw `merkle_path` field).
#![cfg(feature = "transaction")]

use std::fs;
use std::path::{Path, PathBuf};

// `contains` is used throughout (never a line split), so a CRLF checkout reads
// these the same as an LF one.
fn src(path: &str) -> Option<String> {
    fs::read_to_string(path).ok()
}

#[test]
fn the_bump_index_proof_doors_judge_a_claim_through_the_shared_helper() {
    // The shared helper puts the claim's consistency before the
    // ambiguous-length rule.
    let helper = src("src/transaction/proof_ambiguity.rs")
        .expect("proof_ambiguity.rs is the shared rule's home");
    assert!(
        helper.contains("fn classify_proof_claim") && helper.contains("enum ProofClaim"),
        "the shared helper classify_proof_claim / ProofClaim exists"
    );

    // The whole-bundle structure door and the streaming reader both route a
    // proof claim through it (BumpIndexNamesNoBump / TxidNotInBump refused
    // before the set-aside). The streaming reader's fold is in
    // `beef_stream/index.rs` since that reader's file was split (#1187), and
    // the structure door's in `beef/inherent.rs` since `impl Beef` moved there.
    for door in [
        "src/transaction/beef/inherent.rs",
        "src/transaction/beef_stream/index.rs",
    ] {
        let text = src(door).unwrap_or_else(|| panic!("{door} must exist"));
        assert!(
            text.contains("classify_proof_claim"),
            "{door} must judge a proof claim through classify_proof_claim"
        );
    }

    // The transaction door judges a merkle path (not a bump index) through
    // MerklePath::compute_root before the set-aside. The door lives in
    // verify.rs on the 0.9 line and in transaction.rs on the 0.8 line.
    let guarded = [
        "src/transaction/verify.rs",
        "src/transaction/transaction.rs",
    ]
    .iter()
    .filter_map(|p| src(p))
    .any(|t| {
        // `compute_root(Some(tx.txid()))` since #843's typed doors.
        t.contains("compute_root(Some(tx.txid()))")
            || t.contains("compute_root(Some(txid))")
            || t.contains("compute_root(Some(&txid))")
    });
    assert!(
        guarded,
        "the transaction door refuses a non-binding 64-byte path before the set-aside"
    );
}

#[test]
fn the_link_door_assigns_a_path_only_behind_the_ambiguous_length_rule() {
    // The link door (`Beef::add_input_proof`, reached through `from_beef` and
    // its siblings) is the one production site that assigns a transaction's
    // merkle path from a bundle. It must read the ambiguous-length rule so a
    // 64-byte entry is never linked with a path; removing the guard reddens the
    // link witness, and removing it here reddens this test.
    let link = src("src/transaction/beef/link.rs").expect("the link door exists on both lines");
    assert!(
        link.contains(".merkle_path = Some"),
        "the link door assigns a merkle path"
    );
    assert!(
        link.contains("is_ambiguous_merkle_leaf"),
        "the link door guards its path assignment with the shared ambiguous-length rule"
    );
}

// A production source line: not inside the trailing `#[cfg(test)]` module(s),
// not a comment or doc example. The scan stops at the first top-level
// `#[cfg(test)]` (the per-file test modules live at the end of each BEEF file),
// and skips `//`/`///` lines, so a doc example like `/// x.merkle_path = Some(..)`
// is not read as a production assignment.
fn production_text(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut out = String::new();
    for line in text.lines() {
        if line == "#[cfg(test)]" {
            break;
        }
        if line.trim_start().starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            // `*_tests.rs` are test-only files; the inline `#[cfg(test)]`
            // modules are cut by `production_text`.
            if !name.ends_with("_tests.rs") {
                out.push(p);
            }
        }
    }
}

#[test]
fn the_as_written_index_and_path_from_bundle_sites_are_a_counted_allowlist() {
    // Every production site over the WHOLE of `src/` that assigns a
    // transaction's merkle path from a bundle, or reads the as-written bump
    // index, is named here. A new such site — in any module — fails this test
    // until it is added, so the rule cannot be escaped by a new door that reads
    // the raw index or assigns the raw path without routing through the shared
    // rule. The lists are the UNION over both release lines (the 0.9 line
    // splits `beef.rs` into submodules); a file absent on a line is simply not
    // scanned there.
    const PATH_ASSIGN_DOORS: &[&str] = &[
        // The ONE door that assigns a transaction's path from a bundle's BUMP.
        "src/transaction/beef/link.rs",
    ];
    const AS_WRITTEN_READERS: &[&str] = &[
        "src/transaction/beef_tx_bump_index.rs", // defines `bump_index_as_written`
        "src/transaction/beef.rs",
        // `impl Beef`, moved whole from `beef.rs` (#1187).
        "src/transaction/beef/inherent.rs",
        "src/transaction/beef_atomic.rs",
        "src/transaction/beef/in_memory.rs",
        "src/transaction/beef/index.rs",
        "src/transaction/beef/merge_graph.rs",
        // The rows re-point every entry's index as written (#843b).
        "src/transaction/beef/rows.rs",
    ];

    let allowed = |path: &Path, list: &[&str]| {
        let s = path.to_string_lossy().replace('\\', "/");
        list.iter().any(|a| s.ends_with(a))
    };

    let mut files = Vec::new();
    rs_files(Path::new("src"), &mut files);
    assert!(!files.is_empty(), "the src/ walk found Rust files");

    let mut path_sites = 0usize;
    let mut reader_sites = 0usize;
    for path in &files {
        let text = production_text(path);
        if text.contains(".merkle_path = Some") {
            assert!(
                allowed(path, PATH_ASSIGN_DOORS),
                "{} assigns a transaction's merkle path from a bundle but is not an \
                 allowlisted PATH_ASSIGN door — route it through \
                 proof_ambiguity::is_ambiguous_merkle_leaf and add it here by name",
                path.display()
            );
            path_sites += 1;
        }
        if text.contains("bump_index_as_written(") {
            assert!(
                allowed(path, AS_WRITTEN_READERS),
                "{} reads the as-written bump index but is not an allowlisted \
                 AS_WRITTEN reader — a door acting on the raw index must judge it \
                 through the shared rule; add it here by name",
                path.display()
            );
            reader_sites += 1;
        }
    }

    // The path-assign door is present on both lines; at least one as-written
    // reader (its definition in beef_tx.rs) is always present.
    assert!(path_sites >= 1, "the link door was scanned");
    assert!(reader_sites >= 1, "the as-written readers were scanned");
}

#[test]
fn the_ambiguous_length_constant_is_named_only_in_its_predicate() {
    // CVE-2017-12842's colliding length (64 bytes) is one named constant,
    // `proof_ambiguity::AMBIGUOUS_MERKLE_LEAF_LEN`. Every door reads the rule
    // through `is_ambiguous_merkle_leaf`, never the constant by name elsewhere,
    // so the length lives in one place.
    let mut files = Vec::new();
    rs_files(Path::new("src"), &mut files);
    assert!(!files.is_empty(), "the src/ walk found Rust files");
    for path in &files {
        let s = path.to_string_lossy().replace('\\', "/");
        if s.ends_with("src/transaction/proof_ambiguity.rs") {
            continue;
        }
        assert!(
            !fs::read_to_string(path)
                .unwrap_or_default()
                .contains("AMBIGUOUS_MERKLE_LEAF_LEN"),
            "{} names AMBIGUOUS_MERKLE_LEAF_LEN outside its home; read the rule \
             through proof_ambiguity::is_ambiguous_merkle_leaf",
            path.display()
        );
    }
}

#[test]
fn no_transaction_door_compares_the_ambiguous_length_by_hand() {
    // The merkle inner-node rule reads a transaction's serialized length, so a
    // door that holds a transaction's bytes judges it through
    // `is_ambiguous_merkle_leaf`, never by comparing the length to the literal
    // `64` by hand. The rule's doors live under `src/transaction/`; a production
    // line there that compares a value to `64` is named here or fails this test.
    // The one allowed site compares a txid's HEX-DIGIT count (64 digits for a
    // 32-byte id), not a serialized transaction length; the predicate's own
    // definition names the length as a constant, not the literal `64`.
    const ALLOWED_EQ_64: &[&str] = &[
        // A txid's 64 hexadecimal-digit count (a 32-byte id as text).
        "src/transaction/broadcasters/acknowledged.rs",
    ];
    let allowed = |path: &Path| {
        let s = path.to_string_lossy().replace('\\', "/");
        ALLOWED_EQ_64.iter().any(|a| s.ends_with(a))
    };
    let mut files = Vec::new();
    rs_files(Path::new("src/transaction"), &mut files);
    assert!(
        !files.is_empty(),
        "the src/transaction walk found Rust files"
    );
    let mut seen = 0usize;
    for path in &files {
        if production_text(path).contains("== 64") {
            assert!(
                allowed(path),
                "{} compares a value to the literal 64 by hand; if it reads a \
                 transaction's serialized length, route it through \
                 proof_ambiguity::is_ambiguous_merkle_leaf; if it reads something \
                 else (a txid's hex-digit count), name this site here",
                path.display()
            );
            seen += 1;
        }
    }
    assert!(seen >= 1, "the allowed == 64 site was scanned");
}
