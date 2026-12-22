//! Root rule 11, as a machine. The work budget's stack-bytes charge (#1807)
//! sits at the head of the three doors that grow a stack: `push_stack`,
//! `push_alt_stack` and `op_tuck`. A new direct `.stack`/`.alt_stack` growth
//! anywhere else under `src/script/spend/` would write bytes the budget does
//! not count, outside the charged doors. The cross-program
//! differential catches only a per-program skip (two uncharged programs agree),
//! so this test closes the class lexically: every growth-op call site in the
//! module's production files must sit inside one of the three charged doors.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::fs;
use std::path::Path;

/// The `Vec` operations that add an element or bytes. Shrinking and reading ops
/// (`pop`, `remove`, `truncate`, `clear`, `len`, `last`, `get`, `is_empty`) add
/// nothing to a stack and are not charged, so they are not listed here.
const GROWTH_OPS: &[&str] = &[
    "push",
    "push_within_capacity",
    "insert",
    "extend",
    "extend_from_slice",
    "append",
    "splice",
    "resize",
    "resize_with",
];

/// The only functions allowed to grow a stack; each charges the bytes to the
/// work budget before the element is reserved or written (`charge_stack_bytes`).
const ALLOWED_DOORS: &[&str] = &["push_stack", "push_alt_stack", "op_tuck"];

#[test]
fn only_the_charged_doors_grow_a_stack_1807() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/script/spend");
    let mut seen: Vec<(String, String, String)> = Vec::new(); // (file, fn, op)
    let mut paths: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort();
    for path in paths {
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        // Production files only: every test module in this directory lives in a
        // sibling whose name carries "tests" (`*_tests.rs`, `tests.rs`).
        let is_rust = path.extension().and_then(std::ffi::OsStr::to_str) == Some("rs");
        if !is_rust || name.contains("tests") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let mut current_fn = String::from("<file scope>");
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            // Track the enclosing function by the most recent `fn <name>(` line
            // above (these doors are never nested inside another `fn`).
            if !trimmed.starts_with("//") {
                if let Some(after_fn) = trimmed.split("fn ").nth(1) {
                    if let Some(id) = after_fn.split('(').next() {
                        let id = id.trim();
                        if !id.is_empty()
                            && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                        {
                            current_fn = id.to_string();
                        }
                    }
                }
            }
            for stack in ["stack", "alt_stack"] {
                for op in GROWTH_OPS {
                    let needle = format!(".{stack}.{op}");
                    if let Some(pos) = line.find(&needle) {
                        // Avoid matching a longer method name that only starts
                        // with the needle (e.g. `.stack.pushed_something`): the
                        // call must end the identifier with `(` or a space.
                        let after = line[pos + needle.len()..].chars().next();
                        if matches!(after, Some('(' | ' ') | None) {
                            assert!(
                                ALLOWED_DOORS.contains(&current_fn.as_str()),
                                "{}:{}: `.{}.{}` grows a stack inside `{}`, outside the \
                                 three charged doors {:?}. A new growth site must charge \
                                 its bytes to the work budget first, through \
                                 `charge_stack_bytes` (#1807).",
                                name,
                                idx + 1,
                                stack,
                                op,
                                current_fn,
                                ALLOWED_DOORS,
                            );
                            seen.push((name.clone(), current_fn.clone(), (*op).to_string()));
                        }
                    }
                }
            }
        }
    }
    // The test is live: each known charged door is present, so a rename of a
    // door or a scan that matched nothing cannot pass this test vacuously.
    for door in ALLOWED_DOORS {
        assert!(
            seen.iter().any(|(_, f, _)| f == door),
            "expected the charged growth door `{door}` among the growth sites found: {seen:?}"
        );
    }
}
