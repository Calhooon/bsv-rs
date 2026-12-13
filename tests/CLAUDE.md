# Rules

## Files

1. Every top-level `tests/*.rs` binary has a row, the one line of `tests/rows/<stem>.md`: a new
   binary lands with its row file, a removed one takes it along, and no row stands in this
   guide (`tests/arch_tests_claude_rows_name_modules_706.rs`).
2. A row's Modules cell names at least every module its file's source names by a `bsv_rs::`
   path or a crate-root re-export; a module the binary reaches only through a caller is a judged
   pair, added to `tests/caller_modules_706.txt` when the row keeps it
   (`tests/arch_tests_claude_rows_name_modules_706.rs`).
3. The Modules cell and the Tests cell's count are written by
   `.github/scripts/rows_from_sources.py`, never by hand: add the test, run the writer, commit
   the row file it rewrote; its `--check` refuses a cell the writer would move
   (`.github/scripts/test_rows_from_sources.py`).
4. A test that is no Rust binary has its row in `tests/script_rows/<stem>.md`, never a paragraph
   of this guide (`.github/scripts/test_rows_from_sources.py`).
5. A test file that names a feature-gated module carries a head gate that turns it on, even
   under the default features (`tests/arch_feature_gated_targets.rs`).

## Vectors

6. A recorded vector under `tests/vectors/` changes only by a rerun of its recorder, two runs
   writing the same bytes; no test: a recorder runs the reference under Node, outside the suite.
7. A vector added under `tests/transaction/vectors/` is taken from the TypeScript or Go SDK and
   gives the same result in each; no test: its source is outside this tree.
