### Code health: the ECIES file is split by moves alone (#1187)

- **What was wrong.** `src/compat/ecies.rs` held 1,158 lines, the public doors, their private helpers and the unit tests, past the 800-line ceiling the ratchet counts.
- **What changed.** The old `mod tests` moves whole, at its old indentation, to `src/compat/ecies_tests.rs` under the test-only child `unit_tests`; `ecies.rs` keeps the module docs, every public function, the AES-CBC helpers and `constant_time_eq`, and stands at 587 lines, the new file at 578. The only lines that are not the old file's: one `//!` module line and two blank lines at the head of the new file, and the `#[path]`, `mod`, `#[cfg(test)]` and `use` lines. No function is cut, reordered, renamed or re-indented, no visibility is widened, and every public path is unchanged; no envelope, verdict or error text moves.
- **Pinned by.** The module's 36 unit tests, green under the same names (one path segment longer); `docs/public-surface.txt`, unchanged; `tests/arch_src_files_declared_1187.rs`, which fails when `ecies.rs` stops declaring its unit-test file.
- **Migration.** None. Parity: none.
