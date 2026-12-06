### Code health: the BIP-39 mnemonic file is split by moves alone (#1187)

- **What was wrong.** `src/compat/bip39/mnemonic.rs` held 959 lines, the mnemonic types and their impls and the unit tests, past the 800-line ceiling the ratchet counts.
- **What changed.** The old `mod tests` moves whole, at its old indentation, to `src/compat/bip39/mnemonic_tests.rs` under the test-only child `unit_tests`; `mnemonic.rs` keeps `WordCount`, `Language`, `Mnemonic` and the NFKD helper, and stands at 644 lines, the new file at 322. The only lines that are not the old file's: one `//!` module line and two blank lines at the head of the new file, and the `#[path]`, `mod`, `#[cfg(test)]` and `use` lines. No function is cut, reordered, renamed or re-indented, no visibility is widened, and every public path is unchanged; no phrase, seed, verdict or error text moves.
- **Pinned by.** The module's 23 unit tests, green under the same names (one path segment longer); `docs/public-surface.txt`, unchanged; `tests/arch_src_files_declared_1187.rs`, which fails when `mnemonic.rs` stops declaring its unit-test file.
- **Migration.** None. Parity: none.
