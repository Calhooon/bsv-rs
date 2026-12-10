### Documents: the tests' guide's history moves to the pages that hold its subject

- **What changed.** `tests/CLAUDE.md` keeps its rules, commands, vector tables and layout, and its history moves out: the dated count of the suite to `docs/ARCHITECTURE.md`, section 5; the note on `auth_response_order_400.rs` to its row; the lines of "Test Categories by Module" whose binary's row says all they said; and the accounts of past runs in the notes of three scripts' tests and three vector files, which the changelog and the records under `docs/lanes/` hold (a note of one run is dropped). The guide's row of the size ceiling is its new size plus 4,096 bytes.
- **Why.** The guide stood a few bytes under its ceiling, so no change could add a sentence to it.
- **Pinned by.** `every_guide_is_within_its_ceiling_1331` in `tests/arch_guides_1331.rs`.
- **What moves.** Nothing a caller sees: no line of the library changes.
- **Migration.** None. Parity: none.
