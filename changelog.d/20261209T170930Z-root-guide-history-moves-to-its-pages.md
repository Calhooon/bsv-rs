### Documents: the root guide's history moves to the pages that hold its subject

- **What changed.** The root `CLAUDE.md` keeps its rules, contracts, layout, commands and divergences, and its history moves out: the last measurements of "Where the numbers come from" to `docs/ARCHITECTURE.md`, section 5; two dated notes of "Downstreams to keep in mind" to `docs/DEPENDENTS.md`; and story sentences of rules 4, 10, 11, 12 and 14, each already told in the changelog, `RELEASING.md` or the design record, with a pointer where a reader needs one. The list of stated divergences stays whole. The guide's row of the size ceiling is its new size plus 4,096 bytes.
- **Why.** The guide stood a few bytes under its ceiling, so no change could add a line to it.
- **Pinned by.** `every_guide_is_within_its_ceiling_1331` in `tests/arch_guides_1331.rs`, the root guide's row of `LARGER` lowered to its size plus 4,096 bytes.
- **What moves.** Nothing a caller sees: no line of the library changes.
- **Migration.** None. Parity: none.
