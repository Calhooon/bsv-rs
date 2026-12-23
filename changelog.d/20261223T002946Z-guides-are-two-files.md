### Docs: the guides are two files and the row records are gone

What a change to the crate must keep is now one page, `CLAUDE.md`: eight rules no check can hold, and how to run the checks. The node oracle's judge keeps its own, `tests/sibling/CLAUDE.md`. The guides of the modules, the three pages of rules beside them (`docs/RULES.md`, `docs/ARCH-RULES.md`, `docs/RATCHETS.md`) and the record of each test's row are removed; a trap of a module that no test catches is a comment at the code it concerns. Nothing of the library, its public items or its wire formats moves.

The mutation run picks a file's tests by the modules a test's own source names, where it also read the rows.
