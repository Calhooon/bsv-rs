### Fuzzing: the BEEF target reads an entry's BUMP position as written (#1818)

Nothing of the library moves: no line under `src/`, no public item, no wire format.

`fuzz_beef_parser` edits each BEEF it parses through the public doors and asserts after each that every entry names the BUMP position the door gave it. It read that position through `BeefTx::bump_index`, which answers `None` for a transaction of 64 bytes, whose proof is set aside, whatever position the entry holds; so the target failed on a right answer. It now reads `BeefTx::bump_index_as_written`, the position a door stores and a writer writes, in the four places it compares one: after `set_bump_index`, before and after `retain_bumps`, and in the rows a clone and a round trip must give back. The law on such an entry is stricter for it: a position lost by one of those doors was not seen before. The input that failed is a seed of the target, so the merge queue's corpus replay holds it.
