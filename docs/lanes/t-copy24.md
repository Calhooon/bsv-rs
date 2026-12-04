# Lane t-copy24: a count growth pin for the BEEF-copy law run (#1024)

Base: `beta` at `1cff1a8a4b32f81535507176ed2d0436979c8f41`. Test only: no file under `src/` but `src/transaction/CLAUDE.md`'s one line moves. The stable line takes emergency fixes only, so this is on `beta` alone.

## What was wrong

`every_copy_a_beef_stores_keeps_the_law_869` held its growth by a wall-clock budget of 300 s alone. A law gone quadratic (every entry of a BEEF linked whole) passed it on the base in 46 s. The count pin of #1022 was withdrawn for two faults: the self-merge keeps the top entry's links, and the doors judge per input whose txid the BEEF holds, not per linked transaction.

## The derivation

For one call of `beef_entries_law` on a BEEF `b`, over its entries holding a transaction (`beef_measure`):

- `stored`: the sum of each entry's tree of copies through its links (`tree_size`);
- `held`: the inputs that carry a source, or carry none and name by their text a txid `b` holds as a transaction (`find_txid(text).tx()`, the lookup both linking doors make);
- `named`: over those inputs with no source, the `tree_size` of the entry each names.

The three doors of the call:

1. each entry as held: `law_reach(entry)`, summing to `stored`;
2. `find_transaction_for_signing(entry)`: the entry's clone, its links kept, and each input with no source given a clone of the entry it names, its links kept (`src/transaction/beef.rs`, the body of `find_transaction_for_signing`): `stored + named` over the entries;
3. `find_atomic_transaction(last)`: `add_input_proof` (`src/transaction/beef/link.rs`) expands each source key once (the own source's id, else the text) and hands a repeat `bare_stub`, a copy without links. The linked tree is the subject and one node per linked input of each transaction expanded. In every BEEF `beef_law` builds the last entry carries no link (`merge_transaction` stores the given transaction first, every other entry a copy without links; a BEEF read from bytes holds none), so every transaction expanded is an entry of `b` by its id and each linked input is one `held` counts on that entry. So at most `1 + held`.

Call total: at most `2 * stored + named + held + 1`.

Beside it each BEEF against the graph given (`graph`, walked by the test before any door): `tree` (the copies through the links, repeats counted), `distinct` (by id), `inputs` (of the distinct transactions, each once).

- `stored <= tree + distinct`: `merge_transaction` stores the given transaction as given (`tree`) and every other entry a `clone_for_beef` copy without links (one each, fewer than `distinct`); the self-merge leaves every held entry as it is (`merge_beef_entry` returns at `holds_a_transaction`), so the same; a BEEF read from bytes or merged into an empty one holds no link (one each).
- `held <= inputs`: each entry is one distinct transaction, its inputs that transaction's.
- `from_beef`, `from_atomic_beef`, and `find_atomic_transaction` of the id merged ahead of the BEEFs' calls: door 3 alone, at most `1 + inputs`.
- `clone`: exactly `tree`.

The quadratic: on a chain of `n` read from bytes the bound is `4 * n - 1` and the call judges `n * (n + 1) / 2 + 2 * n`, past it from `n = 3` (the links alone from `n = 7`).

## Runs

`--features full`, debug.

- The tip: 15 of 15 green; the BEEF run inside its pin on every call of the seed's 2,000 sequences.
- Plant A, the law linking every entry whole (`find_atomic_transaction` for `find_transaction_for_signing` in `beef_entries_law`'s loop), in a scratch worktree:
  - the base's file: `every_copy_a_beef_stores_keeps_the_law_869 ... ok`, 46.18 s;
  - the tip's file: 3 failed, 12 passed. `every_copy_a_beef_stores_keeps_the_law_869` at sequence 0 (`merge_beef into an empty BEEF: the BEEF law judged 42 copies, past the linear bound 37 (2 * 10 stored + 8 named + 8 linked + 1)`), `a_deep_chain_keeps_the_beef_law_inside_its_linear_bound_1024` (`merge_transaction: ... judged 2208 copies, past the linear bound 380`), `a_beef_copy_of_a_parent_whose_txid_text_does_not_parse_keeps_the_law_869` (`to_beef read back: ... 12 copies, past the linear bound 11`).
- Plant B, the crate's `find_transaction_for_signing` answering `find_atomic_transaction`: the same three red, 12 passed.
- The unlinked-sibling shape at `m` of 0, 1, 4, 16, 64: green on the tip and under both plants (it reaches no repeated ancestry), its count at `m = 64` past 24 per reachable transaction (the withdrawn pin's figure).

## The fold of the reads

- `find_atomic_transaction` of the id merged is held to `1 + inputs`. A shape whose given tree repeats a linked parent (a parent over a chain of 4, linked by four inputs of its child: tree 21, distinct 6, inputs 9) is green on the tip; with the linker's stub skipped (every repeat expanded) it is red at that bound, `the id merged linked 21 copies, past 1 + 9 inputs`, and with the bound removed the same plant passes `merge_transaction`'s calls and is caught at `to_beef` read back (`41 copies, past the linear bound 29`). The seeded run and the earlier shapes repeat no linked source, so they pass under that plant either way.
- `the_growth_pin_refuses_a_chain_judged_once_per_entry_1024` (`should_panic`): a chain of 8 read from bytes at the bound 31 passes, 52 is refused; with the pin's bound removed the test fails, `test did not panic as expected`.
- The file: 17 of 17 green.
