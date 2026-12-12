### Fixed: the parse budget counts the whole heap an admitted parse retains (#1609)

- **What was wrong.** The opt-in BEEF and BUMP parse budget's
  total-accumulating forms (`per_parse_bytes` and `shared`,
  `src/transaction/beef/parse_budget.rs`, bsv-rs #1244) charged the per-element
  structs the reader builds (a BUMP's leaves, the struct per transaction, input
  and output) but not every heap term the parse holds for its lifetime: the rows
  the structure-check index keeps for the whole parse (one hashbrown slot per
  level-0 hash a BUMP proves, the per-BUMP root rows, and on the transaction side
  the retained `BeefTx` wrapper and the transaction index slot), the reader's
  cached list of a transaction's input txids at the slot it grows to, and each
  transaction's serialized bytes, which the reader keeps twice over (its raw
  bytes and the scripts' cached bytes inside its inputs and outputs). Those terms
  grow with the total of their kind over the parse, not with one element, so a
  budget sized from the charged overhead could admit a parse whose real peak heap
  passed the "about twice the budget" bound the module documents. The proportional
  form (`per_element_overhead_multiple`) bounds no running total, judging each
  element's overhead against that element's own wire span, so it was not affected.
- **What changed.** The count-only pre-scan now charges, on the
  total-accumulating path alone, the whole heap an admitted parse retains. A
  BUMP's charge (`bump_heap`, behind both the peak and the committed figures)
  adds a hashbrown slot per level-0 hash it proves and its per-BUMP fixed index
  rows (its root slots and its retained `MerklePath`); `tx_committed_heap` adds
  the retained `BeefTx` wrapper and the transaction index slot, the cached
  input-txid list at its doubling growth slot (each cached txid at the two Vec
  slots it may occupy across a grow), and each transaction's serialized
  bytes at the two copies the reader keeps (its raw bytes once and the scripts'
  cached bytes once, each at most the transaction's byte span, so twice the span
  bounds both). Each struct weight is the `size_of` of the structure it stands
  for, tied to that type by a `const` assertion that fails the build when the
  struct grows past its bound; the byte term is a multiple of the transaction's
  own byte span the scan reads. The scan still refuses before the allocation that
  would cross the budget. The proportional form keeps its per-element-only charge.
  The module and type documentation now name these terms among what the budget
  counts. No public item changes, and the budget is off by default, so with no
  budget set every read is unchanged.
- **Pinned by.** `the_committed_charge_counts_the_long_lived_index_terms_1609`
  (`src/transaction/beef/parse_budget/tests.rs`): the committed charge exceeds the
  per-element overhead by exactly the terms it now counts (the retained entry and
  transaction slot, a BUMP's per-level-0-hash row and its fixed rows, each input's
  cached txid at its doubling slot, and the transaction's byte span at the
  twice-over multiple), shown by comparison, where the old charge equalled the
  overhead. `the_scan_and_the_decoder_agree_on_a_corpus_1244` (the same file) holds
  the pre-scan's charge equal to the charge the decoder's own parsed counts imply
  through the same weights over a corpus, so the scan reaches the structure the
  decoder builds.
  `a_many_bump_bundle_is_refused_for_its_index_overhead_1609`
  (`tests/beef_parse_budget_1244.rs`): a bundle admitted by a budget that counts a
  BUMP's leaves alone, under a cap above those leaves but below the index rows the
  parse retains, is refused with the budget's own decline class
  (`Error::BeefResourceLimit`), never read as an invalid or absent BEEF. The bound
  is held at both edges, measured with `dhat` as the global allocator: an admitted
  parse's real peak heap stays within about twice the smallest budget that admits
  it, for a bundle of many BUMPs
  (`an_admitted_many_bump_parse_stays_within_the_documented_bound_1609`,
  `tests/beef_parse_budget_admitted_heap_1609.rs`), a single transaction of many
  inputs
  (`an_admitted_many_input_parse_stays_within_the_documented_bound_1609`,
  `tests/beef_parse_budget_input_heavy_heap_1609.rs`) and a single large-script
  transaction
  (`an_admitted_large_script_parse_stays_within_the_documented_bound_1609`,
  `tests/beef_parse_budget_large_script_heap_1609.rs`); and a script-heavy parse
  whose real peak heap sits well within a budget is admitted, not refused
  (`a_script_heavy_read_well_inside_the_bound_is_admitted_1609`,
  `tests/beef_parse_budget_lower_edge_1609.rs`), so the charge neither admits a
  read past the bound nor refuses one the documentation says it admits. Each
  pins its own edge: the index-overhead refusal, the two unit comparisons and the
  three upper-edge witnesses are red on the code before this change, which charged
  too little, and green after; the lower-edge witness holds the other direction,
  green on an honest charge and red only when the charge counts too much. The
  standalone transaction and merkle-path doors' own charge is pinned by
  `the_standalone_transaction_door_charges_the_bytes_it_keeps_1609` and
  `the_standalone_merkle_path_door_charges_the_level0_hash_index_rows_1609`
  (`tests/beef_parse_budget_1244.rs`), and the charge of every entry of a
  version-1 BEEF, the one after an unproven entry included, by
  `a_version_1_bundle_charges_the_entry_after_an_unproven_one_1609` (the same
  file).
- **Migration.** A caller who leaves the budget unset reads every BEEF exactly as
  before: no wire byte, verdict or public signature moves, and
  `cargo semver-checks` reports no semver update required. A caller who HAD a
  total-accumulating parse budget set (`per_parse_bytes` or `shared`) is now
  refused where the parse's retained heap passes the budget but did not before;
  that is the fix, so that an admitted read stays within the bound the budget's
  documentation states. Size such a budget from a parse's documented retained
  heap, not from the former charge: for a transaction entry it now includes each
  transaction's serialized bytes at the two copies the reader keeps and the cached
  input-txid list's growth slot beside the input and output structs. The
  proportional form (`per_element_overhead_multiple`) is unchanged. Parity:
  `BeefParseBudget` is this crate's own addition, and the reference's in-memory
  readers bound no such overhead.
