# The complete run's survivors on the BEEF and merkle surfaces (#817)

Branch `lane/surv-817` from `origin/beta` at `2eb34049`. Issue #817's last open
row: the complete mutation run before the 0.9.0 tag, its survivors over the BEEF
and merkle surfaces read, each one killed by a test or stated. Tests and records
alone: no line of code under `src/` moves.

## The run

The complete run of 2026-12-02, `nightly.yml` run 46809018009 at `beta`
`e83693d1`. Its script surface did not finish (a separate change mends its shard
plan); its `beef` surface (4 shards) and its `merkle` surface (1 shard) ended.
The five `mutants-<surface>-<k>-<n>` artifacts and `mutation-plan` were read
with `gh run download`, and every mutant's outcome through
`mutants_record.survivors` (the score job's own reader, both stages): a survivor
is one of the shard's whole set.

| Surface | Files | Mutants | Caught | Missed | Unviable | Timeout |
|---|---|---:|---:|---:|---:|---:|
| beef | `src/transaction/beef*.rs` (8 files) | 765 | 677 | 8 | 79 | 1 |
| merkle | `merkle_path.rs`, `merkle_path_walk.rs` | 87 | 74 | 1 | 12 | 0 |

The timeout (`beef_stream.rs:1320:9`, `BeefDecoder::on_run_done` replaced by
`()`) timed out in its pass and again in its lone re-run, so under the re-run
rule it is a timeout and no survivor; it stood as one in the record of
2026-11-04 too (`1263:9` then).

Against that record (`docs/census/mutants-2026-11-04.json`): its survivors on
the two surfaces were two missed (`merkle_path.rs:584:13`, the `shared` field
deletion, at `merkle_path_walk.rs:70:13` since the walker moved; and
`beef_stream.rs:1378:25`, `*` to `+`, at `1416:25` now) and three timeouts. Both
missed mutants stand again; the seven others are new, five of them in files the
surface measured since the record (`beef_raw_frame.rs` and `beef_writable.rs`
were written after it).

## Each survivor

| File | Line:col | Mutation | Function | Answer |
|---|---|---|---|---|
| `beef.rs` | 443:47 | `&&` to `\|\|` | `Beef::trim_known_proven` | killed |
| `beef_raw_frame.rs` | 42:14 | `>` to `>=` | `Scan::skip` | equivalent |
| `beef_raw_frame.rs` | 42:14 | `>` to `==` | `Scan::skip` | equivalent |
| `beef_raw_frame.rs` | 73:76 | `\|` to `^` | `Scan::var_int` | equivalent |
| `beef_stream.rs` | 1416:25 | `*` to `+` | `const CHUNK` | killed |
| `beef_stream.rs` | 2949:36 | guard to `true` | `Cursor::from_binary` | killed |
| `beef_stream.rs` | 2949:46 | `&&` to `\|\|` | `Cursor::from_binary` | killed |
| `beef_writable.rs` | 295:9 | `Ok(Default::default())` | `Beef::merge_snapshot_oracle` | killed |
| `merkle_path_walk.rs` | 70:13 | delete field `shared` | `RootWalker::shared` | stated before |

The kills, each RED on a scratch copy of this tree with the mutant applied by
hand (its own target dir), green without it:

- `tests/beef_rows_843b.rs`' `a_trim_keeps_the_parse_an_edit_gave_a_proven_entry_817`:
  the trim parses an entry held raw that names no input only where the entry
  holds no parse; a proven entry given a parse by `edit_tx` (the bytes
  unchanged, the parse carrying metadata) keeps it. Under the mutant the bytes
  are parsed again and the metadata is gone (`left: None`). An unproven entry
  cannot tell the arms apart: it always holds its parse (`update_input_txids`).
- `tests/beef_stream.rs`' `the_stream_asks_its_source_for_sixteen_kib_at_a_time_817`:
  every read `BeefStream` asks of its source is a 16,384-byte buffer (a
  recording source over a 602-element chain). Under the mutant 1,040.
- `src/transaction/beef_stream/cursor_ranges_tests.rs`'
  `a_cursor_naming_edges_of_a_txid_only_entry_is_refused_817`: a cursor whose
  txid-only entry is given an edge (written by this crate's writer, which
  writes an entry's edges as they stand) is refused in `edges of no raw
  transaction`. Both mutants read it back.
- `src/transaction/beef/prepass_621_tests.rs`'
  `the_snapshot_oracle_door_is_the_round_trip_of_the_written_order_817`: the
  fuzz target's oracle door is the round trip over the written order on every
  BEEF the vectors hold. Under the mutant it answered an empty BEEF.

The equivalents, recorded in `.cargo/mutants.toml` with their rule and three
reads (cold, adversarial, rule; each accepted all three): `skip`'s two clauses
return one refusal, and the second, `n > left`, holds for every length at or
past 2^53 - 1 because no slice is that long on any target, so `>=` and `==` in
the leading clause give the same answer and words; `(v << 8) | x` and `(v << 8) ^ x` are
equal, the operands' bits disjoint. `mutants_entries.py`: 31 entries, each one
listed mutant.

The `shared` field deletion was declared equivalent on three reads by #603
(PR #628) and stays a survivor: cargo-mutants 27.1.0 lists a struct-field
deletion whatever `exclude_re` says, which the toml's comment above the walker's
entries states.

## The class: files outside the measured set

The beef surface reads `src/transaction/beef*.rs` (top level) and the merkle
surface two files by name (`.github/scripts/nightly_mutants.py`, `SURFACES` and
`is_gate_path`). Outside them on this tree: the thirteen files under
`src/transaction/beef/` (`collect.rs`, `in_memory.rs`, `index.rs`,
`link.rs`, `link_budget.rs`, `link_limits.rs`, `link_weight.rs`,
`merge_entry.rs`, `merge_graph.rs`, `proof_fold.rs`, `proof_link.rs`, `rows.rs`,
`signing.rs`), the eleven under `src/transaction/beef_stream/` and five merkle
files (`merkle_node.rs`, `merkle_path_batch.rs`, `merkle_path_legal.rs`,
`merkle_path_tsc.rs`, `merkle_path_verify.rs`). Adding them is not one line: the
surface's glob, the gate-path predicate, the complete run's shard counts and its
per-surface estimates move together, and the glob would reach the test modules
those folders hold. None is added here.
