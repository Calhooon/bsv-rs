# The cursor's reader checks the range of every field before any use

Base: `origin/beta` at `ca10ac30` (it holds `5d26f6c6`, the cursor's `tip` and `subject` accessors and the BSC6 form).

A cursor is the caller's own saved state of a streaming read (`Cursor::to_binary`, `Cursor::from_binary`). It has no twin in the reference, so this crate's writer is its specification: a field value the writer never produces is refused by the reader, in the class and words the reader already uses for a cursor it cannot read (`BeefError("not a cursor: ...")`, or the `Reader`'s own `ReaderUnderflow` for bytes cut short). This record is the class table of this change: rule 5 (nothing panics on input) and rule 6 (wasm32) of the root `CLAUDE.md`.

## The class table

The magics: BSC6 (written), BSC5, BSC4, BSC3 and BSC2 (read). Every field below is read for every magic that carries it; a field a magic does not carry is its default. Line numbers are of this change's tree at `c4e6fa3a`, `src/transaction/beef_stream.rs` unless named. "Checked" is the state after this change; the last column says whether the check is new.

| Field (magics) | Wire | Held as | Later uses | Checked at the read | New |
|---|---|---|---|---|---|
| magic | 4 bytes | flags | the layout | yes, `:2829` (`the leading word`) | no |
| mode byte | u8 | bool | spends checked or not | yes, `:2831` | no |
| subject (all) | presence + 32 | `Option<Hash32>` | `index.subject`, the atomic rule | presence byte yes; the subject entry held to it, `cursor_tip.rs` `check_raw_entries` | no |
| frame `pos` (all) | u64 | u64 | the decoder's position, every offset it names, `pos += take` (`:903`, `:954`), the entries' and held set's bound | no value refused (the writer writes the bytes read, unbounded); the sums saturate | the sums, yes |
| frame `k` (all) | u64 | u64 | `k += 1` per element (`:917`), `elements_read` | no value refused; the sum saturates | the sum, yes |
| phase | u8 | enum | `leave_boundary`'s next state | yes, `:2839` | no |
| version | u32 | u32 | `== BEEF_V2` at a transaction's start | no: any word reads as V1's layout, which a later frame refuses or reads | no (not of either kind) |
| frame subject | presence + 32 | `Option<Hash32>` | the atomic rule | presence byte yes | no |
| `bumps_left`, `txs_left` | u64 each | u64 | counted down only behind `> 0` (`leave_boundary`) | no (no use underflows) | no |
| `steps`, `work` | u64 each | u64 | `steps += 1`, `work += ...` per fold and at the end (`fold_bump`, `fold_txid_only`, `fold_tx`, `finish`) | no value refused; the sums saturate | the sums, yes |
| last raw entry (BSC6: txid, offset, length, proof word; earlier: txid, offset) | presence, 32, u64, u64, word | `RawEntry` | `Cursor::tip`, `place as usize` (`cursor_tip.rs:316`) | yes, `check_raw_entries` (`:2959`): past the bytes read, length 0 beside a word, a place at or past the BUMPs or at one not carrying the txid, and the rest of that check | no |
| subject entry (BSC6) | as above | `RawEntry` | `Cursor::subject` | yes, as above, and its txid the subject's | no |
| BUMP heights and roots | varint count, u64 + 32 each | `Vec<(u64, Hash32)>` | heights read by `spends.rs` | count: no allocation ahead of the items; values any | no |
| **proven positions** | varint count, 32 + u64 each | `HashMap<Hash32, u64>` | `index.bumps.get(*i as usize)` (`spends.rs:159`): a source's height; `bump_carries` | **yes, new**: a position at or past the cursor's BUMPs (`a proven position`); so no value past a 32-bit `usize` reaches the cast | yes |
| **later carriers** | varint count, 32 + u64 each | `HashSet<(Hash32, u64)>` | `bump_carries`: a proof word's place, a later fold's claim | **yes, new**: not later than the earliest carrier the proven set holds, no such carrier, or naming no BUMP (`a later proven position`) | yes |
| transaction txid, `at` | 32, u64 | key, u64 | `at` a refusal's offset alone | no (`at` is never cast or summed) | no |
| flags (raw bit) | u8 | bool | raw or txid-only | yes, `:2886` (0 or 2; BSC2 also 1, 3) | no |
| **txid-only entry** (raw bit 0) | as above | `TxEntry { raw: false }` | a spend's parent (`ParentIsTxidOnly`), the atomic walk | **yes, new**: no BUMP proves its txid, or a coinbase height beside it (`a txid-only entry`) | yes |
| **coinbase height** | presence + u64 | `Option<u64>` | a spend's maturity (`check_maturity`, checked sub) | **yes, new**: not the height of a BUMP that carries the entry's txid (`a coinbase height`) | yes |
| outputs count | varint | loop bound | `Vec::new` then a push per item read | no allocation ahead of the bytes | no |
| output satoshis | u64 | u64 | the spend's sum under `MAX_MONEY` (checked before the add) | no (the sum is guarded at its use) | no |
| **output script length** | varint | `usize` | the bytes read | **yes, new**: one rule whose width is a parameter (`cursor_ranges::fit`); a length past the bytes is `ReaderUnderflow` on every target (until now a conversion error on a 32-bit target) | yes |
| `inputs` (BSC3 to BSC6) | u64 | u64 | `inputs += n` per raw fold (`:2204`), `model_work` | no value refused; the sum saturates | the sum, yes |
| edges (BSC3 to BSC6) | varint count, 32, varint, 32 each | `Box<[Hash32]>` | the atomic walk | yes, `:2940`ff: ascending, of a raw entry | no |
| wanted | presence, varint, 32 + u32 each | `HashSet` | which outputs are kept | presence byte yes | no |
| held set (BSC4 to BSC6) | count, then per entry offset, txid, varint length, inputs, spends | `Deferred` | `fold_tx` (`work += wire_len`), `release_one` | counts bounded by the bytes left (`deferred.rs` `count`, `bounded_capacity`); offsets ascending and before the frame (`:545`) | the length, yes |
| **held transaction length** | varint | u64 | the work charge, the tip's length when released | **yes, new**: offset plus length past the frame (`a held transaction past its frame`, `deferred.rs:551`) | yes |
| held input and output `at` | u64 | u64 | a refusal's offset alone | no (never cast or summed) | no |
| metered work (BSC5, BSC6) | 32 + u64 | `WorkSpent` | `WorkBudget::charge` (`checked_add`) | presence byte yes; the sum is checked at its use | no |
| pause offset, txid | u64, 32 | `Pending` | `start_of`, `release_next` (exact match) | yes, `:3019`, `cursor_ranges::check_pause`: before the frame only for a ready held transaction | no |
| **pause input** | u32 | u32 | `skip(from as usize)` (`spends.rs:69`) | **yes, new, for a held pause**: past the held transaction's inputs (`a pause past its inputs`, `:3019`) | yes |

Kind (a), a 64-bit number used as a `usize` or summed: the proven positions (closed: held below the BUMP count, which a `usize` holds), the output script length (closed: one width rule), the held transaction's length (closed: held inside the frame), the five counters a resume adds to (closed at their sums: saturating, as no read check can refuse a value the writer can write; `BeefIndex::spec_size`'s sum with the inputs counted saturates too). The other `as usize` sites reached from a cursor read a `u32` (`spends.rs:69`, the pause input) or a value already held below a `usize` (`cursor_tip.rs:316`).

Kind (b), a proof word or a marker that a transaction was proven: the tip's and the subject's proof words (closed before this change, `check_raw_entries`), the proven positions, the later carriers, the txid-only entries and the coinbase heights (closed here).

## Tests

`src/transaction/beef_stream/cursor_ranges_tests.rs`, seventeen tests. The ten written with the checks: each builds a BEEF with this crate's writers, reads it with the streaming reader, takes the cursor this crate's writer writes, changes one field of the state the writer serializes, writes it again with the same writer (so the field is found by the writer's own layout, never a counted offset) and reads it back. On a scratch copy of this tree with the reader's new checks removed (its own target dir), 8 of the 10 fail with the changed cursor read back `Ok`; the counters' test fails there by the decoder's overflow panic; the width helper's test (`fit` at width 32 of `u32::MAX + 1`, run on a 64-bit host) fails there by the helper's absence. The proven positions' test changes a txid that no raw entry names, so no older check refuses it.

Seven more, each RED on a scratch copy with the one hunk it pins reverted alone: the counters set to their limit on a cursor taken before any element, under a subject and structure only, so a resume folds a BUMP, a txid-only entry and a raw transaction and counts the atomic end (RED with the BUMP fold's, the txid-only fold's or the end's sum unsaturated, by the overflow panic); the same under a subject with the scripts run, its work held at `u64::MAX` (RED with the end's sum unsaturated); `spec_size` called on every changed cursor of both counters' tests (RED with its sum unsaturated); a txid-only entry given the height of the BUMP that carries it (RED with the txid-only clause's coinbase half removed); a coinbase proven by a later carrier read (RED with the later carriers left out of the coinbase check); a length that fills the bytes left exactly (RED with `>` made `>=`); the cursor reader's text naming `var_bytes` and neither `read_var_bytes` nor `read_var_int_num` (RED with the call site put back, which a 64-bit host cannot tell by a run); and two faults in two entries named by the lower txid on 64 reads (RED with the entries walked in the hash map's order).

Every cursor test of the tree resumes to its verdict (15 integration files and the library's stream tests, run for this change); every cursor the new tests take round-trips byte for byte.

## The fuzz target

`fuzz_cursor_resume`: bytes 0-1 the cursor's length, then the cursor, then the rest of a BEEF; `Cursor::from_binary`, then `StreamVerifier::resume` under headers that carry every root, a work budget, a memory budget and a clock that pauses at every other input, each cursor the reading takes held to the round trip while its position stands below `u64::MAX`. Its 19 seeds are written by `fuzz/corpus-gen` (`cursor_corpus`) from six BEEFs of `tests/vectors/beef_of_any_size/`.

The run (`cargo +nightly-2026-10-30 fuzz run -O`, pieces of 450 s): the first piece found, after 218,210 executions, a cursor whose position stood 27 bytes short of `u64::MAX`; once the position saturates, the offsets recorded after it are not exact and the reader refuses the cursor the reading wrote. The writer reaches no such position short of 2^64 bytes read; the target holds the round trip below it and says so. Then four pieces, 1,800 s in all: 29,907,995 executions, no crash.
