# Lane mig-910d: the migration page completed from the measurement against ten dependents (#910)

Base: `origin/beta` at `b2c7d6805d4f5dfe11791456734d3af06c58c6bf`. The newest 0.8 release: 0.8.17 (`v0.8.17`).

What changed since the lane `mig-910c` built this change: one restore cell now points at the crate's door (`find_bump`), and the restore cells of table 4 were read for the same shape (below); the stray `OP_ENDIF` row's chunk counts were the wrong way round and its example is the recorded `68 68 6a 51` (4 chunks on 0.9, 3 on 0.8.17); row 7 no longer asks a caller to clear an index before `retain_bumps`, which re-points every entry itself; a test holds every restore cell to one call.

## What was measured

On 2026-12-02 ten dependents were built against `beta` and moved with `docs/MIGRATION-0.9.md`'s fixes in scratch copies, and each one's own tests were run; a further read attributed every test that still failed. Every dependent built. The compile errors met: 3,758 in all (approximate: an error a file's earlier errors hid is not counted), ten rows of table 1 carrying 97 percent of them and five rows 87 percent. Of 58 dependent tests that failed after the fixes: none a regression of this crate; 4 the measurement's own edits (right edits made, each passing); 16 failing the same way before the move (15 on 0.8.17, 1 at the dependent's own pin); 4 the measurement's environment; 4 an answer the page stated; 30 an answer the page did not state, thirteen changes.

## What moved on the page

- Table 4 gains twelve rows for the thirteen changed answers (the link meter's onset and the typed leaf's heap charge are one row: the meter weighs the smaller heap 0.9's types hold).
- Table 2 gains two rows: `AbortAcceptance::txid` and `Error::TransactionNotJudged`'s `txid`. Neither item exists on 0.8.17, so no dependent on the stable line meets them, and the page's rule for a break between 0.8.17 and 0.9.0 does not cover them; the dependents that met them were on a 0.9.0 prerelease, and the rows say so.
- Rows 1, 3, 6, 7, 9, 12, 15 and 20 of table 1 gain the forms callers wrote that the rows did not name, and the five fixes that did not apply as written are rewritten (below).
- The steps gain the 0.8.17 run before the requirement moves, the safe search and replace, and the three traps; a section states the scale. The Met column was not counted again for any form added.

## The compiles the new rows rest on

Two scratch crates under this lane's folder, each holding the 0.8 form as a function. Against 0.8.17 (published): the row-7 writes, a held leaf flagged in place, a wallet txid's bytes read and built, a lookup by text, a txid in `json!`, a default, `contains` and a slice, a full `match` on `Verdict`: clean. Against the base: 17 errors, and 18 once the row-7 reads were mended as row 7 says, among them E0615 `attempted to take value of method txs on type &mut Beef`, E0599 `no method named find_txid_mut`, E0599 `no method named retain found for reference &[BeefTx]`, E0615 `attempted to take value of method txid on type MerklePathLeaf`, E0277 `the trait bound Txid: AsRef<[u8]> is not satisfied`, E0599 `no method named to_vec found for struct Txid`, E0277 `the trait bound Txid: TryFrom<Vec<u8>> is not satisfied`, E0308 `expected Txid, found &str`, E0277 `the trait bound Txid: Default is not satisfied`, E0277 `the trait bound Txid: serde::Serialize is not satisfied`, E0308 `expected String, found Txid`, E0277 `the trait bound &Txid: Pattern is not satisfied`, E0608 `cannot index into a value of type Txid`, E0004 `non-exhaustive patterns: &_ not covered`. The two prerelease fields against `0.9.0-beta.12` (published): clean; against the base: 4 errors, E0277 `the trait bound Txid: From<&str> is not satisfied`, E0599 on `as_deref`, E0308 `expected Box<Txid>, found String` and its read.

## The five fixes that did not apply as written

| Row | As written | What a caller met | Now |
|---|---|---|---|
| 7 | `txs()`, `bumps()`, `edit_tx` | the rows written as a `Vec` (`retain`, `remove` then `push`, a BUMP's field, `find_txid_mut(..).set_bump_index`) have no door named | `retain_txs`, `retain_bumps`, `edit_bump`, `Beef::set_bump_index`, the merges; an entry moved to the end by `retain_txs` then `merge_raw_tx(raw, index)`; `retain_bumps` re-points every entry itself |
| 20 | the alias and `Outpoint::new` | every wallet type's txid field read as display bytes (`hex::encode`, `to_vec`, one built from decoded bytes) | `to_string()`, `to_display_bytes().to_vec()`, `Txid::from_display_bytes`; never `as_wire_bytes()` where display bytes were meant |
| 1 | constructors and reads | a held leaf flagged in place (`leaf.txid = true`) | the leaf replaced by `new_txid(leaf.offset, txid)`, or `contains_and_mark(txid)`, inside a `Beef` through `edit_bump` |
| 3 and 12 | `Txid::from_hex(&text)?` | where a lookup's miss was an answer, `?` made it the function's error | the trap stated; `Txid::from_hex(&text).ok().and_then(\|t\| beef.find_txid(t))` |
| 9 | add a `_ =>` arm | the arm took `Verdict::NotJudged`, a work decline 0.8.17 answered as `SpendRefused` | the trap stated; `Verdict::NotJudged` named ahead of the wildcard |

## The class: every item of the measurement, and its row

Findings of the build (the second measurement):

| Item | Row of the page |
|---|---|
| `AbortAcceptance::txid` typed | table 2; table 4 (a text that is no txid is held as `None`) |
| a wallet type's txid hex-encoded or read as bytes | table 1, row 20 |
| a `Beef`'s rows written (`retain`, `remove`, `push`, a BUMP's field, `find_txid_mut(..).set_bump_index`) | table 1, row 7 |
| a held leaf edited | table 1, row 1 |
| a held entry moved to the end | table 1, row 7 |
| `Txid` and `MerkleHash` no serde value and no `Default` | table 1, row 3 (`Txid`), row 1 (`MerkleHash`) |
| a `Txid` in a text position (`Pattern`, a slice, `AsRef<[u8]>`, `to_vec`) | table 1, rows 3 and 20 |
| `?` turns a lookup's miss into an error | table 1, rows 3 and 12; steps |
| the spent output held aside by `from_ef` | table 4 |
| the default link bound's onset | table 4 |
| `Error::TransactionNotJudged`'s `txid` typed | table 2 |
| a work decline as `Verdict::NotJudged`; the wildcard arm takes it | table 4; table 1, row 9; steps |
| the chunks after a stray `OP_ENDIF` | table 4 |
| the admin token's strict decode | table 4 |
| the wallet's JSON byte fields as number arrays | table 4 |
| `Beef::from_binary` refuses a format byte | table 4 |

Changed answers no row stated (class B of the attribution, 30 tests):

| Item | Tests | Row of the page |
|---|---|---|
| the spent output held aside (#1180) | 1 | table 4 |
| the link meter's onset (a `Script`'s size, #843) | 1 | table 4 (with the next) |
| the heap meter's charge for a typed leaf (#843) | 1 | table 4 (with the previous) |
| `AbortAcceptance::txid` typed (#843) | 1 | table 2; table 4 |
| a work decline as `Verdict::NotJudged` (#378) | 5 | table 4; table 1, row 9 |
| the Chronicle opcodes at version 1 in the default mode (#397) | 1 | table 4 |
| `find_bump` answers the last carrying BUMP (#817) | 2 | table 4 |
| the stream reads a child before its parent and refuses a missing input at its end (#240) | 2 | table 4 |
| the chunks after a stray `OP_ENDIF` (#634) | 1 | table 4 |
| a merge takes an unflagged sibling leaf as the proof (#765) | 6 | table 4 |
| the wallet's JSON byte fields as number arrays (#105) | 5 | table 4 |
| `Beef::from_binary` refuses a format byte (#86) | 1 | table 4 |
| the admin token's strict decode (#544) | 3 | table 4 |

Beside them: the empty-text JSON of `ReviewActionResult::txid` (class A, stated by row 15 without its JSON) is on row 15; the id read after a field write, the comparison by text in a loop (the measurement's own edits, class C) are row 6's trap and step 5; the measurement also cleared an index before `retain_bumps`, which needs no clearing (row 7).

Counts: 16 findings, 13 changed answers over 30 tests, each a row; 0 items without one.

## RED

- `tests/migration_page_910.rs`' `the_page_names_what_ten_dependents_met_910`: on a scratch copy of the base with the file overlaid, 1 of 10 RED, naming the 46 statements the page lacked (the thirteen table-4 answers among them); green on the tip.
- `tests/migration_0_9_forms_910.rs`' nine new forms are documents of the tree as it is: green on the tip; the forms they replace are the scratch crates' above, clean on 0.8.17 (or `0.9.0-beta.12`) and errors on the base.

## The restore and fix cells read for a substitute of a door

Every cell of table 4's "To keep the old answer" column and every fix cell of tables 1 and 2 was read for code that re-implements a lookup, a walk, a verification or a parse this crate offers.

| Cell | Verdict |
|---|---|
| table 4, `Beef::find_bump` | points at the door: `find_bump` (a hand-written BUMP lookup before) |
| table 4, an unflagged sibling leaf (#765) | points at the door: `BeefTx::proof_vouches` (a hand-written flag read and index clearing before) |
| table 4, the admin token's decode (#544) | points at the door: `decode_overlay_admin_token`, `decode_and_verify_overlay_admin_token` (a hand-written field read before) |
| table 4, the spent output held aside (#1180) | points at the door: the link `Transaction::from_beef` makes (a field assignment before) |
| table 4, the link meter (#749) and the Chronicle opcodes (#397) | mended here: each names its setters one call to a span, where a chain of calls stood |
| table 4, the case-for-case readers (#819), the wallet's JSON bytes (#105) | no door exists: no case-blind reader and no hex reader of these types is offered; the cells stay |
| table 1, row 7, an entry moved to the end | no door exists: no door moves an entry; the cell stays, built of the doors |
| table 1, row 23, `BigNumber` and `BigInt` | no door exists: the conversion was removed; the cell stays |
| table 1, rows 3, 6 and 1 (`find_txid`, `get_source_txid`, `contains_and_mark` through `edit_bump`) | points at the door already |

`tests/migration_page_910.rs`' `no_restore_cell_spells_out_a_substitute_for_a_door_910` holds the 33 restore cells of table 4 to one call a code span, no closure and no iterator walk.

## On `beta` alone

The stable line takes emergency fixes only.
