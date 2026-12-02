# Pull request #1194: the proving BUMP's index, the doors that attach it, and a merkle path from a TSC proof (part of #101)

Base: `origin/beta` at `7e930a70`. The stable line takes emergency fixes only, so this is on `beta` alone.

## The census rows of #101, read again on the base

| # | ask | here |
|---|---|---|
| 1 | the scoreboard rows at target as a merge condition | superseded (the issue's comment of 2026-11-15: the targets continue on the one line after the merge, each additive) |
| 2 | phases 0 to 5 exited as a merge condition | superseded (the same comment replaces the gate of 2026-10-27) |
| 3 | gate 1: every decided break on `beta`, freeze tests green | not built here (the breaks of #843 are other pull requests'; open pull requests carry rows of it) |
| 4 | gate 2: `sibling-judge` a required check on `beta` | not built here (#97's rows) |
| 5 | gate 3: the canary green on the prerelease that carries everything | not built here (a measurement at the gate, owed once that prerelease is cut) |
| 6 | gate 4: every divergence row says what this crate does and carries a filing number or "not filed" | not built here (a measurement at the gate); the row this pull request adds says both sides and "none" |
| 7 | gate 5: one quiet bench baseline run on the tip against the newest 0.8 release | not built here (a measurement at the gate) |
| 8 | `Beef::find_atomic_transaction` a `Result` | not built here (a break; an open pull request, #1181, carries it); on the base still `src/transaction/beef/link.rs:235`, `-> Option<Transaction>` |
| 9 | the docs of `from_beef` and `from_atomic_beef` open by naming the link budget and `from_beef_subject` | not built here (it rides with row 8); on the base still `src/transaction/transaction.rs:444` |
| 10 | one migration page for the cut, `-D warnings` advice first | not built here (no migration page under `docs/` on the base) |
| 11 | `Beef::find_bump_index`, a door attaching the proving BUMP (one entry, all entries), a `MerklePath` constructor from a TSC proof | built here: `Beef::find_bump_index`, `Beef::link_proof`, `Beef::link_proofs`, `MerklePath::from_tsc_proof` (no such item on the base: `git grep "fn find_bump_index\|fn link_proof\|fn from_tsc"` finds none) |
| 12 | the 0.8 line's security fixes until a consumer's services move; `SECURITY.md` dates its end | not the repository's to do until then (a release act) |

## What is built

- `Beef::find_bump_index(txid) -> Option<usize>` (`src/transaction/beef/proof_link.rs`): the last BUMP holding the txid at level 0, `None` for an entry the readers set aside (the root guide's BEEF contract). `find_bump` answers through it, so the rule is in one place.
- `Beef::link_proof(txid) -> Result<Option<usize>>` and `Beef::link_proofs() -> usize`: the rule the merge doors already apply to an entry they store (`try_to_validate_bump_index`, the reference's `#tryToValidateBumpIndex`, `Beef.ts:1329-1340` at `ts-stack@57c5f130`): an entry with no index takes the BUMP that proves it and its leaf is flagged; an index the entry names is kept. The reference has no public door of either kind; the names are this crate's (the issue's text suggested `link_proof`).
- `MerklePath::from_tsc_proof(txid, index, &nodes, height) -> Result<MerklePath>` (`src/transaction/merkle_path_tsc.rs`): the reference wallet's `convertProofToMerklePath` (`packages/wallet/wallet-toolbox/src/utility/tscProofToMerklePath.ts:10-79` at `ts-stack@57c5f130`, the same at the head of its `main` on 2026-12-01), check for check and in its words, then `MerklePath::new`.

The replacement lines for a caller are in the CHANGELOG entry.

## How the reference was run

`git archive 57c5f130 packages/sdk/src packages/sdk/mod.ts packages/wallet/wallet-toolbox/src` into a scratch folder, a `node_modules/@bsv/sdk` beside it whose `package.json` maps `.` to `mod.ts` and `./*` to `src/*.ts`, and `bun tests/support/merkle_path_tsc_101.mjs <folder>` (bun 1.4.2), twice, byte-identical; the output is `tests/vectors/merkle_path_tsc_101.json` (51 cases: 36 accepted, 15 refused). Every case is this crate's answer: the bytes, the root and the words.

## Tests

- `tests/merkle_path_tsc_101.rs` (6), `tests/beef_proof_doors_101.rs` (8): compile-RED on a scratch copy of the base with the two files and the vector added (the items absent).
- `tests/beef_rows_843b.rs`: the two new `&mut` doors added to `DOORS` and to the property, each answer restated by hand, six outcomes floored under the counts of the run (`link_proof`: 202 not held, 288 kept, 24 linked, 290 no BUMP; `link_proofs`: 76 linked, 733 none).
- `fuzz_merkle_path`: the input read as a TSC proof too; run from its seeds for 180 s on this host, no crash.
