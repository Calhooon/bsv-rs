# `Beef::find_atomic_transaction` answers a `Result` (#101: two of its asks)

Base: `beta` at `f14a6182`. The change is on `beta` alone: the stable line takes emergency fixes only.

## The asks of #101, read again on the base

| # | Ask | Here |
|---|---|---|
| 1 | the scoreboard rows at target as a merge condition | superseded (the issue's comment of 2026-11-15: the targets of #90 to #96 are no longer conditions of the merge) |
| 2 | phases 0 to 5 exited as a merge condition | superseded (the same comment replaces the gate of 2026-10-27) |
| 3 | gate 1: every decided break on `beta`, freeze tests green | not built here (the rows of #843, other pull requests) |
| 4 | gate 2: `sibling-judge` a required check on `beta` | not built here (#97's rows; a protection setting, no code here) |
| 5 | gate 3: the canary green on the prerelease that carries everything | not built here (a measurement on a prerelease not cut) |
| 6 | gate 4: every divergence row names a filing or "not filed" | not built here (a scan of the list, another pull request) |
| 7 | gate 5: one quiet bench baseline against the newest 0.8 release | not built here (a measurement on a runner) |
| 8 | `Beef::find_atomic_transaction` a `Result` | built here (`src/transaction/beef/link.rs`; on the base `pub fn find_atomic_transaction(&self, txid: Txid) -> Option<Transaction>` at line 235, no open pull request naming it) |
| 9 | `from_beef` / `from_atomic_beef` docs open with the budget and name `from_beef_subject` | built here (`src/transaction/transaction.rs`; on the base "Parses a transaction from BEEF format.") |
| 10 | one migration page for the cut, `-D warnings` advice first | not built here (outside this pull request; no page under `docs/` on the base) |
| 11 | `Beef::find_bump_index`, a door attaching the proving BUMP, a `MerklePath` constructor from a TSC proof | not built here (outside this pull request; `git grep "fn find_bump_index\|fn link_proof\|fn from_tsc"` finds nothing on the base) |
| 12 | the 0.8 line's security fixes until the services move; `SECURITY.md` dates its end | not built here (a release act) |

## The doors after the change

- `Beef::find_atomic_transaction(&self, txid: Txid) -> Result<Option<Transaction>>`: the default link bound (`BeefLinkLimits::default()`); `Err(Error::BeefResourceLimit(_))` a refusal, `Ok(None)` no parsed transaction held for the txid (absent, txid-only, or raw bytes under a BUMP index that vouches for it), `Ok(Some(_))` linked. It is now a thin form of the limited door.
- `Beef::find_atomic_transaction_limited(&self, txid: Txid, limits: &BeefLinkLimits) -> Result<Option<Transaction>>`: unchanged, the caller's limits. Both names are kept (the issue's text asks for a `Result`, not for one name to go).
- `Beef::find_transaction_for_signing(&self, txid: Txid) -> Result<Option<Transaction>>`: the same three answers under the default link bounds its clone meter reads (#749); `Err(Error::BeefResourceLimit(_))` before the clone that would pass them, where it answered `None`.

The reference: `findAtomicTransaction(txid: string): Transaction | undefined` (`ts-stack@4d0ea63c8` `packages/sdk/src/transaction/Beef.ts:639-646`), go-sdk `FindAtomicTransaction(txid string) *Transaction` (`go-sdk@2ca481c` `transaction/beef.go:739-745`); neither bounds its link, so neither has a refusal to answer.

## Callers moved

`src/transaction/beef.rs` (three unit-test sites, the signing door and its comment), `src/transaction/beef/reference_603_tests.rs`, fourteen files under `tests/`, `fuzz/fuzz_targets/fuzz_beef_parser.rs` and `fuzz/fuzz_targets/support/identity_law.rs`. No caller in `examples/`, the README or `benches/`. A site that skipped on `None` in a generated loop skips on `Ok(Some(..))` failing (`let Ok(Some(..)) else`), keeping what it judged; a site that expected a linked transaction expects the bound to hold first.

## Tests

`tests/beef_find_atomic_result_101.rs`, five tests; compile-RED on the base (11 errors); its rustdoc test RED with the `transaction.rs` hunk reverted. `tests/beef_signing_bound_749c.rs` asserts the signing door's `Err(BeefResourceLimit)`, RED with the door's `Result` taken back.
