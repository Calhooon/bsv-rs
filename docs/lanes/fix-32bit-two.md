# fix-32bit-two: two tests state their expectation for every width (part of #96)

Base: `beta` at `b08921ae9f8257805f06e70d66e8dc5033ad6c3a`. On `beta` alone: the stable line
takes emergency fixes only. No line of the library's code under `src/` changes (two of its
unit-test modules do); no wire byte, verdict, error text or public item moves.

## What the 32-bit run found

`features.yml`'s job `tests (32-bit)` ran on `beta` at `e83693d1` (run 46809004984): 6,405
passed, 2 failed. Both tests landed after the job's own green dispatch. In each the crate's
answer is the same on both widths and the test derived a value at the target's width.

| Test | What fired | Cause | Mend |
|---|---|---|---|
| `transaction::beef::proof_fold_tests::to_beef_writes_the_recursive_walks_bytes_on_generated_graphs` | the floor `by_trim >= 20` (19); the per-case byte assertion held | three index draws through `usize` (`proof_fold_tests.rs`, `blocks` and `source`; `proof_fold_trim_tests.rs`, `Block::or_expanded`): rand 0.8 samples a `usize` range from 32 bits of the stream on a 32-bit target and 64 on a 64-bit one, so the seeded corpus differed by width | each draw through `index`, a `u64` range cast back: on a 64-bit target the same draw as before (the `usize` and `u64` samplers are one algorithm there), on a 32-bit target the same draw as on 64 |
| `the_doors_answer_as_they_did_before_the_held_output_1180` | the golden digest | `estimate_size()` (a `usize`) folded by `to_le_bytes`: 8 bytes on 64 bits, 4 on 32 | folded as `u64`: the same 8 bytes on 64 bits, so `BASE_DIGEST` is unchanged |

`SliceRandom::choose` and `shuffle` draw through `u32` for any slice below 2^32 elements
(rand 0.8 `seq::gen_index`), so they were width-independent already and are unchanged.

## The evidence (on a 64-bit host)

- The counts of both generated tests, printed with the draws through `usize` (the base), through
  `u64` (this change) and through `u32` (the 32-bit `usize` sampler, emulated):

  | Draw | `merge_beefs` one pass / loop / refused / trim | `to_beef` one pass / trim |
  |---|---|---|
  | `usize` on 64 bits (base) | 292 / 308 / 56 / 31 | 98 / 22 |
  | `u64` (this change, every target) | 292 / 308 / 56 / 31 | 98 / 22 |
  | `u32` (base on 32 bits, emulated) | 297 / 303 / 51 / 31 | 97 / 19 (RED, as the run read it) |

- The leading twelve draws of `index` at seed 11650 over lengths 2 to 7 twice, `[1, 0, 3, 1, 3, 2, 0, 2,
  1, 0, 4, 4]`, equal a reimplementation of rand 0.8's `u64` sampler in `u64` and `u128` alone
  (no `usize`), so the draw is the same arithmetic on every target.
- The 1180 digest with the size folded as `u32` (the base on 32 bits, emulated) is `2cac65e4..`,
  the digest the run read (RED); folded as `u64` it is `BASE_DIGEST`.

## Tests of the same shape

Every test file and unit-test module touched by a commit on `beta` since 2026-12-01, searched for
an index drawn through `usize` from a seeded generator and for a `usize` folded into an
expected value:

| Place | Verdict |
|---|---|
| `src/transaction/beef/proof_fold_tests.rs` (both generated tests), `proof_fold_trim_tests.rs` | mended here |
| `tests/transaction_held_output_doors_1180.rs` | mended here |
| `src/transaction/merkle_path_batch_tests.rs` (`shuffle`) | already width-independent |
| `tests/beef_tx_order.rs`, `tests/broadcaster_acknowledged_txid.rs`, `tests/text_doors_any_string.rs`, `tests/transaction_identity_843.rs` (draws through `u64`) | already width-independent |
| `tests/transaction_response_bound_1179.rs` (a 2^53 cell a 32-bit `usize` cannot hold, stated per width) | already width-independent |
| `src/transaction/merkle_path.rs`, `src/transaction/beef.rs`, `src/overlay/historian.rs` (`usize` draws in older generators, per-case assertions with no count or digest) | not of this shape |

## Not verified here

This host runs no test for a 32-bit target. The hosted run of `features.yml` on this branch's head
`c59c8334` (run 46815330856, 2026-12-02) was green: 557 test binaries, 6,407 tests passed, 0 failed
on the 32-bit target.
