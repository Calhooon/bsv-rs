# Lane fix-mutants-set: every file of a measured surface is in its set (#705)

Base: `d9252a55` (pull request #1205's head, not yet on `beta`). Scripts, their
tests, the census measurement and documents; no line under `src/`.

## The sets against the tree

Found by each surface's directory, its `mod` tree, and the history of each file
outside every set (the commit that added it, and the share of its added lines that
the same commit deleted from a measured file). Test-only files (`#![cfg(test)]` or
named `*_tests.rs`) are no measured files and are left out of the counts.

| Surface | Measured on the base | Outside every set on the base | Since this change |
| --- | --- | --- | --- |
| script | 56 files, `src/script/**/*.rs` | none | unchanged |
| beef | 8 files, `src/transaction/beef*.rs` | 13 of `beef/` (`collect`, `in_memory`, `index`, `link`, `link_budget`, `link_limits`, `link_weight`, `merge_entry`, `merge_graph`, `proof_fold`, `proof_link`, `rows`, `signing`); 11 of `beef_stream/` (`ambiguous_length`, `budget`, `cursor_ranges`, `cursor_tip`, `deferred`, `evaluation`, `reason`, `rederive`, `spends`, `stream_error`, `tip`) | 32 files |
| merkle | 2 files, `merkle_path.rs`, `merkle_path_walk.rs` | `merkle_node.rs`, `merkle_path_batch.rs`, `merkle_path_legal.rs`, `merkle_path_tsc.rs`, `merkle_path_verify.rs` | 7 files |
| wire | 17 files, `src/wallet/wire/**/*.rs` | none in its home | unchanged |
| substrates | 23 files, `src/wallet/substrates/**/*.rs` | none | unchanged |
| identity | 5 files by name | 18: `badge`, `client`, `client_door_args`, `client_record`, `client_record_lenient`, `client_token`, `client_trust`, `contacts_actions` (98 of its 245 added lines moved out of `contacts.rs` in `813f642c`), `contacts_auth`, `contacts_legacy`, `contacts_record`, `contacts_spend`, `mod`, `reveal`, `revoke`, `token_envelope`, `token_maps`, `types` | 23 files |

Every one of the 47 holds code a mutant reaches (each lists mutants below), so none
is left out for holding no logic. One file of a home is a row of `OUTSIDE_SETS`:
`src/transaction/beef_stream/cursor_ranges_tests/coinbase.rs`, a child module of the
test-only `cursor_ranges_tests`.

Outside every home, the history names one partial split of a measured file:
`src/wallet/validation/crypto.rs` (51 of its 134 added lines moved out of
`src/wallet/wire/validation.rs` in `1b0cdeab`). It is `wallet::validation`, shared
with `ProtoWallet`, whose unit tests the wire surface's skips leave out; it stays
outside the sets here, a question for its own change. The other files the history
named came from commits that edited a measured file beside adding an unrelated one
(no moved lines).

## Mutants, before and after

`cargo mutants --list --colors=never --features <the surface's> --file <its globs>`
(cargo-mutants 27.1.0, the configuration's exclusions applied):

| Surface | Before | After |
| --- | ---: | ---: |
| script | 2,556 | 2,556 |
| beef | 765 | 1,449 |
| merkle | 87 | 175 |
| wire | 747 | 747 |
| substrates | 1,162 | 1,162 |
| identity | 235 | 981 |

## The plan

`derived_shards` now reads each surface's mutants as the larger of its measurement
and `SET_MUTANTS` (the listing above), and a surface with no measurement its two-part
estimate a mutant times the measured growth. `docs/census/shard-minutes-2026-12-02.json`
was read again from run 46809018009's artifacts by the corrected `timing` (each
script shard had counted one other shard's mutant; shard 5/9 is now projected at
240.3 minutes of stage two).

| Surface | Shards before | Shards after | Expected longest |
| --- | ---: | ---: | ---: |
| script | 18 | 18 | 237.5 |
| beef | 3 | 6 | 218.1 |
| merkle | 1 | 1 | 103.2 |
| wire | 7 | 7 | 225.0 |
| substrates | 17 | 17 | 238.9 |
| identity | 1 | 8 | 239.5 |
| all | 47 | 57 | 13,239 shard-minutes |

Projected from 01:00Z by the plan's own waves: at 14 in the window and the tail at 6,
about 27.8 hours (28 in the window, 29 in the tail; 23.3 before); with
`heavy_max_parallel=20`, about 19.9 hours (40 and 17; 15.4 before), inside a day.

## The reviews' suggestions on the shard plan

The two reviews numbered 18; four are one another's twins, so 14 are distinct. All
are applied.

| Review | Suggestion | Done |
| --- | --- | --- |
| rule 1, str 6 | a shard cancelled inside stage two projected from the shards that ended | applied, `TimingOfAPartialRun705`; the census file regenerated |
| rule 2, str 3 | `timing` counts a shard's own mutants alone | applied, the same test |
| rule 3 | the tree's tests name their census files | applied: the figures test reads its two named files; the plan test compares with `derived_shards` |
| rule 4 | `JOB_MINUTES`' comment | applied |
| rule 5 | the scripts' row in `tests/CLAUDE.md` | applied, with this change's classes |
| rule 6, str 5 | the deadline stops the tool and its tests | applied: SIGINT, two minutes, SIGKILL to the pass's session; tested |
| rule 7, str 8 | no two-stage shard that ended | applied: refused by name; tested |
| rule 8 | the projection sentence | applied: the sentence states the new rule |
| str 1 | `timing` finds a tail shard's job | applied, tested |
| str 2 | the record writer finds a tail shard's job | applied, `RecordOfATailShard705` |
| str 4 | a shard stopped inside stage one | applied as a projection for all its mutants at the rate of those it judged (left out, its slowest shard would read faster) |
| str 7 | the derived plan's waves inside the window | applied, tested |
| str 9 | the deadline given in seconds | applied, tested |
| str 10 | the refresh needs a landed record | applied |

## The guard

`files_outside_sets` lists every `.rs` file whose path begins with a surface's home
(`SURFACE_HOMES`) that is in no set, not test-only and no row of `OUTSIDE_SETS`;
`test_705_every_file_of_a_surface_s_home_is_in_a_set` requires the list empty. On the
base's sets it names 47 files: the 29 BEEF and Merkle files and the 18 identity files.
