# The interpreter's profile at the tip, 2026-12-05: time and allocations by site

The profile that [#90](https://github.com/Calhooon/bsv-rs/issues/90), as narrowed on
2026-12-01, opens with ("the profile of the interpreter on the conformance corpus and on the
bench's own scripts, time and allocations by site"), which is also step 1 of
[#514](https://github.com/Calhooon/bsv-rs/issues/514) ("where the interpreter and the
primitives spend time and allocations on numbers"): S0 of
[design/90-interpreter-speed.md](../design/90-interpreter-speed.md). It is taken on the
default build of one commit. No line under `src/` or `benches/` changes with it, and it
decides nothing: each candidate below gets a line that says what it could remove at most.

`census-2026-12-05-script-spend.json` beside this file holds the self-time tables, the shares
by library, the allocation sites and the census's counters as counted (20 passes); the
inclusive shares, the allocator's split by nearest function and the candidates' lines are in
this file alone.

## The commit, the machine, the tools

- **The commit.** `d2b38cc103dddafe6bc19ab3af45e093cf7568ac`, the default build (no unstable
  feature), the same commit and builds as
  [measurement-601-read-in-place.md](measurement-601-read-in-place.md), whose off build this is.
- **The machine.** A quiet machine (an Apple M1, 8 cores, 8 GB, macOS 26.6.2).
- **The toolchain.** `rustc 1.100.1 (20ddd0171 2026-11-25)`; the lockfile recorded beside
  this machine's entry of `benches/baseline.json`.
- **Time.** macOS `sample`, which needs no elevated rights: 20 seconds of each workload at an
  interval of 1 millisecond asked (it took 15,117 samples of the seed's passes and 14,980 of
  the corpus's, one every 1.3 ms). Symbols demangled by `llvm-cxxfilt`. A share is a
  function's samples over all samples of the run's one thread. `sample` names a frame by its
  symbol: a function inlined into its caller is counted in the caller, a handler the dispatch
  jumps to (a tail call) is counted under `step`, and symbols the linker folded together read
  `<deduplicated_symbol>`.
- **Allocations.** `dhat` 0.3.3 as the global allocator, one pass inside the profile after
  one pass outside it, backtraces of 24 frames with their inlined frames. A site is the
  function of this crate nearest the allocation, with its line.
- **By opcode and by operand size.** A sampling profiler does not see an operand's length, so
  the split of the arithmetic opcodes by operand size is read from an instrumented scratch
  copy of the commit ("The census by opcode group" below).

## The two workloads

Both run in a harness kept out of the tree, the one of the #601 record: a crate depending on
the tree by path with the bench's `wallet` feature, release profile with `debug = 1`.

- **The seed** (the bench's scripts): the 10,000 inputs of the sibling seed corpus
  (`seed.jsonl`, SHA-256 `bc0651d0f7f8193aebbd233b258148d81ca553a8f43a01fc2594b51610f554b0`)
  as `benches/script_spend.rs` runs them, that file's own `load` and `Case::run`, a pass after
  a pass: `Spend::new`, `set_flags` with the row's block word, `validate`. A pass takes
  30.538 ms in the harness (3.05 microseconds an input; the bench's row read 30.793 ms). The seed executes 498,564 opcodes a pass, 478,488 of
  them pushes, 8,890 arithmetic and 79 signature opcodes.
- **The corpus**: the 5,122 vectors of `evaluation.json` at
  `ts-stack@57c5f13055b555b83c1ef368fff3650abd21b6ef` as `tests/conformance_scripts.rs`
  evaluates them, that file's own functions: 2,922 node-script and 161 node-transaction
  vectors through `Spend` (35 of the latter skipped by the corpus's own marks), 2,000 sighash
  vectors through the sighash builder, 39 others. A pass takes 19.837 ms and prints the totals the test pins
  (`total=5122 run=4127 passed=4116 unsupported=958 skipped=37 known_failures=11 failures=0 panics=0`).
  It builds 3,071 `Spend`s a pass and executes 8,512 opcodes, 950 of them signature opcodes.
  The corpus pass holds work that is the harness's and not the interpreter's: the hex text of
  every vector read (18.72% of the samples) and the JSON looked up (4.87%).

The one-minute load read before each sampled run: 1.96 (corpus), 1.91 (seed); before the two
census runs: 1.95. The commands: `seed 100000` and `corpus 100000` (passes without end),
`sample <pid> 20 1 -file <out>` two seconds after the start; `seed_dhat sites <file>` and
`corpus_dhat sites <file>`; `seed_census 20` and `corpus_census 20`.

## Time by site: the seed

The twenty functions with the most self time (15,117 samples):

| # | function (self time) | library | samples | share |
|---|---|---|---:|---:|
| 1 | `_xzm_free` | libsystem_malloc.dylib | 2,100 | 13.89% |
| 2 | `<bsv_rs::script::spend::Spend>::step` | seed | 1,501 | 9.93% |
| 3 | `_platform_memmove` | libsystem_platform.dylib | 1,103 | 7.30% |
| 4 | `_malloc_zone_malloc` | libsystem_malloc.dylib | 1,031 | 6.82% |
| 5 | `_xzm_xzone_malloc` | libsystem_malloc.dylib | 976 | 6.46% |
| 6 | `_free` | libsystem_malloc.dylib | 766 | 5.07% |
| 7 | `<bsv_rs::script::script::Script>::chunks_within` | seed | 617 | 4.08% |
| 8 | `bsv_rs::script::chunk_budget::parse_chunks_within` | seed | 581 | 3.84% |
| 9 | `<deduplicated_symbol>` | libsystem_malloc.dylib | 518 | 3.43% |
| 10 | `<bsv_rs::script::spend::Spend>::push_stack` | seed | 489 | 3.23% |
| 11 | `<bsv_rs::script::spend::Spend>::execute_opcode` | seed | 484 | 3.20% |
| 12 | `<bsv_rs::script::spend::Spend>::op_small_integer` | seed | 469 | 3.10% |
| 13 | `<bsv_rs::script::spend::Spend>::check_node_budget` | seed | 456 | 3.02% |
| 14 | `<alloc::raw_vec::RawVecInner>::finish_grow` | seed | 433 | 2.86% |
| 15 | `<bsv_rs::script::spend::Spend>::push_stack_copy` | seed | 404 | 2.67% |
| 16 | `<bsv_rs::script::script::Script>::truncated_push` | seed | 372 | 2.46% |
| 17 | `<bsv_rs::script::spend::Spend>::pre_genesis_after` | seed | 279 | 1.85% |
| 18 | `DYLD-STUB$$free` | seed | 188 | 1.24% |
| 19 | `<bsv_rs::script::spend::Spend>::validate` | seed | 169 | 1.12% |
| 20 | `<hex::BytesToHexChars as core::iter::traits::iterator::Iterator>::next` | seed | 156 | 1.03% |

The twenty hold 86.60% of the samples. By library: the harness's binary (this crate and what
is inlined into it) 54.68%, the system allocator 36.59%, `libsystem_platform` (`memmove`,
`memset`, `memcmp`) 8.07%.

Inclusive shares, a function counted with everything under it:

| what (inclusive samples, unless said) | samples | share of the run |
|---|---:|---:|
| `Spend::new` and `Spend::with_transaction` (construction) | 3,351 | 22.17% |
| of it: `Script::chunks_within` (the chunk list parsed under the budget and copied out of the script's cache) | 2,113 | 13.98% |
| of that: `Cache::chunks_within` (the parse itself) | 1,260 | 8.33% |
| of it: `store_parsed` (the list copied into its shared handle) | 443 | 2.93% |
| of it: `Script::truncated_push` (a second walk of the bytes) | 372 | 2.46% |
| `Spend::validate` | 7,631 | 50.48% |
| of it: `Spend::execute_opcode` (the dispatch and every handler inlined into it) | 1,079 | 7.14% |
| `Spend::error` (a refusal built: the txid as hex, both stacks copied) | 488 | 3.23% |
| of it: hex text built (`hex::BytesToHexChars` and the `String` collected from it) | 287 | 1.90% |
| the drop of a `Spend` (`drop_glue::<Spend>`: its stacks, its chunk lists) | 2,859 | 18.91% |
| every script-number and big-number function out of line (`ScriptNum`, `BigNumber`, `num_bigint`, `read_number_within`, `push_arithmetic_result`) | 409 | 2.71% |
| `Spend::step`, its own code (self samples: the fetch, the checks, the handle cloned and dropped a step) | 1,501 | 9.93% |
| the interpreter together (construction, `validate` and the drop of the `Spend`) | 13,841 | 91.56% |

The allocator's 36.59%, by the function of this crate nearest above it: 16.07% under none
(the drop of a `Spend` and the bench's own clones), 10.02% under `Spend::push_stack_copy`,
1.38% under `chunk_budget::parse_chunks_within`, 1.24% under `program::store_parsed`, 1.02% under
`Spend::new`. Under the push sites together (`op_small_integer`, `op_push_data`, `push_stack`,
`push_stack_copy`, `copy_element`, `element_with_capacity`): 11.01% of the run.

## Time by site: the corpus

The twenty functions with the most self time (14,980 samples):

| # | function (self time) | library | samples | share |
|---|---|---|---:|---:|
| 1 | `<deduplicated_symbol>` (the hex text read, under `from_hex`) | corpus | 2,059 | 13.74% |
| 2 | `<k256::arithmetic::projective::ProjectivePoint>::add_assign` | corpus | 1,889 | 12.61% |
| 3 | `<k256::arithmetic::projective::ProjectivePoint as group::Group>::double` | corpus | 1,127 | 7.52% |
| 4 | `<k256::arithmetic::field::field_5x52::FieldElement5x52>::square` | corpus | 964 | 6.44% |
| 5 | `_xzm_free` | libsystem_malloc.dylib | 762 | 5.09% |
| 6 | `_platform_memmove` | libsystem_platform.dylib | 485 | 3.24% |
| 7 | `sha2::sha256::compress256` | corpus | 472 | 3.15% |
| 8 | `_xzm_xzone_malloc` | libsystem_malloc.dylib | 374 | 2.50% |
| 9 | `<str as serde_json::value::index::Index>::index_into` | corpus | 372 | 2.48% |
| 10 | `<hex::BytesToHexChars as core::iter::traits::iterator::Iterator>::next` | corpus | 349 | 2.33% |
| 11 | `crypto_bigint::modular::safegcd::invert_odd_mod_precomp::<4, false>` | corpus | 315 | 2.10% |
| 12 | `_platform_memcmp` | libsystem_platform.dylib | 311 | 2.08% |
| 13 | `<alloc::string::String as core::iter::traits::collect::FromIterator<char>>::from_iter::<hex::BytesToHexChars>` | corpus | 288 | 1.92% |
| 14 | `_malloc_zone_malloc` | libsystem_malloc.dylib | 281 | 1.88% |
| 15 | `<deduplicated_symbol>` | libsystem_malloc.dylib | 276 | 1.84% |
| 16 | `<alloc::vec::Vec<u8> as alloc::vec::spec_from_iter::SpecFromIter<u8, core::iter::adapters::GenericShunt<core::iter::adapters::map::Map<core::iter::...` | corpus | 276 | 1.84% |
| 17 | `_free` | libsystem_malloc.dylib | 233 | 1.56% |
| 18 | `_platform_memset` | libsystem_platform.dylib | 208 | 1.39% |
| 19 | `wnaf::wnaf_multi_exp::<k256::arithmetic::projective::ProjectivePoint, core::iter::adapters::map::Map<core::iter::adapters::flatten::FlatMap<core::s...` | corpus | 172 | 1.15% |
| 20 | `corpus::meas_eval` | corpus | 139 | 0.93% |

The twenty hold 75.78% of the samples. Row 1's folded symbol is the loop that reads hex text
(13.70% of the run stands directly under `from_hex`'s collect). By library: the harness's
binary 75.77%, the system allocator 16.63%, `libsystem_platform` 6.86%.

Inclusive shares:

| what (inclusive samples, unless said) | samples | share of the run |
|---|---:|---:|
| `Spend::new` and `Spend::with_transaction` (construction) | 883 | 5.89% |
| of it: `Script::chunks_within` (the chunk list parsed under the budget and copied out of the script's cache) | 465 | 3.10% |
| of that: `Cache::chunks_within` (the parse itself) | 310 | 2.07% |
| of it: `store_parsed` (the list copied into its shared handle) | 184 | 1.23% |
| of it: `Script::truncated_push` (a second walk of the bytes) | 40 | 0.27% |
| `Spend::validate` | 6,153 | 41.07% |
| of it: `Spend::execute_opcode` (the dispatch and every handler inlined into it) | 5,682 | 37.93% |
| of it: `Spend::verify_signature` | 5,197 | 34.69% |
| of that: `ecdsa::verify` (k256) | 4,847 | 32.36% |
| of it: `Spend::script_code` (the scriptCode built, `find_and_delete` in it) | 174 | 1.16% |
| `Spend::error` (a refusal built: the txid as hex, both stacks copied) | 270 | 1.80% |
| of it: hex text built (`hex::BytesToHexChars` and the `String` collected from it) | 207 | 1.38% |
| the drop of a `Spend` (`drop_glue::<Spend>`: its stacks, its chunk lists) | 402 | 2.68% |
| every script-number and big-number function out of line (`ScriptNum`, `BigNumber`, `num_bigint`, `read_number_within`, `push_arithmetic_result`) | 94 | 0.63% |
| the harness: hex text read (`from_hex`) | 2,805 | 18.72% |
| the harness: `serde_json` indexing | 729 | 4.87% |
| SHA-256 (`sha2::sha256::compress256`) | 472 | 3.15% |
| `Spend::step`, its own code (self samples: the fetch, the checks, the handle cloned and dropped a step) | 122 | 0.81% |
| the interpreter together (construction, `validate` and the drop of the `Spend`) | 7,438 | 49.65% |

The allocator's 16.63%: 5.13% under no function of this crate, 2.33% under `from_hex`, 1.70%
under `Transaction::build_serialized_bytes`, 1.12% under `build_sighash_preimage_original`,
0.73% under `program::store_parsed`, 0.70% under `chunk_budget::parse_chunks_within`. Under
the push sites: 0.38% of the run.

## Allocations by site: the seed

One pass of 10,000 inputs allocates 138,176,632 bytes in 778,348 blocks (13,818 bytes and
77.8 blocks an input); the peak of live bytes is 759,790.

| # | allocation site (the nearest frame of this crate) | at | nearest caller | bytes | share of bytes | blocks | share of blocks |
|---|---|---|---|---:|---:|---:|---:|
| 1 | `bsv_rs::script::chunk_budget::reserve_chunk` | `src/script/chunk_budget.rs:46:39` | `bsv_rs::script::chunk_budget::parse_chunks_within` | 50,225,280 | 36.35% | 23,121 | 2.97% |
| 2 | `<bsv_rs::script::spend::Spend>::push_stack` | `script/spend/stack.rs:35:14` | `<bsv_rs::script::spend::Spend>::push_stack_copy` | 35,697,984 | 25.84% | 11,830 | 1.52% |
| 3 | `bsv_rs::script::spend::program::store_parsed` | `script/spend/program.rs:166:19` | `<bsv_rs::script::spend::Spend>::materialise` | 17,244,640 | 12.48% | 20,000 | 2.57% |
| 4 | `<bsv_rs::script::script::Script>::chunks_within` | `src/script/script.rs:164:13` | `bsv_rs::script::spend::program::charge_program` | 16,924,640 | 12.25% | 19,975 | 2.57% |
| 5 | `<bsv_rs::script::spend::Spend>::new` | `script/spend/mod.rs:372:16` | `<seed_dhat::Case>::run` | 2,560,000 | 1.85% | 10,000 | 1.28% |
| 6 | `<bsv_rs::script::script::cache::Cache as core::clone::Clone>::clone` | `src/script/script_cache.rs:139:27` | `<bsv_rs::script::script::Script as core::clone::Clone>::clone` | 2,497,305 | 1.81% | 19,975 | 2.57% |
| 7 | `bsv_rs::script::spend::limits::reserve_element` | `script/spend/limits.rs:401:13` | `<bsv_rs::script::spend::Spend>::element_with_capacity` | 2,446,934 | 1.77% | 498,550 | 64.05% |
| 8 | `<bsv_rs::script::script::Script>::to_binary` | `src/script/script.rs:218:28` | `<bsv_rs::script::unlocking_script::UnlockingScript>::to_binary` | 2,433,218 | 1.76% | 9,979 | 1.28% |
| 9 | `<bsv_rs::script::spend::Spend>::new` | `script/spend/mod.rs:373:27` | `<seed_dhat::Case>::run` | 2,000,000 | 1.45% | 10,000 | 1.28% |
| 10 | `bsv_rs::script::chunk_budget::copy_push_data` | `src/script/chunk_budget.rs:68:10` | `bsv_rs::script::chunk_budget::parse_chunks_within` | 1,967,754 | 1.42% | 20,521 | 2.64% |
| 11 | `<bsv_rs::script::script::Script>::chunks_within` | `src/script/script.rs:170:26` | `bsv_rs::script::spend::program::charge_program` | 1,967,754 | 1.42% | 20,521 | 2.64% |
| 12 | `bsv_rs::script::spend::stack::snapshot` | `script/spend/stack.rs:180:13` | `<bsv_rs::script::spend::Spend>::error` | 584,232 | 0.42% | 4,149 | 0.53% |
| 13 | `<bsv_rs::script::spend::program::Program>::chunks` | `script/spend/program.rs:52:21` | `bsv_rs::script::spend::program::select_program` | 320,000 | 0.23% | 20,000 | 2.57% |
| 14 | `<bsv_rs::primitives::bsv::sighash::TxOutput as <[_]>::to_vec_in::ConvertVec>::to_vec::<alloc::alloc::Global>` | `src/slice.rs:425:31` | `<seed_dhat::Case>::run` | 320,000 | 0.23% | 10,000 | 1.28% |
| 15 | `<bsv_rs::script::evaluation_error::ScriptEvaluationError>::new::<&str, alloc::string::String>` | `src/script/evaluation_error.rs:230:30` | `<bsv_rs::script::spend::Spend>::error` | 289,568 | 0.21% | 4,498 | 0.58% |
| 16 | `bsv_rs::primitives::encoding::to_hex` | `src/primitives/encoding.rs:84:5` | `<bsv_rs::script::spend::Spend>::error` | 287,872 | 0.21% | 4,498 | 0.58% |
| 17 | `<bsv_rs::script::script_num::ScriptNum>::from_bytes` | `src/script/script_num.rs:52:29` | `<bsv_rs::script::spend::Spend>::read_number_within` | 138,040 | 0.10% | 16,021 | 2.06% |
| 18 | `<bsv_rs::script::script::cache::Cache as core::clone::Clone>::clone` | `src/script/script_cache.rs:140:27` | `<bsv_rs::script::script::Script as core::clone::Clone>::clone` | 128,174 | 0.09% | 9,996 | 1.28% |
| 19 | `<bsv_rs::script::spend::Spend>::step` | `script/spend/mod.rs:707:36` | `<bsv_rs::script::spend::Spend>::validate` | 47,288 | 0.03% | 257 | 0.03% |
| 20 | `bsv_rs::script::spend::stack::snapshot` | `script/spend/stack.rs:185:20` | `<bsv_rs::script::spend::Spend>::error` | 32,323 | 0.02% | 20,286 | 2.61% |

The twenty hold 99.95% of the bytes and 96.89% of the blocks. Read together: the chunk list
and its copies (rows 1, 3, 4, 10, 11 and 13) are 64.16% of the bytes; the stack's own growth
(row 2) is 25.84%; the element of each push (row 7) is 1.77% of the bytes and 64.05% of the
blocks.

## Allocations by site: the corpus

One pass of 5,122 vectors allocates 15,669,431 bytes in 181,662 blocks; the peak of live
bytes is 197,952. A site marked "outside the crate" is the harness's own (the test's code).

| # | allocation site (the nearest frame of this crate) | at | nearest caller | bytes | share of bytes | blocks | share of blocks |
|---|---|---|---|---:|---:|---:|---:|
| 1 | `bsv_rs::script::chunk_budget::reserve_chunk` | `src/script/chunk_budget.rs:46:39` | `bsv_rs::script::chunk_budget::parse_chunks_within` | 2,339,072 | 14.93% | 7,366 | 4.05% |
| 2 | `bsv_rs::primitives::encoding::from_hex` | `src/primitives/encoding.rs:110:5` | `corpus_dhat::from_hex` | 1,394,056 | 8.90% | 22,994 | 12.66% |
| 3 | `bsv_rs::script::spend::program::store_parsed` | `script/spend/program.rs:166:19` | `<bsv_rs::script::spend::Spend>::materialise` | 1,051,616 | 6.71% | 6,142 | 3.38% |
| 4 | `<bsv_rs::script::script::Script>::chunks_within` | `src/script/script.rs:164:13` | `bsv_rs::script::spend::program::charge_program` | 953,344 | 6.08% | 5,872 | 3.23% |
| 5 | `corpus_dhat::crediting_txid (outside the crate)` | `src/bin/corpus_dhat.rs:219:33` | `corpus_dhat::crediting_txid` | 841,536 | 5.37% | 2,922 | 1.61% |
| 6 | `<bsv_rs::script::spend::Spend>::new` | `script/spend/mod.rs:372:16` | `corpus_dhat::run_node_script` | 781,312 | 4.99% | 3,052 | 1.68% |
| 7 | `<bsv_rs::primitives::encoding::Writer>::write_i32_le` | `src/primitives/encoding.rs:907:19` | `bsv_rs::primitives::bsv::sighash::build_sighash_preimage_original` | 697,083 | 4.45% | 8,747 | 4.81% |
| 8 | `<bsv_rs::primitives::encoding::Writer>::write_u32_le` | `src/primitives/encoding.rs:879:19` | `<bsv_rs::transaction::transaction::Transaction>::build_serialized_bytes` | 683,681 | 4.36% | 10,453 | 5.75% |
| 9 | `<bsv_rs::script::spend::Spend>::new` | `script/spend/mod.rs:373:27` | `corpus_dhat::run_node_script` | 614,200 | 3.92% | 3,071 | 1.69% |
| 10 | `corpus_dhat::eval_node_script_vector (outside the crate)` | `src/bin/corpus_dhat.rs:638:10` | `corpus_dhat::eval_node_script_vector` | 609,170 | 3.89% | 2,300 | 1.27% |
| 11 | `<bsv_rs::script::script::Script>::to_binary` | `src/script/script.rs:218:28` | `<bsv_rs::script::spend::Spend>::active_script_code_base` | 568,580 | 3.63% | 9,794 | 5.39% |
| 12 | `<bsv_rs::script::spend::Spend>::push_stack` | `script/spend/stack.rs:35:14` | `<bsv_rs::script::spend::Spend>::step` | 391,392 | 2.50% | 2,839 | 1.56% |
| 13 | `bsv_rs::primitives::encoding::to_hex` | `src/primitives/encoding.rs:84:5` | `corpus_dhat::to_hex` | 385,576 | 2.46% | 6,025 | 3.32% |
| 14 | `<bsv_rs::script::spend::Spend>::script_code` | `script/spend/script_code.rs:40:64` | `<bsv_rs::script::spend::Spend>::op_checkmultisig` | 377,388 | 2.41% | 768 | 0.42% |
| 15 | `<bsv_rs::script::script::Script>::from_binary` | `src/script/script.rs:89:49` | `<bsv_rs::script::spend::Spend>::script_code` | 377,277 | 2.41% | 773 | 0.43% |
| 16 | `corpus_dhat::crediting_txid (outside the crate)` | `src/bin/corpus_dhat.rs:219:46` | `corpus_dhat::crediting_txid` | 350,640 | 2.24% | 2,922 | 1.61% |
| 17 | `bsv_rs::primitives::bsv::sighash::parse_transaction` | `primitives/bsv/sighash.rs:174:22` | `corpus_dhat::eval_node_sighash_vector::{closure#1}` | 322,880 | 2.06% | 2,000 | 1.10% |
| 18 | `<bsv_rs::script::script::Script>::from_hex` | `src/script/script.rs:71:29` | `<bsv_rs::script::locking_script::LockingScript>::from_hex` | 311,696 | 1.99% | 5,792 | 3.19% |
| 19 | `corpus_dhat::crediting_txid (outside the crate)` | `src/bin/corpus_dhat.rs:203:64` | `corpus_dhat::crediting_txid` | 187,008 | 1.19% | 2,922 | 1.61% |
| 20 | `<bsv_rs::script::script::cache::Cache as core::clone::Clone>::clone` | `src/script/script_cache.rs:140:27` | `<bsv_rs::script::script::Script as core::clone::Clone>::clone` | 180,976 | 1.15% | 2,868 | 1.58% |

The twenty hold 85.63% of the bytes and 60.34% of the blocks. 15.61% of the bytes and 12.77%
of the blocks have no frame of this crate in their backtrace (the test's own code).

## The census by opcode group

**How.** A third copy of the commit, never committed, with four timed hooks and one counting
line (36 lines in `src/script/spend/dispatch.rs`, `mod.rs`, `num.rs` and `lib.rs`, and a
module of counters):
`Spend::execute_opcode`, `Spend::validate`, and `Spend::new` and `Spend::with_transaction` are
each wrapped in a timed interval (`Instant::now()` before, `elapsed()` after) that adds its
nanoseconds and one event to a counter of its group; an opcode's group is read from its byte
before the dispatch, and for the arithmetic opcodes (`OP_1ADD` to `OP_0NOTEQUAL`, `OP_ADD` to
`OP_MOD`, `OP_BOOLAND` to `OP_MAX`, `OP_WITHIN`) from the length of the longest of the one,
two or three operands the opcode takes from the top of the stack: 0 to 3 bytes, 4 to 8 bytes,
9 bytes and more. Every number read (`read_number_within`) is counted by its length. Twenty
passes of each workload after one outside the count.

**The timer's own cost** was measured in the same process (two million empty intervals): an
empty interval reads 18.17 ns, and one event costs 48.84 ns to the interval around it. Each
figure below has its events' empty readings taken out, and `validate` the whole cost of every
opcode event inside it. With every event's cost taken out a pass of the instrumented copy
reads 29.72 ms on the seed against 30.54 ms uninstrumented, and 20.82 ms on the corpus against
19.84 ms: the census is good to about 5% of a pass, and a share under about half a percent is
not to be read to its second digit.

**The seed**, a pass:

| what | events a pass | ms a pass (timer taken out) | share of validate | share of construction and validate | share of the pass (30.54 ms) |
|---|---:|---:|---:|---:|---:|
| `Spend::new` and `Spend::with_transaction` (construction) | 10,000 | 7.279 | 49.97% | 33.32% | 23.83% |
| `Spend::validate` | 10,000 | 14.567 | 100.00% | 66.68% | 47.70% |
| opcode push (through the dispatch) | 478,488 | 4.559 | 31.30% | 20.87% | 14.93% |
| opcode flow and NOPs | 44 | 0.058 | 0.40% | 0.26% | 0.19% |
| opcode stack | 971 | 0.022 | 0.15% | 0.10% | 0.07% |
| opcode splice | 1,361 | 0.140 | 0.96% | 0.64% | 0.46% |
| opcode bitwise and shifts | 8,602 | 0.224 | 1.54% | 1.03% | 0.73% |
| opcode hash | 8 | 0.006 | 0.04% | 0.03% | 0.02% |
| opcode signature | 79 | 0.005 | 0.03% | 0.02% | 0.02% |
| opcode other | 121 | 0.089 | 0.61% | 0.41% | 0.29% |
| opcode arithmetic, longest operand 0 to 3 bytes | 3,516 | 0.418 | 2.87% | 1.91% | 1.37% |
| opcode arithmetic, longest operand 4 to 8 bytes | 4,854 | 0.635 | 4.36% | 2.91% | 2.08% |
| opcode arithmetic, longest operand 9 bytes and more | 474 | 0.062 | 0.43% | 0.28% | 0.20% |
| opcode arithmetic, too few operands | 46 | 0.019 | 0.13% | 0.09% | 0.06% |
| the arithmetic opcodes together | 8,890 | 1.135 | 7.79% | 5.20% | 3.72% |
| the arithmetic opcodes on operands of 0 to 8 bytes | 8,370 | 1.053 | 7.23% | 4.82% | 3.45% |

An arithmetic opcode costs 119 ns on operands of 0 to 3 bytes, 131 ns on 4 to 8 bytes and
131 ns on 9 bytes and more. The longest operand of the 8,844 arithmetic opcodes that found
their operands: 0 to 3 bytes 39.8%, 4 to 8 bytes 54.9% (3,248 of them at exactly 8 bytes),
9 bytes and more 5.4% (468 at 9 bytes, 5 at 10, 1 at 32). Of the 15,374 numbers read a pass
by every reader: 56.2%, 40.7% and 3.1%.

**The corpus**, a pass:

| what | events a pass | ms a pass (timer taken out) | share of validate | share of construction and validate | share of the pass (19.84 ms) |
|---|---:|---:|---:|---:|---:|
| `Spend::new` and `Spend::with_transaction` (construction) | 3,071 | 1.287 | 14.90% | 12.97% | 6.49% |
| `Spend::validate` | 3,071 | 8.640 | 100.00% | 87.03% | 43.55% |
| opcode push (through the dispatch) | 2,429 | 0.044 | 0.51% | 0.45% | 0.22% |
| opcode flow and NOPs | 2,692 | 0.042 | 0.49% | 0.42% | 0.21% |
| opcode stack | 426 | 0.030 | 0.35% | 0.30% | 0.15% |
| opcode splice | 182 | 0.018 | 0.21% | 0.18% | 0.09% |
| opcode bitwise and shifts | 894 | 0.035 | 0.40% | 0.35% | 0.17% |
| opcode hash | 218 | 0.058 | 0.67% | 0.59% | 0.29% |
| opcode signature | 950 | 7.656 | 88.61% | 77.13% | 38.59% |
| opcode other | 168 | 0.040 | 0.46% | 0.40% | 0.20% |
| opcode arithmetic, longest operand 0 to 3 bytes | 408 | 0.074 | 0.86% | 0.75% | 0.37% |
| opcode arithmetic, longest operand 4 to 8 bytes | 109 | 0.019 | 0.21% | 0.19% | 0.09% |
| opcode arithmetic, longest operand 9 bytes and more | 0 | 0.000 | 0.00% | 0.00% | 0.00% |
| opcode arithmetic, too few operands | 36 | 0.012 | 0.13% | 0.12% | 0.06% |
| the arithmetic opcodes together | 553 | 0.104 | 1.21% | 1.05% | 0.53% |
| the arithmetic opcodes on operands of 0 to 8 bytes | 517 | 0.093 | 1.08% | 0.94% | 0.47% |

An arithmetic opcode costs 182 ns on operands of 0 to 3 bytes and 170 ns on 4 to 8 bytes; no
arithmetic opcode of the corpus meets an operand of 9 bytes or more. Of the 2,283 numbers
read a pass: 94.2% of 0 to 3 bytes, 5.6% of 4 to 8, 0.2% (4 a pass, at 9 bytes) beyond. By
kind of vector a pass of the instrumented copy spends 63.7% in the node-script vectors, 26.1%
in the sighash vectors and 9.3% in the node-transaction vectors.

## The candidates of #90's design, a line each

The yardstick: a change is kept by the speed loop only when its claimed row falls by more
than 5% (and 50 ns) in both attempts, and the design itself drops a step under 2%. So a
candidate is "worth a build" when the most it could remove of a workload is over 5% of it,
and "not worth a build" when that most is under 5%. A ceiling is not a gain: it is the whole
of what the candidate touches. The seed is the row `script_spend/seed_block`.

| Candidate | The most it could remove | Seed | Corpus | By the numbers |
|---|---|---:|---:|---|
| S1 construction: the chunks taken without their copies, the truncated push read in the one walk | The two copies of the chunk list (`Script::chunks_within` less the parse in it, `store_parsed`) and the second walk (`truncated_push`); in bytes, the two copies | 11.03% of the time (5.64 + 2.93 + 2.46); 26.15% of the bytes | 2.53% of the time (1.03 + 1.23 + 0.27); 13.65% of the bytes | worth a build on the seed, unless #601's in-place reader is kept: the reader removes the list itself and was measured at 11.61% to 12.85% on the seed, and the two claim the same cost |
| S2 the walk: no handle cloned a step (its other half, the executing flag kept as a count, is in the tree as `ConditionalStack`) | `Spend::step`'s own code, of which the handle's clone and drop are one part the profiler cannot split off | 9.93% | 0.81% | worth a build on the seed, as far as a ceiling says: the handle's own share is not known. A clone and a drop alone cost 9.8 ns in a loop that does nothing else; `step`'s own code costs 6.1 ns a step |
| S3 the scriptCode once | `Spend::script_code`, and inside `verify_signature` what is not `ecdsa::verify` (the digest, the scriptCode serialized again) | 0.00% (no signature check reached) | 1.16% and at most 2.34% more; 7.67% of the bytes | not worth a build on these two workloads; its own workload (a transaction of many signature checks, `transaction_sign_verify`) was not profiled |
| S4 the error: `to_hex` from a byte table | The hex text built under `Spend::error` | 1.90% | 1.38% | not worth a build: under the design's 2% on both |
| S5 elements: the element of a push reused | The allocator under the push sites (the design builds S5 only above 10%), and the frees of those elements in the drop | 11.01% of the time (64.05% of the blocks) | 0.38% (the element's site, `limits::reserve_element`, is not among the corpus's twenty largest by bytes, so its share of the blocks is not in this record) | worth a build on the seed by the design's own line, once its question of retained capacity under a memory budget (Q90.4) is answered |

The 9.8 ns of S2's line is a loop of 400 million clones and drops of an `Arc<[u64]>` in the
harness, three rounds: 9.84, 9.89 and 9.82 ns a pair, over an empty loop of 0.34 ns.

Three readings beside the table:

- Construction is 22.17% of the seed's samples and the drop of a `Spend` 18.91%; `validate` is
  50.48%. On the seed, building a spend and freeing it cost four fifths of what running it
  costs.
- On the corpus one third of the time is signature verification in `k256` (32.36%), which no
  candidate touches (#92's subject).
- The system allocator holds 36.59% of the seed's samples and 16.63% of the corpus's.

## #514: the script numbers' share, by operand size

| | Seed | Corpus |
|---|---:|---:|
| The arithmetic opcodes, share of `validate` | 7.79% | 1.21% |
| The same, share of construction and `validate` together | 5.20% | 1.05% |
| The same, share of a pass | 3.72% | 0.53% |
| Of `validate`: longest operand 0 to 3 bytes | 2.87% | 0.86% |
| Of `validate`: longest operand 4 to 8 bytes | 4.36% | 0.21% |
| Of `validate`: longest operand 9 bytes and more | 0.43% | 0.00% |
| Sampled: every script-number and big-number function out of line, share of the run | 2.71% | 0.63% |
| Blocks allocated with a number function in the backtrace, share of the pass's blocks | 3.23% (25,165) | 1.87% (3,394) |

The sampled share and the census agree in size (the census also counts the handlers' own
code, which the sampler files under the dispatch).

**What a small inline form could save at most.** If every arithmetic opcode on operands of 0
to 8 bytes cost nothing: 7.23% of `validate` on the seed (4.82% of construction and `validate`,
3.45% of a pass) and 1.08% of `validate` on the corpus (0.47% of a pass). Both are under the
loop's 5% of a row, so by these two workloads step 2 of #514 is not worth a build for speed:
it cannot be kept on `script_spend/seed_block`. In allocations it could remove at most 3.23%
of the seed's blocks.

**The large form** (step 3) is not exercised by either workload: on the seed 473 arithmetic
opcodes a pass meet a longest operand of 9 or 10 bytes and one meets an operand of 32 bytes
(the whole group of 9 bytes and more is 0.43% of `validate`), and on the corpus's arithmetic
none is past 5 bytes. Its witness stays #378's 16 MiB `OP_MUL` step, a workload of its own
that neither the bench nor the corpus holds. The line on the small form above does not lean
on this: it rests on the share of time of the opcodes on operands of 0 to 8 bytes.

## Limits, and what was not measured

- One machine, one day; a sampled share moves by a few tenths of a point from run to run.
- `sample` does not split inlined code: `execute_opcode` holds its inlined handlers, and
  `step` holds its own checks, the fetch and the handle together.
- The census's timer costs more than some of what it times (an event costs 48.84 ns, a push
  about 10 ns): its small groups are estimates, and its arithmetic figures carry a
  correction of about a seventh.
- Not profiled: `transaction_sign_verify` (S3's own workload), the sibling's other corpora,
  a wasm32 build, Linux.
- The primitives' own numbers (`BigNumber` outside the interpreter, #514's step 4) are not in
  either workload beyond what the interpreter calls.
- S0's row of the design also asks the sibling harness's `seed` and `all` columns, kept per
  entry, and a `samply` profile: neither was taken. The time profile is macOS `sample`'s, and
  the verdicts held are the conformance corpus's pinned totals.

## Appendix: the census hooks

The dispatch hook, as applied to the scratch copy (the other three wrap `validate`, `new` and
`with_transaction` the same way; `num.rs` gains one counting line):

```rust
    ) -> Result<(), ScriptEvaluationError> {
        let group = crate::meas::group_of(opcode, &self.stack);
        let t0 = std::time::Instant::now();
        let r = self.execute_opcode_inner(opcode, data);
        crate::meas::add_op(group, opcode, t0.elapsed().as_nanos() as u64);
        r
    }
```

`group_of` files an opcode by its byte: `0x00` to `0x4f` and `0x51` to `0x60` pushes; `0x61`
to `0x6a` and `0xb0` to `0xb9` flow and NOPs; `0x6b` to `0x7d` stack; `0x7e` to `0x82` splice;
`0x83` to `0x88`, `0x98` and `0x99` bitwise and shifts; `0x8b` to `0x97` and `0x9a` to `0xa5`
arithmetic; `0xa6` to `0xaa` hash; `0xab` to `0xaf` signature; the rest other.
