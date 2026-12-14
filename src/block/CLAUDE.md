# Rules

Reference: the BSV node, not the TypeScript SDK (which has no block module): bitcoin-sv at the line's pin v1.2.2, pow.cpp, chainparams.cpp, consensus/params.h, arith_uint256.cpp, block_index.cpp, primitives/block.cpp and consensus/merkle.cpp.

## The node decides

1. Read the node's code at the pin before you change a function here; a change lands with the node's own vectors (its `pow_tests.cpp`) or a run of real headers, never with a rewrite that rounds differently (`tests/chain_difficulty.rs`).
2. `next_work_required` is the node's `GetNextWorkRequired`, line for line: each step, public or private, names the node function and lines it copies, and the node's quirks are kept on purpose (the `uint32_t` multiply of `arith_uint256.cpp`, `GetSuitableBlock`'s sorting network) (`tests/chain_difficulty.rs`).
3. `ChainParams` holds the node's constants under their names, each constructor citing its `chainparams.cpp` lines; a parameter neither rule reads (checkpoints, the genesis hash, ports) does not go here (`tests/chain_difficulty.rs`).
4. Where the node asserts or divides by zero, this module returns a `DifficultyError` instead (`tests/chain_difficulty.rs`); run `fuzz/fuzz_targets/fuzz_chain_primitives.rs` when you change the header reader, the compact round trip or `ChainWork::from_hex`.

## Answers

5. A proof-of-work check never reads the clock: the new header's time is an argument, so an answer depends only on its inputs, on every target (`tests/arch_block_reads_no_clock_1330.rs`).
6. Hashes are kept in internal order; display order is a method. A change to `merkle_parent`'s byte order changes every proof the crate checks (`tests/chain_primitives.rs`).
7. The proof-of-work check is not the difficulty check: `check_proof_of_work` asks whether the hash meets the header's own bits, and whether those bits are the ones the chain requires is `next_work_required`, compared by the caller. Two functions for two node checks; keep them apart (no test: a design rule, no machine sees a merge of the two).

## wasm32

8. `block` builds alone on `wasm32-unknown-unknown` with warnings denied, so anything added to `primitives` for this module is used here, and anything needed only under a sibling feature is gated on it. No time, no threads, no new dependency (`tests/arch_wasm32_consumer_cells.rs`, and the Clippy step of `ci.yml` runs `block` alone with `-D warnings`).

## Panics

9. No index or slice that can panic. Every library file carries `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` after its docs; a position is read through `get` or a slice pattern, with no allowance of the lint (`tests/arch_indexing_denied_every_file_1335.rs`).
