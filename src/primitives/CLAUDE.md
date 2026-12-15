# Rules

Reference: ts-stack packages/sdk/src/primitives/ decides each byte, then go-sdk primitives/.

## Input

1. No index or slice that can panic. Every library file carries `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` after its docs; an index that stays is an allowance on its one item with its reason, listed in `tests/indexing_allowed/primitives.txt` (`tests/arch_primitives_indexing_denied_1335.rs`, `.github/scripts/test_indexing_allowed.py`).
2. `Reader::read_var_int` and `from_var_int` refuse a varint not written in its shortest form, and so do the transaction, BEEF, streamed BEEF and BUMP readers; `Reader::read_var_int_lenient` reads one, for a caller's own legacy format (`tests/canonical_varint.rs`, `tests/chain_encoding.rs`); every reader of the crate reads a count or a length through the crate-private `Reader::read_count`, never `read_var_int_num` or `read_var_bytes`, so a value past a 32-bit index is refused in one class on every target (`no_reader_of_the_crate_reads_through_a_narrow_door_1650`), and no library code turns an integer into an index by `usize::try_from` or casts a read's answer `as usize` but through `primitives::to_index`, save a listed few no outside bytes carry or every target holds whole (`no_library_code_converts_an_integer_to_an_index_but_through_to_index_1650`); a value a reader keeps (a BUMP index, a leaf's offset) is held at its full width or refused alike on every target, never narrowed; every conversion of an integer read from outside bytes to an index in the readers is `primitives::to_index`, whose unit-test switch (`at_index_width`) narrows all of them to a 32-bit index on a 64-bit host.
3. `P256PublicKey::from_bytes` refuses a SEC 1 tag `05` before it reads, as the reference reads only `02`, `03` and `04` (`tests/primitives_p256_tag05_witness.rs`).

## Randomness and hashing

4. One random source. Every draw in the library goes through `random.rs`; a function that returns a `Result` answers a failed draw with an `Err`, never a panic, and no other file under `src/` names a random crate (`tests/arch_one_random_source.rs`).
5. Hashed collections use the seeded hasher: the standard `HashMap`, `HashSet` and `IndexMap` are refused in the library unless the site's reason is listed (`tests/arch_seeded_collection_hashers.rs`).

## Numbers

6. `BigNumber` allocates without a fallback, so code that multiplies numbers it did not choose bounds them first; the interpreter judges each result's length from its operands before it computes (`src/script/spend/arithmetic_room_tests.rs`). Secret-key arithmetic never uses `BigNumber` (`src/primitives/ec/CLAUDE.md`).
7. Nothing in `number/` panics or asserts at run time; every buffer is asked of the allocator first, and a refusal is an `Err` (`tests/arch_number_engine_no_panic_514.rs`).
8. Under the unstable `a8-numbers`, `BigNumber::from_hex` and `BigNumber::from_dec_str` read on the number engine and carry no value to `num-bigint` or back (`src/primitives/bignum_engine_int_tests.rs`).
9. Under the unstable `a8-numbers`, no code built outside the tests and the differential doors names `num_bigint`: `BigNumber`'s `pow`, `mod_pow` and `gcd` are the engine's own (`tests/arch_number_engine_no_bridge_514.rs`, `src/primitives/number/powers_tests.rs`).
