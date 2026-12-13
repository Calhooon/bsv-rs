# BSV Primitives Module
> Cryptographic primitives for the BSV blockchain in Rust

## Overview

This module provides cryptographic primitives compatible with the BSV TypeScript and Go SDKs: hash functions, symmetric encryption (AES-256-GCM), encoding utilities, binary serialization, arbitrary-precision integers (BigNumber), HMAC-DRBG, secp256k1 elliptic curve operations (ECDSA, BRC-42), and P-256 curve operations.

**Status**: Complete - All cryptographic primitives implemented with cross-SDK compatibility verified.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module declarations and re-exports |
| `hash.rs` | SHA-1, SHA-256, SHA-512, RIPEMD-160, HMAC, PBKDF2, HKDF (RFC 5869); every HMAC and HKDF is keyed through one private helper, `keyed_mac`, the one `expect` of the module with its invariant written at the site (an HMAC takes a key of any length; hmac 0.13 has no infallible constructor from a slice); the module's `#[path]` test children follow |
| `hash_tests.rs`, `hash_hmac_kdf_tests.rs` | `hash.rs`'s unit tests: the single hashes, the incremental hashers, hash160, HMAC-SHA256 and PBKDF2; the UTF-8 SHA-256 cases, HMAC-SHA1 and HKDF (RFC 5869), the keyed helper against the hand-keyed HMAC over keys of every length to past both block sizes, and RFC 4231's HMAC-SHA256 and HMAC-SHA512 vectors; `#[path]` test children of `hash.rs`, moved from it for the file-size ratchet (#1187); each compiled only while `hash.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `hash_state.rs` | `SeededState`, the crate's public per-process `BuildHasher` (SipHash-1-3; a state takes its key at its first hash, never when it is built: the key drawn once per process from the crate's random source, or, where the host refuses the draw then, a key derived from the one the standard hasher takes there, kept by that state alone for its life, never a panic; the module's documentation states the contract and what a caller on a hosted target does; opaque, `Debug` shows no key), and the `SeededHashMap`/`SeededHashSet`/`SeededIndexMap` aliases carried by every hashed collection the library holds; `clippy.toml`'s `disallowed-types`, denied in `src/lib.rs`, refuses the standard ones but at a site allowed with a listed reason (#1166, `tests/arch_seeded_collection_hashers.rs`) |
| `hash_state_short_write_tests.rs` | `hash_state.rs`'s unit tests of the integer writes: each width's short path after every tail position, over a sweep of values, against `write` of the integer's native-endian bytes (the whole state) and the zero key against `std::hash::DefaultHasher`; a run of mixed writes compared after every write; the table keys' shapes, signed integers, `bool` and `char` under the zero key against the standard default hasher; the calls of `write` counted, none for an integer write; in the unit tests, the check that the hasher is SipHash-1-3, run once at the first hasher a table builds, panicking at every table's hasher while it is not; a `#[path]` test child of `hash_state.rs`, kept apart from it for the file-size ratchet |
| `random.rs` | The library's one random source, crate-private (#1338): every draw (private keys, nonces, key IDs, IVs, seeds, serial numbers, the random change digit, the hasher's process key) reads the platform's source through `getrandom` 0.4 here alone (`getentropy` on macOS, `getrandom(2)` on Linux, `ProcessPrng` on Windows, `globalThis.crypto.getRandomValues` on wasm32-unknown-unknown, `wasm_js` set on every build); `try_fill`, `try_bytes32` and `try_key_by_rejection` (a private key, thirty-two bytes drawn again until the curve takes them) answer a failed draw as `CryptoError` (`the platform random source failed: ...`) where the site returns a `Result`, and `try_fill_worded` in a site's own words where it had them before (`Mnemonic::new`, `generate_hd_key`, the two IVs); where the public signature cannot fail, `key_by_rejection` (built on the same loop: `PrivateKey::random`, `P256PrivateKey::random`, panicking `Error: <reason>`) and `fill_or_panic` (`SymmetricKey::random`, `Failed to generate random bytes: <reason>`) panic in the words they panicked in before; no function under `src/` that returns a `Result` calls a panicking draw (`tests/arch_one_random_source.rs`); under `cfg(test)`, `seam::refuse_after` refuses a thread's draws after a count, so a unit test reaches each site's answer to a failed draw; `try_digit_1_to_9` draws the change digit by rejection over a byte (below 252), uniform; no other file under `src/` names a random crate (`tests/arch_one_random_source.rs`) |
| `random_tests.rs` | `random.rs`'s unit tests: the digit's rejection over every byte, its spread over 90,000 draws, the failed draw's error; through the seam, each `Result` site's error on a failed draw (the Shamir coefficient and coordinate, the Schnorr nonce, the certificate field key, the random change, unwritten on `Err`) and the words of the sites that keep theirs; a `#[path]` test child of `random.rs` |
| `symmetric.rs` | AES-256-GCM encryption (32-byte nonce for BSV SDK compatibility): `SymmetricKey` and its impls; the module's `#[path]` test children follow |
| `symmetric_tests.rs`, `symmetric_aesgcm_tests.rs` | `SymmetricKey`'s unit tests: the constructors, the round trip and its refusals, the cross-SDK and JSON vectors; the AES-GCM edge cases and tampering; `#[path]` test children of `symmetric.rs`, moved from it for the file-size ratchet (#1187); each compiled only while `symmetric.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `encoding.rs` | Hex, Base58, Base58Check, Base64, UTF-8; the module's public paths (it re-exports what `encoding/` holds) |
| `encoding/reader.rs` | `Reader` (the varint readers among its methods), `bounded_capacity`, the crate-private `fixed_bytes` |
| `encoding/writer.rs` | `Writer`, `MAX_COMPACT_SIZE`, `var_int_len`, `to_var_int`, `from_var_int` |
| `encoding/text_tests.rs`, `encoding/binary_tests.rs` | The module's unit tests: the text encodings; `Reader`, `Writer`, the varints and the TypeScript compatibility cases; each compiled only while `encoding.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `bignum.rs` | Arbitrary-precision integers for EC scalars: `BigNumber`, its construction, its byte and text forms and its traits; the module's `#[path]` children follow. Its value is its engine's (`engine::E`), reached through the seam below alone. `to_bytes_be_checked` frames a value in a given length or answers `None` where `to_bytes_be` makes its documented panic (#1605) |
| `bignum_engine.rs` | `BigNumber`'s engine (#514): `num-bigint`'s `BigInt` and one function per operation the methods of `bignum.rs` and `bignum_arith.rs` ask of the value, each the expression the method wrote before the seam, its operands owned where that expression handed `num-bigint` an owned value whose buffer the answer is written into (`add_owned`, `add_owned_pair`, `sub_owned_rhs`, `neg_owned`: the sign corrections of `modulo`, `mod_inverse` and `mod_pow`, the extended Euclid step, a negative hex text's negation), so the default build allocates what the code before the seam did (`tests/bignumber_owned_arithmetic_heap.rs`); declared by `mod.rs` as `bignum_engine` without the UNSTABLE `a8-numbers` and as `bignum_engine_big` with it (the large form of the engine below, and the oracle) |
| `bignum_engine_int.rs` | Built only with the UNSTABLE `a8-numbers` (#514): `BigNumber`'s engine on the crate-private `Int` of `number/`, the same functions with the same answers: an operation on small-form operands computed inline where its result stays in the small range; add, subtract, negate, the absolute value, the shifts, the parity, the byte forms, the decimal and the hexadecimal text on `Int`'s own engine (`number/large.rs`, step L1), the multiply (`number/large/mul.rs`, steps L2 to L4), the divide with its remainder (`number/large/div.rs`, step L5) and the readers of hexadecimal and decimal text (`number/large/text.rs`, step L7: `num-bigint`'s leniency kept, a refusal the engine's `TextRefusal`, in `num-bigint`'s words); `pow`, `modpow` and `gcd` `bignum_engine.rs`'s on the values as `BigInt` through the engine's bridge, put back in the canonical form; the public surface unchanged |
| `bignum_oracle.rs` | Built in the unit tests with `a8-numbers` alone: `bignum.rs` and its children built a second time over `bignum_engine.rs` (`Oracle`, the methods as they ship without the flag), the oracle of the differential below, which it declares; its copies of the base and edge-case tests run there too |
| `bignum_differential_tests.rs` | Built in the unit tests with `a8-numbers` alone: every public `BigNumber` operation on the flag's engine against `Oracle`, on a boundary matrix (zero, one, the `i64`, `u64` and `i128` bounds from both sides, the small form's edges, every byte width to 40, the curve's order and prime, numbers to 4096 bits) and generated values to 48 bytes; every reading of each result compared, a value computed two ways equal and hashed alike, every spelling of zero and the readers' refusals, the documented panics; the reach of each operand class held to a floor |
| `bignum_arith.rs` | `BigNumber`'s arithmetic, comparisons, bit lengths, modular arithmetic, curve constants and conversions to primitive types; `#[path]` child of `bignum.rs`, moved from it for the file-size ratchet (#1187) |
| `bignum_engine_int_tests.rs` | `bignum_engine_int.rs`'s unit tests: `BigNumber::from_hex` and `from_dec_str` under `a8-numbers` carry no value to `num-bigint` or back, read by the bridge's count `CROSSINGS` (#514, step L7) |
| `bignum_inner.rs` | `BigNumber`'s internal value, lent inside the crate alone under `script` (#843d23); `from_script_bytes`, `script_len` and `write_script`, one body each over the engine's three functions of the same names, through which `ScriptNum` reads and writes a script number's bytes (`bignum_engine.rs`'s on `BigInt`, `bignum_engine_int.rs`'s on `Int` under the UNSTABLE `a8-numbers`, no `BigInt` between; #514, step L7), so each engine's arm is built, and its faults judged, under its own word; `#[path]` child of `bignum.rs` |
| `bignum_tests.rs`, `bignum_extended_tests.rs` | `BigNumber`'s unit tests, the base tests and the edge cases; `#[path]` test children of `bignum.rs`, moved from it for the file-size ratchet (#1187); each compiled only while `bignum.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `number/mod.rs` | `Int` (#514), crate-private, built only with the UNSTABLE `a8-numbers` feature: the interpreter's integer, a small form holding an `i128` inline (every value of `-(2^127 - 1) ..= 2^127 - 1`, every script number of up to 16 bytes, always small) and a large form for every other value; owned arithmetic that promotes where a result leaves the small range, the shifts, the conversions and the script encoding; its size pinned per target at compile time |
| `number/large.rs` | The large form's engine (#514, the design's step L1), the one place `Int` names its implementation: `Large`, a sign and a magnitude of limbs (`u64` on 64-bit pointers, `u32` on 32-bit), held canonical, its size pinned per target; add and subtract in the owned operand's buffer, compare, negate, the absolute value and both shifts; `reserve`, every buffer asked of the allocator first, and in the unit tests `with_engine_ceiling` and `with_engine_grants`, an allocator that refuses past a figure or after a count of grants; every function that allocates returns `TryReserveError`, which `Int`'s `try_` operations pass on and their infallible twins hand to the allocator's failure handler; no `panic!` or run-time assertion in its non-test code (`tests/arch_number_engine_no_panic_514.rs`); in the unit tests its two doors to the divide are the held ones of `large/div_held_tests.rs` |
| `number/large/bytes.rs` | The engine's byte forms: a script number's bytes, unsigned bytes in either order and big-endian two's complement read into limbs, the magnitude written out of them |
| `number/large/text.rs` | The engine's decimal text by the quadratic basecase (repeated division by the largest power of ten a limb holds) and its hexadecimal text by limbs; and the readers of both (step L7): `unsigned_digits` and `signed_digits` judge a text with no allocation by `num-bigint`'s rule (one leading `+` taken, a `-` where signed, a `_` skipped but before the first digit) and give `Digits`, the one thing `from_digits` reads, a hexadecimal text's digits packed into limbs, a decimal text's folded in a limb's largest power of ten at a time, the limbs reserved once; `TextRefusal`, the two refusals in `num-bigint`'s words |
| `number/large/text_tests.rs` | The readers' unit tests: every lenient and refused form, every ASCII byte in each place of a text and seeded digits at every count across the limb's and the decimal chunk's boundaries, read as `num-bigint` reads them, value and refusal's words; one reservation holds every limb, and its refusal is an `Err` |
| `number/large/mul.rs` | The multiply below the transform (#514, the design's step L2): the schoolbook basecase, Karatsuba's subtractive split, the unbalanced form (the longer operand cut into blocks of the shorter's length) and the squares (a basecase square forming each cross product once, a Karatsuba square of three half squares, taken when the two magnitudes are equal); the thresholds `MUL_KARATSUBA_THRESHOLD` and `SQR_KARATSUBA_THRESHOLD` set by the sweep (`docs/a8/sweep-514-l2.md`), no Toom-3 rung, a product whose shorter operand reaches `MUL_NTT_THRESHOLD` (512 limbs; a square `SQR_NTT_THRESHOLD`, 640 limbs on 64-bit pointers and 512 on 32-bit ones) to the target's transform (`ntt.rs`, `ntt32.rs`); the product's buffer and one scratch reserved fallibly and once, the scratch's length computed first by `mul_scratch`/`sqr_scratch`, which follow the recursion, every split checked; the depth bounded by `MUL_DEPTH_LIMIT` (past it the basecase), held by `const` assertions; `BigNumber`'s multiply on it under the flag |
| `number/large/mul_tests.rs` | `mul.rs`'s unit tests: every product and square to 80 limbs, and at every threshold and one limb either side (balanced, unbalanced, the unbalanced edge, the squares; random, all-ones, #378's witness shape, a power of two, and one all-ones operand beside a random one) against `num-bigint`, a base-256 schoolbook written in the file and `BigNumber`, each threshold's reach held to a floor; each rung, product and square, against the basecase with a scratch of exactly the computed length (one limb short an `Err`), its lengths written from the thresholds, so each limb width reaches every rung, the reach counted; the scratch's length at one and two splits against figures written out by hand, the unbalanced form's at many blocks and one level under the depth bound; the depth bound, and one level under it a single split; the rungs' own buffers at each length class against `STEP_PEAK_MUL`; every reservation refused an `Err`, under an allocator ceiling and by a count of grants (a multiply asks for its product and its scratch alone); `Int`'s and `BigNumber`'s multiply held to the rungs, and a product at the transform's threshold to the transform, by the count of reservations each asks; the thresholds' bytes held by `const` assertions beside them, which the interpreter's differential tests' lengths are written for; the engine's door on its seeds' shapes; the sweep, an ignored test run by hand in a release build |
| `number/large/div.rs` | The divide (#514, the design's step L5): the schoolbook basecase (Knuth's Algorithm D, a digit refined by the divisor's second limb) and the recursive division of Burnikel and Ziegler, the quotient cut into blocks of the divisor's length, each block a division by the divisor's top and a product with the rest taken away; the corrections bounded by `DIV_CORRECTION_LIMIT` (2, a recursive step) and `DIGIT_CORRECTION_LIMIT` (1, a digit), derived in the module's docs, one past a bound an `Err` (the corrections still allowed counted down, the count refusing at zero, so the loop ends within its bound whatever remainder it is handed), and a digit's estimate taken down `ESTIMATE_STEPS` (2) times, a count its loop states; `DIV_DC_THRESHOLD` and `DIV_NEWTON_THRESHOLD` (32 KiB, the same bytes on both limb widths by a `const` assertion) set by the sweep (`docs/a8/sweep-514-l5.md`); a divide whose quotient and divisor both reach the second, and a block's product at a quotient that long, to the top rung (`div/newton.rs`), so no divide and no remainder crosses the bridge; the quotient and one scratch reserved fallibly and once, the scratch's length computed by `div_scratch`, which follows the recursion (none at the top rung, which reserves its own); the depth bounded by `DIV_DEPTH_LIMIT` (12: the seven halvings from Newton's threshold to the recursive one and a few levels, by a `const` assertion, so a walk of the recursion costs at most two to the bound); a zero divisor, which every caller refuses first, an `Err`; `BigNumber`'s `div`, `modulo`, `mod_floor` and `mod_inverse` on it under the flag |
| `number/large/div/newton.rs` | The divide's top rung (#514, the design's step L5, its section 1.2): Newton's reciprocal of the divisor in the integer form, the upper half's reciprocal ahead of the whole with one guard limb (`RECIPROCAL_LEAST`, `STEP_GUARD`), its base case one recursive division of all ones below `RECIPROCAL_BASE` (4 KiB), within three of the true reciprocal at every length; then Barrett's quotient, one reciprocal of the divisor with a zero limb below it for the whole divide and one estimate for each block of the quotient, the quotient or one below it, raised at most `BARRETT_CORRECTION_LIMIT` (1) times, counted down as the recursion's corrections are; every product on the engine's whole ladder (`product`: the transform with its packing and its peel from `MUL_NTT_THRESHOLD`, the rungs below it under that); a residual out of its range, a product past its place, a remainder below zero or a second correction an `Err`; each bound derived in the module's docs and held by a `const` assertion or a test; the reciprocal's levels bounded by `RECIPROCAL_DEPTH_LIMIT` (32, one call a level); every buffer reserved fallibly |
| `number/large/div_tests.rs` | `div.rs`'s unit tests: every quotient and divisor to 24 limbs, and each threshold and one limb either side (the divide's two, the multiply's its products reach), on random, all-ones and power-of-two operands, #378's witness shape and dividends built from a quotient and a remainder at their ends, against `num-bigint`, `BigNumber`, the identity `a = q b + r` written in base 256 and its residues modulo 61-bit primes; every sign pair; the recursion against the basecase with a scratch of exactly the computed length (one limb short an `Err`); a block below the recursive threshold asking no scratch at any depth; Newton's threshold at 32 KiB and the top rung taken exactly where the quotient and the divisor both reach it, by a count of the rungs entered, and asking no scratch whatever its last block; the buffers at each length class below it; every reservation refused an `Err`; the sweep, an ignored test run by hand in a release build |
| `number/large/div_bounds_tests.rs` | `div.rs`'s unit tests of the bounds its loops state, a child of `div_tests.rs`: each correction bound reached and not passed, and one past either an `Err`, a remainder many divisors away refused after the bound's turns and no more; a digit's estimate taking two steps down and no more, on a divisor whose top bit is not set as well, which the basecase then refuses; the depth bound a few levels past the recursion's seven halvings, each level's steps by the divisor's top counted; a block's two halves asking one scratch between them at every length the recursion splits and every depth (the ground of an equivalence `.cargo/mutants.d` states) |
| `number/large/div/newton_tests.rs` | `div/newton.rs`'s unit tests: every reciprocal to 160 limbs with the base held at three limbs, within its bound, and a step without its guard limb passing it; the reciprocal at its base and one limb either side; the depth bound; every divide to 40 limbs by the top rung against the basecase; an exact multiple taking the one correction, a second an `Err`, a wrong reciprocal an `Err`; the products' transform threshold and one limb either side; the transform length a product a few limbs past a power of two keeps (the peel); every reservation refused an `Err`; the engine's door and the long form of `fuzz_script_numbers` on their seeds' shapes, each reaching the rung its name says; long operands to 256 KiB against `num-bigint` and the top rung's sweep, two ignored tests run in a release build (the long operands on the hosted 32-bit job too) |
| `number/large/div_held_tests.rs` | The unit tests' hold on the divide where it leaves the engine: in the unit tests `large::div` and `large::rem`, the two doors `Int` (and with it `BigNumber` and the interpreter) take, run the engine's own door and hold its answer to `num-bigint`'s before a caller sees it, reading the engine's limbs directly and reserving nothing through the engine's helpers (a refusal and a zero divisor pass through); so a wrong quotient fails the test that asked for it and never reaches a loop that stands on it (Euclid's, in `BigNumber::mod_inverse`), and a fault planted in the divide ends the run red instead of leaving it turning; its own tests: the doors answering as the engine's on each sign pair, the reading of a value, and the judgment refusing a quotient one off, a quotient or a remainder of the wrong sign and a quotient of zero, each in its words |
| `number/large/ntt.rs` | The transform multiply on 64-bit pointers (#514, the design's step L3): the forward transform by decimation in frequency and the inverse by decimation in time, depth first, Harvey's lazy butterflies; the twiddle tables per thread, capped (`NTT_TABLE_HALF_CAP`, `NTT_TABLE_BYTES`), each reserved fallibly, the old tables dropped before a growth reserves the new, a level above the cap computing its twiddles as it goes; the plan (`plan`: the whole product with the packing by width and the peel, the unbalanced blocks reusing the shorter's transforms chosen by cost under `NTT_BUFFER_LIMIT` and `NTT_COST_CAP`, the split above `NTT_MAX_LOG`), a plan past `NTT_BUFFER_CEILING` computed by the rungs below, the split's depth bounded by `NTT_SPLIT_DEPTH`; the coefficients read at any width and the product added as Garner's step gives each coefficient |
| `number/large/ntt/field.rs` | The transform's field: the three primes, their generators and constants (Shoup's quotients, Montgomery's), Garner's constants and step, the bound's table `MAX_TERMS` and the `const` assertions that fail the build on a prime, root, constant or width that breaks it |
| `number/large/ntt_tests.rs` | `ntt.rs`'s unit tests: the residue checks at every transform length from 2^4 to 2^16 and one limb either side (random, all ones, #378's witness, one all-ones operand beside a random one; product and square), to 2^22 in an ignored test run in a release build; every product to 40 limbs, every packed width, the peel to its limit, the blocks and the split against `num-bigint` and the rungs; Garner's step; the plans' buffers; the ceiling; the tables' cap; every reservation refused an `Err`, under a ceiling and each in turn by a count of grants; one level under the split's depth a single split; the sweep, an ignored test |
| `number/large/ntt32.rs` | The transform multiply on 32-bit pointers (#514, the design's step L4), built there and in the unit tests of every width: the same passes over three primes below 2^30 in 64-bit products; the tables per thread, capped (`NTT_TABLE_BYTES`, half the 64-bit form's), a table past its buffer built again from empty; the plan (`plan`: the whole product with the packing by width and the peel, or the unbalanced blocks, whichever costs less within `NTT_BUFFER_CEILING` words of buffer an operand limb; else the split, the longer operand halved and its pieces computed one after another, as is every product past `NTT_MAX_LOG`, 2^23); bit positions and work counted in `u64`, which a 32-bit `usize` does not hold |
| `number/large/ntt32/field.rs` | The 32-bit transform's field: the three primes, their generators and the factors of each `p - 1` (Lucas's test at compile time), Shoup's and Montgomery's reductions, Garner's constants and step, the bound's table `MAX_TERMS` and the `const` assertions that fail the build on a prime, root, constant or width that breaks it |
| `number/large/ntt32_tests.rs` | `ntt32.rs`'s unit tests, run on every width: the residue checks at every transform length from 2^4 to 2^16 and one limb either side, to 2^23 and at the split above it in two ignored tests run in a release build (on the hosted 32-bit job among them); every product to 48 limbs, every packed width at the most terms it admits, the peel, the blocks and the split against `num-bigint`; Garner's step and the reductions' edges; the plans' buffers within the budget; the longest transform and the least split pinned; the tables' cap; every reservation refused an `Err`, under a ceiling and each in turn by a count of grants; the sweep of 32-bit limbs, an ignored test |
| `number/large/ntt32_growth_tests.rs` | `ntt32.rs`'s unit tests of how a table grows (a refused growth keeps no old buffer: a table past its buffer is built again from empty) and of the planner's edges (the plans written out at the lengths each comparison turns on); a file beside `ntt32_tests.rs`, which stays under the file-size ratchet |
| `number/large/plan.rs` | `Plan`, how a product is computed (whole, in blocks, or split) and the words of buffer it holds: the one type of the two transforms' planners (#514, the design's steps L3 and L4) |
| `number/large/door.rs` | Built only with `internal-test-doors` (beside the flag): `number_engine_mul_agree_for_test`, the engine's multiply and divide against `num-bigint` on an input naming the operation (the ladder, a square, the transform alone, the transform with a short longest length, either transform the target's or by one bit the 32-bit form; by the same bit on the ladder's and the square's codes the divide and remainder, of the left operand, of a dividend whose remainder is the largest or, by one bit more, of one that leaves none, each also held to `x = q y + r`) and two operands by length, kind and seed, a divide's to three times Newton's threshold and two limbs, so every rung of the divide is reached on either pointer width; the door of `fuzz_number_engine`; no part of the API |
| `number/large/door_tests.rs` | `door.rs`'s unit tests: the door's decoding of an input (its generator's draws, each operand kind's limbs, the lengths, a divide's own cap, signs, square and form an input names) pinned by figures written by hand, the 32-bit transform's repacking by a product written out, the divide's three forms (the full and the exact dividend written out, and the door's agreement at the divide's thresholds, the top rung's among them), and a refusal reported as an `Err` |
| `number/large/bridge.rs` | The bridge to `num-bigint`: the engine's value converted to `BigInt` and back, each buffer reserved first; no operation of the interpreter's crosses it since the design's step L5 (the divide and the remainder were the last); `Int`'s `bigint`, `from_bigint` and `into_bigint` (`BigNumber`'s operations with no rung of their own, and the tests' `num-bigint` answers); in the unit tests `CROSSINGS`, the count of values carried across, which holds a door to none |
| `number/large_tests.rs` | The engine's unit tests: every linear operation, byte form and text on generated operands (every byte length to 40, one byte either side of each limb boundary to 4 KiB, five kinds, both signs) against `num-bigint`, a plain oracle written in the file and `BigNumber`'s public operations, each length class held to a floor; the edges of `i128` and of two's complement; the multiply and the divide; every allocating function under an allocator ceiling answering an `Err` |
| `number/bigint_script.rs` | Built in the unit tests and beside `internal-test-doors`: today's side of the comparisons of the two number engines, `big_of_script_bytes` (a script number's value read from its bytes as `num-bigint`'s `BigInt`) and `script_bytes_of_big` (a `BigInt`'s minimal script encoding written from it), with no `BigNumber` and no `Int` between, since `BigNumber` is on `Int` under the flag; read by the differential door, `number_tests.rs` and `src/script/spend/num_int_tests.rs` |
| `number/number_tests.rs` | `Int`'s unit tests: the canonical rule at the small range's bounds, the script encoding at every length to 33 bytes, every operation against `num-bigint`'s own arithmetic on generated values, each value read from its bytes and each answer read as a `BigInt` alone through `bigint_script.rs` (built with `a8-numbers` alone, where `BigNumber` is on `Int`, so no `BigNumber` and no `Int` sits on today's side), and a large result demoted to the small form at 0, 1 and 2 of both signs |
| `number/differential_tests.rs` | Built with `internal-test-doors`: the two engines through the differential door `script::number_engine_agree_for_test` on generated operands (every length from 0 to 17 bytes and the boundaries at 31 to 33, 63 to 65 and 127 to 129 bytes, the edge patterns; products and squares at the multiply's rungs, 287 to 289, 415 to 417, 576, 580 and 1000 bytes, the unbalanced form at two, three and four blocks at both limb widths; the transform at one limb either side of its thresholds, 1.3 times a length and six blocks, at the target's limb width), each result against an oracle written in the test (sign and magnitude over byte vectors, schoolbook arithmetic, long division bit by bit), each operation and length class held to a floor; and the small range's edges by every operation |
| `drbg.rs` | HMAC-DRBG for RFC 6979 deterministic signatures |
| `p256.rs` | P-256 (secp256r1): P256PrivateKey, P256PublicKey, P256Signature; `to_low_s` is the signature type's own `normalize_s`, and `sign_hash` keeps its one `expect` with its invariant and a `# Panics` section (the prehash signer answers `Ok` for every hash; a `Result` would change a public signature within 0.9); the module's `#[path]` test child follows |
| `p256_tests.rs` | `p256.rs`'s unit tests: the keys, signing and verification, the DER and compact signature forms, low-S (with the hand-written n - S kept as the oracle `to_low_s` is compared with over generated signatures) and the convenience functions; a `#[path]` test child of `p256.rs`, moved from it for the file-size ratchet (#1187); compiled only while `p256.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `ec/` | secp256k1: PrivateKey, PublicKey, Signature, ECDSA, BRC-42 |
| `bsv/` | Sighash, transaction signatures, Schnorr proofs, Shamir sharing |

## Key Exports (from mod.rs)

```rust
// Hash functions
pub fn sha1(data: &[u8]) -> [u8; 20]       // Legacy (cryptographically broken)
pub fn sha256(data: &[u8]) -> [u8; 32]
pub fn sha512(data: &[u8]) -> [u8; 64]
pub fn ripemd160(data: &[u8]) -> [u8; 20]
pub fn sha256d(data: &[u8]) -> [u8; 32]    // Bitcoin double-SHA256
pub fn hash160(data: &[u8]) -> [u8; 20]    // RIPEMD160(SHA256(x))
pub fn sha1_hmac(key: &[u8], data: &[u8]) -> [u8; 20]   // HMAC-SHA1
pub fn sha256_hmac(key: &[u8], data: &[u8]) -> [u8; 32]
pub fn sha512_hmac(key: &[u8], data: &[u8]) -> [u8; 64]
pub fn pbkdf2_sha512(password: &[u8], salt: &[u8], iterations: u32, key_len: usize) -> Vec<u8>
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()>  // RFC 5869
pub fn hkdf_sha512(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()>
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32]   // and hkdf_sha512_extract -> [u8; 64]
pub fn hkdf_sha256_expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<()>  // and hkdf_sha512_expand

// Encoding
pub fn to_hex(data: &[u8]) -> String
pub fn from_hex(s: &str) -> Result<Vec<u8>>
pub fn to_base58(data: &[u8]) -> String
pub fn from_base58(s: &str) -> Result<Vec<u8>>
pub fn to_base58_check(payload: &[u8], version: &[u8]) -> String
pub fn from_base58_check(s: &str) -> Result<(Vec<u8>, Vec<u8>)>
pub fn to_base64(data: &[u8]) -> String
pub fn from_base64(s: &str) -> Result<Vec<u8>>
pub fn to_utf8_bytes(s: &str) -> Vec<u8>
pub fn from_utf8_bytes(data: &[u8]) -> Result<String>

// Binary serialization
pub struct Reader<'a> { ... }  // read_u8, read_u16_le, read_u32_le, read_u64_le,
                                // read_i8, read_i16_le, read_i32_le, read_i64_le,
                                // read_var_int, read_var_int_num, read_bytes,
                                // read_var_bytes, read_remaining, remaining, is_empty, position
pub struct Writer { ... }       // write_u8, write_u16_le, write_u32_le, write_u64_le,
                                // write_i8, write_i16_le, write_i32_le, write_i64_le,
                                // write_var_int, write_bytes, write_var_bytes,
                                // len, is_empty, as_bytes, into_bytes, with_capacity

// A count, length or index read from outside is a u64 whatever the platform.
// It is judged against its bound at full width, then narrowed through this one
// crate-private conversion, which saturates at the platform's index rather than
// casting the value down (so no reader folds a too-large value to a shorter one
// on a 32-bit target). The crate denies clippy::cast_possible_truncation outside
// the unit tests to keep a new narrowing from skipping it.
pub(crate) fn saturating_usize(value: u64) -> usize;

// Symmetric encryption
pub struct SymmetricKey { ... }  // random(), from_bytes(), as_bytes(), encrypt(), decrypt()

// BigNumber (arbitrary precision)
pub struct BigNumber { ... }  // from_hex(), from_dec_str(), from_bytes_be(), from_bytes_le(),
                               // from_signed_bytes_be(), from_i64(), from_u64(), zero(), one(),
                               // to_hex(), to_bytes_be(), to_bytes_le(), to_bytes_be_min(),
                               // to_bytes_le_min(), to_dec_string(), to_i64(), to_u64(),
                               // add(), sub(), mul(), div(), modulo(), mod_floor(), neg(), abs(),
                               // pow(), mod_inverse(), mod_pow(), gcd(), compare(),
                               // is_zero(), is_negative(), is_positive(), is_odd(), is_even(),
                               // bit_length(), byte_length(), secp256k1_order(), secp256k1_prime(),
                               // (as_bigint(), into_bigint(), from_bigint() crate-private
                               //  under `script`, no From<BigInt> either way, #843d23:
                               //  cross through to_hex()/from_hex() or the decimal text)

// HMAC-DRBG
pub struct HmacDrbg { ... }  // new(), new_with_hash(), generate(), reseed()

// EC (secp256k1)
pub struct PrivateKey { ... }  // random(), from_bytes(), from_hex(), from_wif(), sign(),
                                // public_key(), to_bytes(), to_hex(), to_wif(), to_wif_with_prefix(),
                                // derive_child(), derive_shared_secret() -> Result<SharedSecret>
pub struct PublicKey { ... }   // from_bytes(), from_hex(), from_private_key(), from_scalar_mul_generator(),
                                // verify(), to_compressed(), to_uncompressed(), to_hex(),
                                // to_hex_uncompressed(), x(), y(), y_is_even(), hash160(),
                                // to_address(), to_address_with_prefix(), derive_child(),
                                // derive_shared_secret() -> Result<SharedSecret>, mul_scalar() (point arithmetic),
                                // add(), is_valid()
pub struct SharedSecret { .. }  // the ECDH point (#843d6): to_compressed(), x(), to_point(), each a reveal;
                                // Debug `SharedSecret { .. }`, constant-time ==; no Display/Hash/serde, no public constructor
pub struct Signature { ... }   // new(), from_der(), from_compact(), from_compact_slice(),
                                // r(), s(), to_der(), to_compact(), is_low_s(), to_low_s(), verify()
```

## Cross-SDK Compatibility Notes

### AES-256-GCM (SymmetricKey)
- Uses **non-standard 32-byte nonce** (not 12-byte standard)
- Output: `IV (32) || ciphertext || tag (16)`
- Keys < 32 bytes padded with **leading zeros** (critical for 31-byte EC X coordinates)

### Base58Check
- Bitcoin alphabet (excludes 0, O, I, l)
- Checksum: first 4 bytes of SHA256(SHA256(version || payload))
- Addresses: version 0x00, WIF keys: version 0x80
- `from_base58_check_with_prefix_length()` supports custom version prefix lengths

### Bitcoin Varint Encoding
| Value Range | Encoding |
|-------------|----------|
| 0x00-0xFC | 1 byte |
| 0xFD-0xFFFF | 0xFD + uint16 LE (3 bytes) |
| 0x10000-0xFFFFFFFF | 0xFE + uint32 LE (5 bytes) |
| > 0xFFFFFFFF | 0xFF + uint64 LE (9 bytes) |

### PublicKey.is_valid()
- Always returns `true` for successfully parsed keys (matches Go `Validate()` / TS `validate()`)
- Invalid keys fail at parse time (`from_bytes()` / `from_hex()`)

### The key parser: `PublicKey::from_hex` (#498)
- Reads a key string as the reference's `PublicKey.fromString` (`ts-stack@edf6e03` `PublicKey.ts:49-51`, `Point.ts:303-325,345-348,365-384,495-510`, `utils.ts:127-128`): an odd-length string with a leading `0`, a hybrid key (`06`/`07`) whose prefix names y's parity, a coordinate at or above p reduced. serde's `PublicKey` reading does not: it is `from_strict_hex` (hex, then `from_bytes`), as the reference's argument validators are strict. One parser, `ec/public_key_forms.rs` (`from_reference_der`, crate-visible under `overlay`, is its byte half; `script::templates::pushdrop_position::point_message` uses it for the six token readers' point words)
- `from_bytes` refuses a SEC 1 tag `05` before k256 reads it as a compact point (#550; `Point.ts:303-325`: `Unknown point format`), in the lenient parser's words, `Invalid public key encoding: unknown point format`; pins `tests/primitives_sec1_tag_05_550.rs` (the vector `sec1_tag_05_550.json`, 14 Node 22 recordings over the sites that read a key through it)
- The point held is the reduced one; `to_hex` writes the strict form back. `from_bytes` stays strict (compressed or uncompressed, coordinates below p): strictness returns on the upstream's answer, the keeper's word of 2026-10-30 05:1xZ. Pins: `tests/primitives_public_key_forms_498.rs` (the vector `public_key_forms_498.json`, 39 Node 22 recordings)

## Usage Examples

### Hashing and Encryption
```rust
use bsv_rs::primitives::{sha256, sha256d, hash160, SymmetricKey};

let digest = sha256(b"hello world");
let double_hash = sha256d(b"hello world");  // Transaction hashes
let h160 = hash160(&pubkey_bytes);           // Address generation

let key = SymmetricKey::random();
let ciphertext = key.encrypt(b"secret")?;
let plaintext = key.decrypt(&ciphertext)?;
```

### Elliptic Curve Operations
```rust
use bsv_rs::primitives::{PrivateKey, PublicKey};
use bsv_rs::primitives::hash::sha256;

let private_key = PrivateKey::random();
let public_key = private_key.public_key();
let msg_hash = sha256(b"Hello, BSV!");
let signature = private_key.sign(&msg_hash)?;
assert!(public_key.verify(&msg_hash, &signature));
assert!(signature.is_low_s());  // BIP 62 compliant

// WIF and address
let wif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
let key = PrivateKey::from_wif(wif)?;
let address = public_key.to_address();  // P2PKH mainnet
```

### BRC-42 Key Derivation
```rust
use bsv_rs::primitives::PrivateKey;

let alice = PrivateKey::random();
let bob = PrivateKey::random();
let alice_child = alice.derive_child(&bob.public_key(), "invoice-123")?;
let bob_derived = alice.public_key().derive_child(&bob, "invoice-123")?;
assert_eq!(alice_child.public_key().to_compressed(), bob_derived.to_compressed());
```

### ECDH Shared Secret
```rust
use bsv_rs::primitives::PrivateKey;

let alice = PrivateKey::random();
let bob = PrivateKey::random();
let shared_ab = alice.derive_shared_secret(&bob.public_key())?;
let shared_ba = bob.derive_shared_secret(&alice.public_key())?;
assert_eq!(shared_ab.to_compressed(), shared_ba.to_compressed());
```

### BigNumber for Key Math
```rust
use bsv_rs::primitives::BigNumber;

let private_key = BigNumber::from_hex("0123...").unwrap();
let hmac_value = BigNumber::from_hex("fedc...").unwrap();
let order = BigNumber::secp256k1_order();
let new_key = private_key.add(&hmac_value).modulo(&order);
let key_bytes = new_key.to_bytes_be(32);
```

`BigNumber`'s operations allocate infallibly (`num-bigint` has no fallible form): a
product is as long as its operands together, and an allocator's refusal aborts. Code
that multiplies numbers it did not choose bounds them first; the script interpreter
judges each arithmetic result's length from its operands' bytes and asks the allocator
for a large one before the arithmetic (`src/script/spend/arithmetic_room.rs`, #374).

### Binary Serialization
```rust
use bsv_rs::primitives::{Reader, Writer};

let mut writer = Writer::new();
writer.write_u32_le(0x01000000).write_var_int(1).write_var_bytes(b"data");
let bytes = writer.into_bytes();

let mut reader = Reader::new(&bytes);
let version = reader.read_u32_le()?;
let count = reader.read_var_int()?;
let data = reader.read_var_bytes()?;
```

### P-256 Operations

`P256PublicKey::from_bytes` refuses a SEC 1 tag `05` (the compact form the `p256` reader would read as `02 || x`) before the reader, as `Secp256r1.pointFromHex` reads only `02`/`03`/`04` and refuses every other prefix; the P-256 sibling of the secp256k1 root door (#550), closed because the parser is a reachable public item. Pinned by `tests/primitives_p256_tag05_witness.rs`.

```rust
use bsv_rs::primitives::p256::{P256PrivateKey, P256PublicKey};

let private_key = P256PrivateKey::random();
let public_key = private_key.public_key();

// Sign a message (will be hashed with SHA-256)
let signature = private_key.sign(b"Hello, P-256!");
assert!(public_key.verify(b"Hello, P-256!", &signature));

// Sign a pre-hashed message
let hash = bsv_rs::primitives::hash::sha256(b"Hello, P-256!");
let sig2 = private_key.sign_hash(&hash);
assert!(public_key.verify_hash(&hash, &sig2));
```

### Shamir Secret Sharing
```rust
use bsv_rs::primitives::bsv::shamir::{split_private_key, KeyShares};
use bsv_rs::primitives::PrivateKey;

let key = PrivateKey::random();

// Split into 5 shares with threshold of 3
let shares = split_private_key(&key, 3, 5)?;
let backup = shares.to_backup_format()?; // BRC-140's shares (#854)

// Recover from any 3 shares
let subset = KeyShares::from_backup_format(&backup[0..3])?;
let recovered = subset.recover_private_key()?;
assert_eq!(key.to_bytes(), recovered.to_bytes());
```

## Submodule Structure

### ec/ (secp256k1 Elliptic Curve)

| File | Purpose |
|------|---------|
| `mod.rs` | Module exports |
| `private_key.rs` | PrivateKey: random generation, WIF, signing, BRC-42 derivation, ECDH |
| `public_key.rs` | PublicKey: verification, addresses, BRC-42 derivation, ECDH, point math; the module's `#[path]` test child follows |
| `public_key_tests.rs` | `public_key.rs`'s unit tests; a `#[path]` test child of `public_key.rs`, moved from it for the file-size ratchet (#1187, #1319); compiled only while `public_key.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `public_key_forms.rs` | `from_hex`'s reading: the reference's lenient key forms (#498) |
| `shared_secret.rs` | `SharedSecret`, the ECDH result both `derive_shared_secret` doors and `reveal_counterparty_secret` return; its `Debug` prints no secret (#843d6) |
| `signature.rs` | Signature: DER/compact encoding, low-S normalization, standalone verify |
| `ecdsa.rs` | Core ECDSA sign/verify/recover functions |

Key exports: `PrivateKey`, `PublicKey`, `SharedSecret`, `Signature`, `sign`, `verify`, `recover_public_key`, `calculate_recovery_id`

### bsv/ (BSV-Specific Operations)

| File | Purpose |
|------|---------|
| `mod.rs` | Module exports |
| `sighash.rs` | BIP-143 style sighash computation: the parsed types, the free digest functions and the module's public paths |
| `sighash/` | `cache.rs` (`SighashCache`, the BIP-143 preimage writer), `dispatch.rs` (`TxSighashCache`, the original digest and the dispatch), two unit-test files |
| `tx_signature.rs` | Transaction signature encoding/decoding with sighash scope |
| `schnorr.rs` | Schnorr zero-knowledge proofs for ECDH verification |
| `shamir.rs` | BRC-140 Shamir backup (#854), the reference's writer and reader; `split_private_key_with` (bsv-rs#180) |
| `shamir_legacy.rs` | `recover_private_key_from_legacy_backup`: a backup bsv-rs 0.8.5 or earlier wrote, each share bounded at 65 bytes (#854) |
| `shamir_tests.rs` | `shamir.rs`'s unit tests (moved for the file-size ratchet, bsv-rs#180) |
| `polynomial.rs` | Polynomial operations over finite field (for Shamir), `value_at` with one modular inverse per call (#880); `from_string` the reference's bounded canonical reading (#854) |

Key exports: `compute_sighash`, `build_sighash_preimage`, `compute_sighash_for_signing`, `compute_sighash_from_raw`, `parse_transaction`, `RawTransaction`, `SighashCache`, `SighashParams`, `TxInput`, `TxOutput`, `TransactionSignature`, `Schnorr`, `SchnorrProof`, `split_private_key`, `split_private_key_with`, `recover_private_key_from_legacy_backup`, `KeyShares`, `Polynomial`, `PointInFiniteField`, sighash constants (`SIGHASH_ALL`, `SIGHASH_NONE`, `SIGHASH_SINGLE`, `SIGHASH_ANYONECANPAY`, `SIGHASH_FORKID`)

### p256 (P-256/secp256r1)

Key types: `P256PrivateKey`, `P256PublicKey`, `P256Signature`

Convenience functions: `generate_private_key_hex()`, `public_key_from_private()`, `sign()`, `verify()`

P256Signature supports DER and compact encoding, low-S normalization via `to_low_s()`.

## Error Handling

Key error variants in `src/error.rs`:
- `InvalidKeyLength { expected, actual }` - Key size mismatch
- `InvalidHex(String)` / `InvalidBase58(String)` / `InvalidBase64(String)` - Encoding errors
- `InvalidChecksum` - Base58Check checksum failed
- `InvalidSignature(String)` / `InvalidPublicKey(String)` / `InvalidPrivateKey(String)`
- `DecryptionFailed` - AES-GCM authentication failed
- `ReaderUnderflow { needed, available }` - Not enough bytes to read
- `InvalidUtf8(String)` - UTF-8 decoding failed
- `CryptoError(String)` - General crypto errors (e.g., varint overflow)

No index or slice that can panic: every library file of the module (and `src/public_address.rs`) carries `#![cfg_attr(not(test), deny(clippy::indexing_slicing))]` after its `//!` documentation (#1335), so the required Clippy step refuses a new one. A reader takes bytes through `get`, `first_chunk`, `split_at_checked`, `split_last_chunk` or `as_chunks`, `Reader`'s fixed-width reads through one `read_array`, and keeps its refusal's words. Where an index stays it is an allowance on its one item or statement with its reason: a public door's documented panic on a caller's index (`Reader::consumed_since`, `build_sighash_preimage_original`), an index the code itself bounded, or a `const fn` of the transform's field that only the `const` assertions evaluate. `tests/arch_primitives_indexing_denied_1335.rs` holds the attribute in every such file, no inner `allow` of the lint and a reason on every allowance.

## Dependencies

- `sha1`, `sha2`, `ripemd` - Hash algorithms
- `hmac`, `pbkdf2` - Key derivation
- `aes-gcm` - Authenticated encryption
- `k256` - secp256k1 operations
- `p256` - P-256 operations
- `num-bigint`, `num-integer`, `num-traits` - BigNumber backing
- `hex`, `bs58`, `base64` - Encoding
- `getrandom` 0.4 - Secure randomness, read by `random.rs` alone (`rand` is a development dependency, for the seeded tests)
- `subtle` - Constant-time comparison

## Testing

```bash
cargo test primitives
```

Tests include NIST vectors, RFC 2202 HMAC-SHA1 vectors, PBKDF2-SHA512 vectors, RFC 5869 A.1 to A.7 and Wycheproof HKDF vectors (`tests/hkdf_wycheproof.rs`), TypeScript/Go SDK compatibility, round-trip encoding, UTF-8 multi-byte handling, and edge cases. Test vectors in `tests/vectors/symmetric_key.json`.

## Related Documentation

- `ec/CLAUDE.md` - secp256k1 submodule details
- `bsv/CLAUDE.md` - BSV-specific operations
