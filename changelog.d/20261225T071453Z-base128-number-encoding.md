### Added: the node's base-128 number encoding, beside the compact size (#1841)

- **What is new.** SV Node writes numbers in two ways: the compact size, and its `VARINT`, base 128 with the most significant group first, the high bit set on every byte but the last and one subtracted at each step, so each number has exactly one encoding of 1 to 10 bytes. `primitives::encoding` now has the second: `Writer::write_var_int_base128`, `Reader::read_var_int_base128`, `to_var_int_base128` and `var_int_base128_len`, the two functions re-exported from `primitives`. The rule is SV Node v1.2.3 `src/serialize.h:365-423`, and the vectors are those of its `src/test/serialize_tests.cpp`.
- **What it refuses.** Bytes that end inside a number return `Error::ReaderUnderflow`. A number above `u64::MAX` returns the new `Error::VarIntBase128Overflow`. For a type narrower than `u64`, convert the number with `try_from`. The compact size functions are unchanged; `Error` is `#[non_exhaustive]`, so its new variant is additive.

Migration: none.
