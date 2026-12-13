# Rules

Reference: ts-stack packages/sdk/src/totp/totp.ts; RFC 6238 and RFC 4226.

1. `generate` and `validate` refuse a digit count, a period or a skew outside the range the reference accepts with `Error::TotpError` in the reference's words, naming the skew before the digit count and the digit count before the period (`src/totp/core_tests.rs`, `src/totp/order_tests.rs`).
2. The secret's length and the timestamp's upper bound, which the reference checks, are not enforced: any byte length is a valid HMAC key and any `u64` a valid second count, a row of `docs/DIVERGENCES.md` (`fuzz/fuzz_targets/fuzz_totp_validate.rs`).
3. A skew step that would pass either end of the counter's range (below 0, above `u64::MAX`) is skipped, never wrapped (`src/totp/window_tests.rs`).
4. A code is always zero-padded to `digits`, as the reference's `generateSecure` pads it (`src/totp/core_tests.rs`).
5. `validate` compares the passcode with each expected code through `subtle::ConstantTimeEq` (`tests/arch_constant_time_compare_1330.rs`).
