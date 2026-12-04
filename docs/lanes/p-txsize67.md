# Lane p-txsize67: public transaction-size helpers (#1067)

Base: `origin/beta` at `6af16a36e4d3e3839b56f76b10facf97cff0dcd7`. The issue had no comments. On `beta` alone: the stable line takes emergency fixes only.

## What was missing

The reference exports `varUintSize`, `transactionInputSize`, `transactionOutputSize` and `transactionSize` from its root (`ts-stack@57c5f130` `packages/sdk/src/transaction/transactionSize.ts:8,23,32,58`), so a caller can size a transaction from its script lengths before building it. This crate had a private `varint_size` inside `src/transaction/fee_models/sats_per_kb.rs`, two more copies of the formula (`Transaction::estimate_size`, `TransactionOutput::serialized_size`) and the varint width public as `primitives::var_int_len`.

## What changed

`src/transaction/size.rs` (new, private module) holds the four helpers, re-exported from `bsv_rs::transaction` and from the crate root:

- `var_uint_size(val: u64) -> usize`: 1, 3, 5 or 9.
- `transaction_input_size(script_size: usize) -> usize`: 40 + varint + script.
- `transaction_output_size(script_size: usize) -> usize`: 8 + varint + script.
- `transaction_size(inputs: &[usize], outputs: &[usize]) -> usize`: version, counts, inputs, outputs, lock time.

`var_uint_size` delegates to `primitives::var_int_len`. Lengths are `usize` and values `u64`, so a negative or fractional one cannot be passed, and one of 2^53 or more, which the reference refuses with `RangeError`, is sized; a total past 2^53 - 1 is exact where the reference's sum of numbers rounds; a total past `usize::MAX` saturates rather than panicking (both stated, the CHANGELOG's parity note and the root list's row). The fee model, `Transaction::estimate_size` and `TransactionOutput::serialized_size` size through the helpers, every real answer unchanged. Additive: no existing item moves.

## RED

`tests/transaction_size_helpers_1067.rs` (the reference test's cells: 226, 148, 34, 10, five built-transaction shapes, the fee at 1000 sat/kB, the varint bounds, the root paths, saturation) did not compile on the base: E0432 and E0425, the four names absent. Green after the module. The fix-up added a 253-input shape (RED on a scratch copy counting the input count as one byte: 10417 against 10419) and the two stated cells (9 tests). The second fix-up held `estimate_size` and `serialized_size` to each shape's serialized length and pinned an input with neither script nor template at 0 bytes beside the fee model's refusal (10 tests); both pins pass on the branch and fail on a scratch copy of `estimate_size` that adds a byte to each script length and sizes a script-less input at 1.

## The gate

Every Rustfmt line of `lint`; clippy `+1.100.0` all targets, all features and the twelve slices; `cargo check --all-targets --all-features`; the wasm32 slice of rule 6; the transaction module's 260 unit tests and the new file three times, once single-threaded; the four doc tests; `arch_*` (247 tests); `fixtures_replay`; `readme_examples`; the docs build with `-D warnings`; the ratchet against the base; `mutants_entries.py`; both rows commands; gitleaks over the range.
