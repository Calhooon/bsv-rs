# Rules

Reference: the TypeScript SDK's `WalletWireProcessor.ts` and `WalletWireTransceiver.ts` at the pin decide the bytes and the words; Go's vectors are held too.

## Frames

1. A complete request frame above 256 MiB is refused before any allocation by the processor and before any
   send by the transceiver; a frame at the cap is accepted (`tests/wallet_wire_processor_request_cap_505.rs`,
   `tests/wallet_wire_request_frame_cap_496.rs`).
2. A request with a byte after its last field is refused, for every call
   (`tests/wallet_wire_cross_sdk_tests.rs`).
3. No frame the reference reads strictly is read through a sentinel reader
   (`tests/wire_reader_strictness.rs`).
4. A `u32` field's reader refuses above `u32::MAX`, and the reference's precision words come first above
   2^53 - 1 (`tests/wire_u32_field_bounds_tests.rs`, `tests/wire_header_words_458.rs`).
5. A mode's assignment is the method's, so one helper serves one field; a result's flag is read strictly, in
   the reference's words (`tests/wallet_wire_flags_1002.rs`).
6. No entry array of a frame is uncapped (`tests/wallet_wire_bounds_473.rs`), and every reader reserves
   collection room by one element's least wire size, through `bounded_capacity`, never by the bytes left nor
   a declared count, or grows from empty where that size is one byte, as its sibling page readers do
   (`tests/arch_prealloc_bounded_by_element_1768.rs`).
7. An unknown call code is refused as `Invalid call code: N` (`tests/wallet_wire_call_code_callcode.rs`).

## The processor

8. Every wallet call goes through `invoke_wallet`: a refusal whose class has a wire code keeps its code and
   words, every other error is `Wallet operation failed`, code 1 (`tests/wire_error_frames.rs`,
   `tests/wire_wallet_refusal_class.rs`).
9. An argument the reference's validator refuses is code 6 in its words, and the wallet is never called
   (`tests/wire_processor_validation.rs`).
10. A declared originator length above 250 is refused before it is read; a named originator is normalized by
    `validate_originator` (`tests/wallet_wire_originator_338.rs`, `tests/wallet_wire_originator_bom_471.rs`).
11. With the `tracing` feature (off by default, not in `full`) `invoke_wallet` emits one `warn` event where it
    chooses the constant, with `call` and `error` (and `class` beside a refusal's words), and for a
    `WalletRefusal` or `AbortAccepted` one `warn` event with `call` and `class`; nothing else is instrumented
    and the frame is the same bytes either way (`tests/wire_tracing_sink.rs`).

## The transceiver

12. The originator is validated before a frame is built, and each result is checked against its request
    before it is returned (`tests/wallet_wire_originator_338.rs`, `tests/wallet_wire_result_validation_487.rs`).
13. A false verdict is never read as true: a byte after a verdict call's error byte is refused, and abortAction's
    code 8 reads as `aborted: false` (`tests/wire_error_frames.rs`, `tests/wallet_abort_on_chain_819.rs`).
