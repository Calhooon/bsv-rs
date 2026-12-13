# Rules

## The binary form

1. `to_binary` writes `received_unsigned` while it parses to the current values, else the
   reference's field order, and `verify` reads the same bytes; held by
   `tests/auth_certificate_field_order_249.rs`.
2. `from_binary` reads every length with the reference's `readVarIntNumStrict`, a
   non-canonical length refused in its words; held by `tests/auth_certificate_varint_1489.rs`.
3. A field value over 1 MiB is refused before its bytes are read or written; held by
   `tests/auth_certificate_field_bound_275.rs`; the counts and names of fields by
   `tests/auth_certificate_bounds_297.rs`.

## Verdicts

4. `verify` answers `false` to every failure under it, as the reference's does, and returns
   no `Err`; held by `tests/auth_certificate_verify_false_299.rs` and
   `tests/auth_certificate_signature_251.rs`.
5. `sign` refuses a certificate already signed, in the reference's words; held by
   `tests/auth_certificate_sign_refusal_262.rs`.

## Fields

6. A field's value is the base64 text of its ciphertext, held, signed and written as given;
   `Certificate` never decodes it, `MasterCertificate::new` and `create_keyring_for_verifier`
   decode it to judge its bounds and the decrypt doors to decrypt it; held by
   `tests/auth_certificate_field_value_261.rs` and `tests/auth_certificate_bounds_297.rs`.
7. A decrypt failure reaches the caller in the reference's wrapper words; held by
   `tests/auth_certificate_bounds_297.rs`.

## JSON

8. Every certificate type's JSON is the reference's, a `type` read as canonical base64; held
   by `tests/auth_certificate_json_268.rs` and
   `tests/auth_certificate_type_canonical_1244.rs`.

Reference: `~/bsv/ts-stack` at the pin, its sdk's `Certificate.ts` and its two subclasses; then Go.
