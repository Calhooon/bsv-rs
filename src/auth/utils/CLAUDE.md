# Auth Utilities
> Nonce creation/verification and certificate validation for BRC-31 authentication

## Overview

This submodule provides utility functions supporting the BRC-31 (Authrite) authentication protocol. It handles two critical aspects:

1. **Nonce Management**: Cryptographic nonce creation and verification to prevent replay attacks
2. **Certificate Validation**: Validation and retrieval of BRC-52/53 certificates

These utilities are used internally by the `Peer` implementation but are also exported for direct use.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root with re-exports and a runtime-independent certificate continuation turn; preserves Promise await boundaries for Peer validation and wallet decryption (#445) |
| `nonce.rs` | Cryptographic nonce creation and verification |
| `validation.rs` | Public certificate validation and encoding checks (the batch bounded at the reference's figure); Peer uses its own shared validator; the module's `#[path]` test child follows |
| `validation_tests.rs` | `validation.rs`'s unit tests: matching a requested set, the certificate encoding checks and the requested set checks; a `#[path]` test child of `validation.rs`, moved from it for the file-size ratchet (#1187); compiled only while `validation.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `verifiable.rs` | `get_verifiable_certificates`, the reference's `getVerifiableCertificates`: the subject (#582), the certifier's and type's requested-set membership before proveCertificate, the call refused outside it (#587) |
| `payment_transport.rs` | The reference's multipart payment transport (#1488): the client's builder `build_multipart_payment` and preparation, a door's reader `parse_multipart_payment`, the boundary and content-type readers, `authenticated_content_type` (what is signed: a `multipart/form-data` content type whole, with the body's bytes as sent), `PaymentTransportLimits` and `PaymentTransportError`, over one set of constants; plain computation, every target under `auth` |
| `payment_transport_reader.rs` | A door's reader `parse_multipart_payment` and `MultipartPayment`, the reference's `parseMultipartPayment`, a `#[path]` child of `payment_transport.rs` re-exported from it |
| `payment_transport_tests.rs` | The preparation and the limits against the reference's recording `tests/vectors/payment_multipart_1488.json`; a `#[path]` test child of `payment_transport.rs` |
| `requested_set.rs` | Requested-policy validation and canonical-base64 text/length checks |
| `received_message.rs` | #445: received certificate bound and every required nonce, checked before handlers |

## Key Exports

### Nonce Functions

```rust
pub use nonce::{
    create_nonce,
    verify_nonce,
    verify_nonce_with_options,
    NonceVerifyOptions,
    validate_nonce_format,
    get_nonce_random,
    NONCE_PROTOCOL,
};
```

### Validation Functions

```rust
pub use validation::{
    validate_certificates,
    validate_certificate,
    validate_certificate_encoding,
    validate_requested_certificate_set,
    get_verifiable_certificates,
    certificates_match_request,
};
```

## Nonce Module

### Nonce Format

Session nonces are 48 bytes encoded as base64: 16 random bytes and the full
32-byte HMAC. The public `verify_nonce` and `validate_nonce_format` helpers,
and Peer intake, read this 48-byte form alone, as the reference's `verifyNonce`
reads it (`verifyNonce.ts:58` at `ts-stack@57c5f13`, `buffer.length !== 48`);
Peer intake has read it alone since #445, the standalone helpers since #1244.
`verify_nonce`, `validate_nonce_format` and `get_nonce_random` also read the one
canonical base64 spelling, the one `to_base64` writes, as `verifyNonce` does
(`verifyNonce.ts:45-58`, the round-trip `toBase64(buffer) !== nonce` beside the
length check): `from_base64` strips whitespace and maps the URL-safe alphabet,
so the doors re-encode the decode and require it equal the given text, a
non-canonical spelling the `InvalidNonce` verdict (#1288).
Later message nonces contain 32 random bytes. `received_message.rs` checks all
required nonce fields, their canonical text and decoded lengths in
`AuthMessageValidation.ts:355-389` order.

The HMAC is computed using BRC-42 key derivation with:
- **Protocol**: `"server hmac"` (exported as `NONCE_PROTOCOL`)
- **Security Level**: 2 (Counterparty), the TypeScript reference's (`createNonce.ts:29-37` at `ts-stack@57c5f13`), since #1098
- **Key ID**: the random portion read as text by `TextDecoder` (a leading byte-order mark dropped, an ill-formed sequence one U+FFFD), the reference's `toUTF8`, since #1098

`verify_nonce` accepts that form and, failing it, the older one this crate issued before #1098 (security level 1, the key id the random portion's base64), through the whole 0.9 line (its removal a later minor's); a miss under the reference's inputs asks the wallet a second HMAC, and a wallet error under them is returned as it came, the older inputs not then asked. The recomputed tag is compared with `subtle::ConstantTimeEq` (#1244). Pinned by `tests/auth_nonce_hmac_inputs_1098.rs` against `tests/vectors/nonce_hmac_inputs_1098.json`, and `tests/auth_nonce_legacy_window_1244.rs`.

### create_nonce

```rust
pub async fn create_nonce<W: WalletInterface>(
    wallet: &W,
    counterparty: Option<&PublicKey>,
    originator: Option<&str>,
) -> Result<String>
```

Creates a cryptographic nonce for authentication sessions.

**Parameters:**
- `wallet` - Wallet implementing `WalletInterface` for HMAC computation
- `counterparty` - Optional counterparty public key (None = self-authentication)
- `originator` - Application originator string (e.g., `"myapp.com"`)

**Returns:** Base64-encoded nonce string (64 characters for 48 bytes)

**Example:**
```rust
use bsv_rs::auth::utils::create_nonce;

let nonce = create_nonce(&wallet, Some(&peer_key), "myapp.com").await?;
// Returns something like: "Y3J5cHRvZ3JhcGhpY2FsbHlfc2VjdXJlX25vbmNl..."
```

### verify_nonce

```rust
pub async fn verify_nonce<W: WalletInterface>(
    nonce: &str,
    wallet: &W,
    counterparty: Option<&PublicKey>,
    originator: Option<&str>,
) -> Result<bool>
```

Verifies that a nonce was created by the expected party.

**Parameters:**
- `nonce` - Base64-encoded nonce to verify
- `wallet` - Wallet for HMAC verification
- `counterparty` - Optional counterparty who created the nonce
- `originator` - Application originator string

**Returns:** `true` if valid, `false` if HMAC doesn't match

**Errors:** Returns `Error::InvalidNonce` if the nonce is not 48 bytes (#1244)

**Example:**
```rust
use bsv_rs::auth::utils::verify_nonce;

let is_valid = verify_nonce(&peer_nonce, &wallet, Some(&peer_key), "myapp.com").await?;
if !is_valid {
    return Err(Error::AuthError("Invalid peer nonce".into()));
}
```

### verify_nonce_with_options (#1503)

```rust
pub async fn verify_nonce_with_options<W: WalletInterface>(
    nonce: &str,
    wallet: &W,
    counterparty: Option<&PublicKey>,
    originator: Option<&str>,
    options: NonceVerifyOptions,
) -> Result<bool>
```

`verify_nonce` with `NonceVerifyOptions`. The default options are `verify_nonce`: the tag is recomputed under the current minimal-length HMAC key encoding alone (over the two #1098 input forms) and compared in constant time. `NonceVerifyOptions::accepting_legacy_hmac_key_encoding` also accepts a nonce whose tag a host made under the superseded 32-byte key encoding (the pre-#379 form), where the two encodings differ (about 1 in 256): on a miss of the current encoding the same data and tag go through the wallet's constant-time dual-encoding verifier (`verify_hmac`), which grants and counts the legacy encoding under its default policy (read through `ProtoWallet::legacy_hmac_acceptances`). The opt-in is off by default, for a host verifying its own self-issued values during a one-way 0.8 to 0.9 move, not a peer's tags; a wallet under `HmacVerifyPolicy::MinimalLengthOnly` refuses the legacy encoding whatever the opt-in. The opt-in is scheduled for removal in a later minor release (see `NonceVerifyOptions`).

### validate_nonce_format

```rust
pub fn validate_nonce_format(nonce: &str) -> Result<()>
```

Quick format check without cryptographic verification. Validates:
- Valid base64 encoding
- At least 48 bytes when decoded (#1244)

**Example:**
```rust
use bsv_rs::auth::utils::validate_nonce_format;

// Fast check before expensive verification
validate_nonce_format(&incoming_nonce)?;
```

### get_nonce_random

```rust
pub fn get_nonce_random(nonce: &str) -> Result<Vec<u8>>
```

Extracts the 16-byte random portion from a nonce. Useful for using the nonce as a session identifier.

**Example:**
```rust
use bsv_rs::auth::utils::get_nonce_random;

let random_bytes = get_nonce_random(&session_nonce)?;
let session_id = hex::encode(&random_bytes);
```

### NONCE_PROTOCOL

```rust
pub const NONCE_PROTOCOL: &str = "server hmac";
```

The BRC-42 protocol identifier used for nonce HMAC computation.

## Validation Module

### validate_certificates

```rust
pub async fn validate_certificates<W: WalletInterface>(
    verifier_wallet: &W,
    message: &AuthMessage,
    certificates_requested: Option<&RequestedCertificateSet>,
    originator: Option<&str>,
) -> Result<()>
```

Validates all certificates in an authentication message.

**Validation Steps (the reference's per-certificate checks, `ts-stack@edf6e03` `validateCertificates.ts:82-134`):**
1. Certificate subject matches message sender (`identity_key`)
2. Certificate signature is valid (cryptographic verification)
3. Under a requested set, the certifier is requested and the type is requested
4. The verifier's wallet decrypts the disclosed fields (an empty keyring is refused)
5. Under a requested set, the disclosed fields are a non-empty subset of the requested fields

**Parameters:**
- `verifier_wallet` - Wallet for field decryption attempts
- `message` - The `AuthMessage` containing certificates
- `certificates_requested` - Optional `RequestedCertificateSet` with requirements
- `originator` - Application originator

**Errors:**
- `Error::AuthError("Required certificates not provided")` - Certificates requested but none in message
- `Error::AuthError("The subject of one of your certificates (\"<subject>\") is not the same as the request sender (\"<sender>\").")` - Subject mismatch, in the reference's words (`validateCertificates.ts:82-86`)
- `Error::AuthError("The signature for the certificate with serial number <serial base64> is invalid!")` - `verify` answered `false` (any failure under it, #299), the reference's words (`validateCertificates.ts:99-104`)
- `Error::AuthError("Certificate with serial number <serial> has an unrequested certifier: <hex>")` - Certifier not in the requested set (`validateCertificates.ts:112-117`)
- `Error::AuthError("Certificate with type <type> was not requested")` - Type not in the requested set (`:119-122`)
- `Error::CertificateValidationError("A keyring is required to decrypt certificate fields for the verifier.")` - An empty keyring reaches the decrypt step
- `Error::AuthError("Certificate <serial> did not reveal a non-empty requested field set")` - The disclosed fields are empty or not a subset of the requested fields (`:11-43`, `:132-134`)

**Example:**
```rust
use bsv_rs::auth::utils::validate_certificates;

validate_certificates(
    &my_wallet,
    &incoming_message,
    Some(&required_certs),
    "myapp.com"
).await?;
```

### validate_certificate

```rust
pub async fn validate_certificate<W: WalletInterface>(
    verifier_wallet: &W,
    cert: &VerifiableCertificate,
    sender_key: &PublicKey,
    certificates_requested: Option<&RequestedCertificateSet>,
    originator: Option<&str>,
) -> Result<()>
```

Validates a single certificate. Called by `validate_certificates` for each certificate, but can be used directly for granular control.

**Example:**
```rust
use bsv_rs::auth::utils::validate_certificate;

for cert in &message.certificates.unwrap_or_default() {
    validate_certificate(
        &wallet,
        cert,
        &message.identity_key,
        Some(&requirements),
        "myapp.com"
    ).await?;
}
```

### get_verifiable_certificates

```rust
pub async fn get_verifiable_certificates<W: WalletInterface>(
    wallet: &W,
    requested: &RequestedCertificateSet,
    verifier_identity_key: &PublicKey,
    originator: Option<&str>,
) -> Result<Vec<VerifiableCertificate>>
```

Retrieves certificates from wallet matching a request and creates verifiable versions with keyrings for the specified verifier.

**Process:**
1. Queries wallet via `list_certificates()` with certifiers and types from request
2. For each listed certificate: skips a subject the listCertificates result validator refuses (#582); refuses the whole call with `Error::AuthError("Wallet returned a certificate outside the requested certifier/type set")` when its certifier text is none of the set's or its type is not requested, before `prove_certificate()` (`getVerifiableCertificates.ts:76-81`, #587)
3. Calls `prove_certificate()` to create the keyring and converts the wallet certificate to a `VerifiableCertificate`
4. Skips malformed certificates (invalid type/serial length, a certifier `assert_auth_identity_key` refuses in a caller's non-canonical set)

**Parameters:**
- `wallet` - Wallet containing certificates to retrieve
- `requested` - `RequestedCertificateSet` specifying which certificates and fields
- `verifier_identity_key` - Public key of the party who will verify (for keyring creation)
- `originator` - Application originator

**Example:**
```rust
use bsv_rs::auth::utils::get_verifiable_certificates;
use bsv_rs::auth::RequestedCertificateSet;

let mut requested = RequestedCertificateSet::new();
requested.add_certifier(certifier_hex);
requested.add_type(cert_type_base64, vec!["name".into(), "email".into()]);

let certs = get_verifiable_certificates(
    &wallet,
    &requested,
    &verifier_key,
    "myapp.com"
).await?;
```

### certificates_match_request

```rust
pub fn certificates_match_request(
    certs: &[VerifiableCertificate],
    requested: &RequestedCertificateSet,
) -> bool
```

Quick check if certificates satisfy a request without cryptographic verification.

**Checks:**
- Each requested type has a matching certificate
- Matching certificates have trusted certifiers (if certifiers specified)
- Required fields have keyring entries

**Use Case:** Fast pre-check before expensive cryptographic validation.

**Example:**
```rust
use bsv_rs::auth::utils::certificates_match_request;

if !certificates_match_request(&peer_certs, &my_requirements) {
    return Err(Error::AuthError("Certificates don't meet requirements".into()));
}
// Now do full cryptographic validation
validate_certificates(&wallet, &message, Some(&my_requirements), "myapp.com").await?;
```

### validate_certificate_encoding

```rust
pub fn validate_certificate_encoding(
    cert: &Certificate,
) -> Result<()>
```

Validates the structural encoding of a certificate without cryptographic verification. Analogous to the TypeScript SDK's `validationHelpers.ts`.

**Checks:**
- Certificate type is exactly 32 bytes (a check since #843, `Certificate type must be 32 bytes, got N`: a `CertificateType` holds an existing certificate's 1 to 128; true by construction until then)
- Serial number is exactly 32 bytes (always valid by construction)
- Subject and certifier are valid compressed public keys (33 bytes, round-trip parse)
- All field names are non-empty and at most 50 bytes (UTF-8)
- If signature is present, it is non-empty and valid DER encoding
- If revocation outpoint is present, it is not the null sentinel (all-zero txid, vout 0)

**Errors:** Returns `Error::CertificateValidationError(String)` describing the first failure found.

**Example:**
```rust
use bsv_rs::auth::utils::validate_certificate_encoding;

let cert = Certificate::new([1u8; 32], [2u8; 32], subject, certifier);
validate_certificate_encoding(&cert)?;
```

### validate_requested_certificate_set

```rust
pub fn validate_requested_certificate_set(
    requested: &RequestedCertificateSet,
) -> Result<()>
```

Validates that a `RequestedCertificateSet` is well-formed. Analogous to the TypeScript SDK's validation of certificate-related arguments.

**Checks:**
- At least one type must be specified (empty types = error)
- All certifier entries are valid hex-encoded 33-byte compressed public keys (66 hex chars)
- All type IDs are valid base64 strings that decode to exactly 32 bytes
- All field names within each type are non-empty and at most 50 bytes (UTF-8)
- No certifiers is valid (any certifier accepted); no fields for a type is valid (just checks type exists)

**Errors:** Returns `Error::CertificateValidationError(String)` describing the first failure found.

**Example:**
```rust
use bsv_rs::auth::{RequestedCertificateSet, utils::validate_requested_certificate_set};

let mut req = RequestedCertificateSet::new();
req.add_certifier("02abc...".to_string());
req.add_type("base64_type_id".to_string(), vec!["name".into(), "email".into()]);

validate_requested_certificate_set(&req)?;
```

## Usage Patterns

### Session Nonce Flow

```rust
use bsv_rs::auth::utils::{create_nonce, verify_nonce};

// Initiator creates nonce
let my_nonce = create_nonce(&wallet, None, "myapp.com").await?;

// Send nonce to peer...

// Peer verifies initiator's nonce
let valid = verify_nonce(&initiator_nonce, &wallet, Some(&initiator_key), "myapp.com").await?;

// Peer creates response nonce
let peer_nonce = create_nonce(&wallet, Some(&initiator_key), "myapp.com").await?;
```

### Certificate Validation Flow

```rust
use bsv_rs::auth::utils::{certificates_match_request, validate_certificates};
use bsv_rs::auth::RequestedCertificateSet;

// Define what certificates we need
let mut required = RequestedCertificateSet::new();
required.add_certifier("02abc...".into());
required.add_type("base64_type".into(), vec!["email".into()]);

// Quick check
if let Some(ref certs) = message.certificates {
    if !certificates_match_request(certs, &required) {
        // Request certificates from peer
        peer.request_certificates(required.clone(), Some(&peer_key), None).await?;
    }
}

// Full validation
validate_certificates(&wallet, &message, Some(&required), "myapp.com").await?;
```

### Retrieving Certificates for Peer

```rust
use bsv_rs::auth::utils::get_verifiable_certificates;

// When peer requests certificates
let certs = get_verifiable_certificates(
    &my_wallet,
    &peer_requested,
    &peer_identity_key,
    "myapp.com"
).await?;

// Send certificates in response
peer.send_certificate_response(&peer_key_hex, certs).await?;
```

## Internal Constants

| Constant | Value | Description |
|----------|-------|-------------|
| `NONCE_PROTOCOL` | `"server hmac"` | BRC-42 protocol for HMAC |
| `NONCE_RANDOM_SIZE` | `16` | Random bytes in nonce |
| `NONCE_TOTAL_SIZE` | `48` | Total nonce size (random + full HMAC) |

## Error Handling

Both modules use the SDK's unified error types:

| Error | Description |
|-------|-------------|
| `Error::InvalidNonce(String)` | Nonce too short or malformed |
| `Error::AuthError(String)` | Certificate validation failures (runtime) |
| `Error::CertificateValidationError(String)` | Structural encoding / request set validation failures |
| `Error::Base64Error(String)` | Invalid base64 encoding |
| `Error::WalletError(String)` | Wallet operation failures |

## Testing

```bash
# Run utils tests
cargo test --features auth utils

# Run specific test files
cargo test --features auth nonce
cargo test --features auth validation
```

### Test Coverage

**nonce.rs tests (4 tests):**
- `test_validate_nonce_format_canonical`, `test_validate_nonce_format_legacy_32_byte_refused_1244`, `test_validate_nonce_format_too_short` - Format validation (the canonical form, the 32-byte form refused, too short)
- `test_get_nonce_random` - Random extraction from nonce bytes

**validation.rs tests (41 tests, in `validation_tests.rs`):**

*certificates_match_request:*
- `test_certificates_match_empty_request` - Empty request always matches
- `test_certificates_match_certifier` - Certifier matching
- `test_certificates_dont_match_wrong_certifier` - Wrong certifier rejection
- `test_certificates_dont_match_missing_fields` - Missing keyring fields
- `test_certificates_match_with_keyring` - Full keyring matching

*validate_certificate_encoding:*
- `test_validate_certificate_encoding_valid` - Signed cert with fields passes
- `test_validate_certificate_encoding_no_signature` - Unsigned cert passes
- `test_validate_certificate_encoding_empty_field_name` - Empty field name rejected
- `test_validate_certificate_encoding_long_field_name` - Field name >50 bytes rejected
- `test_validate_certificate_encoding_invalid_der_signature` - Invalid DER rejected
- `test_validate_certificate_encoding_empty_signature` - Empty signature bytes rejected
- `test_validate_certificate_encoding_with_revocation` - Valid revocation outpoint passes
- `test_validate_certificate_encoding_null_revocation_outpoint` - Null sentinel rejected
- `test_validate_certificate_encoding_50_byte_field_name` - Exactly 50 bytes passes
- `test_validate_certificate_encoding_multiple_fields` - Multiple fields pass

*validate_requested_certificate_set:*
- `test_validate_requested_certificate_set_valid` - Well-formed request passes
- `test_validate_requested_certificate_set_empty_types` - No types rejected
- `test_validate_requested_certificate_set_invalid_certifier_hex` - Bad hex rejected
- `test_validate_requested_certificate_set_wrong_length_certifier` - Short certifier rejected
- `test_validate_requested_certificate_set_empty_certifier` - Empty certifier rejected
- `test_validate_requested_certificate_set_invalid_type_base64` - Bad base64 type rejected
- `test_validate_requested_certificate_set_wrong_length_type` - Wrong-length type rejected
- `test_validate_requested_certificate_set_empty_field_name` - Empty field name rejected
- `test_validate_requested_certificate_set_long_field_name` - Long field name rejected
- `test_validate_requested_certificate_set_empty_type_id` - Empty type ID rejected
- `test_validate_requested_certificate_set_no_certifiers_valid` - No certifiers is valid
- `test_validate_requested_certificate_set_no_fields_valid` - No fields is valid
- `test_validate_requested_certificate_set_multiple_types` - Multiple types pass

*each refusal in its words (the whole text, so a check removed turns its test red):*
- `a_field_name_past_50_bytes_is_refused_in_its_words`, `a_signature_that_is_not_der_is_refused_in_its_words`, `the_null_revocation_outpoint_is_refused_in_its_words` - the encoding checks
- `a_set_without_types_is_refused_in_its_words`, `an_empty_certifier_is_refused_in_its_words`, `a_certifier_of_the_wrong_length_is_refused_in_its_words`, `a_certifier_of_66_characters_that_is_not_hex_is_refused_in_its_words`, `a_certifier_hex_that_is_no_key_is_refused_in_its_words` - the requested certifiers
- `an_empty_type_id_is_refused_in_its_words`, `a_type_id_that_is_not_base64_is_refused_in_its_words`, `a_type_id_of_the_wrong_length_is_refused_in_its_words`, `an_empty_requested_field_name_is_refused_in_its_words`, `a_requested_field_name_past_50_bytes_is_refused_in_its_words` - the requested types and field names

The subject and certifier key checks of `validate_certificate_encoding` (`check_party_keys`) have no test: a `PublicKey` holds a point on the curve, its compressed form is 33 bytes by its type and always reads back, so no input reaches either refusal. `validate_certificate`'s subject comparison is pinned by `tests/auth_certificate_disclosed_fields_1244.rs`.

## Dependencies

- `crate::primitives` - Base64 encoding, `PublicKey`
- `crate::wallet` - `WalletInterface`, HMAC operations, certificate queries
- `crate::auth::certificates` - `VerifiableCertificate`, `Certificate`
- `crate::auth::types` - `AuthMessage`, `RequestedCertificateSet`
- `primitives::random` - the crate's one random source

## Related Documentation

- `../CLAUDE.md` - Parent auth module
- `../certificates/CLAUDE.md` - Certificate types
- `../../wallet/CLAUDE.md` - WalletInterface and certificate operations
- `../../primitives/CLAUDE.md` - Cryptographic primitives
