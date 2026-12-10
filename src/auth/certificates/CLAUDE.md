# BSV Certificates Module
> BRC-52/53 identity certificates with selective attribute disclosure

## Overview

This module implements identity certificates for the BSV authentication system, enabling selective disclosure of encrypted attributes. Certificates bind identity attributes to public keys, signed by trusted certifiers. The three-tier certificate structure (base, master, verifiable) allows subjects to control exactly which fields are revealed to each verifier.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root, re-exports, protocol constants |
| `bounds.rs` | The reference's certificate bounds and decrypt wrappers in its words (#297): `canonical_base64`, `field_ciphertext` (1 byte to 1 MiB, #275), `keyring_ciphertext` (1 to 2048), `dense_bytes`, `snapshot_record` (100 entries, safe names), `snapshot_fields_to_reveal`, `require_master_certificate` (the constructor's), `require_keyring_for_verifier_inputs`, `checked_field_names` (`to_binary`'s), `require_field_count` and `require_field_name_length` (`from_binary`'s), the wrappers' words; the 16 MiB frame and 72-byte signature at `to_binary` and `from_binary` (`require_written_frame`, `require_read_frame`, `require_written_signature`, `require_read_signature`, #301), the texts the wire's; `der_signature`, the reference's `Signature.fromDER` then `toDER` (the wire's `reference_der`, one reading, in this type's class, #305) |
| `certificate.rs` | Base `Certificate` type with signing and binary serialization |
| `certificate_binary.rs` | The binary form's reader (`BinaryReader`, `read_unsigned`, `Unsigned`) and the varint its writer writes, `pub(super)`, moved unchanged from `certificate.rs` with #843 (the file-size ratchet); `read_unsigned` reads the fields, from their count to the last value, through the private `read_fields`, that part of it as it stood (#1325); `read_varint` reads every length through the shared `auth::compact_size` (the reference's `readVarIntNumStrict(false)`, `Certificate.ts:353,356,367,377`): a non-canonical (over-long) encoding and a value past `2^53 - 1` refused in the reference's words (#1489) |
| `certificate_type.rs` | #843: `CertificateType`, a certificate's type as a value of 1 to 128 bytes (the reference's bound for an existing certificate at `ts-stack@11faa7d1`, `@bsv/sdk` 4.1.1, `wallet/CertificateType.ts:3-15`), exported at `auth::CertificateType`: `From<[u8; 32]>` (a BRC-52 type, no check), `from_bytes` (1 to 128 bytes, else `CertificateValidationError("Existing certificate type must encode 1 to 128 bytes")`), `from_base64` (`existingCertificateTypeBytes`: at most 172 characters of canonical base64, nothing trimmed, each refusal in its words), `as_bytes`, `as_array` (the 32 bytes of a BRC-52 type, else `None`), `to_base64`, `LEN` (32), `MAX_EXISTING_LEN` (128), `==` against a `[u8; 32]` either way round, `Debug` `CertificateType(<base64>)`; no serde of its own (the certificate's JSON is `certificate_json.rs`'s adapter), no `Deref`. Pinned by its units and `tests/auth_certificate_type_843.rs` |
| `certificate_tests.rs` | `certificate.rs`'s unit tests (`#![cfg(test)]`, included by `#[path]`; the file-size ratchet) |
| `certificate_json.rs` | `Certificate`'s JSON (#268): the serde impls (a remote derive over its fields), `certificate_type_base64` (#843, #1244: the type as the base64 of its bytes, every text by `CertificateType::from_base64`, the reference's strict canonical reading, a non-canonical spelling of 32 bytes refused in its words), `base64_32_bytes` (the serial number, the strict canonical base64 of 32 bytes, a non-canonical spelling refused in the reference's serial-number words, #1244), `revocation_outpoint_from_str`, `revocation_outpoint_json` (the sentinel), `signature_hex` |
| `to_binary_key.rs` | #610: `certificate_key_bytes(text, field) -> Result<[u8; 33]>` (public, under `auth`), the 33 bytes `Certificate.toBinary` writes for a subject or certifier text (`ts-stack@edf6e03` `Certificate.ts:240-254`, `:136-143`): untrimmed, `/^(02|03)[0-9a-fA-F]{64}$/` else `Invalid certificate <field>: expected compressed public key hex`, then a key to `fromDER` (an x at or above p reduced, as `Point.fromX` does, and the bytes returned unreduced, as `toBinary` writes them) else `Invalid certificate <field>: expected a compressed secp256k1 public key`, both `CertificateValidationError`; pinned by `tests/auth_certificate_key_bytes_610.rs`. #585: `read_to_binary_key` (crate-private, under `identity`) is the helper then `PublicKey::from_bytes` in the second sentence, so an x at or above p stays #183's refusal there. Read by the identity parsers' `client_record.rs`; none of the #579 helpers' rules (the wallet's trims, the auth's refuses upper case, the result validator's words differ) |
| `master.rs` | `MasterCertificate` with field encryption and keyring management |
| `verifiable.rs` | `VerifiableCertificate` with verifier-specific keyring; wallet decryption retains the reference Promise continuation before consuming even an immediately ready result, so concurrent Peer refusals surface at the same stage (#445) |

## Certificate Flow

The module implements a three-stage certificate lifecycle:

1. **Issuance**: Certifier creates a `MasterCertificate` for the subject
   - Each field is encrypted under its own random symmetric key; the field
     value is the base64 text of that ciphertext, held as its UTF-8 bytes
     (BRC-52 `0052.md:41,97`; the reference's `MasterCertificate.ts:254-310`; #261)
   - Master keyring stores each field's key encrypted from certifier to subject (BRC-2)
   - Certificate is signed by the certifier

2. **Storage**: Subject stores the `MasterCertificate`
   - Can decrypt all fields using the master keyring
   - Retains full control over the certificate

3. **Proving**: Subject creates a `VerifiableCertificate` for a verifier
   - Creates verifier-specific keyring for selected fields only
   - Verifier can only decrypt fields in their keyring
   - Enables selective disclosure without revealing all attributes

## Key Exports

### Types

**Certificate** - Base certificate structure (BRC-52), `#[non_exhaustive]` since #249 (build with `new()` and the `with_*` methods):
```rust
pub struct Certificate {
    pub cert_type: CertificateType,    // Certificate schema identifier: 32 bytes when signed or issued here, 1 to 128 for an existing certificate (#843)
    pub serial_number: [u8; 32],       // Unique certificate ID
    pub subject: PublicKey,            // Subject's identity key
    pub certifier: PublicKey,          // Certifier's public key
    pub revocation_outpoint: Option<Outpoint>,  // On-chain revocation
    pub fields: IndexMap<String, String>,       // each value's base64 text; its UTF-8 bytes signed and written; insertion order (#394)
    pub signature: Option<Vec<u8>>,    // DER-encoded signature
    #[serde(skip)]
    pub received_unsigned: Option<Vec<u8>>,  // the unsigned prefix as read or signed (#249)
}
```

**MasterCertificate** - Certificate with master keyring:
```rust
pub struct MasterCertificate {
    pub certificate: Certificate,
    pub master_keyring: IndexMap<String, String>, // field -> encrypted revelation key, base64 text (#268); insertion order (#394)
}
```

**VerifiableCertificate** - Certificate with verifier-specific keyring:
```rust
pub struct VerifiableCertificate {
    pub certificate: Certificate,
    pub keyring: IndexMap<String, String>, // field -> encrypted key for verifier, base64 text (#268); insertion order (#394)
}
```

### Protocol Constants

```rust
pub const CERTIFICATE_FIELD_ENCRYPTION_PROTOCOL: &str = "certificate field encryption";
pub const CERTIFICATE_SIGNATURE_PROTOCOL: &str = "certificate signature";
```

## Field Encryption

Each field is encrypted with `SymmetricKey` (AES-256-GCM, 32-byte IV) under a
random 32-byte revelation key; master and verifier keyring encryption also
retains BRC-2 fixed-width keys. The BRC-56 amendment changes HMAC serialization
only (#379); `auth_hmac_issuance_379` checks both keyrings, including leading-zero
derived keys, in ts-stack PR 1423 at `9a2787b8c`. The field value held, signed and written is
the base64 text of `IV || ciphertext || tag`. The revelation keys are
encrypted by the wallet (BRC-2) with BRC-42 key derivation, Security Level 2
(counterparty-specific). Decryption decodes the field's text at decrypt
time and nowhere earlier (#261), as canonical base64 of 1 byte to 1 MiB or
refused before the wallet's decrypt (`Certificate field <name> must use
canonical base64 encoding`, `... is empty, oversized, or non-canonical`;
the reference's `canonicalBase64`, `MasterCertificate.ts:63-74`;
`create_keyring_for_verifier` checks every field first; #275). A keyring
entry is canonical base64 of 1 to 2048 bytes and a plaintext at most 64 KiB
(at least a byte on the master's side, as the reference's `denseBytes`
asks), and a decrypt failure reaches the caller in the reference's wrapper
(`Failed to decrypt certificate field!`, `Failed to decrypt all master
certificate fields.`, `Failed to decrypt selectively revealed certificate
fields using keyring: <words>`, the cipher's two refusals quoted in the
reference's words, `Decryption failed!` and `Ciphertext too short`; #297):

**Master Certificate Key IDs:**
- Protocol: `"certificate field encryption"`
- Key ID: `"{field_name}"`
- Encrypts from certifier to subject

**Verifiable Certificate Key IDs:**
- Protocol: `"certificate field encryption"`
- Key ID: `"{serial_number_base64} {field_name}"`
- Re-encrypts from subject to verifier

## Key Methods

### Certificate

| Method | Purpose |
|--------|---------|
| `new()` | Create unsigned certificate with type, serial, subject, certifier |
| `with_revocation_outpoint()`, `with_fields()`, `with_signature()` | Chain onto `new()` for the fields a struct literal set (#249) |
| `set_revocation_outpoint()`, `set_fields()`, `set_signature()` | Change one after construction; the two that change the preimage clear `received_unsigned` (#249) |
| `sign()` | Sign with the certifier's BRC-52 child key: protocol `[2, "certificate signature"]`, keyID `signature_key_id()`, counterparty anyone (#251); a certificate already signed refused, `CertificateValidationError` in the reference's words (`Certificate has already been signed! Signature present: <hex>`), cleared with `set_signature(None)` to re-sign (#262) |
| `verify()` | Verify against the certifier's public child (derived with the anyone key); a raw-key signature is `Ok(false)` (#251); over `received_unsigned` while it binds (#249); an over-bound field value is `Ok(false)` too (#275), and an absent, empty or non-DER signature or a key that does not derive (#299): the reference's `verify` answers `false` to every failure under it (`Certificate.ts:425-440`); no `Err` is returned, the `Result` kept for semver; the signature read as the reference's `Signature.fromDER` reads it, `false` for a DER it refuses, a DER out of form verified by its `(r, s)` (`:434`, #305) |
| `signature_key_id()` | `"<type base64> <serial base64>"`, one space (BRC-52 `0052.md:116`) |
| `to_binary()` | Serialize: `received_unsigned` while it parses to the current values, else the reference's field order (#249); `Result` since #275: a field value whose text is over 1 MiB of UTF-8 refused before the buffer, `CertificateValidationError("Certificate field <name> exceeds the maximum of 1048576 bytes")`, the reference's words (`Certificate.ts:76-79`) and the wire's (`wallet::wire::certificate_field_value_refusal`); `sign` and `verify` through it; ahead of the values, more than 100,000 fields and a name outside 1 to 50 bytes or unsafe refused in `toBinary`'s words (`Certificate.ts:44-129`, #297); a non-empty signature parsed by `Signature.fromDER`, refused in its words, written as given when it reads (a DER out of form included; `:309-311`, #305) |
| `from_binary()` | Parse, keeping the unsigned prefix in `received_unsigned`; every length read with the reference's `readVarIntNumStrict(false)` (the shared `auth::compact_size`), a non-canonical or over-`2^53 - 1` length refused in the reference's words (`:353,356,367,377`, #1489); a repeated field name refused (#249); a field value that is not UTF-8 refused as `InvalidUtf8` (`Certificate.ts:384`, #261); a declared value length over 1 MiB refused before the bytes are read, in the writer's words (`:377-381`, #275); a field count over 100,000 or over a third of the bytes after it, a declared name length outside 1 to 50 before the name is read, an unsafe name, in the reader's words (`:357-373`, #297); the signature parsed by `Signature.fromDER`, refused in its words, and held as `toDER` re-encodes it (`:395-397`, #305): `received_unsigned` keeps the prefix as received, not the signature |
| `signing_hash()` | Get SHA-256 hash for signing; `Result` since #275, refusing as `to_binary` refuses |
| `type_base64()` | Get certificate type as base64 string |
| `serial_number_base64()` | Get serial number as base64 string |
| `set_field()` | Set a field value: its base64 text (`impl Into<String>`), any string accepted as the reference's constructor accepts it (#261; it checks nothing, `Certificate.ts:197-213`, #297); clears `received_unsigned` |
| `get_field()` | Get a field value as held (its base64 text) |
| `field_names()` | Get all field names |
| `get_field_encryption_key_id_master()` | Key ID for master encryption |
| `get_field_encryption_key_id_verifiable()` | Key ID for verifiable encryption |
| `to_wallet_certificate()` | Convert to wallet certificate format (fields the held text) |

### MasterCertificate

| Method | Purpose |
|--------|---------|
| `new()` | Create from base certificate and keyring; `Result` since #297, refused as the reference's constructor refuses (`MasterCertificate.ts:195-233`): over 100 entries, an unsafe name, a field with no or an empty keyring entry, a field's text not canonical base64 of 1 byte to 1 MiB, a keyring entry's not of 1 to 2048 bytes |
| `issue_for_subject()` | Issue new certificate (async), through `new()`'s checks |
| `create_certificate_fields()` | Encrypt fields and create keyring (async); `privileged`, `privileged_reason` to each `encrypt`; over 100 fields, a plaintext over 64 KiB, a wallet ciphertext over 2048 bytes refused (#297) |
| `create_keyring_for_verifier()` | Create verifier-specific keyring from the master keyring (async); the reference's parameters in its order (`MasterCertificate.ts:325-346`), then `originator`; the fields to reveal (100, safe, none twice), every field and keyring entry checked first, a field not carried refused in the reference's words, a failed decrypt `Failed to decrypt certificate field!` (#297) |
| `decrypt_field()` | Decrypt single field (async); `privileged`, `privileged_reason` to the `decrypt`; every failure `Failed to decrypt certificate field!` (#297) |
| `decrypt_fields()` | Decrypt all fields (async); the same pair; an empty keyring refused, every later failure `Failed to decrypt all master certificate fields.` (#297) |
| `verify()` | Verify underlying certificate signature; `Ok(false)` for every failure, as `Certificate::verify` (#299) |

### VerifiableCertificate

| Method | Purpose |
|--------|---------|
| `new()` | Create from base certificate and keyring |
| `from_certificate()` | Create with empty keyring |
| `has_keyring()` | Check if keyring has any keys |
| `revealable_fields()` | List fields that can be decrypted |
| `decrypt_field()` | Decrypt single field (async); `privileged`, `privileged_reason` to the `decrypt`; the counterparty the certificate's subject, no parameter (`VerifiableCertificate.ts:152-198`); a failure in `decryptFields`' wrapper (#297) |
| `decrypt_fields()` | Decrypt all fields in keyring (async, cached); the same pair; an empty keyring or one over 100 entries refused, every failure `Failed to decrypt selectively revealed certificate fields using keyring: <words>`, the cipher's `Decryption failed!` and `Ciphertext too short` as the reference's (`SymmetricKey.ts:205`, `:217`, `:232`), a revelation key other than 32 bytes refused (`VerifiableCertificate.ts:203`) (#297) |
| `get_decrypted_fields()` | Get cached decrypted fields if available |
| `clear_decrypted_cache()` | Clear the cached decrypted fields |
| `verify()` | Verify underlying certificate signature; `Ok(false)` for every failure, as `Certificate::verify` (#299) |
| `subject()` | Get subject's public key |
| `certifier()` | Get certifier's public key |
| `cert_type()` | Get certificate type (`&CertificateType` since #843, `&[u8; 32]` until then) |
| `serial_number()` | Get serial number |

## Binary Format

The `Certificate::to_binary()` method produces a deterministic binary representation compatible with the TypeScript SDK:

```
[cert_type: 32 bytes]
[serial_number: 32 bytes]
[subject_pubkey: 33 bytes compressed]
[certifier_pubkey: 33 bytes compressed]
[revocation_txid: 32 bytes]     # All zeros if no outpoint
[revocation_index: varint]       # 0 if no outpoint
[field_count: varint]
[for each field (the reference's order, or as received):
    [name_len: varint][name: bytes]
    [value_len: varint][value: bytes]
]
[signature: raw DER bytes if included and present]  # No length prefix
```

**Notes:**
- The maps keep insertion order (`IndexMap`, the reference's `Record`; #394): `to_binary` checks each name and value in the map's order, as `snapshotCertificateFields` walks `Reflect.ownKeys` (`Certificate.ts:44-84`), then sorts the names to write them; `from_binary` keeps the frame's order; the JSON reads and writes the text's order
- Revocation outpoint uses a sentinel value: all-zeros TXID with index 0 means "no outpoint"
- The outpoint's `txid` is the crate's one `Txid` since #843's W1 (the wallet's `TxId` alias removed): the binary carries its 32 bytes in display order (the decoded hex, as the reference writes it, `Certificate.ts:271,351-354` at `ts-stack@edf6e03`), written and read through the wallet wire's one pair (`crate::wallet::wire::{read_txid, write_txid}`), the sentinel judged by `Txid::is_null()` and written as 32 zero bytes (binary) or its text `<64 zeros>.0` (JSON) with no byte door; no binary byte, JSON text or refusal sentence moved (`tests/wallet_txid_wires_843w1.rs`, `tests/wallet_txid_json_843w1.rs`)
- Signature is appended as raw bytes without length prefix (matches TypeScript SDK)
- Fields are written in the reference's order, `a.localeCompare(b)` under Node's default ICU collation (`ts-stack@edf6e03` `Certificate.ts:282`), not by bytes: `a_b, a0, age, éa, f, Name` (`src/wallet/collation.rs`, U+0000..U+00FF; above that, code point order after the table, the residual; under `wallet` since #246, where the wire's certificate writer writes the same order). Go sorts by bytes (`go-sdk@2ca481c` `wallet/serializer/certificate.go:48`)
- A certificate read by `from_binary` (or signed by `sign`) keeps its unsigned prefix in `received_unsigned`; `verify`, `signing_hash` and `to_binary` use those bytes while they parse to the current values, so the issuer's order is kept (BRC-52 `0052.md:103`; #249). A value changed afterwards unbinds them

## Usage Examples

### Issuing a Certificate

```rust
use bsv_rs::auth::certificates::MasterCertificate;

// Certifier issues certificate to subject
let master_cert = MasterCertificate::issue_for_subject(
    &certifier_wallet,
    &certifier_private_key,
    subject_public_key,
    IndexMap::from([
        ("name".to_string(), "Alice".to_string()),
        ("email".to_string(), "alice@example.com".to_string()),
    ]),
    cert_type,
    None,  // Generate random serial
    "app_originator",
).await?;
```

### Creating a Verifiable Certificate

```rust
use bsv_rs::auth::certificates::{MasterCertificate, VerifiableCertificate};

// Subject creates keyring for verifier, revealing only "name"
let keyring = MasterCertificate::create_keyring_for_verifier(
    &subject_wallet,
    &certifier_public_key,
    &verifier_public_key,
    &master_cert.certificate.fields,
    &["name".to_string()],  // Only reveal name, not email
    &master_cert.master_keyring,
    &master_cert.certificate.serial_number,
    None,  // privileged
    None,  // privileged reason
    "app_originator",
).await?;

let verifiable = VerifiableCertificate::new(
    master_cert.certificate.clone(),
    keyring,
);
```

### Verifying and Decrypting

```rust
// Verifier receives certificate and decrypts revealed fields
assert!(verifiable_cert.verify()?);

let decrypted = verifiable_cert.decrypt_fields(
    &verifier_wallet,
    None,  // privileged
    None,  // privileged reason
    "app_originator",
).await?;

// Only "name" is available, "email" was not revealed
assert!(decrypted.contains_key("name"));
assert!(!decrypted.contains_key("email"));
```

## The certificate type (#843)

`cert_type` is a `CertificateType` of 1 to 128 bytes since #843 (a `[u8; 32]` until then), the shape the reference carries at its head (`ts-stack@11faa7d1`, `@bsv/sdk` 4.1.1; decided 2026-11-17 and recorded on #843: the public shape follows the head where following later would be a break).

| Door | A 32-byte type | Another length (1 to 128 bytes) |
|------|----------------|----------------------------------|
| `Certificate::new` | `[u8; 32]` converts | a `CertificateType` |
| `sign`, `signing_hash`, `to_binary` | as before | refused ahead of every other check, `Invalid certificate type length: expected 32 bytes, received N` (`Certificate.ts:239-242`, `:464-473`) |
| `from_binary` | reads 32 bytes of type | no binary form (`Certificate.ts:341`) |
| `verify` | as before (the issuer's bytes while they bind, #249) | the same members behind the type's own bytes, unpadded and with no length written, under the key ID of its base64 text (`Certificate.ts:437-456`); every failure `Ok(false)` |
| JSON `type` | read and written as before | the canonical base64 of its bytes, refused in `existingCertificateTypeBytes`' words (`CertificateType.ts:6-15`) |
| `MasterCertificate::issue_for_subject` | its `[u8; 32]` parameter | cannot be asked |
| `VerifiableCertificate::cert_type()` | `&CertificateType` | `&CertificateType` |
| `to_wallet_certificate`, `type_base64`, `signature_key_id` | the base64 text | the base64 text |

Verification of another length is proven on the reference's own vectors (`tests/vectors/legacy_certificates_843.json`, its `specs/wallet/fixtures/legacy-certificates.json` byte for byte: seven certificates of 1, 16, 31, 32, 33, 39 and 128 bytes signed by `@bsv/sdk` 2.7.1), each verified over its recorded preimage by `tests/auth_certificate_type_843.rs`. The doors that hold the type as text (the requested set, the wallet's records and wire, `get_verifiable_certificates`, the identity parsers) keep 32 bytes: a row of `docs/DIVERGENCES.md`.

## Deref and Trait Implementations

Both `MasterCertificate` and `VerifiableCertificate` implement `Deref<Target = Certificate>`, allowing direct access to base certificate fields. `MasterCertificate` also implements `DerefMut` for mutable access.

```rust
let master_cert: MasterCertificate = /* ... */;

// Access Certificate fields directly via Deref
let subject = &master_cert.subject;
let cert_type = &master_cert.cert_type;
```

`VerifiableCertificate` additionally implements `From<Certificate>` for easy conversion:

```rust
let cert: Certificate = /* ... */;
let verifiable: VerifiableCertificate = cert.into();
```

## Serialization

All certificate types' JSON is the reference's (`ts-stack@edf6e03`
`Certificate.ts:150-212`, `MasterCertificate.ts:164-237`,
`VerifiableCertificate.ts:80-118`; go-sdk@2ca481c `auth/certificates/*.go`;
#268), pinned by `tests/auth_certificate_json_268.rs`:
- `type` (`cert_type`) and `serialNumber` base64; `subject` and `certifier` hex; a `type` that is not 32 bytes is canonical base64 of 1 to 128 bytes, as the reference's `existingCertificateTypeBytes` reads it (#843)
- `revocationOutpoint` `<txid>.<index>`; `None` written as the sentinel `"<64 zeros>.0"`, read from it, `null` or no key; the txid alone (the reference's default issuance) read as index 0 by `revocation_outpoint_from_str`, the one reader of the text here, the identity client's two parsers and `get_verifiable_certificates` (#268)
- `fields` the plain map of strings (each the base64 text of a ciphertext), never re-encoded (#261)
- `signature` the DER bytes in hex, omitted when `None`
- `masterKeyring` and `keyring` maps of base64 strings, held as given and decoded only at the wallet's decrypt
- an unknown key ignored, as the reference's `fromObject` ignores it; `VerifiableCertificate`'s decrypted cache neither written nor read

## Related Documentation

- `src/auth/CLAUDE.md` - Parent auth module
- `src/wallet/CLAUDE.md` - Wallet module (WalletInterface, encryption)
- `src/primitives/ec/CLAUDE.md` - Cryptographic primitives (PublicKey, PrivateKey, Signature)
