//! `WalletWire` binary protocol for efficient wallet communication.
//!
//! This module implements the `WalletWire` protocol, which provides efficient binary
//! serialization for wallet operations. The protocol is designed to be binary-compatible
//! with the TypeScript and Go BSV SDK implementations.
//!
//! # Architecture
//!
//! The protocol uses a client-server model:
//!
//! - **[`WalletWireTransceiver`]** (client): Serializes method calls into binary messages
//!   and deserializes responses. Implements the wallet interface trait.
//!
//! - **[`WalletWire`]** (transport): Abstract trait for binary message transmission.
//!   Can be implemented over HTTP, WebSocket, IPC, etc.
//!
//! - **[`WalletWireProcessor`]** (server): Deserializes incoming messages and dispatches
//!   to the appropriate wallet method. Returns serialized responses.
//!
//! # Wire Format
//!
//! ## Request Frame
//!
//! ```text
//! ┌─────────┬──────────────┬────────────┬────────────────┐
//! │ Call    │ Originator   │ Originator │ Serialized     │
//! │ Code    │ Length       │ String     │ Parameters     │
//! │ (1 byte)│ (1 byte)     │ (N bytes)  │ (variable)     │
//! └─────────┴──────────────┴────────────┴────────────────┘
//! ```
//!
//! ## Response Frame
//!
//! ```text
//! ┌─────────┬────────────────────────────────────────────┐
//! │ Error   │ Result Data (if success) or Error Message  │
//! │ (1 byte)│ (variable length)                          │
//! └─────────┴────────────────────────────────────────────┘
//! ```
//!
//! # Serialization Rules
//!
//! | Type | Encoding |
//! |------|----------|
//! | Strings | VarInt length + UTF-8 bytes |
//! | Optional values | -1 (signed VarInt) for null/undefined |
//! | Booleans | Int8 (1 = true, 0 = false, -1 = undefined) |
//! | Binary data | VarInt length + raw bytes |
//! | Outpoints | 32-byte TXID + VarInt index |
//! | Public keys | 33 bytes (compressed) |
//! | Counterparty | 0 = undefined, 11 = 'self', 12 = 'anyone', else 33-byte pubkey |
//!
//! # Example
//!
//! ```rust,ignore
//! use bsv_rs::wallet::wire::{WalletWire, WalletWireTransceiver};
//!
//! // Implement transport
//! struct HttpWire { /* ... */ }
//!
//! impl WalletWire for HttpWire {
//!     async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
//!         // Send message over HTTP and return response
//!     }
//! }
//!
//! // Create transceiver
//! let wire = HttpWire::new("https://wallet.example.com");
//! let wallet = WalletWireTransceiver::new(wire);
//!
//! // Use wallet methods
//! let result = wallet.get_public_key(args, Some("example.com")).await?;
//! ```
//!
//! # The codec is no part of the public contract
//!
//! `WireReader` and `WireWriter`, the field codec the transceiver and the processor are
//! built on, are hidden from the documentation, no part of the public contract, and may
//! change or vanish in any release, a patch included. They stay reachable at this path
//! so that this repository's tests, benches and `fuzz_wire_protocol` keep compiling; at
//! this writing one dependent's test reaches the writer here too, on no promise.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

mod bounds;
mod calls;
#[cfg(feature = "tracing")]
mod diagnostics;
mod discovery;
mod encoding;
mod encoding_records;
mod flags;
mod linkage;
mod originator;
mod processor;
#[cfg(test)]
mod public_key_result_588_tests;
mod requests;
mod result_validation;
mod results;
mod transceiver;
mod transceiver_actions;
mod transceiver_certificates;
mod txid_codec;
mod validation;
mod writer;

pub use calls::WalletCall;
#[doc(hidden)]
pub use encoding::{WireReader, WireWriter};
pub use processor::WalletWireProcessor;
pub use transceiver::WalletWireTransceiver;
// Outside this module the certificate binary (`auth`) reads and writes a txid
// through the pair, and the overlay lookup's binary answer (`overlay` with
// `http`) reads one; each half is built where one of its users is.
#[cfg(any(feature = "auth", all(feature = "overlay", feature = "http")))]
pub(crate) use txid_codec::read_txid;
#[cfg(feature = "auth")]
pub(crate) use txid_codec::write_txid;

use crate::primitives::{PublicKey, SeededIndexMap, SeededState};
use crate::wallet::types::{Counterparty, Protocol};
use crate::Error;

// The u32 field readers live here, not in encoding.rs: that file is held
// under the ratchet's line ceiling (docs/RATCHETS.md).
impl WireReader<'_> {
    /// Reads an unsigned varint carrying a `u32` field: an output or input
    /// index, a sequence number, a version, a lock time, a height, a total.
    ///
    /// Each is a `u32` by the transaction format or by BRC-100's `PositiveIntegerOrZero` (at most
    /// `2^32 - 1`). The reference's strict number read checks precision before that bound at every
    /// caller (bsv-rs#458). Values within that precision but above `u32::MAX` are refused in
    /// `#requireInteger`'s words with the reference's name for the field (bsv-rs#255), never
    /// truncated.
    pub(crate) fn read_var_int_u32(&mut self, field: &str) -> Result<u32, Error> {
        let value = self.read_var_int_num_strict_u64()?;
        var_int_u32(field, value)
    }

    /// Reads an optional signed varint (`-1` for absent) carrying a `u32`
    /// field, refused above `u32::MAX` as [`Self::read_var_int_u32`] is.
    pub(crate) fn read_optional_var_int_u32(&mut self, field: &str) -> Result<Option<u32>, Error> {
        self.read_optional_var_int()?
            .map(|value| var_int_u32(field, value))
            .transpose()
    }
}

fn var_int_u32(field: &str, value: u64) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| refused(integer_refusal(field, value, 0, u32::MAX.into())))
}

/// The words of the reference's `#requireInteger(value, fieldName, minimum,
/// maximum)` (`ts-stack@edf6e03` `WalletWireTransceiver.ts:2018-2025`,
/// `WalletWireProcessor.ts:138-148`), every integer bound's on this wire.
pub(crate) fn integer_refusal(
    field: &str,
    value: impl std::fmt::Display,
    minimum: u64,
    maximum: u64,
) -> String {
    format!("Invalid {field}: expected an integer from {minimum} to {maximum}, received {value}")
}

// The reference's readers of a certificate and its records (bsv-rs#183):
// `Certificate.fromBinary` (`ts-stack@edf6e03` `Certificate.ts:329-408`) and
// the transceiver's record readers (`WalletWireTransceiver.ts:1955-2008`),
// each refusal in the reference's words.

/// `Certificate.ts:25-28`, `WalletWireTransceiver.ts:67`.
pub(crate) const MAX_CERTIFICATE_BINARY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_CERTIFICATE_FIELDS: usize = 100_000;
pub(crate) const MAX_CERTIFICATE_FIELD_VALUE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_CERTIFICATE_SIGNATURE_BYTES: usize = 72;
const MAX_WIRE_RESPONSE_COLLECTION_ITEMS: usize = 100_000;
/// `Number.MAX_SAFE_INTEGER`, the strict varint reader's bound.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// The reference's one text for a field value over the bound, its text's
/// UTF-8 bytes measured on write and the declared length on read
/// (`Certificate.ts:76-79`, `:377-381`): the wire's writer and reader and
/// `Certificate`'s `to_binary` and `from_binary` (bsv-rs#275).
pub(crate) fn certificate_field_value_refusal(name: &str) -> String {
    format!(
        "Certificate field {name} exceeds the maximum of {MAX_CERTIFICATE_FIELD_VALUE_BYTES} bytes"
    )
}

/// The reference writer's text for a frame over 16 MiB, its length taken
/// once the frame is written (`Certificate.ts:315-319`): the wire's writer
/// and `Certificate::to_binary` (bsv-rs#301).
pub(crate) fn certificate_binary_written_refusal() -> String {
    format!("Certificate binary exceeds the maximum of {MAX_CERTIFICATE_BINARY_BYTES} bytes")
}

/// The reference reader's text for a frame over 16 MiB, refused before a
/// byte is read (`snapshotCertificateBinary`, `Certificate.ts:87-91`): the
/// wire's reader and `Certificate::from_binary` (bsv-rs#301).
pub(crate) fn certificate_binary_read_refusal() -> String {
    format!(
        "Certificate binary must be a byte array of at most {MAX_CERTIFICATE_BINARY_BYTES} bytes"
    )
}

/// The reference reader's text for a signature over 72 bytes
/// (`Certificate.ts:391-394`): the wire's readers and writer and
/// `Certificate::from_binary` (bsv-rs#301).
pub(crate) const CERTIFICATE_SIGNATURE_DER_LIMIT_REFUSAL: &str =
    "Certificate signature exceeds the DER size limit";

/// A wire record: a key to its value.
type Record = SeededIndexMap<String, String>;

fn refused(words: impl Into<String>) -> Error {
    Error::WalletError(words.into())
}

impl WireReader<'_> {
    /// `#readActionSatoshis` (`WalletWireTransceiver.ts:400-416`): a negative
    /// net amount is `0xff` and a signed int64 with its high bit set, any other
    /// value `readVarIntNumStrict(false)`; the value then
    /// `#requireInteger(value, 'listActions satoshis', -21e14, 21e14)`
    /// (`:2018-2025`). The varint read as a `u64` and reinterpreted is the
    /// same int64 for the `0xff` form (bsv-rs#236). A negative below
    /// `-(2^53 - 1)` never reaches the bound there: `readInt64LEBn().toNumber()`
    /// throws `Number can only safely store up to 53 bits` (`BigNumber.ts:625-630`),
    /// so this reader refuses it in those words ahead of the bound.
    pub(crate) fn read_action_satoshis(&mut self) -> Result<i64, Error> {
        const BOUND: i64 = 2_100_000_000_000_000;
        let raw = self.read_var_int()?;
        let value = raw.cast_signed();
        if value >= 0 && raw > MAX_SAFE_INTEGER {
            return Err(refused(
                "number too large to retain precision - use readVarIntBn",
            ));
        }
        if value < -MAX_SAFE_INTEGER.cast_signed() {
            return Err(refused("Number can only safely store up to 53 bits"));
        }
        if !(-BOUND..=BOUND).contains(&value) {
            return Err(refused(format!(
                "Invalid listActions satoshis: expected an integer from -{BOUND} to {BOUND}, received {value}"
            )));
        }
        Ok(value)
    }

    /// A count, then `#requireResponseCollectionLength` (`:1955-1969`) with a
    /// byte per item.
    pub(crate) fn read_collection_count(&mut self, name: &str) -> Result<usize, Error> {
        let count = self.read_var_int_num_strict_u64()?;
        if count > MAX_WIRE_RESPONSE_COLLECTION_ITEMS as u64 {
            return Err(refused(format!(
                "Wallet Wire {name} exceeds the maximum collection size of {MAX_WIRE_RESPONSE_COLLECTION_ITEMS}"
            )));
        }
        if count > self.remaining() as u64 {
            return Err(refused(format!(
                "Wallet Wire {name} count exceeds the remaining response data"
            )));
        }
        Ok(crate::primitives::saturating_usize(count)) // at most 100000; the full-width count narrowed.
    }

    /// `#readBooleanFlag` (`:1971-1977`).
    pub(crate) fn read_boolean_flag(&mut self, name: &str) -> Result<bool, Error> {
        match self.read_i8()? {
            0 => Ok(false),
            1 => Ok(true),
            flag => Err(refused(format!(
                "Invalid {name} flag: expected 0 or 1, received {flag}"
            ))),
        }
    }

    /// 33 bytes that decompress to a point, as hex (`assertCompressedPublicKey`,
    /// `Certificate.ts:135-142`; `#readCompressedPublicKey`, `:2004-2008`).
    pub(crate) fn read_compressed_key(&mut self, what: &str) -> Result<String, Error> {
        let bytes = self.read_bytes(33)?;
        require_compressed_key(bytes, what)?;
        Ok(crate::primitives::to_hex(bytes))
    }

    /// A counted record, the one reading of the transceiver's records and
    /// `read_identity_certificate`'s maps (bsv-rs#236): the count
    /// (`read_collection_count`), then its entries (`read_wire_record`).
    pub(crate) fn read_counted_wire_record(
        &mut self,
        name: &str,
        value: impl FnMut(&mut Self) -> Result<String, Error>,
    ) -> Result<Record, Error> {
        let count = self.read_collection_count(name)?;
        self.read_wire_record(name, count, value)
    }

    /// A discovery entry's two maps (`WalletWireTransceiver.ts:1711-1752`), read
    /// by the transceiver's discovery reader and `read_identity_certificate`
    /// alike (bsv-rs#236): the public keyring's values raw bytes as base64, the
    /// decrypted fields' values UTF-8; an empty map empty, as the reference's
    /// entry carries it (#105).
    pub(crate) fn read_discovery_maps(&mut self) -> Result<(Record, Record), Error> {
        let keyring =
            self.read_counted_wire_record("discovery public keyring", Self::read_base64_value)?;
        let fields =
            self.read_counted_wire_record("discovery decrypted fields", Self::read_utf8_value)?;
        Ok((keyring, fields))
    }

    /// A record of `count` entries (`#readRecordKey`, `:1979-1990`;
    /// `#setUniqueWireRecordEntry`, `:1992-2002`), each value read by `value`.
    fn read_wire_record(
        &mut self,
        name: &str,
        count: usize,
        mut value: impl FnMut(&mut Self) -> Result<String, Error>,
    ) -> Result<Record, Error> {
        let mut record = SeededIndexMap::with_capacity_and_hasher(count, SeededState::default());
        for _ in 0..count {
            let length = self.read_var_int_num_strict_u64()?;
            if !(1..=50).contains(&length) {
                return Err(refused(format!(
                    "Invalid {name} key length: expected 1\u{2013}50 bytes, received {length}"
                )));
            }
            let key = utf8(self.read_bytes(crate::primitives::saturating_usize(length))?)?;
            if is_unsafe_record_key(&key) {
                return Err(refused(format!("Unsafe {name} key: {key}")));
            }
            let entry = value(self)?;
            set_unique_record_entry(&mut record, name, key, entry)?;
        }
        Ok(record)
    }

    /// A varint-length value as UTF-8 (`toUTF8Strict`).
    pub(crate) fn read_utf8_value(&mut self) -> Result<String, Error> {
        let length = self.read_length()?;
        utf8(self.read_bytes(length)?)
    }

    /// A varint-length value as the base64 of its bytes.
    pub(crate) fn read_base64_value(&mut self) -> Result<String, Error> {
        let length = self.read_length()?;
        Ok(crate::primitives::to_base64(self.read_bytes(length)?))
    }

    /// The certificate's fields (`Certificate.ts:356-387`).
    pub(crate) fn read_certificate_fields(&mut self) -> Result<Record, Error> {
        let count = self.read_var_int_num_strict_u64()?;
        if count > MAX_CERTIFICATE_FIELDS as u64 {
            return Err(refused(format!(
                "Certificate field count exceeds the maximum of {MAX_CERTIFICATE_FIELDS}"
            )));
        }
        if count > self.remaining() as u64 / 3 {
            return Err(refused(
                "Certificate field count exceeds the available data",
            ));
        }
        let count = crate::primitives::saturating_usize(count);
        let mut fields = SeededIndexMap::with_capacity_and_hasher(count, SeededState::default());
        for _ in 0..count {
            let length = self.read_var_int_num_strict_u64()?;
            require_certificate_field_name_length(length)?;
            let name = utf8(self.read_bytes(crate::primitives::saturating_usize(length))?)?;
            require_safe_certificate_field_name(&name)?;
            if fields.contains_key(&name) {
                return Err(refused(format!("Duplicate certificate field name: {name}")));
            }
            let length = self.read_var_int_num_strict_u64()?;
            if length > MAX_CERTIFICATE_FIELD_VALUE_BYTES as u64 {
                return Err(refused(certificate_field_value_refusal(&name)));
            }
            let value = utf8(self.read_bytes(crate::primitives::saturating_usize(length))?)?;
            fields.insert(name, value);
        }
        Ok(fields)
    }

    /// The bytes remaining as the certificate's signature (`Certificate.ts:390-397`):
    /// at most 72, parsed by `Signature.fromDER` and kept as `toDER` writes it.
    pub(crate) fn read_certificate_signature(&mut self) -> Result<String, Error> {
        let bytes = self.read_remaining();
        if bytes.is_empty() {
            return Ok(String::new());
        }
        certificate_signature_der(bytes).map(|der| crate::primitives::to_hex(&der))
    }
}

// The certificate checks the readers and `write_wallet_certificate` share
// (bsv-rs#189): `Certificate.toBinary` refuses before it writes what
// `fromBinary` refuses (`Certificate.ts:229-321`), so one reading, one set of
// words.

/// 33 bytes that decompress to a point (`assertCompressedPublicKey`,
/// `Certificate.ts:136-142`).
pub(crate) fn require_compressed_key(bytes: &[u8], what: &str) -> Result<(), Error> {
    if bytes.len() != 33
        || !matches!(bytes.first(), Some(0x02 | 0x03))
        || PublicKey::from_bytes(bytes).is_err()
    {
        return Err(refused(format!(
            "Invalid {what}: expected a compressed secp256k1 public key"
        )));
    }
    Ok(())
}

/// A field name of 1 to 50 bytes (`Certificate.ts:367-370`). The declared
/// length is judged at full width, so the refusal names the same figure on
/// every target.
pub(crate) fn require_certificate_field_name_length(length: u64) -> Result<(), Error> {
    if !(1..=50).contains(&length) {
        return Err(refused(format!(
            "Invalid certificate field name length: received {length}"
        )));
    }
    Ok(())
}

/// A field name that is no unsafe record key (`assertCertificateFieldName`,
/// `Certificate.ts:117-126`).
pub(crate) fn require_safe_certificate_field_name(name: &str) -> Result<(), Error> {
    if is_unsafe_record_key(name) {
        return Err(refused(format!("Unsafe certificate field name: {name}")));
    }
    Ok(())
}

/// A signature of at most 72 bytes that `Signature.fromDER` parses
/// (`Certificate.ts:390-397`, `:300-312`), as `toDER` re-encodes it.
pub(crate) fn certificate_signature_der(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() > MAX_CERTIFICATE_SIGNATURE_BYTES {
        return Err(refused(CERTIFICATE_SIGNATURE_DER_LIMIT_REFUSAL));
    }
    reference_der(bytes).map_err(refused)
}

/// `#setUniqueWireRecordEntry` (`:1992-2002`): a repeated key refused, never
/// kept over the earlier one.
#[allow(clippy::disallowed_types, reason = "a door taking its caller's map")]
fn set_unique_record_entry<S: std::hash::BuildHasher>(
    record: &mut indexmap::IndexMap<String, String, S>,
    name: &str,
    key: String,
    value: String,
) -> Result<(), Error> {
    if record.contains_key(&key) {
        return Err(refused(format!("Duplicate {name} key: {key}")));
    }
    record.insert(key, value);
    Ok(())
}

/// `isUnsafeRecordKey` (`SafeRecord.ts`).
fn is_unsafe_record_key(key: &str) -> bool {
    matches!(key, "__proto__" | "constructor" | "prototype")
}

fn utf8(bytes: &[u8]) -> Result<String, Error> {
    String::from_utf8(bytes.to_vec()).map_err(|e| refused(format!("invalid UTF-8: {e}")))
}

/// `Signature.fromDER` (`Signature.ts:44-97`) then `toDER` (`:201-250`): the
/// reference's checks, in its order and words, and its re-encoding (an
/// integer minimal, a zero byte before a high bit). The refusal is the words
/// alone, each caller's error class its own: the wire's `WalletError`,
/// `Certificate`'s `CertificateValidationError` (bsv-rs#305). The checks are
/// the crate's one reading, `primitives::ec::signature_der::read`, which
/// `Signature::from_der` reads through too (#842); the re-encoding is here.
#[allow(
    clippy::cast_possible_truncation,
    reason = "DER component lengths fit u8"
)]
pub(crate) fn reference_der(der: &[u8]) -> Result<Vec<u8>, String> {
    let integers = crate::primitives::ec::signature_der::read(der).map_err(str::to_string)?;
    // `toDER` (`Signature.ts:225-239`): R is written through `toArray`, which
    // gives a zero one byte `00`; S's leading zeros are dropped by a trailing
    // `while` loop that leaves a zero S empty, `02 00`. The reader returns
    // each integer with no zero byte leading it.
    let integer = |bytes: &[u8], zero_is_empty: bool| -> Vec<u8> {
        let mut minimal = bytes.to_vec();
        if minimal.is_empty() && zero_is_empty {
            return minimal;
        }
        if minimal.first().is_none_or(|b| b & 0x80 != 0) {
            minimal.insert(0, 0);
        }
        minimal
    };
    let r = integer(integers.r, false);
    let s = integer(integers.s, true);
    let mut out = vec![0x30, (4 + r.len() + s.len()) as u8, 0x02, r.len() as u8];
    out.extend_from_slice(&r);
    out.extend_from_slice(&[0x02, s.len() as u8]);
    out.extend_from_slice(&s);
    Ok(out)
}

/// `#requireResponseLength` (`WalletWireTransceiver.ts:2027-2031`).
pub(crate) fn require_response_length(
    result: &[u8],
    length: usize,
    call: &str,
) -> Result<(), Error> {
    if result.len() != length {
        return Err(refused(format!(
            "Wallet Wire {call} response has an invalid length"
        )));
    }
    Ok(())
}

/// `#requirePageCapacity` (`WalletWireTransceiver.ts:1948-1953`), called
/// before each listCertificates or discovery entry is read (`:1509`,
/// `:1700`): `returned` entries already read may not reach the requested
/// limit, 10 when none was requested (bsv-rs#190).
pub(crate) fn require_page_capacity(
    returned: usize,
    requested_limit: Option<u32>,
    call: &str,
) -> Result<(), Error> {
    let maximum = requested_limit.unwrap_or(10);
    if returned >= maximum as usize {
        return Err(refused(format!(
            "Wallet Wire {call} response exceeds the requested page limit of {maximum}"
        )));
    }
    Ok(())
}

/// `#assertPageCount` (`WalletWireTransceiver.ts:1940-1946`), after the page
/// is read (`:1550`, `:1759`): no more entries than the declared total, the
/// total of every page (bsv-rs#190).
pub(crate) fn assert_page_count(returned: usize, total: u64, call: &str) -> Result<(), Error> {
    // A count past `u64` (no target has one) is above every total.
    if u64::try_from(returned).map_or(true, |returned| returned > total) {
        return Err(refused(format!(
            "Wallet Wire {call} response returned {returned} records but declared a total of {total}"
        )));
    }
    Ok(())
}

/// The processor's getHeaderForHeight result: the wallet's header as its 80
/// bytes, another length refused as `validateWalletResult` refuses it
/// (`WalletResultValidation.ts:2296-2297`, `hex(result.header, call, 'header', 80)`).
pub(crate) fn header_result(header: &str) -> Result<Vec<u8>, Error> {
    let bytes = crate::primitives::from_hex(header)?;
    if bytes.len() != 80 {
        return Err(refused(
            "Invalid getHeaderForHeight result header: expected 80 hexadecimal bytes",
        ));
    }
    Ok(bytes)
}

/// `#requireInteger(value, 'discovery trust', 1, 10)` (`WalletWireTransceiver.ts:1710`,
/// `:2018-2025`), the reader's check and the writer's.
pub(crate) fn require_discovery_trust(trust: u8) -> Result<u8, Error> {
    if !(1..=10).contains(&trust) {
        return Err(refused(integer_refusal("discovery trust", trust, 1, 10)));
    }
    Ok(trust)
}

/// The signature calls' data or hash (bsv-rs#199): the data-type flag `1`
/// then the data behind its varint length, or `2` then the 32 bytes of the
/// hash (`WalletWireTransceiver.ts:1082-1090` createSignature, `:1137-1144`
/// verifySignature; BRC-100 `wallet/0100.md:2191-2193`, `:2217-2219` at
/// `5119a9b`). Exactly one of the two is given, as `validateWalletArgs`
/// refuses otherwise before the reference writes (`validationHelpers.ts:1777-1787`).
pub(crate) fn write_data_or_hash(
    writer: &mut WireWriter,
    hash_field: &str,
    data: Option<&[u8]>,
    hash: Option<&[u8; 32]>,
) -> Result<(), Error> {
    match (data, hash) {
        (Some(data), None) => {
            writer.write_u8(1);
            writer.write_var_int(data.len() as u64);
            writer.write_bytes(data);
        }
        (None, Some(hash)) => {
            writer.write_u8(2);
            writer.write_bytes(hash);
        }
        _ => {
            return Err(refused(format!(
                "The data, {hash_field} parameter must be exactly one value"
            )))
        }
    }
    Ok(())
}

/// The privileged flag and reason (`#encodePrivilegedParams`,
/// `WalletWireTransceiver.ts:1448-1462` at `ts-stack@edf6e03`): the flag an
/// `i8` (-1 absent), the reason's length an `i8` (-1 absent) and its UTF-8
/// bytes; a reason past 127 bytes, which the frame cannot carry, is refused
/// before a byte is written (#193).
pub(crate) fn write_privileged_params(
    writer: &mut WireWriter,
    privileged: Option<bool>,
    reason: Option<&str>,
) -> Result<(), Error> {
    writer.write_optional_bool(privileged);
    match reason.map(str::as_bytes) {
        None => {
            writer.write_i8(-1);
        }
        Some(bytes) => {
            let length = i8::try_from(bytes.len()).map_err(|_| {
                refused(format!(
                    "Invalid privilegedReason length: expected 0 to 127 bytes, got {}",
                    bytes.len()
                ))
            })?;
            writer.write_i8(length);
            writer.write_bytes(bytes);
        }
    }
    Ok(())
}

/// The key-related parameters (`#encodeKeyRelatedParams`,
/// `WalletWireTransceiver.ts:1351-1376`): the protocol, the key ID, the
/// counterparty, then the privileged flag and reason (#193).
pub(crate) fn write_key_related_params(
    writer: &mut WireWriter,
    protocol: &Protocol,
    key_id: &str,
    counterparty: Option<&Counterparty>,
    privileged: Option<bool>,
    reason: Option<&str>,
) -> Result<(), Error> {
    writer.write_protocol_id(protocol);
    writer.write_string(key_id);
    writer.write_counterparty(counterparty);
    write_privileged_params(writer, privileged, reason)
}

/// Transport abstraction for wallet wire protocol.
///
/// Implementations of this trait handle the actual transmission of binary
/// messages to and from the wallet. This could be HTTP, WebSocket, IPC,
/// or any other transport mechanism.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::wallet::wire::WalletWire;
///
/// struct WebSocketWire {
///     url: String,
/// }
///
/// #[async_trait::async_trait]
/// impl WalletWire for WebSocketWire {
///     async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
///         // Send over WebSocket and receive response
///     }
/// }
/// ```
#[async_trait::async_trait]
pub trait WalletWire: Send + Sync {
    /// Transmits `message` to the wallet and returns its binary response.
    ///
    /// # Errors
    ///
    /// The implementation's own error, for a message it could not deliver or
    /// an answer it could not receive; [`WalletWireTransceiver`] returns it as
    /// it stands. The crate's `HttpWalletWire` (feature `http`) answers
    /// [`Error::WalletRefusal`] of class `InvalidParameter` for an originator
    /// the reference's validator refuses, [`Error::WalletTransport`] or
    /// [`Error::TransportFault`] for what it reads as a transport fault,
    /// [`Error::WalletDeadlineExceeded`] for a call its deadline cut, and
    /// [`Error::WalletError`] for every other frame, failure or answer.
    async fn transmit_to_wallet(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}

/// Counterparty wire encoding constants, read by the codec alone.
pub(crate) mod counterparty_codes {
    /// Counterparty is undefined/null.
    pub(super) const UNDEFINED: u8 = 0;
    /// Counterparty is "self".
    pub(super) const SELF: u8 = 11;
    /// Counterparty is "anyone".
    pub(super) const ANYONE: u8 = 12;
}

/// Action status wire encoding, read by the codec alone.
pub(crate) mod status_codes {
    /// Status code for "completed".
    pub(super) const COMPLETED: i8 = 1;
    /// Status code for "unprocessed".
    pub(super) const UNPROCESSED: i8 = 2;
    /// Status code for "sending".
    pub(super) const SENDING: i8 = 3;
    /// Status code for "unproven".
    pub(super) const UNPROVEN: i8 = 4;
    /// Status code for "unsigned".
    pub(super) const UNSIGNED: i8 = 5;
    /// Status code for "nosend".
    pub(super) const NOSEND: i8 = 6;
    /// Status code for "nonfinal".
    pub(super) const NONFINAL: i8 = 7;
    /// Status code for "failed".
    pub(super) const FAILED: i8 = 8;
    /// Status code for unknown/undefined.
    pub(super) const UNKNOWN: i8 = -1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_counterparty_codes() {
        assert_eq!(counterparty_codes::UNDEFINED, 0);
        assert_eq!(counterparty_codes::SELF, 11);
        assert_eq!(counterparty_codes::ANYONE, 12);
    }

    #[test]
    fn test_status_codes() {
        assert_eq!(status_codes::COMPLETED, 1);
        assert_eq!(status_codes::FAILED, 8);
        assert_eq!(status_codes::UNKNOWN, -1);
    }

    // A count or length a wire reader takes from outside is a nine-byte varint
    // of 2^32: it drives a 64-bit host and a 32-bit one from one source, judged
    // against its bound at full width before it is narrowed, so the refusal
    // names the same figure on every target. CI runs these natively, where they
    // are green on the base too; on a 32-bit target they run under the
    // interpreter as a local check (#1197).
    const NINE_BYTE_TWO_POW_32: [u8; 9] = [0xFF, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];

    #[test]
    fn a_wire_certificate_field_count_above_the_index_is_judged_at_full_width_1197() {
        let mut reader = WireReader::new(&NINE_BYTE_TWO_POW_32);
        assert_eq!(
            reader.read_certificate_fields().err(),
            Some(Error::WalletError(
                "Certificate field count exceeds the maximum of 100000".into()
            ))
        );
    }

    #[test]
    fn a_wire_certificate_field_name_length_above_the_index_names_the_figure_1197() {
        let mut bytes = vec![0x01];
        bytes.extend_from_slice(&NINE_BYTE_TWO_POW_32);
        let mut reader = WireReader::new(&bytes);
        assert_eq!(
            reader.read_certificate_fields().err(),
            Some(Error::WalletError(
                "Invalid certificate field name length: received 4294967296".into()
            ))
        );
    }

    #[test]
    fn a_wire_certificate_field_value_length_above_the_index_names_the_bound_1197() {
        let mut bytes = vec![0x01, 0x01, b'a']; // one field, name length 1, name "a"
        bytes.extend_from_slice(&NINE_BYTE_TWO_POW_32); // its value length
        let mut reader = WireReader::new(&bytes);
        assert_eq!(
            reader.read_certificate_fields().err(),
            Some(Error::WalletError(
                "Certificate field a exceeds the maximum of 1048576 bytes".into()
            ))
        );
    }

    #[test]
    fn a_wire_record_key_length_above_the_index_names_the_figure_1197() {
        let mut reader = WireReader::new(&NINE_BYTE_TWO_POW_32);
        let got = reader.read_wire_record("discovery public keyring", 1, |r| r.read_base64_value());
        assert_eq!(
            got.err(),
            Some(Error::WalletError(
                "Invalid discovery public keyring key length: expected 1\u{2013}50 bytes, received 4294967296".into()
            ))
        );
    }

    #[test]
    fn a_header_height_above_the_index_names_the_figure_1197() {
        let mut reader = WireReader::new(&NINE_BYTE_TWO_POW_32);
        let refusal = super::validation::read_header_height(&mut reader).unwrap_err();
        assert_eq!(
            refusal.words,
            "Invalid getHeaderForHeight height: expected an integer from 1 to 4294967295, received 4294967296"
        );
    }
}
