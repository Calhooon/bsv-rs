//! The reader of a certificate's binary form and the varint its writer
//! writes: `certificate.rs`'s, in a file of their own (the file-size
//! ratchet; moved unchanged with #843, the fields' part of `read_unsigned`
//! since cut into `read_fields`, #1325).

use super::bounds;
use crate::primitives::{bounded_capacity, PublicKey, SeededIndexMap, SeededState};
use crate::wallet::types::Outpoint;
use crate::wallet::wire::{
    certificate_field_value_refusal, read_txid, MAX_CERTIFICATE_FIELD_VALUE_BYTES,
};
use crate::{Error, Result};

/// The values of a certificate's unsigned prefix.
pub(super) struct Unsigned {
    pub(super) cert_type: [u8; 32],
    pub(super) serial_number: [u8; 32],
    pub(super) subject: PublicKey,
    pub(super) certifier: PublicKey,
    pub(super) revocation_outpoint: Option<Outpoint>,
    pub(super) fields: SeededIndexMap<String, String>,
}

/// Reads a certificate's unsigned prefix, the reader left at the signature.
pub(super) fn read_unsigned(reader: &mut BinaryReader<'_>) -> Result<Unsigned> {
    // Type (32 bytes)
    let mut cert_type = [0u8; 32];
    cert_type.copy_from_slice(reader.read_bytes(32)?);

    // Serial number (32 bytes)
    let mut serial_number = [0u8; 32];
    serial_number.copy_from_slice(reader.read_bytes(32)?);

    // Subject pubkey (33 bytes)
    let subject = PublicKey::from_bytes(reader.read_bytes(33)?)?;

    // Certifier pubkey (33 bytes)
    let certifier = PublicKey::from_bytes(reader.read_bytes(33)?)?;

    // Revocation outpoint: TXID (32 bytes) + index (varint)
    // No marker byte - matches TypeScript SDK format
    // All-zeros TXID with index 0 is treated as "no outpoint"
    let txid = read_txid(reader.read_bytes(32)?).ok_or_else(|| {
        Error::CertificateValidationError(crate::wallet::wire::certificate_binary_read_refusal())
    })?;
    let vout = reader.read_varint_index("revocation outpoint index")?;

    // Treat all-zeros TXID with index 0 as "no outpoint"
    let revocation_outpoint = if txid.is_null() && vout == 0 {
        None
    } else {
        Some(Outpoint::new(txid, vout))
    };

    let fields = read_fields(reader)?;

    Ok(Unsigned {
        cert_type,
        serial_number,
        subject,
        certifier,
        revocation_outpoint,
        fields,
    })
}

/// Reads a certificate's fields, the count and then each name and value, the
/// reader left after the last value.
fn read_fields(reader: &mut BinaryReader<'_>) -> Result<SeededIndexMap<String, String>> {
    // Fields: at most 100,000 and a third of the bytes left, each name 1 to
    // 50 bytes before it is read and safe after (`Certificate.ts:357-373`;
    // bsv-rs#297)
    let field_count = reader.read_varint()?;
    bounds::require_field_count(field_count, reader.remaining())?;
    let field_count = crate::primitives::saturating_usize(field_count);
    let mut fields: SeededIndexMap<String, String> = SeededIndexMap::with_capacity_and_hasher(
        bounded_capacity(field_count, reader.remaining(), 3),
        SeededState::default(),
    );
    for _ in 0..field_count {
        let name_len = reader.read_varint()?;
        bounds::require_field_name_length(name_len)?;
        let name_len = crate::primitives::saturating_usize(name_len);
        let name = String::from_utf8(reader.read_bytes(name_len)?.to_vec())
            .map_err(|e| Error::InvalidUtf8(e.to_string()))?;
        bounds::require_safe_field_name(&name)?;
        if fields.contains_key(&name) {
            return Err(Error::CertificateValidationError(format!(
                "Duplicate certificate field name: {name}"
            )));
        }
        let value_len = reader.read_varint()?;
        if value_len > MAX_CERTIFICATE_FIELD_VALUE_BYTES as u64 {
            return Err(Error::CertificateValidationError(
                certificate_field_value_refusal(&name),
            ));
        }
        let value_len = crate::primitives::saturating_usize(value_len);
        // UTF-8 or refused, as `toUTF8Strict` (`Certificate.ts:384`; BRC-52 `0052.md:103`; #261)
        let value = std::str::from_utf8(reader.read_bytes(value_len)?).map_err(|e| {
            Error::InvalidUtf8(format!(
                "certificate field {name} is not UTF-8 base64 text: {e}"
            ))
        })?;
        fields.insert(name, value.to_string());
    }
    Ok(fields)
}

/// Writes a Bitcoin-style varint.
#[allow(
    clippy::cast_possible_truncation,
    reason = "writer narrows by chosen prefix"
)]
pub(super) fn write_varint(buf: &mut Vec<u8>, n: u64) {
    if n < 0xfd {
        buf.push(n as u8);
    } else if n <= 0xffff {
        buf.push(0xfd);
        buf.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        buf.push(0xfe);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        buf.push(0xff);
        buf.extend_from_slice(&n.to_le_bytes());
    }
}

/// Simple binary reader for parsing.
pub(super) struct BinaryReader<'a> {
    data: &'a [u8],
    pub(super) pos: usize,
}

impl<'a> BinaryReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(super) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        // Compared to the bytes remaining, never `pos + n`: a length read
        // from the input near `usize::MAX` wrapped that sum past the check
        // (#108).
        let underflow = Error::ReaderUnderflow {
            needed: n,
            available: self.remaining(),
        };
        if n > self.remaining() {
            return Err(underflow);
        }
        let slice = self.data.get(self.pos..self.pos + n).ok_or(underflow)?;
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    pub(super) fn read_remaining(&mut self) -> Vec<u8> {
        let remaining = self.data.get(self.pos..).unwrap_or_default().to_vec();
        self.pos = self.data.len();
        remaining
    }

    /// Reads a varint carrying an output index; above `u32::MAX` is refused
    /// with the field named, never truncated to another index (#122), in the
    /// bound refusal's one form (`integer_refusal`). The reference's reader
    /// has no words here: it reads the index with `readVarIntNumStrict(false)`
    /// and no bound (`ts-stack@edf6e03` `Certificate.ts:353`), so the field's
    /// name is this crate's (#258).
    fn read_varint_index(&mut self, field: &str) -> Result<u32> {
        let value = self.read_varint()?;
        u32::try_from(value).map_err(|_| {
            Error::CertificateValidationError(crate::wallet::wire::integer_refusal(
                field,
                value,
                0,
                u32::MAX.into(),
            ))
        })
    }

    fn read_varint(&mut self) -> Result<u64> {
        let first = self.read_u8()?;
        match first {
            0..=0xfc => Ok(u64::from(first)),
            0xfd => {
                let bytes = self.read_bytes(2)?;
                Ok(u64::from(u16::from_le_bytes([bytes[0], bytes[1]])))
            }
            0xfe => {
                let bytes = self.read_bytes(4)?;
                Ok(u64::from(u32::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3],
                ])))
            }
            0xff => {
                let bytes = self.read_bytes(8)?;
                Ok(u64::from_le_bytes([
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
                ]))
            }
        }
    }
}
