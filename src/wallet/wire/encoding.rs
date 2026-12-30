//! Wire protocol encoding utilities.
//!
//! This module provides [`WireReader`] and [`WireWriter`] types that extend the
//! primitives Reader/Writer with signed varint support and convenience methods
//! for the `WalletWire` protocol.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{counterparty_codes, status_codes};
use crate::primitives::encoding::{Reader, Writer};
use crate::primitives::{
    bounded_capacity_for_map, bounded_vec, to_hex, PublicKey, SeededIndexMap, SeededState,
};
use crate::wallet::types::{
    ActionStatus, Counterparty, Outpoint, Protocol, QueryMode, SecurityLevel, SendWithResult,
    SendWithResultStatus, SignActionSpend,
};
use crate::Error;
#[allow(
    clippy::disallowed_types,
    reason = "a public shape released on the standard hasher"
)]
use std::collections::HashMap;
use std::fmt;

#[path = "reader.rs"]
mod reader;

/// Sentinel value for nil/absent optional values in the Go-compatible wire format.
/// Go uses `VarInt(math.MaxUint64)` (9 bytes: `FF FF FF FF FF FF FF FF FF`) as a nil sentinel.
pub(super) const NIL_SENTINEL: u64 = u64::MAX;

/// Wire protocol reader with signed varint support.
///
/// Wraps the primitives [`Reader`] and adds methods for reading signed varints
/// and other wire protocol types. Short reads return [`Error::WalletError`]
/// with `ReaderUint8Array read exceeds available data`, the reference's words.
///
/// No part of the public contract: hidden from the documentation, it may
/// change or vanish in any release (`wallet::wire`'s module docs).
pub struct WireReader<'a> {
    inner: Reader<'a>,
}

// Where the read stands, never a byte of the frame.
impl fmt::Debug for WireReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireReader")
            .field("position", &self.inner.position())
            .field("remaining", &self.inner.remaining())
            .finish_non_exhaustive()
    }
}

impl WireReader<'_> {
    // =========================================================================
    // Signed varint (for optional values)
    // =========================================================================

    /// Reads a signed varint: nine `0xFF` (`u64::MAX`) is `-1`, BRC-100's
    /// absent value, any other the plain varint (TS `readVarIntNum`, Go
    /// `ReadOptionalUint32`; #149). Refused above `i64::MAX`.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a value above `i64::MAX` other than nine
    /// `0xFF`; and the varint's own refusals, as [`Self::read_var_int`] gives
    /// them.
    pub fn read_signed_var_int(&mut self) -> Result<i64, Error> {
        match self.read_var_int()? {
            u64::MAX => Ok(-1),
            value => i64::try_from(value).map_err(|_| {
                Error::WalletError(format!(
                    "invalid signed varint: expected at most {} or -1, got {}",
                    i64::MAX,
                    value
                ))
            }),
        }
    }

    /// Reads an optional varint: `None` for nine `0xFF` (`-1`), else the value.
    ///
    /// # Errors
    ///
    /// The varint's own refusals, as [`Self::read_var_int`] gives them.
    pub fn read_optional_var_int(&mut self) -> Result<Option<u64>, Error> {
        let value = self.read_var_int()?;
        Ok((value != u64::MAX).then_some(value))
    }

    // =========================================================================
    // Wire protocol types
    // =========================================================================

    /// Reads an unsigned strict varint byte length ([`Self::wire_length`]).
    pub(crate) fn read_length(&mut self) -> Result<usize, Error> {
        let length = self.read_var_int()?;
        self.wire_length(length)
    }

    /// Reads a length-prefixed string.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a length above `2^53 - 1`
    /// (`number too large to retain precision - use readVarIntBn`), for a
    /// length past the bytes left (a short read) and for bytes that are not
    /// UTF-8; and the length varint's own refusals, as [`Self::read_var_int`]
    /// gives them.
    pub fn read_string(&mut self) -> Result<String, Error> {
        let len = self.read_length()?;
        self.read_utf8(len)
    }

    /// Reads `len` bytes as UTF-8 text: a short read, then bytes that are
    /// not UTF-8, refused. Written once and compiled into each of its two
    /// callers: kept a call of its own, it cost every text a decode reads
    /// about eleven instructions (the wire codec bench's `listActions` and
    /// `listOutputs` results), and a plain `#[inline]` left it a call.
    #[expect(
        clippy::inline_always,
        reason = "measured: a plain `#[inline]` left a call each text paid for, as above"
    )]
    #[inline(always)]
    fn read_utf8(&mut self, len: usize) -> Result<String, Error> {
        let bytes = self.read_bytes(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|e| Error::WalletError(format!("invalid UTF-8: {e}")))
    }

    /// Reads an optional string (Go-compatible: VarInt(MaxUint64) = null).
    ///
    /// # Errors
    ///
    /// As [`Self::read_string`]; nine `0xFF` is `None` and refuses nothing.
    pub fn read_optional_string(&mut self) -> Result<Option<String>, Error> {
        let len = self.read_var_int()?;
        if len == NIL_SENTINEL {
            Ok(None)
        } else {
            let len = self.wire_length(len)?;
            self.read_utf8(len).map(Some)
        }
    }

    /// Reads an optional byte array (Go-compatible: VarInt(MaxUint64) = null).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a length above `2^53 - 1` other than nine
    /// `0xFF`, and for a length past the bytes left (a short read); and the
    /// length varint's own refusals, as [`Self::read_var_int`] gives them.
    pub fn read_optional_bytes(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let len = self.read_var_int()?;
        if len == NIL_SENTINEL {
            Ok(None)
        } else {
            let bytes = self.read_bytes(self.wire_length(len)?)?;
            Ok(Some(bytes.to_vec()))
        }
    }

    /// Reads a string array: optional count, then plain length-prefixed entries.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a count above `2^53 - 1` other than nine
    /// `0xFF`; the count varint's own refusals, as [`Self::read_var_int`] gives
    /// them; and each entry's, as [`Self::read_string`] gives them.
    pub fn read_string_array(&mut self) -> Result<Vec<String>, Error> {
        let count = self.read_optional_count()?;
        if count == NIL_SENTINEL {
            return Ok(Vec::new());
        }
        self.read_strings(count)
    }

    /// Reads `count` length-prefixed strings, growing the list from empty. One
    /// entry is a length-prefixed string of one byte at least, so the list grows
    /// from the entries read rather than reserving room for a declared count the
    /// bytes left may not hold. The shared growth of `read_string_array` and the
    /// bounded tag reader (`read_bounded_strings`).
    pub(super) fn read_strings(&mut self, count: u64) -> Result<Vec<String>, Error> {
        let mut strings = Vec::new();
        for _ in 0..count {
            strings.push(self.read_string()?);
        }
        Ok(strings)
    }

    /// Reads an optional boolean (i8: -1 = undefined, 0 = false, 1 = true).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read and for a byte other than -1, 0
    /// or 1.
    pub fn read_optional_bool(&mut self) -> Result<Option<bool>, Error> {
        let flag = self.read_i8()?;
        match flag {
            -1 => Ok(None),
            0 => Ok(Some(false)),
            1 => Ok(Some(true)),
            _ => Err(Error::WalletError(format!(
                "invalid boolean flag: expected -1, 0, or 1, got {flag}"
            ))),
        }
    }

    /// Reads an outpoint (32-byte txid + varint index).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read of the txid's 32 bytes or of the
    /// index, and for an index above `u32::MAX` (above `2^53 - 1` in the
    /// precision refusal's words), each in the reference's words;
    /// [`Error::NonCanonicalVarInt`] for an index not written in its shortest
    /// form.
    pub fn read_outpoint(&mut self) -> Result<Outpoint, Error> {
        let txid = self.read_txid()?;
        let vout = self.read_var_int_u32("outpoint index")?;
        Ok(Outpoint::new(txid, vout))
    }

    /// Reads an outpoint as a string (txid.vout format).
    ///
    /// # Errors
    ///
    /// As [`Self::read_outpoint`].
    pub fn read_outpoint_string(&mut self) -> Result<String, Error> {
        let outpoint = self.read_outpoint()?;
        Ok(outpoint.to_string())
    }

    /// Reads a counterparty.
    ///
    /// Encoding:
    /// - 0 = undefined
    /// - 11 = "self"
    /// - 12 = "anyone"
    /// - otherwise: first byte + 32 more = 33-byte compressed public key
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read of the flag or of the key's 32
    /// bytes after it, and in the reference's words, `Unknown point format`,
    /// for a key whose tag is not `02` or `03`; [`Error::InvalidPublicKey`] for
    /// 33 bytes that are no point of the curve.
    pub fn read_counterparty(&mut self) -> Result<Option<Counterparty>, Error> {
        let flag = self.read_u8()?;
        match flag {
            counterparty_codes::UNDEFINED => Ok(None),
            counterparty_codes::SELF => Ok(Some(Counterparty::Self_)),
            counterparty_codes::ANYONE => Ok(Some(Counterparty::Anyone)),
            _ => {
                // First byte is part of the 33-byte public key
                let remaining = self.read_bytes(32)?;
                let mut pubkey_bytes = vec![flag];
                pubkey_bytes.extend_from_slice(remaining);
                // `#decodeCounterparty`'s `Point.fromDER` (`WalletWireProcessor.ts:2459-2460`):
                // a 33-byte key whose tag is not `02`/`03` (a `05` among them) is
                // its `Unknown point format` (`Point.ts:303-325`; #550)
                if !matches!(flag, 2 | 3) {
                    return Err(Error::WalletError("Unknown point format".into()));
                }
                let pubkey = PublicKey::from_bytes(&pubkey_bytes)?;
                Ok(Some(Counterparty::Other(pubkey)))
            }
        }
    }

    /// Reads a protocol ID (security level + protocol name).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read and for a security level other
    /// than 0, 1 or 2; and the name's refusals, as [`Self::read_string`] gives
    /// them.
    pub fn read_protocol_id(&mut self) -> Result<Protocol, Error> {
        let level = self.read_u8()?;
        self.read_protocol_of_level(level)
    }

    /// Reads a protocol ID's name after its level byte: the level judged
    /// first, then the name read.
    fn read_protocol_of_level(&mut self, level: u8) -> Result<Protocol, Error> {
        let security_level = SecurityLevel::from_u8(level).ok_or_else(|| {
            Error::WalletError(format!(
                "Invalid security level: expected 0, 1, or 2, received {level}"
            ))
        })?;
        let protocol_name = self.read_string()?;
        Ok(Protocol::new(security_level, protocol_name))
    }

    /// Reads an optional protocol ID.
    ///
    /// Returns None if the security level is 255 (sentinel for undefined).
    ///
    /// # Errors
    ///
    /// As [`Self::read_protocol_id`], the level 255 (absent) apart: its name is
    /// read and refused only as [`Self::read_string`] refuses it.
    pub fn read_optional_protocol_id(&mut self) -> Result<Option<Protocol>, Error> {
        let level = self.read_u8()?;
        if level == 255 {
            // Read and discard the empty protocol name
            drop(self.read_string()?);
            return Ok(None);
        }
        self.read_protocol_of_level(level).map(Some)
    }

    /// Reads an action status code: 1 to 8, or -1 as `None`, the twin of
    /// [`WireWriter::write_action_status`]'s `None`. No method of the wire
    /// carries -1 (the reference writes a status 1 to 8 and refuses another
    /// byte, `WalletWireTransceiver.ts:395-399` at `ts-stack@edf6e03`), and
    /// listActions' reader refuses it (#1002).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read and, in the reference's words,
    /// `Unknown status code: <code>`, for a code other than 1 to 8 or -1.
    pub fn read_action_status(&mut self) -> Result<Option<ActionStatus>, Error> {
        match self.read_i8()? {
            status_codes::UNKNOWN => Ok(None),
            code => super::flags::action_status(code).map(Some),
        }
    }

    /// Reads a 32-byte txid as hex string.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] when fewer than 32 bytes remain.
    pub fn read_txid_hex(&mut self) -> Result<String, Error> {
        Ok(self.read_txid()?.to_string())
    }

    /// Reads a 33-byte compressed public key as hex string.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] when fewer than 33 bytes remain. The bytes are
    /// not judged as a point.
    pub fn read_pubkey_hex(&mut self) -> Result<String, Error> {
        let bytes = self.read_bytes(33)?;
        Ok(to_hex(bytes))
    }

    // =========================================================================
    // New type encoding methods
    // =========================================================================

    /// Reads listActions' `labelQueryMode` as the reference's processor
    /// reads it: -1 absent, 1 `any`, 2 `all`, another byte refused in its
    /// words (`WalletWireProcessor.ts:831-842` at `ts-stack@edf6e03`; #1002,
    /// 0 and 1 until then). Not listOutputs' `tagQueryMode`, which the
    /// reference assigns the other way round (1 `all`, 2 `any`, `:1206-1217`).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read and, in the reference's words,
    /// for a byte other than -1, 1 or 2.
    pub fn read_optional_query_mode(&mut self) -> Result<Option<QueryMode>, Error> {
        self.read_label_query_mode()
    }

    /// Reads a string to string map (Go-compatible: VarInt(MaxUint64) = empty).
    ///
    /// # Errors
    ///
    /// The count's refusals, as [`Self::read_string_array`] gives them, then
    /// each key's and value's, as [`Self::read_string`] gives them. A repeated
    /// key is not refused: the later value is kept.
    pub fn read_string_map(&mut self) -> Result<SeededIndexMap<String, String>, Error> {
        let count = self.read_optional_count()?;
        if count == NIL_SENTINEL {
            return Ok(SeededIndexMap::default());
        }
        self.read_string_map_entries(count)
    }

    /// Reads a string map's `count` entries, each a key then its value, the
    /// room reserved bounded by the bytes left; a repeated key keeps the
    /// later value.
    fn read_string_map_entries(
        &mut self,
        count: u64,
    ) -> Result<SeededIndexMap<String, String>, Error> {
        let mut map = SeededIndexMap::with_capacity_and_hasher(
            bounded_capacity_for_map::<String, String>(
                crate::primitives::saturating_usize(count),
                self.remaining(),
                2,
            ),
            SeededState::default(),
        );
        for _ in 0..count {
            let key = self.read_string()?;
            let value = self.read_string()?;
            map.insert(key, value);
        }
        Ok(map)
    }

    /// Reads an optional string map.
    ///
    /// # Errors
    ///
    /// As [`Self::read_string_map`]; nine `0xFF` is `None` and refuses nothing.
    pub fn read_optional_string_map(
        &mut self,
    ) -> Result<Option<SeededIndexMap<String, String>>, Error> {
        let count = self.read_optional_count()?;
        if count == NIL_SENTINEL {
            return Ok(None);
        }
        self.read_string_map_entries(count).map(Some)
    }

    /// Reads a `SendWithResultStatus`: 1 `unproven`, 2 `sending`, 3 `failed`
    /// (BRC-100 `wallet/0100.md:1726`; `WalletWireTransceiver.ts:1226-1234` at
    /// `ts-stack@edf6e03`, another byte refused in its words, read as `readInt8`
    /// reads it, signed; #590).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read and, in the reference's words,
    /// `Unknown sendWith result status code: <code>`, for a byte other than 1,
    /// 2 or 3.
    pub fn read_send_with_result_status(&mut self) -> Result<SendWithResultStatus, Error> {
        let val = self.read_i8()?;
        match val {
            1 => Ok(SendWithResultStatus::Unproven),
            2 => Ok(SendWithResultStatus::Sending),
            3 => Ok(SendWithResultStatus::Failed),
            _ => Err(Error::WalletError(format!(
                "Unknown sendWith result status code: {val}"
            ))),
        }
    }

    /// Reads a `SendWithResult`.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] when fewer than 32 bytes remain for the txid; and
    /// the status's refusals, as [`Self::read_send_with_result_status`] gives
    /// them.
    pub fn read_send_with_result(&mut self) -> Result<SendWithResult, Error> {
        let txid = self.read_txid()?;
        let status = self.read_send_with_result_status()?;
        Ok(SendWithResult { txid, status })
    }

    /// Reads an array of `SendWithResults`.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for a count other than
    /// nine `0xFF` that is above `2^53 - 1`, above 1,001, or above what the
    /// bytes left hold at 33 bytes an entry; the count varint's own refusals,
    /// as [`Self::read_var_int`] gives them; and each entry's, as
    /// [`Self::read_send_with_result`] gives them.
    pub fn read_send_with_result_array(&mut self) -> Result<Option<Vec<SendWithResult>>, Error> {
        let count = self.read_response_count("sendWithResults", 1001, 33)?;
        if count == NIL_SENTINEL {
            return Ok(None);
        }

        // A SendWithResult is a 32-byte txid and a one-byte status: 33 bytes.
        let mut results = bounded_vec(
            crate::primitives::saturating_usize(count),
            self.remaining(),
            33,
        );
        for _ in 0..count {
            results.push(self.read_send_with_result()?);
        }
        Ok(Some(results))
    }

    /// Reads a `SignActionSpend`.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for the script's length above `2^53 - 1` or past
    /// the bytes left, and for a sequence number above `u32::MAX` other than
    /// nine `0xFF`; and the varints' own refusals, as [`Self::read_var_int`]
    /// gives them.
    pub fn read_sign_action_spend(&mut self) -> Result<SignActionSpend, Error> {
        let unlocking_script_len = self.read_length()?;
        let unlocking_script = self.read_bytes(unlocking_script_len)?.to_vec();
        let sequence_number = self.read_optional_var_int_u32("signAction spend sequenceNumber")?;
        Ok(SignActionSpend {
            unlocking_script,
            sequence_number,
        })
    }

    /// Reads a map of u32 to `SignActionSpend`.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for a count above
    /// `2^53 - 1`, above 100,000 or above the bytes left, and for an input
    /// index above `u32::MAX`; the varints' own refusals, as
    /// [`Self::read_var_int`] gives them; and each spend's, as
    /// [`Self::read_sign_action_spend`] gives them. A repeated index is not
    /// refused: the later spend is kept.
    #[allow(
        clippy::disallowed_types,
        reason = "a public shape released on the standard hasher"
    )]
    pub fn read_sign_action_spends(&mut self) -> Result<HashMap<u32, SignActionSpend>, Error> {
        let count = self.read_request_count("signAction spends")?;
        // Each entry is an index varint, a script length varint and a sequence
        // varint at least: three bytes.
        let mut spends = HashMap::with_capacity(bounded_capacity_for_map::<u32, SignActionSpend>(
            crate::primitives::saturating_usize(count),
            self.remaining(),
            3,
        ));
        for _ in 0..count {
            let index = self.read_var_int_u32("sign action spend input index")?;
            let spend = self.read_sign_action_spend()?;
            spends.insert(index, spend);
        }
        Ok(spends)
    }
}

/// Wire protocol writer with signed varint support.
///
/// Wraps the primitives [`Writer`] and adds methods for writing signed varints
/// and other wire protocol types.
///
/// No part of the public contract: hidden from the documentation, it may
/// change or vanish in any release (`wallet::wire`'s module docs).
pub struct WireWriter {
    pub(super) inner: Writer,
}

// How many bytes are written, never the bytes (a frame can carry a plaintext).
impl fmt::Debug for WireWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireWriter")
            .field("len", &self.inner.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[path = "encoding_scalar_tests.rs"]
mod scalar_tests;

#[cfg(test)]
#[path = "encoding_record_tests.rs"]
mod record_tests;
