//! Wire protocol encoding utilities.
//!
//! This module provides [`WireReader`] and [`WireWriter`] types that extend the
//! primitives Reader/Writer with signed varint support and convenience methods
//! for the `WalletWire` protocol.

use super::{counterparty_codes, status_codes};
use crate::primitives::encoding::{Reader, Writer};
use crate::primitives::{bounded_capacity, to_hex, PublicKey, SeededIndexMap, SeededState};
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

impl WireReader<'_> {
    // =========================================================================
    // Signed varint (for optional values)
    // =========================================================================

    /// Reads a signed varint: nine `0xFF` (`u64::MAX`) is `-1`, BRC-100's
    /// absent value, any other the plain varint (TS `readVarIntNum`, Go
    /// `ReadOptionalUint32`; #149). Refused above `i64::MAX`.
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
    pub fn read_string(&mut self) -> Result<String, Error> {
        let len = self.read_length()?;
        let bytes = self.read_bytes(len)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|e| Error::WalletError(format!("invalid UTF-8: {e}")))
    }

    /// Reads an optional string (Go-compatible: VarInt(MaxUint64) = null).
    pub fn read_optional_string(&mut self) -> Result<Option<String>, Error> {
        let len = self.read_var_int()?;
        if len == NIL_SENTINEL {
            Ok(None)
        } else {
            let bytes = self.read_bytes(self.wire_length(len)?)?;
            let s = String::from_utf8(bytes.to_vec())
                .map_err(|e| Error::WalletError(format!("invalid UTF-8: {e}")))?;
            Ok(Some(s))
        }
    }

    /// Reads an optional byte array (Go-compatible: VarInt(MaxUint64) = null).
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
    pub fn read_string_array(&mut self) -> Result<Vec<String>, Error> {
        let count = self.read_optional_count()?;
        if count == NIL_SENTINEL {
            return Ok(Vec::new());
        }

        let mut strings = Vec::with_capacity(bounded_capacity(
            crate::primitives::saturating_usize(count),
            self.remaining(),
            1,
        ));
        for _ in 0..count {
            strings.push(self.read_string()?);
        }
        Ok(strings)
    }

    /// Reads an optional boolean (i8: -1 = undefined, 0 = false, 1 = true).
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
    pub fn read_outpoint(&mut self) -> Result<Outpoint, Error> {
        let txid = self.read_txid()?;
        let vout = self.read_var_int_u32("outpoint index")?;
        Ok(Outpoint::new(txid, vout))
    }

    /// Reads an outpoint as a string (txid.vout format).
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
    pub fn read_protocol_id(&mut self) -> Result<Protocol, Error> {
        let level = self.read_u8()?;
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
    pub fn read_optional_protocol_id(&mut self) -> Result<Option<Protocol>, Error> {
        let level = self.read_u8()?;
        if level == 255 {
            // Read and discard the empty protocol name
            let _ = self.read_string()?;
            return Ok(None);
        }
        let security_level = SecurityLevel::from_u8(level).ok_or_else(|| {
            Error::WalletError(format!(
                "Invalid security level: expected 0, 1, or 2, received {level}"
            ))
        })?;
        let protocol_name = self.read_string()?;
        Ok(Some(Protocol::new(security_level, protocol_name)))
    }

    /// Reads an action status code: 1 to 8, or -1 as `None`, the twin of
    /// [`WireWriter::write_action_status`]'s `None`. No method of the wire
    /// carries -1 (the reference writes a status 1 to 8 and refuses another
    /// byte, `WalletWireTransceiver.ts:395-399` at `ts-stack@edf6e03`), and
    /// listActions' reader refuses it (#1002).
    pub fn read_action_status(&mut self) -> Result<Option<ActionStatus>, Error> {
        match self.read_i8()? {
            status_codes::UNKNOWN => Ok(None),
            code => super::flags::action_status(code).map(Some),
        }
    }

    /// Reads a 32-byte txid as hex string.
    pub fn read_txid_hex(&mut self) -> Result<String, Error> {
        Ok(self.read_txid()?.to_string())
    }

    /// Reads a 33-byte compressed public key as hex string.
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
    pub fn read_optional_query_mode(&mut self) -> Result<Option<QueryMode>, Error> {
        self.read_label_query_mode()
    }

    /// Reads a string to string map (Go-compatible: VarInt(MaxUint64) = empty).
    pub fn read_string_map(&mut self) -> Result<SeededIndexMap<String, String>, Error> {
        let count = self.read_optional_count()?;
        if count == NIL_SENTINEL {
            return Ok(SeededIndexMap::default());
        }

        let mut map = SeededIndexMap::with_capacity_and_hasher(
            bounded_capacity(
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
    pub fn read_optional_string_map(
        &mut self,
    ) -> Result<Option<SeededIndexMap<String, String>>, Error> {
        let count = self.read_optional_count()?;
        if count == NIL_SENTINEL {
            return Ok(None);
        }

        let mut map = SeededIndexMap::with_capacity_and_hasher(
            bounded_capacity(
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
        Ok(Some(map))
    }

    /// Reads a `SendWithResultStatus`: 1 `unproven`, 2 `sending`, 3 `failed`
    /// (BRC-100 `wallet/0100.md:1726`; `WalletWireTransceiver.ts:1226-1234` at
    /// `ts-stack@edf6e03`, another byte refused in its words, read as `readInt8`
    /// reads it, signed; #590).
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
    pub fn read_send_with_result(&mut self) -> Result<SendWithResult, Error> {
        let txid = self.read_txid()?;
        let status = self.read_send_with_result_status()?;
        Ok(SendWithResult { txid, status })
    }

    /// Reads an array of `SendWithResults`.
    pub fn read_send_with_result_array(&mut self) -> Result<Option<Vec<SendWithResult>>, Error> {
        let count = self.read_response_count("sendWithResults", 1001, 33)?;
        if count == NIL_SENTINEL {
            return Ok(None);
        }

        let mut results = Vec::with_capacity(bounded_capacity(
            crate::primitives::saturating_usize(count),
            self.remaining(),
            1,
        ));
        for _ in 0..count {
            results.push(self.read_send_with_result()?);
        }
        Ok(Some(results))
    }

    /// Reads a `SignActionSpend`.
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
    #[allow(
        clippy::disallowed_types,
        reason = "a public shape released on the standard hasher"
    )]
    pub fn read_sign_action_spends(&mut self) -> Result<HashMap<u32, SignActionSpend>, Error> {
        let count = self.read_request_count("signAction spends")?;
        let mut spends = HashMap::with_capacity(bounded_capacity(
            crate::primitives::saturating_usize(count),
            self.remaining(),
            1,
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

#[cfg(test)]
#[path = "encoding_scalar_tests.rs"]
mod scalar_tests;

#[cfg(test)]
#[path = "encoding_record_tests.rs"]
mod record_tests;
