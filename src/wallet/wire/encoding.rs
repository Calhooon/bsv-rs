//! Wire protocol encoding utilities.
//!
//! This module provides [`WireReader`] and [`WireWriter`] types that extend the
//! primitives Reader/Writer with signed varint support and convenience methods
//! for the `WalletWire` protocol.

use super::{counterparty_codes, status_codes};
use crate::primitives::encoding::{Reader, Writer};
use crate::primitives::{
    bounded_capacity, to_base64, to_hex, PublicKey, SeededIndexMap, SeededState,
};
use crate::wallet::types::{
    ActionStatus, BasketInsertion, Counterparty, IdentityCertificate, IdentityCertifier,
    InternalizeOutput, Outpoint, Protocol, QueryMode, SecurityLevel, SendWithResult,
    SendWithResultStatus, SignActionSpend, WalletAction, WalletActionInput, WalletActionOutput,
    WalletCertificate, WalletOutput, WalletPayment,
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

    /// Reads a `WalletCertificate` as `Certificate.fromBinary` reads it
    /// (`ts-stack@edf6e03` `Certificate.ts:329-408`; bsv-rs#183): type(32),
    /// serial(32), subject and certifier (33-byte compressed points), the
    /// outpoint, the fields (a strict count, bounded, unique 1-50 byte names),
    /// then the bytes remaining as a DER signature, kept as `toDER` writes it.
    pub fn read_wallet_certificate(&mut self) -> Result<WalletCertificate, Error> {
        super::result_validation::certificate_size(self.remaining())?;
        let certificate_type = to_base64(self.read_bytes(32)?);
        let serial_number = to_base64(self.read_bytes(32)?);
        let subject = self.read_compressed_key("certificate subject")?;
        let certifier = self.read_compressed_key("certificate certifier")?;
        let revocation_outpoint = self.read_outpoint_string()?;
        let fields = self.read_certificate_fields()?;
        let signature = self.read_certificate_signature()?;

        Ok(WalletCertificate {
            certificate_type,
            subject,
            serial_number,
            certifier,
            revocation_outpoint,
            signature,
            fields,
        })
    }

    /// Reads an optional `WalletCertificate`.
    pub fn read_optional_wallet_certificate(&mut self) -> Result<Option<WalletCertificate>, Error> {
        let flag = self.read_i8()?;
        if flag < 0 {
            return Ok(None);
        }
        // Re-read as we consumed the flag
        self.read_wallet_certificate().map(Some)
    }

    /// Reads an `IdentityCertifier` as a discovery entry carries it
    /// (`WalletWireTransceiver.ts:1704-1710` at `ts-stack@edf6e03`; go-sdk@2ca481c
    /// `wallet/serializer/identity_certificate.go:63-66`): name, iconUrl and
    /// description as plain varint-length strings, trust a byte. An empty
    /// iconUrl or description is `""`, as the transceiver reads it; a
    /// trust outside 1 to 10 is refused in the reference's words,
    /// `#requireInteger(readUInt8(), 'discovery trust', 1, 10)` (`:1710`,
    /// `:2018-2025`; bsv-rs#247), where go-sdk reads any byte (`:66`). The
    /// transceiver's discovery reader reads its certifier info here.
    pub fn read_identity_certifier(&mut self) -> Result<IdentityCertifier, Error> {
        Ok(IdentityCertifier {
            name: self.read_string()?,
            icon_url: self.read_string()?,
            description: self.read_string()?,
            trust: super::require_discovery_trust(self.read_u8()?)?,
        })
    }

    /// Reads a discovery entry's certifier info: no present flag, the reference
    /// having no absent case (the members are required, bsv-rs#105). Go's zero
    /// value, which go-sdk writes for an absent certifier info (empty strings,
    /// trust 0), is refused at its trust as the transceiver refuses it
    /// (bsv-rs#247).
    pub fn read_optional_identity_certifier(&mut self) -> Result<Option<IdentityCertifier>, Error> {
        self.read_identity_certifier().map(Some)
    }

    /// Reads an `IdentityCertificate` as `write_identity_certificate` writes it and
    /// the reference reads one discovery entry (`WalletWireTransceiver.ts:1702-1745`
    /// at `ts-stack@edf6e03`; go-sdk@2ca481c `identity_certificate.go:51-100`):
    /// the certificate behind a varint length, the certifier info, the public
    /// keyring as varint-length keys and raw-byte values (base64 in the struct),
    /// the decrypted fields as string pairs. Every member is present, as the
    /// reference's entry has it (an empty map empty, #105); a repeated key in
    /// either map is refused in the transceiver's words
    /// (`#setUniqueWireRecordEntry`, `:1992-2002`; bsv-rs#192). The maps are
    /// the transceiver's own reading (`read_discovery_maps`, bsv-rs#236): a
    /// strict count, at most 100,000 and no more than the bytes left
    /// (`:1711-1716`, `:1955-1969`), each key 1 to 50 bytes and not an unsafe
    /// name (`#readRecordKey`, `:1979-1990`), refused in its words.
    pub fn read_identity_certificate(&mut self) -> Result<IdentityCertificate, Error> {
        let cert_len = self.read_length()?;
        let certificate = WireReader::new(self.read_bytes(cert_len)?).read_wallet_certificate()?;
        let certifier_info = self.read_identity_certifier()?;
        let (publicly_revealed_keyring, decrypted_fields) = self.read_discovery_maps()?;

        Ok(IdentityCertificate {
            certificate,
            certifier_info,
            publicly_revealed_keyring,
            decrypted_fields,
        })
    }

    /// Reads a `WalletPayment`.
    pub fn read_wallet_payment(&mut self) -> Result<WalletPayment, Error> {
        let derivation_prefix = self.read_string()?;
        let derivation_suffix = self.read_string()?;
        let sender_identity_key = self.read_string()?;

        Ok(WalletPayment {
            derivation_prefix,
            derivation_suffix,
            sender_identity_key,
        })
    }

    /// Reads an optional `WalletPayment`.
    pub fn read_optional_wallet_payment(&mut self) -> Result<Option<WalletPayment>, Error> {
        let flag = self.read_i8()?;
        if flag < 0 {
            return Ok(None);
        }
        self.read_wallet_payment().map(Some)
    }

    /// Reads a `BasketInsertion`.
    pub fn read_basket_insertion(&mut self) -> Result<BasketInsertion, Error> {
        let basket = self.read_string()?;
        let custom_instructions = self.read_optional_string()?;
        let tags = {
            let arr = self.read_insertion_tags()?;
            if arr.is_empty() {
                None
            } else {
                Some(arr)
            }
        };

        Ok(BasketInsertion {
            basket,
            custom_instructions,
            tags,
        })
    }

    /// Reads an optional `BasketInsertion`.
    pub fn read_optional_basket_insertion(&mut self) -> Result<Option<BasketInsertion>, Error> {
        let flag = self.read_i8()?;
        if flag < 0 {
            return Ok(None);
        }
        self.read_basket_insertion().map(Some)
    }

    /// Reads an `InternalizeOutput`.
    pub fn read_internalize_output(&mut self) -> Result<InternalizeOutput, Error> {
        let output_index = self.read_var_int_u32("internalize output index")?;
        let protocol = self.read_string()?;
        let payment_remittance = self.read_optional_wallet_payment()?;
        let insertion_remittance = self.read_optional_basket_insertion()?;

        Ok(InternalizeOutput {
            output_index,
            protocol,
            payment_remittance,
            insertion_remittance,
        })
    }

    /// Reads a `WalletActionInput` (Go-compatible format).
    pub fn read_wallet_action_input(&mut self) -> Result<WalletActionInput, Error> {
        let source_outpoint = self.read_outpoint()?;
        let source_satoshis = self.read_satoshis("listActions input sourceSatoshis")?;
        let source_locking_script = self.read_optional_bytes()?;
        let unlocking_script = self.read_optional_bytes()?;
        let input_description = self.read_string()?;
        // Go uses VarInt for sequence_number (not u32_le)
        let sequence_number = self.read_var_int_u32("listActions input sequenceNumber")?;

        Ok(WalletActionInput {
            source_outpoint,
            source_satoshis,
            source_locking_script,
            unlocking_script,
            input_description,
            sequence_number,
        })
    }

    /// Reads a `WalletActionOutput` (Go-compatible field order).
    ///
    /// Go order: `OutputIndex` → Satoshis → `LockingScript` → Spendable
    ///          → `OutputDescription` → Basket → Tags → `CustomInstructions`
    pub fn read_wallet_action_output(&mut self) -> Result<WalletActionOutput, Error> {
        let output_index = self.read_var_int_u32("listActions output outputIndex")?;
        let satoshis = self.read_satoshis("listActions output satoshis")?;
        let locking_script = self.read_optional_bytes()?;
        let spendable = self.read_boolean_flag("listOutputs spendable")?;
        let output_description = self.read_string()?;
        let basket = self.read_optional_string()?.unwrap_or_default();
        let tags = self.read_response_strings("listActions output tags")?;
        let custom_instructions = self.read_optional_string()?;

        Ok(WalletActionOutput {
            satoshis,
            locking_script,
            spendable,
            custom_instructions,
            tags,
            output_index,
            output_description,
            basket,
        })
    }

    /// Reads a `WalletAction` (Go-compatible format).
    ///
    /// Go format: txid(32 reversed) → satoshis(varint) → status(u8) → isOutgoing(optional bool)
    ///           → description(string) → labels(string slice) → version(varint) → lockTime(varint)
    ///           → inputs(varint count or `MaxUint64`) → outputs(varint count or `MaxUint64`)
    pub fn read_wallet_action(&mut self) -> Result<WalletAction, Error> {
        let txid = self.read_txid()?;
        // The reference's signed net amount in its bound (bsv-rs#236)
        let satoshis = self.read_action_satoshis()?;
        let status = self.read_listed_action_status()?;
        let is_outgoing = self.read_boolean_flag("listActions isOutgoing")?;
        let description = self.read_string()?;
        let labels = self.read_optional_response_strings("listActions labels")?;
        // Go uses VarInt for version/lockTime (not u32_le)
        let version = self.read_var_int_u32("listActions version")?;
        let lock_time = self.read_var_int_u32("listActions lockTime")?;

        // Read optional inputs array (Go uses VarInt(MaxUint64) for nil)
        let inputs_count = self.read_response_count("listActions inputs", 100_000, 1)?;
        let inputs = if inputs_count == NIL_SENTINEL {
            None
        } else {
            let mut inputs = Vec::with_capacity(bounded_capacity(
                crate::primitives::saturating_usize(inputs_count),
                self.remaining(),
                1,
            ));
            for _ in 0..inputs_count {
                inputs.push(self.read_wallet_action_input()?);
            }
            Some(inputs)
        };

        // Read optional outputs array (Go uses VarInt(MaxUint64) for nil)
        let outputs_count = self.read_response_count("listActions outputs", 100_000, 1)?;
        let outputs = if outputs_count == NIL_SENTINEL {
            None
        } else {
            let mut outputs = Vec::with_capacity(bounded_capacity(
                crate::primitives::saturating_usize(outputs_count),
                self.remaining(),
                1,
            ));
            for _ in 0..outputs_count {
                outputs.push(self.read_wallet_action_output()?);
            }
            Some(outputs)
        };

        Ok(WalletAction {
            txid,
            satoshis,
            status,
            is_outgoing,
            description,
            labels,
            version,
            lock_time,
            inputs,
            outputs,
        })
    }

    /// Reads a `WalletOutput` (Go-compatible field order).
    ///
    /// Go order: Outpoint → Satoshis → `LockingScript` → `CustomInstructions` → Tags → Labels
    /// Note: Go `WalletOutput` does NOT have a `spendable` field. Defaults to true.
    pub fn read_wallet_output(&mut self) -> Result<WalletOutput, Error> {
        let outpoint = self.read_outpoint()?;
        let satoshis = self.read_satoshis("listOutputs satoshis")?;
        let locking_script = self.read_optional_bytes()?;
        let custom_instructions = self.read_optional_string()?;
        let tags = self.read_optional_response_strings("listOutputs tags")?;
        let labels = self.read_optional_response_strings("listOutputs labels")?;

        Ok(WalletOutput {
            satoshis,
            locking_script,
            spendable: true, // Go defaults to true; field not on wire
            custom_instructions,
            tags,
            outpoint,
            labels,
        })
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
