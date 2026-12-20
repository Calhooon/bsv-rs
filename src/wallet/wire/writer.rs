//! The wire protocol's writer: [`WireWriter`]'s methods and the certificate
//! frame they write. The type itself is declared beside [`WireReader`], in
//! `encoding.rs`.
//!
//! [`WireReader`]: super::WireReader
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

#[allow(
    clippy::disallowed_types,
    reason = "a public shape released on the standard hasher"
)]
use std::collections::HashMap;

use super::encoding::{WireWriter, NIL_SENTINEL};
use super::{counterparty_codes, status_codes};
use crate::primitives::encoding::Writer;
use crate::primitives::{from_base64, from_hex};
use crate::transaction::Txid;
use crate::wallet::types::{
    ActionStatus, BasketInsertion, Counterparty, IdentityCertificate, InternalizeOutput, Outpoint,
    Protocol, QueryMode, SendWithResult, SendWithResultStatus, SignActionSpend, WalletAction,
    WalletActionInput, WalletActionOutput, WalletCertificate, WalletOutput, WalletPayment,
};
use crate::Error;

impl WireWriter {
    /// Creates a new wire writer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Writer::new(),
        }
    }

    /// Creates a new wire writer with pre-allocated capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Writer::with_capacity(capacity),
        }
    }

    /// Returns the current length of written data.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns true if no data has been written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Returns a reference to the written bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.inner.as_bytes()
    }

    /// Consumes the writer and returns the written bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.inner.into_bytes()
    }

    // =========================================================================
    // Basic types (delegated to inner writer)
    // =========================================================================

    /// Writes an unsigned byte.
    pub fn write_u8(&mut self, val: u8) -> &mut Self {
        self.inner.write_u8(val);
        self
    }

    /// Writes a signed byte.
    pub fn write_i8(&mut self, val: i8) -> &mut Self {
        self.inner.write_i8(val);
        self
    }

    /// Writes a 16-bit unsigned integer in little-endian.
    pub fn write_u16_le(&mut self, val: u16) -> &mut Self {
        self.inner.write_u16_le(val);
        self
    }

    /// Writes a 32-bit unsigned integer in little-endian.
    pub fn write_u32_le(&mut self, val: u32) -> &mut Self {
        self.inner.write_u32_le(val);
        self
    }

    /// Writes a 64-bit unsigned integer in little-endian.
    pub fn write_u64_le(&mut self, val: u64) -> &mut Self {
        self.inner.write_u64_le(val);
        self
    }

    /// Writes raw bytes.
    pub fn write_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.inner.write_bytes(data);
        self
    }

    /// Writes an unsigned varint.
    pub fn write_var_int(&mut self, val: u64) -> &mut Self {
        self.inner.write_var_int(val);
        self
    }

    // =========================================================================
    // Signed varint (for optional values)
    // =========================================================================

    /// Writes a signed varint: a non-negative value as the plain varint, `-1`
    /// (absent) as nine `0xFF`, as TS `writeVarIntNum` and Go
    /// `WriteNegativeOne` do (#149). Any other negative is refused, the
    /// field named: no reader of the wire keeps it.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] naming `field` for a value below -1; nothing is
    /// written then.
    pub fn write_signed_var_int(&mut self, field: &str, val: i64) -> Result<&mut Self, Error> {
        if val < -1 {
            return Err(Error::WalletError(format!(
                "invalid {field}: expected at least -1, got {val}"
            )));
        }
        Ok(self.write_var_int(u64::try_from(val).unwrap_or(u64::MAX)))
    }

    /// Writes an optional varint: `None` as nine `0xFF` (`-1`), `Some(v)` as
    /// the plain varint (`Some(u64::MAX)` is the same bytes as `None`).
    pub fn write_optional_var_int(&mut self, val: Option<u64>) -> &mut Self {
        self.write_var_int(val.unwrap_or(u64::MAX))
    }

    /// Bytes behind their varint length: the content of encrypt, decrypt,
    /// the two HMAC calls and verifySignature, and internalizeAction's `tx`.
    pub(crate) fn write_sized_bytes(&mut self, data: &[u8]) -> &mut Self {
        self.write_var_int(data.len() as u64);
        self.write_bytes(data)
    }

    /// A page's `limit` then `offset`, each an optional varint: the request
    /// tail of listActions, listCertificates and the two discovery calls.
    pub(crate) fn write_page(&mut self, limit: Option<u32>, offset: Option<u32>) -> &mut Self {
        self.write_optional_var_int(limit.map(u64::from));
        self.write_optional_var_int(offset.map(u64::from))
    }

    // =========================================================================
    // Wire protocol types
    // =========================================================================

    /// Writes a length-prefixed string.
    pub fn write_string(&mut self, s: &str) -> &mut Self {
        let bytes = s.as_bytes();
        self.write_var_int(bytes.len() as u64);
        self.write_bytes(bytes)
    }

    /// Writes an optional string (Go-compatible: VarInt(MaxUint64) = null).
    ///
    /// Go uses `WriteOptionalString`: empty string → `NegativeOne`, non-empty → VarInt(len) + bytes.
    pub fn write_optional_string(&mut self, s: Option<&str>) -> &mut Self {
        match s {
            Some(s) if !s.is_empty() => {
                let bytes = s.as_bytes();
                self.write_var_int(bytes.len() as u64);
                self.write_bytes(bytes)
            }
            _ => self.write_var_int(NIL_SENTINEL),
        }
    }

    /// Writes optional bytes (Go-compatible: VarInt(MaxUint64) = null).
    pub fn write_optional_bytes(&mut self, data: Option<&[u8]>) -> &mut Self {
        match data {
            Some(data) if !data.is_empty() => {
                self.write_var_int(data.len() as u64);
                self.write_bytes(data)
            }
            _ => self.write_var_int(NIL_SENTINEL),
        }
    }

    /// Writes a string array: count, then plain length-prefixed entries.
    pub fn write_string_array(&mut self, strings: &[String]) -> &mut Self {
        self.write_var_int(strings.len() as u64);
        for s in strings {
            self.write_string(s);
        }
        self
    }

    /// Writes an optional string array (None becomes VarInt(MaxUint64)).
    pub fn write_optional_string_array(&mut self, strings: Option<&[String]>) -> &mut Self {
        match strings {
            Some(strings) => self.write_string_array(strings),
            None => self.write_var_int(NIL_SENTINEL),
        }
    }

    /// Writes an optional boolean (i8: -1 = undefined, 0 = false, 1 = true).
    pub fn write_optional_bool(&mut self, val: Option<bool>) -> &mut Self {
        let flag = match val {
            None => -1,
            Some(false) => 0,
            Some(true) => 1,
        };
        self.write_i8(flag)
    }

    /// Writes an outpoint (32-byte txid + varint index).
    pub fn write_outpoint(&mut self, outpoint: &Outpoint) -> &mut Self {
        self.write_txid(&outpoint.txid);
        self.write_var_int(u64::from(outpoint.vout))
    }

    /// Writes an outpoint from a string (txid.vout format).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a text that is not `<txid>.<vout>`, a txid
    /// that is not 64 characters and a `vout` that is not a `u32`;
    /// [`Error::InvalidHex`] for a txid that is not hex. Nothing is written
    /// then.
    pub fn write_outpoint_string(&mut self, outpoint: &str) -> Result<&mut Self, Error> {
        let parsed = Outpoint::from_string(outpoint)?;
        Ok(self.write_outpoint(&parsed))
    }

    /// Writes a counterparty.
    ///
    /// Encoding:
    /// - None = 0
    /// - Self_ = 11
    /// - Anyone = 12
    /// - Other(pubkey) = 33-byte compressed public key
    pub fn write_counterparty(&mut self, counterparty: Option<&Counterparty>) -> &mut Self {
        match counterparty {
            None => self.write_u8(counterparty_codes::UNDEFINED),
            Some(Counterparty::Self_) => self.write_u8(counterparty_codes::SELF),
            Some(Counterparty::Anyone) => self.write_u8(counterparty_codes::ANYONE),
            Some(Counterparty::Other(pubkey)) => self.write_bytes(&pubkey.to_compressed()),
        }
    }

    /// Writes a protocol ID (security level + protocol name).
    pub fn write_protocol_id(&mut self, protocol: &Protocol) -> &mut Self {
        self.write_u8(protocol.security_level.as_u8());
        self.write_string(&protocol.protocol_name)
    }

    /// Writes an optional protocol ID.
    ///
    /// If None, writes a security level of 255 to indicate undefined.
    pub fn write_optional_protocol_id(&mut self, protocol: Option<&Protocol>) -> &mut Self {
        if let Some(p) = protocol {
            self.write_protocol_id(p)
        } else {
            self.write_u8(255); // Sentinel for undefined
            self.write_string("")
        }
    }

    /// Writes an action status code.
    pub fn write_action_status(&mut self, status: Option<ActionStatus>) -> &mut Self {
        let code = match status {
            Some(ActionStatus::Completed) => status_codes::COMPLETED,
            Some(ActionStatus::Unprocessed) => status_codes::UNPROCESSED,
            Some(ActionStatus::Sending) => status_codes::SENDING,
            Some(ActionStatus::Unproven) => status_codes::UNPROVEN,
            Some(ActionStatus::Unsigned) => status_codes::UNSIGNED,
            Some(ActionStatus::NoSend) => status_codes::NOSEND,
            Some(ActionStatus::NonFinal) => status_codes::NONFINAL,
            Some(ActionStatus::Failed) => status_codes::FAILED,
            None => status_codes::UNKNOWN,
        };
        self.write_i8(code)
    }

    /// Writes a 32-byte txid from hex string.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidHex`] for a text that is not hex, and
    /// [`Error::WalletError`] for one that does not decode to 32 bytes. Nothing
    /// is written then.
    pub fn write_txid_hex(&mut self, txid: &str) -> Result<&mut Self, Error> {
        let bytes = from_hex(txid)?;
        if bytes.len() != 32 {
            return Err(Error::WalletError(format!(
                "invalid txid length: expected 32 bytes, got {}",
                bytes.len()
            )));
        }
        // 32 decoded bytes are 64 hex digits: the text is a txid's.
        let txid = Txid::from_hex(txid).map_err(|e| Error::WalletError(e.to_string()))?;
        Ok(self.write_txid(&txid))
    }

    // =========================================================================
    // New type encoding methods
    // =========================================================================

    /// Writes listActions' `labelQueryMode` as the reference's transceiver
    /// writes it: -1 absent, 1 `any`, 2 `all` (`WalletWireTransceiver.ts:358-360`
    /// at `ts-stack@edf6e03`; #1002, 0 and 1 until then). Not listOutputs'
    /// `tagQueryMode` (1 `all`, 2 `any`, `:636-638`).
    pub fn write_optional_query_mode(&mut self, mode: Option<QueryMode>) -> &mut Self {
        match mode {
            None => self.write_i8(-1),
            Some(QueryMode::Any) => self.write_i8(1),
            Some(QueryMode::All) => self.write_i8(2),
        }
    }

    /// Writes a string to string map in its order, the reference's `Object.entries`
    /// (`WalletWireTransceiver.ts:1389`, `:1583`; #385; go-sdk sorts), VarInt count.
    #[allow(clippy::disallowed_types, reason = "a door taking its caller's map")]
    pub fn write_string_map<S: std::hash::BuildHasher>(
        &mut self,
        map: &indexmap::IndexMap<String, String, S>,
    ) -> &mut Self {
        self.write_var_int(map.len() as u64);
        for (key, value) in map {
            self.write_string(key);
            self.write_string(value);
        }
        self
    }

    /// Writes a `SendWithResultStatus`: 1 `unproven`, 2 `sending`, 3 `failed`
    /// (BRC-100 `wallet/0100.md:1726`; `WalletWireProcessor.ts:151-156` at
    /// `ts-stack@edf6e03`; #590).
    pub fn write_send_with_result_status(&mut self, status: SendWithResultStatus) -> &mut Self {
        let val = match status {
            SendWithResultStatus::Unproven => 1,
            SendWithResultStatus::Sending => 2,
            SendWithResultStatus::Failed => 3,
        };
        self.write_u8(val)
    }

    /// Writes a `SendWithResult`.
    pub fn write_send_with_result(&mut self, result: &SendWithResult) -> &mut Self {
        self.write_txid(&result.txid);
        self.write_send_with_result_status(result.status)
    }

    /// Writes an optional array of `SendWithResults`, `None` as the absent marker
    /// VarInt -1, nine `0xFF` (BRC-100 `wallet/0100.md:1719`;
    /// `WalletWireProcessor.ts:619`, `:770` at `ts-stack@edf6e03`); go-sdk at
    /// `2ca481c` writes an absent list as `00` (`wallet/serializer/status.go:21-23`).
    pub fn write_send_with_result_array(
        &mut self,
        results: Option<&[SendWithResult]>,
    ) -> &mut Self {
        match results {
            None => self.write_var_int(NIL_SENTINEL),
            Some(results) => {
                self.write_var_int(results.len() as u64);
                for r in results {
                    self.write_send_with_result(r);
                }
                self
            }
        }
    }

    /// Writes a `SignActionSpend`.
    pub fn write_sign_action_spend(&mut self, spend: &SignActionSpend) -> &mut Self {
        self.write_var_int(spend.unlocking_script.len() as u64);
        self.write_bytes(&spend.unlocking_script);
        self.write_optional_var_int(spend.sequence_number.map(u64::from))
    }

    /// Writes a map of u32 to `SignActionSpend` (Go-compatible: VarInt count).
    #[allow(
        clippy::disallowed_types,
        reason = "a public shape released on the standard hasher"
    )]
    pub fn write_sign_action_spends(
        &mut self,
        spends: &HashMap<u32, SignActionSpend>,
    ) -> &mut Self {
        self.write_var_int(spends.len() as u64);
        for (index, spend) in spends {
            self.write_var_int(u64::from(*index));
            self.write_sign_action_spend(spend);
        }
        self
    }

    /// Writes a `WalletCertificate` as `Certificate.toBinary` writes it
    /// (`ts-stack@edf6e03` `Certificate.ts:229-321`; go-sdk@2ca481c
    /// `wallet/serializer/certificate.go:27-66`): type(32), serial(32),
    /// subject(33), certifier(33), the outpoint, the fields (in the signed
    /// order, `localeCompare`'s, `:282`; bsv-rs#246), then the signature's
    /// bytes with no length prefix. What the reference's writer
    /// refuses is refused before a byte is written, in the readers' words
    /// (bsv-rs#189): a subject or certifier that is not a compressed point
    /// (`:241-253`), a field name outside 1 to 50 bytes or unsafe (`:289`), a
    /// signature that is not DER (`:300-312`); the DER it accepts is written as
    /// given (`:311`). Since bsv-rs#246 the reference's three bounds too: more
    /// than 100,000 fields (`:57-58`), a value over 1 MiB (`:76-79`), a frame
    /// over 16 MiB (`:315-319`).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for each refusal the paragraph above names (in
    /// the readers' words, but the 16 MiB frame's, in the reference writer's),
    /// for a type or serial number that is not base64 of
    /// 32 bytes, and for a revocation outpoint that is not `<txid>.<vout>` with
    /// a `u32` index; [`Error::InvalidHex`] for a signature, or the outpoint's
    /// txid, that is not hex. Nothing is written then.
    pub fn write_wallet_certificate(
        &mut self,
        cert: &WalletCertificate,
    ) -> Result<&mut Self, Error> {
        let bytes = certificate_bytes(cert)?;
        Ok(self.write_bytes(&bytes))
    }

    /// Writes an optional `WalletCertificate`: no present flag for one the
    /// certificate writer refuses.
    ///
    /// # Errors
    ///
    /// As [`Self::write_wallet_certificate`]; `None` refuses nothing.
    pub fn write_optional_wallet_certificate(
        &mut self,
        cert: Option<&WalletCertificate>,
    ) -> Result<&mut Self, Error> {
        match cert {
            None => {
                self.write_i8(-1);
                Ok(self)
            }
            Some(cert) => {
                let bytes = certificate_bytes(cert)?;
                self.write_i8(1);
                Ok(self.write_bytes(&bytes))
            }
        }
    }

    /// Writes an `IdentityCertificate` as one discovery entry
    /// (`WalletWireProcessor.ts:2478-2558` at `ts-stack@edf6e03`; go-sdk@2ca481c
    /// `wallet/serializer/identity_certificate.go:12-49`): the certificate behind
    /// a varint length, certifierInfo's name, iconUrl and description as plain
    /// strings and trust a byte, the public keyring's values as raw bytes, the
    /// decrypted fields as strings. Every member is required by the type (#105).
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a trust outside 1 to 10, before a byte is
    /// written, and for a public keyring value that is not base64; and the
    /// certificate's refusals, as [`Self::write_wallet_certificate`] gives
    /// them. A refusal at a keyring value leaves the bytes written before it in
    /// the writer.
    pub fn write_identity_certificate(
        &mut self,
        cert: &IdentityCertificate,
    ) -> Result<&mut Self, Error> {
        // The reference's reader refuses a trust outside 1 to 10 (bsv-rs#183):
        // no frame is written that it refuses.
        let info = &cert.certifier_info;
        super::require_discovery_trust(info.trust)?;
        let mut cert_writer = Self::new();
        cert_writer.write_wallet_certificate(&cert.certificate)?;
        let cert_bytes = cert_writer.into_bytes();
        self.write_var_int(cert_bytes.len() as u64);
        self.write_bytes(&cert_bytes);

        self.write_string(&info.name);
        self.write_string(&info.icon_url);
        self.write_string(&info.description);
        self.write_u8(info.trust);

        // In its order, the reference's `#recordEntries` (`WalletWireProcessor.ts:2523`, #385)
        let keyring = &cert.publicly_revealed_keyring;
        self.write_var_int(keyring.len() as u64);
        for (key, value) in keyring {
            let value = from_base64(value)
                .map_err(|e| Error::WalletError(format!("invalid keyring value base64: {e}")))?;
            self.write_string(key);
            self.write_var_int(value.len() as u64);
            self.write_bytes(&value);
        }
        self.write_string_map(&cert.decrypted_fields);
        Ok(self)
    }

    /// Writes a `WalletPayment`.
    pub fn write_wallet_payment(&mut self, payment: &WalletPayment) -> &mut Self {
        self.write_string(&payment.derivation_prefix);
        self.write_string(&payment.derivation_suffix);
        self.write_string(&payment.sender_identity_key)
    }

    /// Writes an optional `WalletPayment`.
    pub fn write_optional_wallet_payment(&mut self, payment: Option<&WalletPayment>) -> &mut Self {
        match payment {
            None => self.write_i8(-1),
            Some(p) => {
                self.write_i8(1);
                self.write_wallet_payment(p)
            }
        }
    }

    /// Writes a `BasketInsertion`.
    pub fn write_basket_insertion(&mut self, insertion: &BasketInsertion) -> &mut Self {
        self.write_string(&insertion.basket);
        self.write_optional_string(insertion.custom_instructions.as_deref());
        let tags = insertion.tags.as_deref().unwrap_or(&[]);
        self.write_string_array(tags)
    }

    /// Writes an optional `BasketInsertion`.
    pub fn write_optional_basket_insertion(
        &mut self,
        insertion: Option<&BasketInsertion>,
    ) -> &mut Self {
        match insertion {
            None => self.write_i8(-1),
            Some(i) => {
                self.write_i8(1);
                self.write_basket_insertion(i)
            }
        }
    }

    /// Writes an `InternalizeOutput`.
    pub fn write_internalize_output(&mut self, output: &InternalizeOutput) -> &mut Self {
        self.write_var_int(u64::from(output.output_index));
        self.write_string(&output.protocol);
        self.write_optional_wallet_payment(output.payment_remittance.as_ref());
        self.write_optional_basket_insertion(output.insertion_remittance.as_ref())
    }

    /// Writes a `WalletActionInput` (Go-compatible: VarInt for `sequence_number`).
    pub fn write_wallet_action_input(&mut self, input: &WalletActionInput) -> &mut Self {
        self.write_outpoint(&input.source_outpoint);
        self.write_var_int(input.source_satoshis);
        self.write_optional_bytes(input.source_locking_script.as_deref());
        self.write_optional_bytes(input.unlocking_script.as_deref());
        self.write_string(&input.input_description);
        // Go uses VarInt for sequence_number (not u32_le)
        self.write_var_int(u64::from(input.sequence_number))
    }

    /// Writes a `WalletActionOutput` (Go-compatible field order).
    ///
    /// Go order: `OutputIndex` → Satoshis → `LockingScript` → Spendable
    ///          → `OutputDescription` → Basket → Tags → `CustomInstructions`
    pub fn write_wallet_action_output(&mut self, output: &WalletActionOutput) -> &mut Self {
        self.write_var_int(u64::from(output.output_index));
        self.write_var_int(output.satoshis);
        self.write_optional_bytes(output.locking_script.as_deref());
        self.write_optional_bool(Some(output.spendable));
        self.write_string(&output.output_description);
        self.write_string(&output.basket);
        self.write_string_array(&output.tags);
        self.write_optional_string(output.custom_instructions.as_deref())
    }

    /// Writes a `WalletAction` (Go-compatible format).
    ///
    /// Go format: txid(32) → satoshis(varint) → status(u8) → isOutgoing(optional bool)
    ///           → description(string) → labels(string slice) → version(varint) → lockTime(varint)
    ///           → inputs(varint count or `MaxUint64`) → outputs(varint count or `MaxUint64`)
    pub fn write_wallet_action(&mut self, action: &WalletAction) -> &mut Self {
        self.write_txid(&action.txid);
        // Go uses unsigned VarInt for satoshis
        self.write_var_int(action.satoshis.cast_unsigned());
        self.write_action_status(Some(action.status));
        self.write_optional_bool(Some(action.is_outgoing));
        self.write_string(&action.description);
        self.write_optional_string_array(action.labels.as_deref());
        // Go uses VarInt for version/lockTime (not u32_le)
        self.write_var_int(u64::from(action.version));
        self.write_var_int(u64::from(action.lock_time));

        // Write optional inputs array (Go uses VarInt(MaxUint64) for nil)
        match &action.inputs {
            None => {
                self.write_var_int(NIL_SENTINEL);
            }
            Some(inputs) => {
                self.write_var_int(inputs.len() as u64);
                for input in inputs {
                    self.write_wallet_action_input(input);
                }
            }
        }

        // Write optional outputs array (Go uses VarInt(MaxUint64) for nil)
        match &action.outputs {
            None => {
                self.write_var_int(NIL_SENTINEL);
            }
            Some(outputs) => {
                self.write_var_int(outputs.len() as u64);
                for output in outputs {
                    self.write_wallet_action_output(output);
                }
            }
        }

        self
    }

    /// Writes a `WalletOutput` (Go-compatible field order).
    ///
    /// Go order: Outpoint → Satoshis → `LockingScript` → `CustomInstructions` → Tags → Labels
    /// Note: Go `WalletOutput` does NOT write a `spendable` field.
    pub fn write_wallet_output(&mut self, output: &WalletOutput) -> &mut Self {
        self.write_outpoint(&output.outpoint);
        self.write_var_int(output.satoshis);
        self.write_optional_bytes(output.locking_script.as_deref());
        self.write_optional_string(output.custom_instructions.as_deref());
        self.write_optional_string_array(output.tags.as_deref());
        self.write_optional_string_array(output.labels.as_deref())
    }
}

impl Default for WireWriter {
    fn default() -> Self {
        Self::new()
    }
}

/// The certificate's bytes, every part checked before the frame is built, so
/// a refusal leaves the caller's writer as it was.
fn certificate_bytes(cert: &WalletCertificate) -> Result<Vec<u8>, Error> {
    let mut w = WireWriter::new();

    // Type and serial: each decoded from base64, 32 raw bytes
    w.write_bytes(&decoded_32_bytes(
        &cert.certificate_type,
        "certificate_type",
    )?);
    w.write_bytes(&decoded_32_bytes(&cert.serial_number, "serial_number")?);

    // Subject and certifier: 33-byte compressed points from hex
    for (hex, what) in [
        (&cert.subject, "certificate subject"),
        (&cert.certifier, "certificate certifier"),
    ] {
        let key = from_hex(hex).map_err(|_| {
            Error::WalletError(format!(
                "Invalid {what}: expected a compressed secp256k1 public key"
            ))
        })?;
        super::require_compressed_key(&key, what)?;
        w.write_bytes(&key);
    }

    // Revocation outpoint
    w.write_outpoint_string(&cert.revocation_outpoint)?;

    // Fields, checked and in the order the signature is made over,
    // `localeCompare`'s (`Certificate.ts:282`), not the bytes: a byte-ordered
    // frame of a certificate signed here does not verify over the bytes
    // received (#246)
    let fields = checked_fields(&cert.fields)?;
    w.write_var_int(fields.len() as u64);
    for (name, value) in fields {
        w.write_string(name);
        w.write_string(value);
    }

    // Signature: raw bytes, no length prefix (the bytes remaining)
    let sig_bytes = from_hex(&cert.signature)?;
    if !sig_bytes.is_empty() {
        super::certificate_signature_der(&sig_bytes)?;
    }
    w.write_bytes(&sig_bytes);

    // The frame: at most 16 MiB (`Certificate.ts:315-319`), in the
    // reference writer's words (the reader's are `snapshotCertificateBinary`'s)
    if w.as_bytes().len() > super::MAX_CERTIFICATE_BINARY_BYTES {
        return Err(super::refused(super::certificate_binary_written_refusal()));
    }

    Ok(w.into_bytes())
}

/// A certificate type or serial number: base64 text decoding to 32 bytes,
/// refused in the words the writer always used.
fn decoded_32_bytes(text: &str, what: &str) -> Result<Vec<u8>, Error> {
    let bytes =
        from_base64(text).map_err(|e| Error::WalletError(format!("invalid {what} base64: {e}")))?;
    if bytes.len() != 32 {
        return Err(Error::WalletError(format!(
            "{what} must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// The fields, each name with its value, in the signed order, every bound checked first in the map's
/// order, as `snapshotCertificateFields` walks `Reflect.ownKeys` before `toBinary`
/// sorts (`Certificate.ts:56-83`, `:281-282`): at most 100,000 fields, each name
/// 1 to 50 bytes and safe, each value at most 1 MiB, in the readers' words (#246, #385).
#[allow(clippy::disallowed_types, reason = "a door taking its caller's map")]
fn checked_fields<S: std::hash::BuildHasher>(
    fields: &indexmap::IndexMap<String, String, S>,
) -> Result<Vec<(&str, &str)>, Error> {
    if fields.len() > super::MAX_CERTIFICATE_FIELDS {
        return Err(super::refused(format!(
            "Certificate field count exceeds the maximum of {}",
            super::MAX_CERTIFICATE_FIELDS
        )));
    }
    for (name, value) in fields {
        super::require_certificate_field_name_length(name.len() as u64)?;
        super::require_safe_certificate_field_name(name)?;
        if value.len() > super::MAX_CERTIFICATE_FIELD_VALUE_BYTES {
            return Err(super::refused(super::certificate_field_value_refusal(name)));
        }
    }
    let mut entries: Vec<(&str, &str)> = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    crate::wallet::collation::sort_fields(&mut entries);
    Ok(entries)
}
