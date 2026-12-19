//! The wire protocol's record reads: [`WireReader`]'s readers of the wallet's records.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::encoding::NIL_SENTINEL;
use super::WireReader;
use crate::primitives::{bounded_capacity, to_base64};
use crate::wallet::types::{
    BasketInsertion, IdentityCertificate, IdentityCertifier, InternalizeOutput, WalletAction,
    WalletActionInput, WalletActionOutput, WalletCertificate, WalletOutput, WalletPayment,
};
use crate::Error;

impl WireReader<'_> {
    /// Reads a `WalletCertificate` as `Certificate.fromBinary` reads it
    /// (`ts-stack@edf6e03` `Certificate.ts:329-408`; bsv-rs#183): type(32),
    /// serial(32), subject and certifier (33-byte compressed points), the
    /// outpoint, the fields (a strict count, bounded, unique 1-50 byte names),
    /// then the bytes remaining as a DER signature, kept as `toDER` writes it.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, when more than 16 MiB
    /// remain in the reader, before any is read (a certificate followed by
    /// other bytes counts them too), a short read, a subject or certifier that is not a
    /// compressed point, the outpoint's refusals (as [`Self::read_outpoint`]
    /// gives them), a field count above 100,000 or above a third of the bytes
    /// left, a field name outside 1 to 50 bytes, unsafe or repeated, a field
    /// value over 1 MiB, a name or value that is not UTF-8, and a signature
    /// over 72 bytes or not DER; [`Error::NonCanonicalVarInt`] for a varint not
    /// written in its shortest form.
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
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read of the flag; then, for a flag
    /// that is not negative, the certificate's refusals, as
    /// [`Self::read_wallet_certificate`] gives them.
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
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read and, in the reference's words,
    /// for a trust outside 1 to 10; and each string's refusals, as
    /// [`Self::read_string`] gives them.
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
    ///
    /// # Errors
    ///
    /// As [`Self::read_identity_certifier`]; it never answers `None`.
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
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for the certificate's length above `2^53 - 1` or
    /// past the bytes left; the certificate's refusals, as
    /// [`Self::read_wallet_certificate`] gives them; the certifier info's, as
    /// [`Self::read_identity_certifier`] gives them; and, in the transceiver's
    /// words, for a map's count above 100,000 or above the bytes left, a key
    /// outside 1 to 50 bytes, unsafe, repeated or not UTF-8, a value's length
    /// past the bytes left and a field value that is not UTF-8.
    /// [`Error::NonCanonicalVarInt`] for a varint not written in its shortest
    /// form.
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
    ///
    /// # Errors
    ///
    /// Each string's refusals, as [`Self::read_string`] gives them.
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
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read of the flag; then, for a flag
    /// that is not negative, the payment's refusals, as
    /// [`Self::read_wallet_payment`] gives them.
    pub fn read_optional_wallet_payment(&mut self) -> Result<Option<WalletPayment>, Error> {
        let flag = self.read_i8()?;
        if flag < 0 {
            return Ok(None);
        }
        self.read_wallet_payment().map(Some)
    }

    /// Reads a `BasketInsertion`.
    ///
    /// # Errors
    ///
    /// The basket's refusals, as [`Self::read_string`] gives them; the
    /// instructions', as [`Self::read_optional_string`] gives them; and
    /// [`Error::WalletError`], in the reference's words, for a tag count other
    /// than nine `0xFF` that is above `2^53 - 1`, above 100,000 or above the
    /// bytes left, each tag then as [`Self::read_string`] reads it.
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
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] on a short read of the flag; then, for a flag
    /// that is not negative, the insertion's refusals, as
    /// [`Self::read_basket_insertion`] gives them.
    pub fn read_optional_basket_insertion(&mut self) -> Result<Option<BasketInsertion>, Error> {
        let flag = self.read_i8()?;
        if flag < 0 {
            return Ok(None);
        }
        self.read_basket_insertion().map(Some)
    }

    /// Reads an `InternalizeOutput`.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for an output index above `u32::MAX` (above
    /// `2^53 - 1` in the precision refusal's words); and the refusals of
    /// [`Self::read_string`], [`Self::read_optional_wallet_payment`] and
    /// [`Self::read_optional_basket_insertion`] for the members after it.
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
    ///
    /// # Errors
    ///
    /// The outpoint's refusals, as [`Self::read_outpoint`] gives them;
    /// [`Error::WalletError`], in the reference's words, for source satoshis
    /// above 2,100,000,000,000,000 and for a sequence number above `u32::MAX`;
    /// and the refusals of [`Self::read_optional_bytes`] for the two scripts
    /// and [`Self::read_string`] for the description.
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
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for an output index
    /// above `u32::MAX`, satoshis above 2,100,000,000,000,000, a `spendable`
    /// flag other than 0 or 1, and a tag count other than nine `0xFF` that is
    /// above `2^53 - 1`, above 100,000 or above the bytes left; and the
    /// refusals of [`Self::read_optional_bytes`], [`Self::read_string`] and
    /// [`Self::read_optional_string`] for the script, the description, the
    /// basket, each tag and the instructions.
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
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, on a short read of the
    /// txid, for net satoshis outside -2,100,000,000,000,000 to
    /// 2,100,000,000,000,000 (beyond `2^53 - 1` either way in the precision
    /// refusals' words), a status other than 1 to 8, an `isOutgoing` flag other
    /// than 0 or 1, a label, input or output count other than nine `0xFF` that
    /// is above 100,000 or above the bytes left, and a version or lock time
    /// above `u32::MAX`; the description's and each label's refusals, as
    /// [`Self::read_string`] gives them; and each input's and output's, as
    /// [`Self::read_wallet_action_input`] and
    /// [`Self::read_wallet_action_output`] give them.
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
            // An input begins with a 33-byte source outpoint (a 32-byte txid
            // and an index varint of one byte at least).
            let mut inputs = Vec::with_capacity(bounded_capacity(
                crate::primitives::saturating_usize(inputs_count),
                self.remaining(),
                33,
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
            // An output is eight fields, each a read of one byte at least.
            let mut outputs = Vec::with_capacity(bounded_capacity(
                crate::primitives::saturating_usize(outputs_count),
                self.remaining(),
                8,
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
    ///
    /// # Errors
    ///
    /// The outpoint's refusals, as [`Self::read_outpoint`] gives them;
    /// [`Error::WalletError`], in the reference's words, for satoshis above
    /// 2,100,000,000,000,000 and for a tag or label count other than nine
    /// `0xFF` that is above 100,000 or above the bytes left; and the refusals
    /// of [`Self::read_optional_bytes`], [`Self::read_optional_string`] and
    /// [`Self::read_string`] for the script, the instructions and each tag and
    /// label.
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
