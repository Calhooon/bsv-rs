//! The transceiver's certificate calls, getHeaderForHeight and waitForAuthentication.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{
    encoding::{WireReader, WireWriter},
    result_validation::Binding,
    WalletCall, WalletWire, WalletWireTransceiver,
};
use crate::primitives::{from_base64, from_hex, to_hex};
use crate::wallet::{
    AcquireCertificateArgs, AcquisitionProtocol, GetHeaderArgs, GetHeaderResult, KeyringRevealer,
    ListCertificatesArgs, ListCertificatesResult, ProveCertificateArgs, ProveCertificateResult,
    RelinquishCertificateArgs, RelinquishCertificateResult, WalletCertificate,
};
use crate::Error;

impl<T: WalletWire> WalletWireTransceiver<T> {
    // =========================================================================
    // Certificate methods
    // =========================================================================

    /// Acquires a certificate.
    ///
    /// # Errors
    ///
    /// Before a byte is sent: [`Error::WalletError`] for a field named
    /// `__proto__`, `constructor` or `prototype`, a type, serial number or
    /// keyring value that is not base64, a direct acquisition without its
    /// serial number or signature, an issuance without its certifier URL, a
    /// revocation outpoint that is not `<txid>.<vout>`, and a
    /// `privileged_reason` over 127 bytes; [`Error::InvalidHex`] for a
    /// certifier, a signature or the revocation outpoint's txid that is not
    /// hex. Then [`Error::WalletError`] for
    /// an answer the certificate reader refuses
    /// ([`WireReader::read_wallet_certificate`]) or the reference's result
    /// rules refuse for the request sent; the call path's errors (the type's
    /// doc).
    pub async fn acquire_certificate(
        &self,
        args: AcquireCertificateArgs,
        originator: Option<&str>,
    ) -> Result<WalletCertificate, Error> {
        let binding = Binding::new("acquireCertificate", &args)?;
        let mut writer = WireWriter::new();

        // Type (base64 -> bytes)
        write_certificate_type(&mut writer, &args.certificate_type)?;

        // Certifier (hex -> bytes)
        let certifier_bytes = from_hex(&args.certifier)?;
        writer.write_bytes(&certifier_bytes);

        // Fields
        writer.write_string_map(&args.fields);

        // Privileged params
        super::write_privileged_params(
            &mut writer,
            args.privileged,
            args.privileged_reason.as_deref(),
        )?;

        // Acquisition protocol
        writer.write_u8(match args.acquisition_protocol {
            AcquisitionProtocol::Direct => 1,
            AcquisitionProtocol::Issuance => 2,
        });

        Self::write_acquisition_members(&mut writer, &args)?;

        let response = self
            .transmit(
                WalletCall::AcquireCertificate,
                originator,
                writer.as_bytes(),
            )
            .await?;

        // Parse certificate from binary
        binding.check(Self::parse_certificate_from_binary(&response)?)
    }

    /// Lists certificates.
    ///
    /// # Errors
    ///
    /// Before a byte is sent: [`Error::WalletRefusal`] of class
    /// `InvalidParameter` for a `limit` of 0 or above 10,000;
    /// [`Error::InvalidHex`] for a certifier that is not hex;
    /// [`Error::WalletError`] for a type that is not base64 and a
    /// `privileged_reason` over 127 bytes. Then [`Error::WalletError`], in the
    /// reference's words, for an answer whose total is above `u32::MAX`, that
    /// holds more certificates than `limit` (10 when absent) or than its total,
    /// whose certificate, keyring or verifier the reader refuses, or that the
    /// reference's result rules refuse for the request sent; the call path's
    /// errors (the type's doc).
    pub async fn list_certificates(
        &self,
        args: ListCertificatesArgs,
        originator: Option<&str>,
    ) -> Result<ListCertificatesResult, Error> {
        crate::wallet::validation::client::limit(args.limit)?;
        let binding = Binding::new("listCertificates", &args)?;
        let writer = list_certificates_request(&args)?;

        let response = self
            .transmit(WalletCall::ListCertificates, originator, writer.as_bytes())
            .await?;

        let mut reader = WireReader::new(&response);

        // The total of every page, then this page's entries to the end of
        // the frame (`WalletWireTransceiver.ts:1501-1550`; bsv-rs#190)
        let total_certificates = reader.read_var_int_u32("listCertificates totalCertificates")?;
        // Grow from the entries read, as the sibling page readers do
        // (`read_actions_page`, `read_outputs_page`): the declared total is the
        // wallet's, bounded only by `assert_page_count` after the page is read.
        let mut certificates = Vec::new();

        while !reader.is_empty() {
            super::require_page_capacity(certificates.len(), args.limit, "listCertificates")?;
            let cert_len = reader.read_length()?;
            let cert_bytes = reader.read_bytes(cert_len)?;
            let certificate = Self::parse_certificate_from_binary(cert_bytes)?;

            let keyring = read_listed_keyring(&mut reader)?;

            let verifier = read_listed_verifier(&mut reader)?;

            certificates.push(crate::wallet::CertificateResult {
                certificate,
                keyring,
                verifier,
            });
        }
        super::assert_page_count(
            certificates.len(),
            total_certificates.into(),
            "listCertificates",
        )?;

        binding.check(ListCertificatesResult {
            total_certificates,
            certificates,
        })
    }

    /// Proves a certificate.
    ///
    /// # Errors
    ///
    /// Before a byte is sent: [`Error::WalletRefusal`] of class
    /// `InvalidParameter` for an unsafe field name; [`Error::WalletError`] for
    /// a type or serial number that is not base64, a revocation outpoint that
    /// is not `<txid>.<vout>` and a `privileged_reason` over 127 bytes;
    /// [`Error::InvalidHex`] for a subject, certifier, signature, verifier or
    /// revocation outpoint's txid that is not hex. Then [`Error::WalletError`], in the transceiver's
    /// words, for an answer whose keyring the reader refuses or that the
    /// reference's result rules refuse for the request sent; the call path's
    /// errors (the type's doc).
    pub async fn prove_certificate(
        &self,
        args: ProveCertificateArgs,
        originator: Option<&str>,
    ) -> Result<ProveCertificateResult, Error> {
        crate::wallet::validation::client::prove_certificate(&args)?;
        let binding = Binding::new("proveCertificate", &args)?;
        let writer = prove_certificate_request(&args)?;

        let response = self
            .transmit(WalletCall::ProveCertificate, originator, writer.as_bytes())
            .await?;

        let mut reader = WireReader::new(&response);

        let keyring_for_verifier = reader
            .read_counted_wire_record("proveCertificate keyring", WireReader::read_base64_value)?;

        binding.check(ProveCertificateResult {
            keyring_for_verifier,
            certificate: None,
            verifier: None,
        })
    }

    /// Relinquishes a certificate.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`] for a type or serial number that is not base64
    /// and [`Error::InvalidHex`] for a certifier that is not hex, before a byte
    /// is sent; the call path's errors (the type's doc).
    pub async fn relinquish_certificate(
        &self,
        args: RelinquishCertificateArgs,
        originator: Option<&str>,
    ) -> Result<RelinquishCertificateResult, Error> {
        let mut writer = WireWriter::new();

        // Type
        write_certificate_type(&mut writer, &args.certificate_type)?;

        // Serial number
        let serial_bytes = from_base64(&args.serial_number)
            .map_err(|e| Error::WalletError(format!("invalid serial_number base64: {e}")))?;
        writer.write_bytes(&serial_bytes);

        // Certifier
        let certifier_bytes = from_hex(&args.certifier)?;
        writer.write_bytes(&certifier_bytes);

        self.transmit(
            WalletCall::RelinquishCertificate,
            originator,
            writer.as_bytes(),
        )
        .await?;

        Ok(RelinquishCertificateResult { relinquished: true })
    }

    // =========================================================================
    // Chain methods
    // =========================================================================

    /// Gets a block header for a given height.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for an answer that is
    /// not 80 bytes; the call path's errors (the type's doc).
    pub async fn get_header(
        &self,
        args: GetHeaderArgs,
        originator: Option<&str>,
    ) -> Result<GetHeaderResult, Error> {
        let mut writer = WireWriter::new();
        writer.write_var_int(u64::from(args.height));

        let response = self
            .transmit(
                WalletCall::GetHeaderForHeight,
                originator,
                writer.as_bytes(),
            )
            .await?;
        // `WalletWireTransceiver.ts:1903`: exactly 80 bytes (bsv-rs#183)
        super::require_response_length(&response, 80, "getHeaderForHeight")?;
        Ok(GetHeaderResult {
            header: to_hex(&response),
        })
    }

    /// Waits for authentication.
    ///
    /// # Errors
    ///
    /// [`Error::WalletError`], in the reference's words, for an answer that is
    /// not empty; the call path's errors (the type's doc).
    pub async fn wait_for_authentication(&self, originator: Option<&str>) -> Result<bool, Error> {
        let response = self
            .transmit(WalletCall::WaitForAuthentication, originator, &[])
            .await?;
        // Nothing after the error byte (`WalletWireTransceiver.ts:1870-1872`; #197)
        super::require_response_length(&response, 0, "waitForAuthentication")?;
        Ok(true)
    }

    // =========================================================================
    // Helper methods
    // =========================================================================

    /// Parses a certificate as `Certificate.fromBinary` does
    /// (`WireReader::read_wallet_certificate`, bsv-rs#183).
    fn parse_certificate_from_binary(data: &[u8]) -> Result<WalletCertificate, Error> {
        WireReader::new(data).read_wallet_certificate()
    }

    /// Writes acquireCertificate's members after the protocol byte: a direct acquisition's
    /// serial number, revocation outpoint, signature, keyring revealer and keyring for the
    /// subject, or an issuance's certifier URL.
    fn write_acquisition_members(
        writer: &mut WireWriter,
        args: &AcquireCertificateArgs,
    ) -> Result<(), Error> {
        if args.acquisition_protocol == AcquisitionProtocol::Direct {
            // Serial number
            if let Some(serial) = &args.serial_number {
                let serial_bytes = from_base64(serial).map_err(|e| {
                    Error::WalletError(format!("invalid serial_number base64: {e}"))
                })?;
                writer.write_bytes(&serial_bytes);
            } else {
                return Err(Error::WalletError(
                    "serial_number required for direct acquisition".to_string(),
                ));
            }

            write_revocation_signature_and_revealer(writer, args)?;

            // Keyring for subject
            if let Some(keyring) = &args.keyring_for_subject {
                writer.write_var_int(keyring.len() as u64);
                for (key, value) in keyring {
                    writer.write_string(key);
                    let value_bytes = from_base64(value).map_err(|e| {
                        Error::WalletError(format!("invalid keyring value base64: {e}"))
                    })?;
                    writer.write_var_int(value_bytes.len() as u64);
                    writer.write_bytes(&value_bytes);
                }
            } else {
                writer.write_var_int(0);
            }
        } else {
            // Issuance - certifier URL
            if let Some(url) = &args.certifier_url {
                writer.write_string(url);
            } else {
                return Err(Error::WalletError(
                    "certifier_url required for issuance acquisition".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Writes a direct acquisition's revocation outpoint, signature and keyring revealer.
fn write_revocation_signature_and_revealer(
    writer: &mut WireWriter,
    args: &AcquireCertificateArgs,
) -> Result<(), Error> {
    // Revocation outpoint
    if let Some(outpoint) = &args.revocation_outpoint {
        writer.write_outpoint_string(outpoint)?;
    } else {
        // Empty outpoint
        writer.write_bytes(&[0u8; 32]);
        writer.write_var_int(0);
    }

    // Signature
    if let Some(sig) = &args.signature {
        let sig_bytes = from_hex(sig)?;
        writer.write_var_int(sig_bytes.len() as u64);
        writer.write_bytes(&sig_bytes);
    } else {
        return Err(Error::WalletError(
            "signature required for direct acquisition".to_string(),
        ));
    }

    // Keyring revealer
    if let Some(revealer) = &args.keyring_revealer {
        match revealer {
            KeyringRevealer::Certifier => {
                writer.write_u8(11);
            }
            KeyringRevealer::PublicKey(pk) => {
                writer.write_bytes(&pk.to_compressed());
            }
        }
    } else {
        writer.write_u8(11); // Default to certifier
    }
    Ok(())
}

/// Writes listCertificates' request: the certifiers, types, limit, offset and privileged pair.
fn list_certificates_request(args: &ListCertificatesArgs) -> Result<WireWriter, Error> {
    let mut writer = WireWriter::new();

    // Certifiers
    writer.write_var_int(args.certifiers.len() as u64);
    for certifier in &args.certifiers {
        let bytes = from_hex(certifier)?;
        writer.write_bytes(&bytes);
    }

    // Types
    writer.write_var_int(args.types.len() as u64);
    for cert_type in &args.types {
        let bytes = from_base64(cert_type)
            .map_err(|e| Error::WalletError(format!("invalid certificate type base64: {e}")))?;
        writer.write_bytes(&bytes);
    }

    // Limit and offset
    writer.write_page(args.limit, args.offset);

    // Privileged params
    super::write_privileged_params(
        &mut writer,
        args.privileged,
        args.privileged_reason.as_deref(),
    )?;
    Ok(writer)
}

/// Reads a listed certificate's keyring behind its presence flag.
fn read_listed_keyring(
    reader: &mut WireReader<'_>,
) -> Result<Option<crate::primitives::SeededIndexMap<String, String>>, Error> {
    // Keyring (`WalletWireTransceiver.ts:1513-1531` at `ts-stack@edf6e03`)
    let keyring =
        if reader.read_boolean_flag("listCertificates keyring present")? {
            Some(reader.read_counted_wire_record(
                "listCertificates keyring",
                WireReader::read_base64_value,
            )?)
        } else {
            None
        };
    Ok(keyring)
}

/// Reads a listed certificate's verifier.
fn read_listed_verifier(reader: &mut WireReader<'_>) -> Result<Option<String>, Error> {
    // Verifier: absent (length 0) or a 33-byte compressed key, as hex
    // (`:1533-1542`)
    let verifier = match reader.read_var_int_num_strict_u64()? {
        0 => None,
        33 => Some(reader.read_compressed_key("listCertificates verifier")?),
        n => {
            return Err(Error::WalletError(format!(
                "Invalid listCertificates verifier length: expected 33 bytes, received {n}"
            )))
        }
    };
    Ok(verifier)
}

/// Writes proveCertificate's request: the certificate, the fields to reveal, the verifier and
/// the privileged pair.
fn prove_certificate_request(args: &ProveCertificateArgs) -> Result<WireWriter, Error> {
    let mut writer = WireWriter::new();

    // Certificate type
    write_certificate_type(&mut writer, &args.certificate.certificate_type)?;

    // Subject
    let subject_bytes = from_hex(&args.certificate.subject)?;
    writer.write_bytes(&subject_bytes);

    // Serial number
    let serial_bytes = from_base64(&args.certificate.serial_number)
        .map_err(|e| Error::WalletError(format!("invalid serial_number base64: {e}")))?;
    writer.write_bytes(&serial_bytes);

    // Certifier
    let certifier_bytes = from_hex(&args.certificate.certifier)?;
    writer.write_bytes(&certifier_bytes);

    // Revocation outpoint
    writer.write_outpoint_string(&args.certificate.revocation_outpoint)?;

    // Signature
    let sig_bytes = from_hex(&args.certificate.signature)?;
    writer.write_var_int(sig_bytes.len() as u64);
    writer.write_bytes(&sig_bytes);

    // Fields
    writer.write_string_map(&args.certificate.fields);

    // Fields to reveal
    writer.write_string_array(&args.fields_to_reveal);

    // Verifier
    let verifier_bytes = from_hex(&args.verifier)?;
    writer.write_bytes(&verifier_bytes);

    // Privileged params
    super::write_privileged_params(
        &mut writer,
        args.privileged,
        args.privileged_reason.as_deref(),
    )?;
    Ok(writer)
}

/// The certificate type of acquireCertificate, relinquishCertificate and
/// proveCertificate: its base64 read to bytes and written as they are, with no
/// length before them.
fn write_certificate_type(writer: &mut WireWriter, certificate_type: &str) -> Result<(), Error> {
    let type_bytes = from_base64(certificate_type)
        .map_err(|e| Error::WalletError(format!("invalid certificate_type base64: {e}")))?;
    writer.write_bytes(&type_bytes);
    Ok(())
}
