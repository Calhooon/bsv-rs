//! The identity client's lookup doors and the two `ls_identity` parsers they read answers through.

use super::{
    badge, decode_token, door_args, once, record, trust, Certificate, Contact, DisplayableIdentity,
    IdentityClient, IdentityQuery, IdentityResolutionResult, LookupAnswer, LookupQuestion,
    OutputListItem, ProtoWallet, Result, RevealedCertificate, SeededHashMap, SeededIndexMap,
    VerifiableCertificate, WalletInterface, DEFAULT_SOCIALCERT_CERTIFIER,
};

impl<W: WalletInterface + Clone> IdentityClient<W> {
    // =========================================================================
    // Resolution Methods
    // =========================================================================

    /// Resolve the identities of an identity key.
    ///
    /// Reads every output of the `ls_identity` answer in order before it
    /// answers, passing over one it skips (#737), keeps only certificates
    /// whose subject is `identity_key` (compared lower-cased, the reference's
    /// `filterCertificatesByIdentityKey`), and returns every one's
    /// displayable identity in the reference wallet's trust order: one per
    /// type, serial number and certifier, the most trusted certifier's ahead,
    /// ties in the answer's order (`client_trust.rs`), as the reference's
    /// `resolveByIdentityKey` returns its list (`IdentityClient.ts:559-591`).
    /// An answer with none admitted is the empty list. The trust is each
    /// certificate's `certifier_info.trust`; this crate holds no trust
    /// settings, so no certifier is dropped as untrusted (#737, the list).
    ///
    /// If `override_with_contacts` is true, a stored contact of the key
    /// answers alone, before any lookup; over a cold contacts cache the
    /// wallet's basket is loaded for it, and a failed listing is the
    /// caller's error, as the reference throws it for a boolean option
    /// (`IdentityClient.ts:331-334`, `:398` at `ts-stack@edf6e03`; #959).
    ///
    /// # Example
    /// ```rust,ignore
    /// let identities = client.resolve_by_identity_key("02abc123...", true).await?;
    /// if let Some(id) = identities.first() {
    ///     println!("Found: {}", id.name);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Fails with `Error::IdentityError("Transaction evidence: limit")` when any lookup output's evidence exceeds the reference's limits (#730), before or after an admitted one (#737); an output whose evidence the check refuses as invalid is skipped.
    /// Refuses, before any host is asked, a key the wallet's `validateDiscoverByIdentityKeyArgs` refuses (`validationHelpers.ts:1535-1546` at `ts-stack@edf6e03`; `Error::WalletRefusal`, class `InvalidParameter`, in its words); with `override_with_contacts`, ahead of that a key the contacts manager's `validateIdentityKey` refuses (`ContactsManager.ts:83-94`, `Error::IdentityError` in its words), as `getContacts` judges it ahead of the wallet (`IdentityClient.ts:575`). The question carries the text as given; the subject is compared with the key it names, so a space-padded key keeps its subject's certificates (`Wallet.ts:1004`, `:1012`; #818b).
    ///
    /// The lookup's own errors (`Error::OverlayError` when no competent host
    /// is found or every host is backing off) and a failed cold contacts
    /// listing are returned as they came; a host's failure is recorded
    /// against it, its outputs left out. An output whose evidence passes the
    /// configured parse budget is `Error::BeefResourceLimit`, and an admitted
    /// record `parse_identity` refuses is `Error::IdentityError`.
    pub async fn resolve_by_identity_key(
        &self,
        identity_key: &str,
        override_with_contacts: bool,
    ) -> Result<Vec<DisplayableIdentity>> {
        if override_with_contacts {
            // The contact read's own rule ahead of it (`IdentityClient.ts:575`, #818b)
            door_args::contact_key(identity_key)?;
            // A failed cold listing is the caller's error, as the reference
            // throws it for a boolean option (`IdentityClient.ts:331-334`,
            // `:398`; #959's fold)
            if let Some(contact) = self.contacts_manager.get_contact(identity_key).await? {
                return Ok(vec![contact.to_displayable_identity()]);
            }
        }
        // The wallet door's check before any host is asked (#818b)
        let asked = door_args::identity_key(identity_key)?;
        let question = LookupQuestion::new(
            "ls_identity",
            serde_json::json!({
                "identityKey": identity_key,
                "certifiers": [DEFAULT_SOCIALCERT_CERTIFIER]
            }),
        );
        // Every output parsed before the answer (identityUtils.ts:671-707),
        // the asked subject's kept (:247-255), the trust step's order (:313-382)
        let LookupAnswer::OutputList { outputs } = self.resolver.query(&question, None).await?
        else {
            return Ok(Vec::new());
        };
        let mut certificates = self.revealed_of(&outputs).await?;
        certificates.retain(|cert| cert.certificate.subject() == &asked);
        // A record the reference refuses is refused for the whole call, as
        // `#parseResults` throws (`IdentityClient.ts:1001-1002`).
        trust::ordered_by_trust(certificates)
            .iter()
            .map(Self::parse_revealed)
            .collect()
    }

    /// Resolve identities by attribute values.
    ///
    /// Finds identities that have revealed matching attribute values.
    ///
    /// If `override_with_contacts` is true (default), results will be substituted
    /// with matching contacts where identity keys match.
    ///
    /// # Arguments
    /// * `attributes` - Map of attribute name to value (e.g., {"email": "user@example.com"})
    /// * `override_with_contacts` - Whether to substitute contacts for matching identities (default: true)
    ///
    /// # Example
    /// ```rust,ignore
    /// let mut attrs = IndexMap::new();
    /// attrs.insert("email".to_string(), "user@example.com".to_string());
    /// let identities = client.resolve_by_attributes(attrs, true).await?;
    /// ```
    ///
    /// Only certificates whose decrypted fields match the map sent are kept
    /// (#751), the reference wallet's `filterCertificatesByAttributes`
    /// (`identityUtils.ts:140-293` at `ts-stack@edf6e03`, `Wallet.ts:1078`):
    /// a lone attribute is sent and judged as `any`, the overlay's
    /// all-fields search; an empty map keeps nothing.
    ///
    /// # Errors
    ///
    /// Fails with `Error::IdentityError("Transaction evidence: limit")` when a lookup output's evidence exceeds the reference's limits (#730); an output whose evidence the check refuses as invalid is skipped.
    /// Refuses, before the contacts load and any host is asked, a map the wallet's `validateDiscoverByAttributesArgs` refuses (`validationHelpers.ts:1555-1587` at `ts-stack@edf6e03`: at most 100000 names, none unsafe, 1 to 32, each name 1 to 50 bytes and value 1 to 500 in `Object.keys` order; `Error::WalletRefusal`, class `InvalidParameter`, in its words; #818b).
    ///
    /// The lookup's own errors (`Error::OverlayError` when no competent host
    /// is found or every host is backing off) are returned as they came; a
    /// host's failure is recorded against it, its outputs left out. An output
    /// whose evidence passes the configured parse budget is
    /// `Error::BeefResourceLimit`, and a kept record `parse_identity` refuses
    /// is `Error::IdentityError`.
    pub async fn resolve_by_attributes(
        &self,
        attributes: impl IntoIterator<Item = (String, String)>,
        override_with_contacts: bool,
    ) -> Result<Vec<DisplayableIdentity>> {
        #[derive(serde::Serialize)]
        struct Query<'a> {
            attributes: &'a SeededIndexMap<String, String>,
            certifiers: [&'static str; 1],
        }

        let attributes: SeededIndexMap<String, String> = attributes.into_iter().collect();
        // The wallet door's check on the map as given, before anything (#818b)
        door_args::attributes(&attributes)?;
        // Load contacts in parallel if override is enabled
        let contacts_map: SeededHashMap<String, Contact> = if override_with_contacts {
            self.contacts_manager
                .list_contacts()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|c| (c.identity_key.clone(), c))
                .collect()
        } else {
            SeededHashMap::default()
        };

        let attributes = Self::sent_attributes(attributes);
        let query = Query {
            attributes: &attributes,
            certifiers: [DEFAULT_SOCIALCERT_CERTIFIER],
        };
        let answer = self
            .resolver
            .query_ordered("ls_identity", &query, None)
            .await?;

        match answer {
            LookupAnswer::OutputList { outputs } => {
                let mut identities = Vec::new();

                for output in &outputs {
                    if let Some(cert) = self.parse_output_to_certificate(output).await? {
                        // The map sent judged on the answer, as `discoverByAttributes` does (#751)
                        if !super::client_attributes::keeps(&attributes, &cert.decrypted_fields) {
                            continue;
                        }
                        let subject = cert.subject_hex();

                        // Check if we have a contact for this identity key
                        if let Some(contact) = contacts_map.get(&subject) {
                            identities.push(contact.to_displayable_identity());
                        } else {
                            identities.push(Self::parse_revealed(&cert)?);
                        }
                    }
                }

                Ok(identities)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// The attributes `resolve_by_attributes` sends: a lone attribute under
    /// the overlay's `any` name, several as given.
    fn sent_attributes(
        attributes: SeededIndexMap<String, String>,
    ) -> SeededIndexMap<String, String> {
        // A single attribute uses the "any" matcher; several are sent in insertion order (#394)
        let attributes = match attributes.values().next() {
            Some(value) if attributes.len() == 1 => once(("any".into(), value.clone())).collect(),
            _ => attributes,
        };
        attributes
    }

    /// Discover all certificates for an identity.
    ///
    /// Returns the certificates the identity has revealed: every output of
    /// the lookup answer parsed in order, a skipped one passed over, and only
    /// certificates whose subject is the key `identity_key` names kept (the
    /// validated key since #818b, the rule [`Self::resolve_by_identity_key`] carries from
    /// the reference's `filterCertificatesByIdentityKey`; this door is the
    /// BRC-100 wallet's `discoverByIdentityKey`, whose trust step and page
    /// are not ported, #739; its argument check is, #818b).
    ///
    /// The question is `{ identityKey }`, the key the reference overlay's
    /// `ls_identity` allowlist admits (`IdentityLookupService.ts:74-82` at
    /// `ts-stack@edf6e03`); until #754 it carried `certificatesOnly: true`,
    /// a key that allowlist refuses for the whole question. The reference
    /// wallet adds `certifiers`, its trust settings' keys (`Wallet.ts:992,1004`);
    /// with no trust settings here, no certifier is named: the certifier
    /// narrowing is the wallet door's, by its trust settings, above this one,
    /// and the overlay answers the subject's certificates of every certifier,
    /// at most its default page of 10 (`IdentityLookupService.ts:83`),
    /// unpaged here.
    ///
    /// # Arguments
    /// * `identity_key` - The hex-encoded public key to look up
    ///
    /// # Errors
    ///
    /// Fails with `Error::IdentityError("Transaction evidence: limit")` when a lookup output's evidence exceeds the reference's limits (#730); an output whose evidence the check refuses as invalid is skipped.
    /// Refuses, before any host is asked, a key the wallet's `validateDiscoverByIdentityKeyArgs` refuses (`validationHelpers.ts:1535-1546` at `ts-stack@edf6e03`; `Error::WalletRefusal`, class `InvalidParameter`, in its words); the question carries the text as given, the subject compared with the key it names (`Wallet.ts:1004`, `:1012`; #818b).
    ///
    /// The lookup's own errors (`Error::OverlayError` when no competent host
    /// is found or every host is backing off) are returned as they came; a
    /// host's failure is recorded against it, its outputs left out. An output
    /// whose evidence passes the configured parse budget is
    /// `Error::BeefResourceLimit`.
    pub async fn discover_certificates(
        &self,
        identity_key: &str,
    ) -> Result<Vec<VerifiableCertificate>> {
        let asked = door_args::identity_key(identity_key)?;
        // The key alone, as the reference overlay admits it (#754), as given
        let query = serde_json::json!({ "identityKey": identity_key });
        self.discover_of_subject(&asked, query).await
    }

    /// Discover certificates of a specific type.
    ///
    /// Keeps only certificates whose subject is `identity_key`, as
    /// [`Self::discover_certificates`] does (#739), and of those only the
    /// ones whose type is `cert_type` (#744): the type is sent in the
    /// `ls_identity` query and checked again on each certificate read, its
    /// canonical base64 text compared exactly with the asked text, so a host
    /// answering with another type's certificate is not believed. The
    /// reference has no by-type door (`DiscoverByIdentityKeyArgs` carries no
    /// type at `ts-stack@edf6e03`): this crate's own rule. The question is
    /// `{ identityKey, certificateTypes: [cert_type] }`, the keys the
    /// reference overlay's `ls_identity` allowlist admits and its by-type
    /// branch reads together (`IdentityLookupService.ts:74-82,136-143`); until
    /// #752 the type went as `certificateType`, a key that allowlist refuses.
    ///
    /// # Arguments
    /// * `identity_key` - The hex-encoded public key to look up
    /// * `cert_type` - The certificate type ID (base64 of 32 bytes, canonical)
    ///
    /// # Errors
    ///
    /// Fails with `Error::IdentityError("Transaction evidence: limit")` when a lookup output's evidence exceeds the reference's limits (#730); an output whose evidence the check refuses as invalid is skipped.
    /// Refuses, before any host is asked, a key the wallet's `validateDiscoverByIdentityKeyArgs` refuses (`validationHelpers.ts:1535-1546`; `Error::WalletRefusal`, class `InvalidParameter`, its words) and then a type `query` refuses (`certificateTypes[0]`, the overlay's words, this crate's own rule) (#818b).
    ///
    /// The type's refusal is `Error::IdentityError`. The lookup's own errors
    /// (`Error::OverlayError` when no competent host is found or every host
    /// is backing off) are returned as they came; a host's failure is
    /// recorded against it, its outputs left out. An output whose evidence
    /// passes the configured parse budget is `Error::BeefResourceLimit`.
    pub async fn discover_certificates_by_type(
        &self,
        identity_key: &str,
        cert_type: &str,
    ) -> Result<Vec<VerifiableCertificate>> {
        // The key, then the type by the overlay's rule (#818b)
        let asked = door_args::identity_key(identity_key)?;
        door_args::certificate_type(cert_type)?;
        // The type as the reference overlay reads it: `certificateTypes`, an
        // array, beside `identityKey` (#752)
        let query =
            serde_json::json!({ "identityKey": identity_key, "certificateTypes": [cert_type] });
        let mut certificates = self.discover_of_subject(&asked, query).await?;
        // Every output parsed and the subject filtered, then only the asked
        // type's (#744): the token's type text is canonical base64 of 32
        // bytes (#553), so its re-encoding is the token's own text
        certificates.retain(|cert| cert.type_base64() == cert_type);
        Ok(certificates)
    }

    /// The two `discover_*` doors' walk: every output parsed in order, a
    /// limit anywhere the call's refusal (#730), then only the asked
    /// subject's certificates (#739).
    async fn discover_of_subject(
        &self,
        asked: &crate::primitives::PublicKey,
        query: serde_json::Value,
    ) -> Result<Vec<VerifiableCertificate>> {
        let question = LookupQuestion::new("ls_identity", query);
        let LookupAnswer::OutputList { outputs } = self.resolver.query(&question, None).await?
        else {
            return Ok(Vec::new());
        };
        let mut certificates = Vec::new();
        for output in &outputs {
            if let Some(cert) = self.parse_output_to_verifiable_certificate(output).await? {
                certificates.push(cert);
            }
        }
        certificates.retain(|cert| cert.subject() == asked);
        Ok(certificates)
    }

    /// Query identities with complex filters.
    ///
    /// Every output of the `ls_identity` answer is parsed in order (a skipped
    /// one passed over, a limit anywhere the call's refusal), then only the
    /// certificates the question asked for are kept (#746), as the two
    /// `discover_*` doors keep theirs (#739, #744): with `identity_key` set,
    /// the subject's (lower-cased on both sides, `is_asked_subject`, where the
    /// by-key doors compare with the validated key since #818b); with
    /// `certificate_type` set, the type's (the canonical base64 text,
    /// `type_base64()`, compared exactly with the asked text); with
    /// `certifier` set, the certifier's (the certificate's certifier key,
    /// lower-cased hex, against the asked text lower-cased). A field the
    /// question does not carry filters nothing: with `certifier` unset the
    /// lookup asks the default SocialCert certifier, but a certificate of
    /// another certifier is not dropped. With `attributes` set, the
    /// certificates whose decrypted fields match them (#751), as the
    /// reference wallet's `filterCertificatesByAttributes` judges them
    /// (`identityUtils.ts:140-293`); `limit` and `offset` page the overlay's
    /// answer before that filter: a short page is not its end. A
    /// `certificate_type` is sent as
    /// `certificateTypes: [type]`, the key and shape the reference overlay's
    /// `ls_identity` allowlist admits (`IdentityLookupService.ts:74-82`; that
    /// overlay reads the types only beside `identityKey` and with no
    /// `attributes` or `serialNumber` in the question, `:130-136`), where
    /// until #752 it went as `certificateType`. The door has no reference counterpart
    /// (`IdentityClient.ts`'s lookups are `resolveByIdentityKey` and
    /// `resolveByAttributes`): this crate's own rule.
    ///
    /// # Arguments
    /// * `query` - The query parameters
    ///
    /// # Errors
    ///
    /// Fails with `Error::IdentityError("Invalid lookup query: ...")`, nothing
    /// sent, for a question the reference overlay refuses whole (#756): a
    /// `limit` outside 1 to 100, an `offset` above 100000, an `identity_key`
    /// or `certifier` that is no `02`/`03` key of 64 hex digits on the curve,
    /// a `certificate_type` that is not base64 of 32 bytes (1 to 44 bytes, then
    /// `validateBase64String`), `attributes` of 0 or more than 32 fields, a
    /// name over 50 bytes or with `.`, `$` or NUL or one of `__proto__`,
    /// `constructor`, `prototype`, a value over 500 bytes.
    ///
    /// Fails with `Error::IdentityError("Transaction evidence: limit")` when a lookup output's evidence exceeds the reference's limits (#730); an output whose evidence the check refuses as invalid is skipped.
    ///
    /// The lookup's own errors (`Error::OverlayError` when no competent host
    /// is found or every host is backing off) are returned as they came; a
    /// host's failure is recorded against it, its outputs left out. An output
    /// whose evidence passes the configured parse budget is
    /// `Error::BeefResourceLimit`, and a kept record `parse_identity` refuses
    /// is `Error::IdentityError`.
    pub async fn query(&self, query: IdentityQuery) -> Result<Vec<IdentityResolutionResult>> {
        // The question's members in the order a `Value` writes them (sorted),
        // the attributes in insertion order, as `resolve_by_attributes` sends
        // its own (#394): the overlay walks them as `JSON.parse` holds that
        // text, the order `query_bounds::check` judges them in (#751's fold)
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Question<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            attributes: Option<&'a SeededIndexMap<String, String>>,
            #[serde(skip_serializing_if = "Option::is_none")]
            certificate_types: Option<[&'a str; 1]>,
            certifiers: [&'a str; 1],
            #[serde(skip_serializing_if = "Option::is_none")]
            identity_key: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            limit: Option<u32>,
            #[serde(skip_serializing_if = "Option::is_none")]
            offset: Option<u32>,
        }
        super::query_bounds::check(&query)?;
        let question = Question {
            attributes: query.attributes.as_ref(),
            certificate_types: query.certificate_type.as_deref().map(|t| [t]),
            certifiers: [query
                .certifier
                .as_deref()
                .unwrap_or(DEFAULT_SOCIALCERT_CERTIFIER)],
            identity_key: query.identity_key.as_deref(),
            limit: query.limit,
            offset: query.offset,
        };
        let LookupAnswer::OutputList { outputs } = self
            .resolver
            .query_ordered("ls_identity", &question, None)
            .await?
        else {
            return Ok(Vec::new());
        };
        let mut certificates = self.revealed_of(&outputs).await?;
        // Every output parsed, then only what the question asked for (#746, #751)
        certificates.retain(|cert| super::client_attributes::is_asked(cert, &query));
        certificates
            .into_iter()
            .map(|cert| {
                Ok(IdentityResolutionResult {
                    identity: Self::parse_revealed(&cert)?,
                    certificates: vec![cert.certificate],
                })
            })
            .collect()
    }

    // =========================================================================
    // Helper Methods
    // =========================================================================

    /// Every output of an `ls_identity` answer parsed in order by
    /// `parse_output_to_certificate`, a skipped one passed over, a limit
    /// anywhere the call's refusal (#730, #737, #746).
    async fn revealed_of(&self, outputs: &[OutputListItem]) -> Result<Vec<RevealedCertificate>> {
        let mut certificates = Vec::new();
        for output in outputs {
            if let Some(cert) = self.parse_output_to_certificate(output).await? {
                certificates.push(cert);
            }
        }
        Ok(certificates)
    }

    /// Parse a lookup output into an `IdentityCertificate`.
    ///
    /// This method:
    /// 1. Parses BEEF to get the transaction
    /// 2. Decodes PushDrop from the locking script
    /// 3. Parses certificate JSON from the first PushDrop field
    /// 4. Creates a `VerifiableCertificate` with the keyring
    /// 5. Decrypts fields using the 'anyone' wallet
    /// 6. Verifies the certificate signature
    pub(super) async fn parse_output_to_certificate(
        &self,
        output: &OutputListItem,
    ) -> Result<Option<RevealedCertificate>> {
        // Steps 1 to 4: the admitted output's authenticated record, or skipped
        let Some(record) = self.authenticated_record(output)? else {
            return Ok(None);
        };

        // Steps 5 to 7: the certificate, its keyring and its signature
        // verified, or skipped
        let Some(mut verifiable_cert) = Self::verified_certificate(record) else {
            return Ok(None); // Signature verification failed
        };

        // Step 8: Decrypt fields using 'anyone' wallet
        let anyone_wallet = ProtoWallet::anyone();
        let originator = self.originator();

        let decrypted_fields: SeededIndexMap<String, String> = verifiable_cert
            .decrypt_fields(&anyone_wallet, None, None, originator)
            .await
            .unwrap_or_default();

        // Step 9: name the SocialCert certifier only when the verified
        // certificate's certifier IS the anchored key (Step 7's verify() has
        // shown it signed, so an author cannot name it without its key); every
        // other record carries no vouching label, the neutral default (#1118s).
        let certifier_info = badge::certifier_info_for(&verifiable_cert.certifier().to_hex());

        // Step 10: Create and return the revealed certificate
        Ok(Some(RevealedCertificate {
            certificate: verifiable_cert,
            certifier_info,
            decrypted_fields,
        }))
    }

    /// Steps 1 to 4 of `parse_output_to_certificate`: the output's record
    /// once its evidence is admitted, its token decoded, its record read and
    /// the token authenticated as the subject's; `None` where any skips it.
    fn authenticated_record(&self, output: &OutputListItem) -> Result<Option<record::Record>> {
        // Step 1: The BEEF's subject (#721) under the reference's evidence
        // check, a refused one skipped, a limit the discovery's refusal
        // (TransactionEvidence.ts:93-201, identityUtils.ts:600-634, #730)
        let Some(tx) = super::evidence::admit(
            output,
            &self.hint_contradictions,
            &self.config.beef_parse_budget,
        )?
        else {
            return Ok(None);
        };

        // Step 2: Get the output at the specified index
        let Some(tx_output) = tx.outputs().get(output.output_index as usize) else {
            return Ok(None); // Output index out of range
        };

        // Step 3: Decode lock-before alone, as IdentityClient.ts:773 does (#537)
        let Some(pushdrop) = decode_token(&tx_output.locking_script) else {
            return Ok(None); // Failed to decode PushDrop
        };

        // Step 4: The toolbox's record checks and byte bounds, or skipped (#553)
        let Some(record) = record::read(&pushdrop.fields) else {
            return Ok(None);
        };
        // The subject's signed revelation, or skipped (#544)
        if !self.is_authenticated_token(&tx_output.locking_script, &pushdrop, &record.subject) {
            return Ok(None);
        }

        Ok(Some(record))
    }

    /// Steps 5 to 7 of `parse_output_to_certificate`: the record's
    /// certificate with its keyring, once its signature verifies; `None`
    /// where it does not.
    fn verified_certificate(record: record::Record) -> Option<VerifiableCertificate> {
        // Step 5: The certificate, each field held as its base64 text, as
        // BRC-52 signs it (#261), in the order of the token's text (#394)
        let mut certificate = Certificate::new(
            record.cert_type,
            record.serial_number,
            record.subject,
            record.certifier,
        );
        certificate.revocation_outpoint = record.revocation_outpoint;
        certificate.set_fields(record.maps.fields);
        certificate.signature = record.signature;

        // Step 6: Parse the keyring from JSON, each entry held as its base64
        // text and decoded only where the wallet decrypts (#268)
        let keyring = record.maps.keyring;

        // Create the verifiable certificate with the keyring
        let verifiable_cert = VerifiableCertificate::new(certificate, keyring);

        // Step 7: Verify the certificate signature
        match verifiable_cert.verify() {
            Ok(true) => Some(verifiable_cert),
            Ok(false) | Err(_) => None, // Signature verification failed
        }
    }

    /// Parse a lookup output into a `VerifiableCertificate`.
    ///
    /// This is a simpler version of `parse_output_to_certificate` that returns
    /// just the `VerifiableCertificate` without decrypting fields or adding certifier info.
    pub(super) async fn parse_output_to_verifiable_certificate(
        &self,
        output: &OutputListItem,
    ) -> Result<Option<VerifiableCertificate>> {
        // Steps 1 to 4: the admitted output's authenticated record, or skipped
        let Some(record) = self.authenticated_record(output)? else {
            return Ok(None);
        };

        // Steps 5 to 7: the certificate, its keyring and its signature
        // verified, or skipped
        Ok(Self::verified_certificate(record))
    }
}
