//! The registry client's management of its own entries: listing, revoking and updating them.

use crate::primitives::to_base64;
use crate::registry::client::RegistryClient;
use crate::registry::types::{DefinitionData, DefinitionType, RegistryRecord};
use crate::registry::{authenticate, token, unlock, REGISTRANT_TOKEN_AMOUNT};
use crate::transaction::BroadcastResult;
use crate::wallet::interface::WalletInterface;
use crate::wallet::{
    CreateActionArgs, CreateActionInput, CreateActionOutput, ListOutputsArgs, Outpoint,
    OutputInclude, SignActionArgs,
};
use crate::{Error, Result};

impl<W: WalletInterface> RegistryClient<W> {
    /// The record re-derived from its own BEEF and the operator judged by the
    /// definition its output carries (`authenticateRegistryRecord`,
    /// `RegistryClient.ts:453-513`, #1075), read under the configured parse
    /// budget; the one door `revoke_own_registry_entry` and `update_definition`
    /// both authenticate through. Returns the re-derived record and the wallet's
    /// identity key the operator was judged by (the update reuses the key).
    async fn authenticated_owned(
        &self,
        record: &RegistryRecord,
    ) -> Result<(RegistryRecord, String)> {
        let authenticated =
            authenticate::authenticate_record(record, &self.config.beef_parse_budget)?;
        let identity_key = self.get_identity_key_hex().await?;
        authenticate::owned_by(&authenticated, &identity_key)?;
        Ok((authenticated, identity_key))
    }

    // =========================================================================
    // Management Methods
    // =========================================================================

    /// Lists registry entries owned by this wallet for the given definition type.
    ///
    /// This matches the Go SDK's `ListOwnRegistryEntries` method which takes
    /// a definition type parameter.
    ///
    /// Each listed output is re-derived from the listing's BEEF, as the
    /// reference's `listOwnRegistryEntries` re-derives it: an output is
    /// listed only when the BEEF carries its transaction with an output of 1
    /// satoshi at its index, the wallet's satoshis, and its locking script
    /// and definition are read from that output; any other output, and every
    /// output of a listing without a BEEF, is skipped. The listing's first
    /// 1000 outputs alone are read, as the reference reads them.
    ///
    /// Every returned record's `token.beef` is a handle to the one buffer the
    /// listing read (`Arc<[u8]>`), not a copy each.
    ///
    /// # Arguments
    ///
    /// * `definition_type` - The type of definitions to list (Basket, Protocol, or Certificate)
    ///
    /// # Returns
    ///
    /// List of registry records owned by this wallet.
    pub async fn list_own_registry_entries(
        &self,
        definition_type: DefinitionType,
    ) -> Result<Vec<RegistryRecord>> {
        let basket = definition_type.wallet_basket().to_string();

        let list_result = self
            .wallet
            .list_outputs(
                ListOutputsArgs {
                    basket,
                    include: Some(OutputInclude::EntireTransactions),
                    include_custom_instructions: Some(true),
                    include_tags: Some(true),
                    include_labels: Some(true),
                    tags: None,
                    tag_query_mode: None,
                    limit: None,
                    offset: None,
                    seek_permission: None,
                },
                self.originator(),
            )
            .await?;

        // listOwnRegistryEntries (`RegistryClient.ts:407-450`): each listed
        // output re-derived from the listing's BEEF, read once, its locking
        // script and definition the BEEF's, an output that fails skipped (#1075)
        let Some(listed) =
            authenticate::ListedBeef::read(list_result.beef, &self.config.beef_parse_budget)
        else {
            return Ok(Vec::new());
        };
        let records = list_result
            .outputs
            .iter()
            .take(authenticate::MAX_REGISTRY_RESULTS)
            .filter(|output| output.spendable)
            .filter_map(|output| {
                listed.record(
                    definition_type,
                    output.outpoint.txid,
                    output.outpoint.vout,
                    output.satoshis,
                )
            })
            .collect();

        Ok(records)
    }

    /// Revokes an existing registry entry.
    ///
    /// Spends the token to remove the definition from the registry.
    /// The reference's `removeDefinition` (`RegistryClient.ts:521-580`).
    ///
    /// The record is re-derived from its own BEEF (`TokenData::beef`), as
    /// `list_own_registry_entries` returns it: a record without one, or whose
    /// txid, output index, satoshis or locking script its BEEF's output does
    /// not carry, or whose token's operator is not this wallet's identity
    /// key, is refused as `Error::RegistryError` before any action is
    /// created, and the spend reads the definition from that output, not
    /// from the record. The check is the record's consistency with its own
    /// BEEF: no merkle proof or script of the BEEF is judged, and the output
    /// is not shown unspent.
    ///
    /// # Arguments
    ///
    /// * `record` - The registry record to revoke
    ///
    /// # Returns
    ///
    /// The overlay broadcaster's own answer, the transaction module's
    /// [`BroadcastResult`] (#843; this module's `RevokeDefinitionResult`
    /// until then): a failure the overlay answers is `Ok(Err(failure))`, as
    /// the reference returns it (`RegistryClient.ts:521-523,570-579`).
    pub async fn revoke_own_registry_entry(
        &self,
        record: &RegistryRecord,
    ) -> Result<BroadcastResult> {
        // Validate record
        // The words are kept (a caller may match them): a record's txid is a
        // `Txid` since #843, so only the locking script can be missing.
        if record.token.locking_script.is_empty() {
            return Err(Error::RegistryError(
                "Invalid registry record - missing txid or lockingScript".to_string(),
            ));
        }

        // Re-derive the record from its own BEEF and judge its operator
        // (`authenticateRegistryRecord`, `RegistryClient.ts:453-513`, `:524`; #1075).
        let (authenticated, _identity_key) = self.authenticated_owned(record).await?;
        let record = &authenticated;

        let def_type = record.get_definition_type();

        // Get item identifier for description
        let item_identifier = match &record.definition {
            DefinitionData::Basket(d) => d.basket_id.clone(),
            DefinitionData::Protocol(d) => d.name.clone(),
            DefinitionData::Certificate(d) => {
                if !d.name.is_empty() {
                    d.name.clone()
                } else {
                    d.cert_type.clone()
                }
            }
        };

        // Parse outpoint
        let txid = record.txid();

        // Create the revocation transaction (spend with no outputs)
        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description: format!("Revoke {} item: {}", def_type.as_str(), item_identifier),
                    inputs: Some(vec![CreateActionInput {
                        outpoint: Outpoint {
                            txid,
                            vout: record.output_index(),
                        },
                        unlocking_script: None,
                        unlocking_script_length: Some(74), // Estimated signature length (matches TypeScript SDK)
                        input_description: format!("Revoking {} token", def_type.as_str()),
                        sequence_number: None,
                    }]),
                    input_beef: record.token.beef.as_deref().map(<[u8]>::to_vec),
                    outputs: None, // No outputs - just spending the token
                    lock_time: None,
                    version: None,
                    labels: Some(vec![
                        "registry".to_string(),
                        "revoke".to_string(),
                        def_type.as_str().to_string(),
                    ]),
                    options: None,
                },
                self.originator(),
            )
            .await?;

        // Check for signable transaction
        if create_result.signable_transaction.is_none() {
            return Err(Error::RegistryError(
                "Failed to create signable transaction".to_string(),
            ));
        }

        // Sign the transaction
        if let Some(ref signable_tx) = create_result.signable_transaction {
            // The token's spend, unlocked as RegistryClient.ts:540-548 and :630-639 do (#548)
            let spends =
                unlock::token_spends(&self.wallet, &signable_tx.tx, record, self.originator())
                    .await?;

            let sign_result = self
                .wallet
                .sign_action(
                    SignActionArgs {
                        reference: to_base64(&signable_tx.reference),
                        spends,
                        options: None,
                    },
                    self.originator(),
                )
                .await?;

            let Some(tx_bytes) = sign_result.tx else {
                return Err(Error::RegistryError(
                    "Failed to get signed transaction".to_string(),
                ));
            };

            // Broadcast the revocation to the type's topic; the broadcaster's answer is returned
            return self.broadcast_definition(def_type, &tx_bytes).await;
        }

        Err(Error::RegistryError(
            "Failed to sign revocation transaction".to_string(),
        ))
    }

    /// Updates an existing registry entry by spending its UTXO and creating
    /// a new one with updated data in a single transaction.
    ///
    /// This matches the TypeScript SDK's `updateDefinition` method.
    ///
    /// The record is re-derived from its own BEEF (`TokenData::beef`), as
    /// `list_own_registry_entries` returns it: a record without one, or whose
    /// txid, output index, satoshis or locking script its BEEF's output does
    /// not carry, or whose token's operator is not this wallet's identity
    /// key, is refused as `Error::RegistryError` before any action is
    /// created, and the spend reads the definition from that output, not
    /// from the record. The check is the record's consistency with its own
    /// BEEF: no merkle proof or script of the BEEF is judged, and the output
    /// is not shown unspent.
    ///
    /// # Arguments
    ///
    /// * `record` - The existing registry record to update
    /// * `updated_data` - The new definition data (must be same type as record)
    ///
    /// # Returns
    ///
    /// The overlay broadcaster's own answer, the transaction module's
    /// [`BroadcastResult`] (#843; this module's `UpdateDefinitionResult`
    /// until then): a failure the overlay answers is `Ok(Err(failure))`, as
    /// the reference returns it (`RegistryClient.ts:589-592,669-677`).
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// // Get existing entry
    /// let entries = client.list_own_registry_entries(DefinitionType::Basket).await?;
    /// let record = &entries[0];
    ///
    /// // Create updated data
    /// let updated = BasketDefinitionData::new("my_basket", "Updated Basket Name")
    ///     .with_description("New description");
    ///
    /// // Update the entry
    /// let result = client.update_definition(record, updated.into()).await?;
    /// ```
    pub async fn update_definition(
        &self,
        record: &RegistryRecord,
        mut updated_data: DefinitionData,
    ) -> Result<BroadcastResult> {
        // Validate record has required fields
        // The words are kept (a caller may match them): a record's txid is a
        // `Txid` since #843, so only the locking script can be missing.
        if record.token.locking_script.is_empty() {
            return Err(Error::RegistryError(
                "Invalid registry record - missing txid or lockingScript".to_string(),
            ));
        }

        // Re-derive the record from its own BEEF and judge its operator
        // (`authenticateRegistryRecord`, `RegistryClient.ts:453-513`, `:594`; #1075).
        let (authenticated, identity_key) = self.authenticated_owned(record).await?;
        let record = &authenticated;

        // Verify the updated data matches the record type
        if record.get_definition_type() != updated_data.get_definition_type() {
            return Err(Error::RegistryError(format!(
                "Cannot change definition type from {} to {}",
                record.get_definition_type(),
                updated_data.get_definition_type()
            )));
        }

        let def_type = record.get_definition_type();

        // Get item identifier for description
        let item_identifier = match &record.definition {
            DefinitionData::Basket(d) => d.basket_id.clone(),
            DefinitionData::Protocol(d) => d.name.clone(),
            DefinitionData::Certificate(d) => {
                if !d.name.is_empty() {
                    d.name.clone()
                } else {
                    d.cert_type.clone()
                }
            }
        };

        // Set registry operator on updated data
        updated_data.set_registry_operator(identity_key.clone());

        // The data fields, signed and locked as RegistryClient.ts:620-628 does (#543)
        let fields = updated_data.to_pushdrop_fields(&identity_key)?;
        let new_locking_script =
            token::lock_definition(&self.wallet, def_type, fields, self.originator()).await?;

        // Parse outpoint
        let txid = record.txid();

        // Create the update transaction (spend old UTXO, create new one)
        let create_result = self
            .wallet
            .create_action(
                CreateActionArgs {
                    description: format!("Update {} item: {}", def_type.as_str(), item_identifier),
                    inputs: Some(vec![CreateActionInput {
                        outpoint: Outpoint {
                            txid,
                            vout: record.output_index(),
                        },
                        unlocking_script: None,
                        unlocking_script_length: Some(74), // Matches TypeScript SDK
                        input_description: format!("Updating {} token", def_type.as_str()),
                        sequence_number: None,
                    }]),
                    input_beef: record.token.beef.as_deref().map(<[u8]>::to_vec),
                    outputs: Some(vec![CreateActionOutput {
                        locking_script: new_locking_script.to_binary(),
                        satoshis: REGISTRANT_TOKEN_AMOUNT,
                        output_description: format!(
                            "Updated {} registration token",
                            def_type.as_str()
                        ),
                        basket: Some(def_type.wallet_basket().to_string()),
                        custom_instructions: None,
                        tags: None,
                    }]),
                    lock_time: None,
                    version: None,
                    labels: Some(vec![
                        "registry".to_string(),
                        "update".to_string(),
                        def_type.as_str().to_string(),
                    ]),
                    options: None,
                },
                self.originator(),
            )
            .await?;

        // Check for signable transaction
        if create_result.signable_transaction.is_none() {
            return Err(Error::RegistryError(
                "Failed to create signable transaction".to_string(),
            ));
        }

        // Sign the transaction
        if let Some(ref signable_tx) = create_result.signable_transaction {
            // The token's spend, unlocked as RegistryClient.ts:540-548 and :630-639 do (#548)
            let spends =
                unlock::token_spends(&self.wallet, &signable_tx.tx, record, self.originator())
                    .await?;

            let sign_result = self
                .wallet
                .sign_action(
                    SignActionArgs {
                        reference: to_base64(&signable_tx.reference),
                        spends,
                        options: None,
                    },
                    self.originator(),
                )
                .await?;

            let Some(tx_bytes) = sign_result.tx else {
                return Err(Error::RegistryError(
                    "Failed to get signed transaction".to_string(),
                ));
            };

            // Broadcast the update to the type's topic; the broadcaster's answer is returned
            return self.broadcast_definition(def_type, &tx_bytes).await;
        }

        Err(Error::RegistryError(
            "Failed to sign update transaction".to_string(),
        ))
    }
}
