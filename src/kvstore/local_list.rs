//! Local convenience listing, separate from single-key lookup authentication.
use super::LocalKVStore;
use crate::kvstore::{KVStoreEntry, KVStoreQuery};
use crate::script::LockingScript;
use crate::transaction::Beef;
use crate::wallet::{
    GetPublicKeyArgs, ListOutputsArgs, ListOutputsResult, OutputInclude, QueryMode,
    WalletInterface, WalletOutput,
};
use crate::Result;

impl<W: WalletInterface + std::fmt::Debug> LocalKVStore<W> {
    pub(super) async fn list_entries(&self, query: KVStoreQuery) -> Result<Vec<KVStoreEntry>> {
        let listed = self
            .wallet
            .list_outputs(
                ListOutputsArgs {
                    basket: self.config.protocol_id.clone(),
                    tags: query.key.as_ref().map(|key| vec![key.clone()]),
                    tag_query_mode: Some(QueryMode::All),
                    include: Some(OutputInclude::EntireTransactions),
                    include_custom_instructions: None,
                    include_tags: Some(true),
                    include_labels: None,
                    limit: query.limit,
                    // A skip past the offset's range keeps its meaning (skip at
                    // least that many) at `i32::MAX`; a wrapped value would be
                    // negative, which the wallet reads as newest-first.
                    offset: query
                        .skip
                        .map(|skip| i32::try_from(skip).unwrap_or(i32::MAX)),
                    seek_permission: None,
                },
                self.originator(),
            )
            .await?;
        let key = self
            .wallet
            .get_public_key(
                GetPublicKeyArgs {
                    identity_key: true,
                    ..Default::default()
                },
                self.originator(),
            )
            .await?;
        let beef = self.listed_beef(&listed)?;
        let mut entries = Vec::new();
        for output in &listed.outputs {
            if let Some(entry) = self
                .list_entry(output, beef.as_ref(), &key.public_key)
                .await
            {
                entries.push(entry);
            }
        }
        if let Some(filter) = &query.tags {
            let mode = query.tag_query_mode.as_deref().unwrap_or("all");
            entries.retain(|entry| {
                if mode == "any" {
                    filter.iter().any(|tag| entry.tags.contains(tag))
                } else {
                    filter.iter().all(|tag| entry.tags.contains(tag))
                }
            });
        }
        Ok(entries)
    }

    /// The listing asks for entire transactions, so a wallet answering that
    /// form sends no per-output locking script; the one aggregated BEEF carries
    /// the scripts, as the single-key read reads them. It is read once, and only
    /// when a listed output carries no script of its own. A parse-budget decline
    /// reading that BEEF is the listing's error, as the single-key read answers
    /// that decline (`Error::is_decline`): a decline leaves no script-less output
    /// readable, and answering `Ok` without those outputs would read the decline
    /// as a missing entry, which a resource decline never is. A BEEF that is
    /// absent, or that does not read for any other reason, leaves the
    /// script-less outputs out, as an output that does not read is left out.
    fn listed_beef(&self, listed: &ListOutputsResult) -> Result<Option<Beef>> {
        // Every listed output carries its own script: the aggregated BEEF is not
        // needed, so it is not read and a decline reading it cannot arise.
        if listed
            .outputs
            .iter()
            .all(|output| output.locking_script.is_some())
        {
            return Ok(None);
        }
        let Ok(bytes) = super::lookup::beef_bytes(listed) else {
            return Ok(None);
        };
        crate::Error::surface_decline(Beef::from_binary_with_parse_budget(
            bytes,
            &self.config.beef_parse_budget,
        ))
    }

    async fn list_entry(
        &self,
        output: &WalletOutput,
        beef: Option<&Beef>,
        controller: &str,
    ) -> Option<KVStoreEntry> {
        // The output's own script when the wallet sent one, else the script of
        // the listed output in the BEEF, as the single-key read reads it
        // (`super::lookup::source_output`): a wallet answering entire
        // transactions sends no per-output script, so the listing reads none
        // without this and returns nothing for the store's own tokens.
        let script = match output.locking_script.as_ref() {
            Some(bytes) => LockingScript::from_binary(bytes).ok()?,
            None => super::lookup::source_output(beef?, output)
                .ok()?
                .locking_script
                .clone(),
        };
        // The store writes its value in a two-field lock-before token (the
        // value, then the signature), the one `create_locking_script` writes
        // and the single-key read reads (`super::parser_words::decode_pushdrop`,
        // `lookup_current`); the key is the output's one tag, not a token field.
        // An output of another shape is left out, as the single-key read's
        // reader leaves one out.
        let token = super::parser_words::decode_pushdrop(&script).ok()?;
        let [field, _signature] = token.fields.as_slice() else {
            return None;
        };
        let [key] = output.tags.as_deref()? else {
            return None;
        };
        let value = if self.config.encrypt {
            self.decrypt_value(key, field).await.ok()?
        } else {
            field.clone()
        };
        // The convenience listing holds the value to the same validity rule
        // the single-key read holds (`super::lookup::validated_value`), and
        // skips an output whose value it refuses, as it already skips one
        // whose script, fields or key it cannot read.
        let value = super::lookup::validated_value(&value, self.config.encrypt).ok()?;
        Some(
            KVStoreEntry::new(key, value, controller, &self.config.protocol_id)
                .with_tags(output.tags.clone().unwrap_or_default()),
        )
    }
}
