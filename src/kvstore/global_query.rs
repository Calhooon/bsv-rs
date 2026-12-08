//! The store's overlay read: the lookup of entries and the history walk of
//! each entry it answers, moved from `global.rs` for its line ceiling.
use super::actions;
use super::GlobalKVStore;
use crate::kvstore::interpreter::{KVStoreContext, KVStoreInterpreter};
use crate::kvstore::types::{KVStoreEntry, KVStoreGetOptions, KVStoreQuery, KVStoreToken};
use crate::overlay::{LookupAnswer, SyncHistorian};
use crate::transaction::Transaction;
use crate::wallet::WalletInterface;
use crate::{Error, Result};

impl<W: WalletInterface> GlobalKVStore<W> {
    pub(super) async fn query_overlay(
        &self,
        query: &KVStoreQuery,
        service_name: &str,
        options: &KVStoreGetOptions,
    ) -> Result<Vec<KVStoreEntry>> {
        let question = actions::lookup_question(service_name, query);

        let answer = self.resolver.query(&question, Some(5000)).await?;

        let mut entries = Vec::new();

        match answer {
            LookupAnswer::OutputList { outputs } => {
                self.push_entries(outputs, query, options, &mut entries);
            }
            LookupAnswer::Freeform { result: _ } => {
                // Unreachable since #821: `LookupResolver::query` answers the
                // merged output list in every case, a freeform host
                // contributing nothing (`ts-stack@edf6e03`
                // `LookupResolver.ts:1085-1087`, `:1445-1450`); the arm stays
                // so the `match` is exhaustive. Pinned at this door by
                // `a_freeform_host_beside_a_list_answers_the_list_at_the_kvstore_door_815`.
            }
            LookupAnswer::Formula { formulas: _ } => {
                // Formula responses not supported for kvstore
            }
        }

        Ok(entries)
    }

    /// The entries of a lookup's output list that authenticate and match the
    /// query, each with its token and history when asked, in the answer's order.
    fn push_entries(
        &self,
        outputs: Vec<crate::overlay::OutputListItem>,
        query: &KVStoreQuery,
        options: &KVStoreGetOptions,
        entries: &mut Vec<KVStoreEntry>,
    ) {
        for output in outputs {
            // Reads only this output's own script; link nothing (#749).
            let Some(tx) = Error::read_or_skip(Transaction::from_beef_subject_with_budget(
                &output.beef,
                None,
                &self.config.beef_parse_budget,
            )) else {
                continue;
            };

            let locking_script = match tx.outputs().get(output.output_index as usize) {
                Some(out) => &out.locking_script,
                None => continue,
            };

            // Extract fields for signature verification
            let Some(fields) = KVStoreInterpreter::extract_fields(locking_script) else {
                continue;
            };

            // Get protocol ID from fields or query
            let protocol_id = fields
                .protocol_id_string()
                .unwrap_or_else(|| self.config.protocol_id.clone());

            // Verify signature - skip invalid entries
            if !KVStoreInterpreter::verify_signature(&fields, &protocol_id) {
                continue;
            }

            // Interpret the output
            let ctx = self.entry_context(query, &fields);

            if let Some(mut entry) =
                KVStoreInterpreter::interpret(&tx, output.output_index, ctx.as_ref())
            {
                if !KVStoreInterpreter::entry_matches_query(&entry, query) {
                    continue;
                }
                // Add token data if requested
                if options.include_token {
                    let token = entry_token(&tx, &output);
                    entry = entry.with_token(token);
                }

                // Build history if requested
                if options.history {
                    let history = build_entry_history(&tx, &entry);
                    if !history.is_empty() {
                        entry = entry.with_history(history);
                    }
                }

                entries.push(entry);
            }
        }
    }

    /// The context an output is interpreted in: the query's key under the
    /// query's protocol (the store's when the query names none) and the
    /// token's controller.
    fn entry_context(
        &self,
        query: &KVStoreQuery,
        fields: &crate::kvstore::interpreter::KVStoreFields,
    ) -> Option<KVStoreContext> {
        let ctx = query.key.as_ref().map(|k| {
            KVStoreContext::new(
                k,
                query
                    .protocol_id
                    .as_deref()
                    .unwrap_or(&self.config.protocol_id),
                fields.controller_hex(),
            )
        });
        ctx
    }
}

/// The token of an entry read from an output: its outpoint, its satoshis
/// and the answer's BEEF. Called only after the caller's
/// `tx.outputs().get(output.output_index as usize)` answered `Some`, so the
/// index below is in range.
fn entry_token(tx: &Transaction, output: &crate::overlay::OutputListItem) -> KVStoreToken {
    let token = KVStoreToken::new(
        tx.txid(),
        output.output_index,
        tx.outputs()[output.output_index as usize]
            .satoshis
            .unwrap_or_default(),
    )
    .with_beef(output.beef.clone());
    token
}

// =============================================================================
// History Building
// =============================================================================

/// Build the history of values for an entry from transaction ancestry.
///
/// Uses `SyncHistorian` to traverse the transaction's input ancestry and extract
/// all previous values for the entry's key, protocol and controller, the
/// context the reference hands its historian (`GlobalKVStore.ts:648-656` at
/// `ts-stack@edf6e03`: `{ key, protocolID, controller }` of the entry), whose
/// interpreter matches all three (`kvStoreInterpreter.ts:39-46`).
///
/// # Returns
///
/// A vector of historical values in chronological order (oldest first).
pub(super) fn build_entry_history(tx: &Transaction, entry: &KVStoreEntry) -> Vec<String> {
    let ctx = KVStoreContext::new(&entry.key, &entry.protocol_id, &entry.controller);
    let protocol_id_owned = entry.protocol_id.clone();

    let historian = SyncHistorian::<String, KVStoreContext>::new(
        move |tx: &Transaction, output_idx: u32, ctx: Option<&KVStoreContext>| {
            ctx.and_then(|c| {
                let output = tx.outputs().get(output_idx as usize)?;
                let fields = KVStoreInterpreter::extract_fields(&output.locking_script)?;
                let field_protocol_id = fields.protocol_id_string()?;

                // Match key, protocol_id and controller
                let field_key = fields.key_string()?;
                if field_key != c.key
                    || field_protocol_id != c.protocol_id
                    || !fields.controller_hex().eq_ignore_ascii_case(&c.controller)
                {
                    return None;
                }

                // Verify signature
                if !KVStoreInterpreter::verify_signature(&fields, &protocol_id_owned) {
                    return None;
                }

                // Return the value
                fields.value_string()
            })
        },
    );

    historian.build_history(tx, Some(&ctx))
}
