//! A held registry record re-derived from its own BEEF before a spend
//! (#1075), as the reference's `authenticateRegistryRecord` does
//! (`ts-stack@edf6e03` `RegistryClient.ts:453-513`, called by
//! `removeDefinition` and `updateDefinition` at `:524` and `:594`; the same
//! lines at the head `57c5f130`).
//!
//! The caller's record is a claim. Its txid, output index, satoshis and
//! locking script are checked against the transaction its BEEF carries, and
//! the definition the spend describes and the operator it is judged by are
//! read from that transaction's output, never from the record's own fields.

use crate::registry::types::{
    BasketDefinitionData, CertificateDefinitionData, DefinitionType, ProtocolDefinitionData,
    RegistryRecord, TokenData,
};
use crate::registry::{token, REGISTRANT_TOKEN_AMOUNT};
use crate::script::LockingScript;
use crate::transaction::{Beef, BeefParseBudget, BeefTx, Transaction, Txid};
use crate::{Error, Result};
use std::sync::Arc;

/// The reference's `MAX_REGISTRY_BEEF_BYTES` (`RegistryClient.ts:32`).
const MAX_REGISTRY_BEEF_BYTES: usize = 256 * 1024 * 1024;

/// The reference's `MAX_REGISTRY_RESULTS` (`RegistryClient.ts:31`): a
/// listing reads its first 1000 outputs, `outputs.slice(0, MAX_REGISTRY_RESULTS)`
/// ahead of the spendable skip (`:415-416`).
pub(super) const MAX_REGISTRY_RESULTS: usize = 1000;

fn refused(words: &str) -> Error {
    Error::RegistryError(words.to_string())
}

/// `registryBytes` (`RegistryClient.ts:101-118`): a BEEF present, non-empty
/// and at most 256 MiB, held as one shared immutable buffer so that a
/// listing's records, and the single-record doors, share the handle rather
/// than a copy each. `Err` in the reference's words otherwise. The one bound
/// both the record's step and the listing read, judged on the bytes as given
/// before they are moved into the shared buffer, so an oversized listing is
/// refused without a copy.
fn registry_beef<B: AsRef<[u8]> + Into<Arc<[u8]>>>(beef: Option<B>) -> Result<Arc<[u8]>> {
    match beef {
        Some(bytes)
            if !bytes.as_ref().is_empty() && bytes.as_ref().len() <= MAX_REGISTRY_BEEF_BYTES =>
        {
            Ok(bytes.into())
        }
        _ => Err(refused("Registry BEEF is empty or oversized")),
    }
}

/// `Transaction.fromBEEF(beef, txid)` (`Transaction.ts:330-355`): the
/// subject alone is read, its ancestry unused (no link, #749).
fn subject(beef: &Beef, txid: Txid) -> Result<&Transaction> {
    if beef.txs().is_empty() {
        return Err(refused("beef must include at least one transaction."));
    }
    let transaction = beef.find_txid(txid).and_then(BeefTx::tx).ok_or_else(|| {
        Error::RegistryError(format!(
            "Transaction with TXID {txid} not found in BEEF data."
        ))
    })?;
    // Unreachable after `find_txid`, which hits by id; kept as the
    // reference's check (`RegistryClient.ts:477-479`).
    if transaction.txid() != txid {
        return Err(refused(
            "Registry record BEEF does not contain the declared transaction",
        ));
    }
    Ok(transaction)
}

/// The record a source output's locking script carries: the definition
/// parsed from it through the token's decoder and signature check
/// (`#parseLockingScript`, `RegistryClient.ts:728-776`), the token's fields
/// the output's, the BEEF as given.
fn record_of(
    definition_type: DefinitionType,
    source_script: &LockingScript,
    txid: Txid,
    output_index: u32,
    beef: Arc<[u8]>,
) -> Result<RegistryRecord> {
    let fields = token::data_fields(definition_type, source_script)?;
    let token = TokenData::with_beef(
        txid,
        output_index,
        REGISTRANT_TOKEN_AMOUNT,
        source_script.to_hex(),
        beef,
    );
    Ok(match definition_type {
        DefinitionType::Basket => {
            RegistryRecord::basket(BasketDefinitionData::from_pushdrop_fields(&fields)?, token)
        }
        DefinitionType::Protocol => RegistryRecord::protocol(
            ProtocolDefinitionData::from_pushdrop_fields(&fields)?,
            token,
        ),
        DefinitionType::Certificate => RegistryRecord::certificate(
            CertificateDefinitionData::from_pushdrop_fields(&fields)?,
            token,
        ),
    })
}

/// `record` re-derived from its BEEF (`authenticateRegistryRecord`,
/// `RegistryClient.ts:453-513`, up to `#getIdentityKey`): the definition
/// parsed from the source output's locking script (signed and verified,
/// `token::data_fields`), the token's fields the source output's. Refused,
/// in the reference's words, when the record disagrees with its BEEF. A
/// record's txid is a `Txid` since #843, so the reference's refusal of a
/// txid that is not 64 hex digits (`RegistryClient.ts:461-463`) is the
/// type's: such a text is refused where it is parsed. The operator is judged after it, by
/// [`owned_by`], as the reference asks the wallet's identity key after the
/// parse (`:496-499`).
pub(super) fn authenticate_record(
    record: &RegistryRecord,
    budget: &BeefParseBudget,
) -> Result<RegistryRecord> {
    let definition_type = record.get_definition_type();
    let txid = record.txid();
    let output_index = record.output_index();

    let beef_bytes = registry_beef(record.token.beef.clone())?;
    let beef = Beef::from_binary_with_parse_budget(&beef_bytes, budget)?;
    let transaction = subject(&beef, txid)?;

    let source = usize::try_from(output_index)
        .ok()
        .and_then(|index| transaction.outputs().get(index))
        .filter(|output| output.satoshis == Some(REGISTRANT_TOKEN_AMOUNT))
        .ok_or_else(|| {
            refused("Registry record does not identify a valid registration token output")
        })?;
    if record.token.satoshis != REGISTRANT_TOKEN_AMOUNT
        || !record
            .token
            .locking_script
            .eq_ignore_ascii_case(&source.locking_script.to_hex())
    {
        return Err(refused(
            "Registry record metadata does not match its authenticated source output",
        ));
    }

    record_of(
        definition_type,
        &source.locking_script,
        txid,
        output_index,
        beef_bytes,
    )
}

/// The ownership check of `authenticateRegistryRecord`
/// (`RegistryClient.ts:496-501`): the re-derived definition's operator is the
/// wallet's identity key.
pub(super) fn owned_by(record: &RegistryRecord, identity_key: &str) -> Result<()> {
    if record.get_registry_operator() != identity_key {
        return Err(refused(
            "This registry token does not belong to the current wallet",
        ));
    }
    Ok(())
}

/// A wallet listing's BEEF, read once and shared by every record it yields:
/// the bytes are held in one `Arc<[u8]>`, and each record takes a handle to
/// it, as `go-sdk@2ca481c`'s `registry/methods.go:333` gives every record the
/// one `listResult.BEEF` slice; the reference's `listOwnRegistryEntries`
/// copies the BEEF into each record (`RegistryClient.ts:443`, a fresh
/// `Array.from(beef)` per output), the records' serialized form unchanged.
pub(super) struct ListedBeef {
    bytes: Arc<[u8]>,
    beef: Beef,
}

impl ListedBeef {
    /// `registryBytes(BEEF)` and its parse: `Ok(Some)` with the shared buffer
    /// and its BEEF, `Ok(None)` where the bytes are absent or the BEEF does
    /// not read, so that every output of the listing is left out, as each
    /// output's `Transaction.fromBEEF` throws there (`RegistryClient.ts:425-426`).
    /// This one BEEF is shared by every record the listing yields, so a
    /// parse-budget decline reading it is the listing's error
    /// (`Error::surface_decline`, `Error::is_decline`): a decline leaves every
    /// record unreadable, and answering with them missing would read the
    /// decline as an empty listing, which a resource decline never is. The
    /// listing's bytes are held once in a shared buffer, judged by the one
    /// bound `authenticate_record` reads.
    pub(super) fn read(beef: Option<Vec<u8>>, budget: &BeefParseBudget) -> Result<Option<Self>> {
        let Ok(bytes) = registry_beef(beef) else {
            return Ok(None);
        };
        Error::surface_decline(Beef::from_binary_with_parse_budget(&bytes, budget))
            .map(|beef| beef.map(|beef| Self { bytes, beef }))
    }

    /// One listed output re-derived from the listing's BEEF, as
    /// `listOwnRegistryEntries` re-derives it (`RegistryClient.ts:407-450`):
    /// the transaction of `txid` in the BEEF, its output at `output_index`
    /// of the wallet's `satoshis` and of 1 satoshi, the locking script and
    /// definition read from that output; `None`, the output skipped, where
    /// any of it fails.
    pub(super) fn record(
        &self,
        definition_type: DefinitionType,
        txid: Txid,
        output_index: u32,
        satoshis: u64,
    ) -> Option<RegistryRecord> {
        let transaction = subject(&self.beef, txid).ok()?;
        let source = transaction
            .outputs()
            .get(usize::try_from(output_index).ok()?)?;
        if source.satoshis != Some(satoshis) || satoshis != REGISTRANT_TOKEN_AMOUNT {
            return None;
        }
        record_of(
            definition_type,
            &source.locking_script,
            txid,
            output_index,
            Arc::clone(&self.bytes),
        )
        .ok()
    }
}

#[cfg(test)]
#[path = "authenticate_tests.rs"]
mod tests;
