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
use crate::transaction::{Beef, BeefTx, Transaction, Txid};
use crate::{Error, Result};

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
/// and at most 256 MiB.
fn registry_bytes(beef: Option<&[u8]>) -> Result<&[u8]> {
    match beef {
        Some(bytes) if !bytes.is_empty() && bytes.len() <= MAX_REGISTRY_BEEF_BYTES => Ok(bytes),
        _ => Err(refused("Registry BEEF is empty or oversized")),
    }
}

/// `Transaction.fromBEEF(beef, txid)` (`Transaction.ts:330-355`): the
/// subject alone is read, its ancestry unused (no link, #749).
fn subject<'a>(beef: &'a Beef, txid: &str) -> Result<&'a Transaction> {
    if beef.txs().is_empty() {
        return Err(refused("beef must include at least one transaction."));
    }
    // The BEEF's doors take a `Txid` (#843b). The text names an entry only as
    // its 64 lower-case hex digits, as the text key it was compared with
    // until then did.
    let named = Txid::from_hex(txid)
        .ok()
        .filter(|_| !txid.bytes().any(|b| b.is_ascii_uppercase()));
    let held = named.and_then(|named| beef.find_txid(named));
    let transaction = held.and_then(BeefTx::tx).ok_or_else(|| {
        Error::RegistryError(format!(
            "Transaction with TXID {txid} not found in BEEF data."
        ))
    })?;
    // Unreachable after `find_txid`, which hits by id; kept as the
    // reference's check (`RegistryClient.ts:477-479`).
    if !transaction.id().eq_ignore_ascii_case(txid) {
        return Err(refused(
            "Registry record BEEF does not contain the declared transaction",
        ));
    }
    Ok(transaction)
}

/// The record a source output's locking script carries: the definition
/// parsed from it through the token's decoder and signature check
/// (`#parseLockingScript`, `RegistryClient.ts:728-776`), the token's fields
/// the output's, the txid in lower case, the BEEF as given.
fn record_of(
    definition_type: DefinitionType,
    source_script: &LockingScript,
    txid: String,
    output_index: u32,
    beef_bytes: &[u8],
) -> Result<RegistryRecord> {
    let fields = token::data_fields(definition_type, source_script)?;
    let token = TokenData::with_beef(
        txid,
        output_index,
        REGISTRANT_TOKEN_AMOUNT,
        source_script.to_hex(),
        beef_bytes.to_vec(),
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
/// `token::data_fields`), the token's fields the source output's, the txid
/// in lower case. Refused, in the reference's words, when the record
/// disagrees with its BEEF. The operator is judged after it, by
/// [`owned_by`], as the reference asks the wallet's identity key after the
/// parse (`:496-499`).
pub(super) fn authenticate_record(record: &RegistryRecord) -> Result<RegistryRecord> {
    let definition_type = record.get_definition_type();
    let txid = record.txid();
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refused("Registry record has an invalid transaction ID"));
    }
    let txid = txid.to_ascii_lowercase();
    let output_index = record.output_index();

    let beef_bytes = registry_bytes(record.token.beef.as_deref())?;
    let beef = Beef::from_binary(beef_bytes)?;
    let transaction = subject(&beef, &txid)?;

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

/// A wallet listing's BEEF, read once for every output it lists.
pub(super) struct ListedBeef<'a> {
    bytes: &'a [u8],
    beef: Beef,
}

impl<'a> ListedBeef<'a> {
    /// `registryBytes(BEEF)` and its parse; `None` where either refuses, so
    /// that every output of the listing is skipped, as each output's
    /// `Transaction.fromBEEF` throws there (`RegistryClient.ts:425-426`).
    pub(super) fn read(beef: Option<&'a [u8]>) -> Option<Self> {
        let bytes = registry_bytes(beef).ok()?;
        let beef = Beef::from_binary(bytes).ok()?;
        Some(Self { bytes, beef })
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
        txid: String,
        output_index: u32,
        satoshis: u64,
    ) -> Option<RegistryRecord> {
        let transaction = subject(&self.beef, &txid).ok()?;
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
            self.bytes,
        )
        .ok()
    }
}
