//! Local output enumeration and authentication (TS LocalKVStore.ts:173-370).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
use super::parser_words::{decode_pushdrop, parse_public_key};
use super::LocalKVStore;
use crate::overlay::canonical_pushdrop::CanonicalPushDrop;
use crate::primitives::SeededHashSet;
use crate::script::templates::PushDrop;
use crate::script::LockingScript;
use crate::transaction::{Beef, TransactionOutput};
use crate::wallet::{
    Counterparty, GetPublicKeyArgs, ListOutputsArgs, ListOutputsResult, OutputInclude, QueryMode,
    VerifySignatureArgs, WalletInterface,
};
use crate::{Error, Result};

pub(super) const MAX_LOCAL_OUTPUTS: u32 = 10_000;
pub(super) const MAX_LOCAL_TOKEN_BYTES: usize = 2 * 1024 * 1024;
/// The reference's `MAX_VALUE_BYTES` (`ts-stack@edf6e03`
/// `kvStoreTokenValidation.ts:11`): a stored value is UTF-8 text of 1 byte to
/// 1 MiB.
pub(super) const MAX_LOCAL_VALUE_BYTES: usize = 1024 * 1024;
const MAX_LOCAL_BEEF_BYTES: usize = 256 * 1024 * 1024;

/// The local token's canonical envelope (`decodeCanonicalPushDrop` with two
/// fields, `LocalKVStore.ts:278-283`): its checks after the decode and its
/// strict UTF-8 read are the shared ones; its decode keeps its own words
/// (`local_parser_words.rs`).
pub(super) const ENVELOPE: CanonicalPushDrop<'static> = CanonicalPushDrop {
    counts: &[2],
    field_bytes: MAX_LOCAL_TOKEN_BYTES,
    payload_bytes: MAX_LOCAL_TOKEN_BYTES + 1024,
    refused: Error::KvStoreLocalError,
    unworded: None,
};

/// Private lookup state, including the wallet's total for removal batches.
/// Its `Debug` prints the value's length as `<N bytes>`, never the value.
#[derive(Clone)]
pub(crate) struct LookupValueResult {
    pub value: String,
    pub outpoints: Vec<String>,
    pub input_beef: Option<Vec<u8>>,
    pub outputs: Vec<WalletOutput>,
    pub value_exists: bool,
    pub total_outputs: u64,
}

impl std::fmt::Debug for LookupValueResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupValueResult")
            .field(
                "value",
                &crate::util::debug_redact::Bytes(self.value.as_bytes()),
            )
            .field("outpoints", &self.outpoints)
            .field("input_beef", &self.input_beef)
            .field("outputs", &self.outputs)
            .field("value_exists", &self.value_exists)
            .field("total_outputs", &self.total_outputs)
            .finish()
    }
}

impl LookupValueResult {
    pub(crate) fn not_found(value: String) -> Self {
        Self {
            value,
            outpoints: Vec::new(),
            input_beef: None,
            outputs: Vec::new(),
            value_exists: false,
            total_outputs: 0,
        }
    }

    pub(crate) fn found(
        value: String,
        outpoints: Vec<String>,
        input_beef: Option<Vec<u8>>,
        outputs: Vec<WalletOutput>,
    ) -> Self {
        Self {
            total_outputs: count_of(outputs.len()),
            value,
            outpoints,
            input_beef,
            outputs,
            value_exists: true,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(
    dead_code,
    reason = "the output's `tags` keep its shape and are not read here"
)]
pub(crate) struct WalletOutput {
    pub outpoint: String,
    pub satoshis: u64,
    pub locking_script: Vec<u8>,
    pub tags: Vec<String>,
}

/// A page's length beside the wallet's 64-bit total (#843): a length past
/// `u64` (no target has one) is above every total.
pub(super) fn count_of(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

pub(super) fn refused(message: impl Into<String>) -> Error {
    Error::KvStoreLocalError(message.into())
}

/// The value a key-value store token carries, held to the rule the reference
/// enforces on its only read door (`validateKVStoreValue(toUTF8Strict(..))`,
/// `ts-stack@edf6e03` `LocalKVStore.ts:366,368`, `kvStoreTokenValidation.ts:49-54`):
/// for an encrypting store the decrypted plaintext is bounded first, then the
/// bytes are strict UTF-8 text of 1 byte to [`MAX_LOCAL_VALUE_BYTES`], one
/// leading byte-order mark dropped as the decoder does. The single-key read
/// returns the error; the convenience listing skips the entry on it. One place
/// for the rule, so the two reads cannot drift.
pub(super) fn validated_value(value: &[u8], encrypt: bool) -> Result<String> {
    if encrypt && (value.is_empty() || value.len() > MAX_LOCAL_TOKEN_BYTES) {
        return Err(refused("Wallet KVStore plaintext is invalid"));
    }
    // `toUTF8Strict`'s fatal `TextDecoder` drops one leading byte-order mark
    // before `validateKVStoreValue` measures the value (`ts-stack@edf6e03`
    // `primitives/utils.ts:224-228`, `LocalKVStore.ts:366,368`), the shared
    // read the token readers use. The length bound is the value's after the
    // mark is dropped.
    let value = ENVELOPE.utf8(value)?;
    if value.is_empty() || value.len() > MAX_LOCAL_VALUE_BYTES {
        return Err(refused("KVStore value has an invalid length"));
    }
    Ok(value)
}

impl<W: WalletInterface + std::fmt::Debug> LocalKVStore<W> {
    pub(super) async fn get_outputs(&self, key: &str, limit: u32) -> Result<ListOutputsResult> {
        let result = self
            .wallet
            .list_outputs(
                ListOutputsArgs {
                    basket: self.config.protocol_id.clone(),
                    tags: Some(vec![key.into()]),
                    tag_query_mode: Some(QueryMode::All),
                    include: Some(OutputInclude::EntireTransactions),
                    limit: Some(limit),
                    include_custom_instructions: None,
                    include_tags: None,
                    include_labels: None,
                    offset: None,
                    seek_permission: None,
                },
                self.originator(),
            )
            .await?;
        // The total is the wallet's, any 64-bit value (#843): compared as
        // one, never narrowed.
        let returned = count_of(result.outputs.len());
        if result.total_outputs < returned
            || result.total_outputs > u64::from(MAX_LOCAL_OUTPUTS)
            || returned > u64::from(MAX_LOCAL_OUTPUTS)
        {
            return Err(refused("Wallet returned an invalid KVStore output list"));
        }
        if !result.outputs.is_empty() {
            beef_bytes(&result)?;
        }
        Ok(result)
    }

    pub(super) async fn lookup_value(&self, key: &str, limit: u32) -> Result<LookupValueResult> {
        self.lookup_current(key, limit, false).await
    }

    pub(super) async fn lookup_current(
        &self,
        key: &str,
        limit: u32,
        allow_multiple: bool,
    ) -> Result<LookupValueResult> {
        let listed = self
            .get_outputs(key, limit)
            .await
            .map_err(|e| self.invalid_value(&e))?;
        if listed.outputs.is_empty() {
            let mut empty = LookupValueResult::not_found(String::new());
            empty.input_beef = listed.beef;
            empty.total_outputs = listed.total_outputs;
            return Ok(empty);
        }
        if !allow_multiple && (listed.outputs.len() != 1 || listed.total_outputs != 1) {
            return Err(refused("Multiple KVStore outputs make the current value ambiguous; call set to collapse them"));
        }
        if allow_multiple && count_of(listed.outputs.len()) != listed.total_outputs {
            return Err(refused(
                "Wallet did not return every KVStore output needed for an atomic collapse",
            ));
        }
        let outputs = self
            .authenticate_outputs(key, &listed)
            .await
            .map_err(Error::decline_or(|e| self.invalid_value(&e)))?;
        let selected = outputs
            .last()
            .ok_or_else(|| refused("Wallet returned an invalid KVStore output list"))?;
        let token = decode_pushdrop(&LockingScript::from_binary(&selected.locking_script)?)?;
        // The script `authenticate_outputs` read as a two-field token.
        let Some(field) = token.fields.first() else {
            return Err(refused("Unexpected PushDrop token field count"));
        };
        let value = if self.config.encrypt {
            self.decrypt_value(key, field).await?
        } else {
            field.clone()
        };
        let value = validated_value(&value, self.config.encrypt)?;
        let outpoints = outputs.iter().map(|o| o.outpoint.clone()).collect();
        let mut result = LookupValueResult::found(value, outpoints, listed.beef, outputs);
        result.total_outputs = listed.total_outputs;
        Ok(result)
    }

    pub(super) async fn authenticate_outputs(
        &self,
        key: &str,
        listed: &ListOutputsResult,
    ) -> Result<Vec<WalletOutput>> {
        if listed.outputs.is_empty() {
            return Ok(Vec::new());
        }
        let beef = Beef::from_binary_with_parse_budget(
            beef_bytes(listed)?,
            &self.config.beef_parse_budget,
        )?;
        let public_key = self
            .wallet
            .get_public_key(
                GetPublicKeyArgs {
                    protocol_id: Some(self.get_protocol(key)),
                    key_id: Some(key.into()),
                    counterparty: Some(Counterparty::Self_),
                    ..Default::default()
                },
                self.originator(),
            )
            .await?;
        let expected = parse_public_key(&public_key.public_key)?;
        let mut seen = SeededHashSet::default();
        let mut outputs = Vec::with_capacity(listed.outputs.len());
        for output in &listed.outputs {
            let outpoint = output.outpoint.to_string();
            if !seen.insert(outpoint.clone()) {
                return Err(refused("Wallet returned a duplicate KVStore output"));
            }
            let source = source_output(&beef, output)?;
            let token = decode_token(&source.locking_script)?;
            if token.locking_public_key != expected {
                return Err(refused(
                    "KVStore token locking key does not belong to the wallet",
                ));
            }
            self.verify_token(key, &token).await?;
            outputs.push(WalletOutput {
                outpoint,
                satoshis: output.satoshis,
                locking_script: source.locking_script.to_binary(),
                tags: output.tags.clone().unwrap_or_default(),
            });
        }
        Ok(outputs)
    }

    async fn verify_token(&self, key: &str, token: &PushDrop) -> Result<()> {
        let [data, signature] = token.fields.as_slice() else {
            return Err(refused("Unexpected PushDrop token field count"));
        };
        let verified = self
            .wallet
            .verify_signature(
                VerifySignatureArgs {
                    data: Some(data.clone()),
                    signature: signature.clone(),
                    protocol_id: self.get_protocol(key),
                    key_id: key.into(),
                    counterparty: Some(Counterparty::Self_),
                    ..Default::default()
                },
                self.originator(),
            )
            .await?;
        if !verified.valid {
            return Err(refused("KVStore token signature is invalid"));
        }
        Ok(())
    }

    fn invalid_value(&self, error: &Error) -> Error {
        refused(format!("Invalid value found. Relinquish the corrupted output from the {} basket before using this key again. Original error: {}", self.config.protocol_id, original_error_message(error)))
    }
}

pub(super) fn beef_bytes(result: &ListOutputsResult) -> Result<&[u8]> {
    result
        .beef
        .as_deref()
        .filter(|b| !b.is_empty() && b.len() <= MAX_LOCAL_BEEF_BYTES)
        .ok_or_else(|| refused("Wallet KVStore BEEF is invalid"))
}

pub(super) fn source_output<'a>(
    beef: &'a Beef,
    output: &crate::wallet::WalletOutput,
) -> Result<&'a TransactionOutput> {
    if !output.spendable || output.satoshis > 2_100_000_000_000_000 {
        return Err(refused("Wallet returned invalid KVStore output metadata"));
    }
    let txid = output.outpoint.txid;
    let tx = beef
        .find_txid(txid)
        .and_then(|entry| entry.tx())
        .filter(|tx| tx.txid() == txid)
        .ok_or_else(|| refused("KVStore BEEF does not contain the exact listed transaction"))?;
    tx.outputs()
        .get(output.outpoint.vout as usize)
        .filter(|source| {
            source.satoshis == Some(output.satoshis)
                && output
                    .locking_script
                    .as_ref()
                    .is_none_or(|script| *script == source.locking_script.to_binary())
        })
        .ok_or_else(|| refused("KVStore BEEF does not match the listed output"))
}

fn decode_token(script: &LockingScript) -> Result<PushDrop> {
    // Lock-before alone, as LocalKVStore.ts:278-282 decodes it (#499); the
    // decode in this store's words, then the shared checks after it.
    ENVELOPE.check(decode_pushdrop(script)?, script)
}

// Local catches use Error.message, not these variants' display categories.
// Read payloads directly: their own text may legitimately start with a prefix.
pub(super) fn original_error_message(error: &Error) -> String {
    match error {
        Error::WalletError(text)
        | Error::KvStoreError(text)
        | Error::KvStoreLocalError(text)
        | Error::BeefError(text)
        | Error::TransactionError(text) => text.clone(),
        Error::WalletFault(fault) => fault.message.clone(),
        _ => error.to_string(),
    }
}

#[cfg(test)]
#[path = "local_lookup_1328_tests.rs"]
mod envelope_1328_tests;

#[cfg(test)]
mod debug_tests {
    use super::LookupValueResult;

    #[test]
    fn a_lookup_result_prints_its_value_as_a_length_1671() {
        let printed = format!(
            "{:?}",
            LookupValueResult::not_found("a value never printed".into())
        );
        assert!(printed.contains("value: <21 bytes>"), "{printed}");
        assert!(!printed.contains("never printed"), "{printed}");
    }
}

#[cfg(test)]
mod value_validity_tests {
    use super::{validated_value, MAX_LOCAL_TOKEN_BYTES, MAX_LOCAL_VALUE_BYTES};

    /// An independent restatement of the reference's read-door rule
    /// (`validateKVStoreValue(toUTF8Strict(..))`), sharing no code with
    /// [`validated_value`]: the error text the given bytes should earn, or the
    /// text they decode to when valid.
    fn oracle(bytes: &[u8], encrypt: bool) -> Result<String, &'static str> {
        if encrypt && (bytes.is_empty() || bytes.len() > MAX_LOCAL_TOKEN_BYTES) {
            return Err("Wallet KVStore plaintext is invalid");
        }
        match std::str::from_utf8(bytes) {
            Err(_) => Err("The encoded data was not valid for encoding utf-8"),
            Ok(text) => {
                // One leading byte-order mark is dropped before the length is
                // measured, as the reference's decoder drops it.
                let text = text.strip_prefix('\u{feff}').unwrap_or(text);
                if text.is_empty() || text.len() > MAX_LOCAL_VALUE_BYTES {
                    Err("KVStore value has an invalid length")
                } else {
                    Ok(text.to_owned())
                }
            }
        }
    }

    /// The shared check and the independent oracle reach the same verdict, and
    /// the same text when it is valid, for these bytes under this store mode.
    fn agrees(bytes: &[u8], encrypt: bool) {
        let got = validated_value(bytes, encrypt);
        match oracle(bytes, encrypt) {
            Ok(text) => assert_eq!(
                got.as_deref().ok(),
                Some(text.as_str()),
                "{} bytes, encrypt={encrypt}",
                bytes.len()
            ),
            Err(message) => assert_eq!(
                got.expect_err("refused").to_string(),
                message,
                "{} bytes, encrypt={encrypt}",
                bytes.len()
            ),
        }
    }

    #[test]
    fn the_shared_value_check_matches_the_reference_rule_on_known_shapes_1601() {
        let shapes: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"hello world".to_vec(),
            "\u{00e9}\u{6c49}\u{1f600}".to_string().into_bytes(),
            vec![0xff],
            vec![0xc3, 0x28],
            vec![0xe0, 0x80, 0x80],
            vec![0xed, 0xa0, 0x80],
            // A leading byte-order mark alone (dropped, then refused as empty),
            // one before a byte (read without it) and two before a byte (one
            // dropped, the other read).
            b"\xef\xbb\xbf".to_vec(),
            b"\xef\xbb\xbfa".to_vec(),
            b"\xef\xbb\xbf\xef\xbb\xbfa".to_vec(),
            vec![b'a'; MAX_LOCAL_VALUE_BYTES],
            vec![b'a'; MAX_LOCAL_VALUE_BYTES + 1],
            vec![b'a'; MAX_LOCAL_TOKEN_BYTES],
            vec![b'a'; MAX_LOCAL_TOKEN_BYTES + 1],
        ];
        for bytes in shapes {
            agrees(&bytes, false);
            agrees(&bytes, true);
        }
    }

    #[test]
    fn the_shared_value_check_matches_the_reference_rule_on_a_deterministic_sweep_1601() {
        // A reproducible xorshift sweep of short byte strings (valid and
        // invalid UTF-8 both reached): the one rule the two reads share, held
        // against the independent oracle for each.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..4096 {
            let len = usize::try_from(next() % 24).unwrap_or(0);
            let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
            let encrypt = next() & 1 == 0;
            agrees(&bytes, encrypt);
        }
    }
}
