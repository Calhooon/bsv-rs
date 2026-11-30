//! BeefTx - Transaction wrapper for BEEF format.
//!
//! A `BeefTx` represents a single Bitcoin transaction associated with a BEEF validity proof set.
//! It can contain:
//! - A full transaction (parsed or raw bytes)
//! - Just a transaction ID (for "known" transactions)
//!
//! The BEEF format supports "known" transactions which are represented solely by their txid.
//! This allows parties with shared history to exchange smaller proofs.

use crate::primitives::{sha256d, to_hex, Reader};
use crate::Result;

use super::transaction::Transaction;

// The writer and its check (#817), in the nightly's `beef*.rs` mutation selection.
#[path = "beef_tx_bump_index.rs"]
mod bump_index;
#[path = "beef_tx_writer.rs"]
mod writer;

/// BEEF V1 format marker - when written as little-endian u32, produces bytes: 01 00 BE EF
pub const BEEF_V1: u32 = 0xEFBE0001;

/// BEEF V2 format marker - when written as little-endian u32, produces bytes: 02 00 BE EF
pub const BEEF_V2: u32 = 0xEFBE0002;

/// Atomic BEEF format marker.
pub const ATOMIC_BEEF: u32 = 0x01010101;

/// Transaction data format in BEEF.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxDataFormat {
    /// Raw transaction without BUMP index.
    RawTx = 0,
    /// Raw transaction with BUMP index.
    RawTxAndBumpIndex = 1,
    /// Transaction ID only (BRC-96).
    TxidOnly = 2,
}

impl TxDataFormat {
    /// Converts a u8 to TxDataFormat.
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::RawTx),
            1 => Some(Self::RawTxAndBumpIndex),
            2 => Some(Self::TxidOnly),
            _ => None,
        }
    }
}

/// A single Bitcoin transaction associated with a BEEF validity proof set.
///
/// Simple case is transaction data included directly, either as raw bytes or fully parsed data.
/// Supports "known" transactions which are represented by just their txid.
#[derive(Debug, Clone)]
pub struct BeefTx {
    /// Index into the BEEF's bumps array, if this transaction has a proof.
    bump_index: Option<usize>,
    /// Parsed transaction (lazily populated from raw_tx).
    tx: Option<Transaction>,
    /// Raw transaction bytes.
    raw_tx: Option<Vec<u8>>,
    /// Transaction ID (cached or for txid-only entries).
    txid: Option<String>,
    /// TXIDs of inputs (populated when transaction data is available and no proof).
    pub input_txids: Vec<String>,
    /// Whether this transaction is valid (has proof or chains to proofs).
    pub is_valid: Option<bool>,
    /// Set by [`tx_mut`](Self::tx_mut): `input_txids` waits for
    /// [`refresh`](Self::refresh) (bsv-rs#171).
    mutated: bool,
    /// Set by [`tx_mut`](Self::tx_mut) when it drops bytes the entry held:
    /// the reference keeps such an entry's `_rawTx`, re-synced from the
    /// mutated transaction (`BeefTx.ts:160-169`), so its atomic copy takes
    /// the raw branch (`Beef.ts:465`; #798's second fold).
    raw_dropped: bool,
}

/// Shared across threads: a `RefCell` added under it fails every build (#843d1).
const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<BeefTx>();
};

impl BeefTx {
    /// Creates a BeefTx from a parsed Transaction.
    pub fn from_tx(tx: Transaction, bump_index: Option<usize>) -> Self {
        let mut btx = Self {
            bump_index,
            tx: Some(tx),
            raw_tx: None,
            txid: None,
            input_txids: Vec::new(),
            is_valid: None,
            mutated: false,
            raw_dropped: false,
        };
        btx.update_input_txids();
        btx
    }

    /// Creates a BeefTx from raw transaction bytes.
    ///
    /// # Errors
    ///
    /// `Error::BeefError` for bytes that are not exactly one transaction
    /// (#817), with or without `bump_index`: cut short or malformed, in the
    /// words the reference's scan throws at the same read
    /// (`Serialized transaction exceeds available BEEF data`,
    /// `ReaderUint8Array read exceeds available data`, `non-canonical varInt`;
    /// `ts-stack@edf6e03` `BeefTx.ts:16-48`), or with bytes after the lock
    /// time, `Serialized transaction has N bytes after its lock time`. A raw
    /// entry has no length on the wire, so such bytes would misframe every
    /// element a writer wrote after them. The reference scans only where no
    /// index is given and reads a prefix (stated rows, the root `CLAUDE.md`);
    /// until #817 this kept the bytes and dropped the parse's failure.
    pub fn from_raw_tx(raw_tx: Vec<u8>, bump_index: Option<usize>) -> Result<Self> {
        super::beef_raw_frame::one_transaction(&raw_tx).map_err(crate::Error::BeefError)?;
        Ok(Self::from_framed_raw_tx(raw_tx, bump_index))
    }

    /// [`from_raw_tx`](Self::from_raw_tx) for bytes already framed as one
    /// transaction: `merge_beef`'s source entries, written and read back by
    /// its verdict before any is merged (#817).
    pub(crate) fn from_framed_raw_tx(raw_tx: Vec<u8>, bump_index: Option<usize>) -> Self {
        let mut btx = Self {
            bump_index,
            tx: None,
            raw_tx: Some(raw_tx),
            txid: None,
            input_txids: Vec::new(),
            is_valid: None,
            mutated: false,
            raw_dropped: false,
        };
        btx.update_input_txids();
        btx
    }

    /// A raw transaction read from a BEEF: its bytes and their parse, both
    /// in hand, read once (the whole-BEEF reader's collect, bsv-rs#86).
    pub(crate) fn from_parts(tx: Transaction, raw_tx: Vec<u8>, bump_index: Option<usize>) -> Self {
        let mut btx = Self {
            bump_index,
            tx: Some(tx),
            raw_tx: Some(raw_tx),
            txid: None,
            input_txids: Vec::new(),
            is_valid: None,
            mutated: false,
            raw_dropped: false,
        };
        btx.update_input_txids();
        btx
    }

    /// The entry with its txid in hand: the display hex of the hash the
    /// decoder computed as the bytes passed, so [`txid`](Self::txid) does not
    /// serialize and hash the transaction again on each call (bsv-rs#86).
    #[must_use]
    pub(crate) fn with_txid(mut self, txid: String) -> Self {
        self.txid = Some(txid);
        self
    }

    /// Creates a BeefTx from just a transaction ID.
    pub fn from_txid(txid: String) -> Self {
        Self {
            bump_index: None,
            tx: None,
            raw_tx: None,
            txid: Some(txid),
            input_txids: Vec::new(),
            is_valid: None,
            mutated: false,
            raw_dropped: false,
        }
    }

    /// Sets the bump index.
    pub fn set_bump_index(&mut self, index: Option<usize>) {
        self.bump_index = index;
        self.update_input_txids();
    }

    /// Returns true if this entry's proof vouches for it — the same as
    /// [`proof_vouches`](Self::proof_vouches): `false` for an entry the
    /// ambiguous-length rule sets aside (CVE-2017-12842) and for one with no
    /// proof claim. The index as written is still
    /// [`bump_index_as_written`](Self::bump_index_as_written).
    pub fn has_proof(&self) -> bool {
        self.proof_vouches()
    }

    /// Whether this entry's merkle-path proof vouches for it: the one public
    /// predicate the proof doors use to decide "proven", and the one a caller
    /// asks for the same.
    ///
    /// True only when the entry carries a bump index AND is not of the length
    /// that collides with a merkle inner node (CVE-2017-12842). A bundle whose
    /// claim does not carry the entry at its lowest level is refused by every
    /// verifying door ([`Beef::verify_valid`](super::beef::Beef::verify_valid),
    /// the streaming reader, [`Transaction::verify`](super::Transaction::verify)),
    /// so a vouching entry in a bundle those doors accept is proven at its
    /// lowest level. An entry of the colliding length is judged as an unproven
    /// transaction — its inputs are required to be present, like any unproven
    /// transaction's — through the shared rule
    /// `proof_ambiguity::is_ambiguous_merkle_leaf`.
    pub fn proof_vouches(&self) -> bool {
        self.bump_index.is_some() && !self.is_ambiguous_merkle_leaf_entry()
    }

    /// The serialized length of this entry's transaction (its raw bytes when
    /// present, else its parse), or `None` for a txid-only entry that holds no
    /// bytes to measure.
    pub(crate) fn serialized_len(&self) -> Option<usize> {
        self.raw_tx
            .as_deref()
            .map(<[u8]>::len)
            .or_else(|| self.tx.as_ref().map(|t| t.to_binary().len()))
    }

    /// True when this entry's transaction serializes to the merkle-inner-node
    /// length (CVE-2017-12842), so its proof is not used.
    pub(crate) fn is_ambiguous_merkle_leaf_entry(&self) -> bool {
        self.serialized_len()
            .is_some_and(super::proof_ambiguity::is_ambiguous_merkle_leaf)
    }

    /// Returns true if this is a txid-only entry (no transaction data).
    pub fn is_txid_only(&self) -> bool {
        self.txid.is_some() && self.raw_tx.is_none() && self.tx.is_none()
    }

    /// Returns the transaction ID.
    ///
    /// Computes and caches the txid if not already known.
    #[allow(clippy::panic)] // #134: every constructor sets a transaction, raw bytes or a txid; a Result here is a breaking change
    pub fn txid(&self) -> String {
        if let Some(ref txid) = self.txid {
            return txid.clone();
        }

        if let Some(ref tx) = self.tx {
            // A transaction's id is always its fields' hash (#843): an edit
            // through `tx_mut` clears its caches at the transaction's door.
            return tx.id();
        }

        if let Some(ref raw_tx) = self.raw_tx {
            // Compute txid from raw transaction bytes
            let hash = sha256d(raw_tx);
            let mut reversed = hash;
            reversed.reverse();
            return to_hex(&reversed);
        }

        panic!("BeefTx has no transaction data or txid");
    }

    /// Returns a reference to the parsed transaction, parsing from raw bytes if needed.
    pub fn tx(&self) -> Option<&Transaction> {
        self.tx.as_ref()
    }

    /// Returns a mutable reference to the parsed transaction, parsing from
    /// raw bytes if needed.
    ///
    /// From this call the transaction is the entry's only reading (bsv-rs#171,
    /// as `@bsv/sdk` 3's `BeefTx.syncRawTxFromTransaction`): the bytes and the
    /// txid it was read with are dropped, so [`txid`](Self::txid) is the
    /// mutated transaction's hash and the writer emits its serialization; the
    /// BUMP index stays as it was, so a proven entry whose hash moves is
    /// refused `TxidNotInBump`. `input_txids` is refreshed by the BEEF's next
    /// whole-BEEF reader (`sort_txs`, `verify_structure`, `verify_valid`,
    /// `is_valid`, `to_binary`, `to_binary_atomic`, `trim_known_proven`,
    /// `to_log_string`) or [`Beef::reindex`](super::beef::Beef::reindex),
    /// which also re-key the BEEF's index by the new txid; until then a
    /// lookup by the new txid misses and one by the old txid finds nothing,
    /// so a per-entry merge of the new txid stores it a second time (the
    /// #171 window, stated). [`Beef::edit_tx`](super::beef::Beef::edit_tx)
    /// re-keys the entry at once (#817).
    #[deprecated(note = "use Beef::edit_tx")]
    pub fn tx_mut(&mut self) -> Option<&mut Transaction> {
        self.parse_raw();
        if self.tx.is_some() {
            self.raw_dropped |= self.raw_tx.is_some();
            self.raw_tx = None;
            self.txid = None;
            self.mutated = true;
        }
        self.tx.as_mut()
    }

    /// The parsed transaction, parsing from raw bytes if needed, for a
    /// reader: unlike [`tx_mut`](Self::tx_mut) the entry keeps its bytes.
    pub(crate) fn parsed(&mut self) -> Option<&Transaction> {
        self.parse_raw();
        self.tx.as_ref()
    }

    /// After [`tx_mut`](Self::tx_mut), reads `input_txids` from the mutated
    /// transaction again; true when it did.
    pub(crate) fn refresh(&mut self) -> bool {
        if !std::mem::take(&mut self.mutated) {
            return false;
        }
        self.update_input_txids();
        true
    }

    /// The txid the entry holds, without hashing: the decoder's hash of the
    /// bytes it read (`collect.rs`), `merge_raw_tx`'s or `from_txid`'s.
    /// `None` for an entry built by the public `from_raw_tx` or `from_tx`
    /// and for one mutated through `tx_mut` (#621's fold: `merge_beef` hashes
    /// such an entry's bytes, never trusting `txid()`'s reading of its
    /// fields, which a stale cache after `raw_tx_or_compute` could part from
    /// until #843, whose doors empty the caches before every edit).
    pub(crate) fn held_txid(&self) -> Option<&str> {
        self.txid.as_deref()
    }

    /// The bytes [`to_writer`](Self::to_writer) writes for the entry's
    /// transaction, as [`Beef::to_binary`](super::beef::Beef::to_binary)
    /// writes them (after its `refresh`, which drops a mutated transaction's
    /// cached hash and bytes): the held bytes, else the transaction's
    /// serialization; `None` for a txid-only entry. The snapshot form of an
    /// entry in `merge_beef` (#621's second fold).
    pub(crate) fn written_tx_bytes(&self) -> Option<std::borrow::Cow<'_, [u8]>> {
        if let Some(ref raw_tx) = self.raw_tx {
            return Some(std::borrow::Cow::Borrowed(raw_tx));
        }
        let tx = self.tx.as_ref()?;
        Some(std::borrow::Cow::Owned(tx.to_binary()))
    }

    /// The input txids the BEEF's next `refresh` would give an entry mutated
    /// through [`tx_mut`](Self::tx_mut), read without changing the entry;
    /// `None` when it is not waiting on a refresh (its `input_txids` are
    /// current). For `merge_beef`'s order of a source it does not sort
    /// (#621's second fold).
    pub(crate) fn refreshed_input_txids(&self) -> Option<Vec<String>> {
        if !self.mutated {
            return None;
        }
        if self.has_proof() {
            return Some(Vec::new());
        }
        Some(self.tx.as_ref().map(input_txids_of).unwrap_or_default())
    }

    /// True when the entry's txid is `txid`, without a copy when it is held.
    pub(crate) fn has_txid(&self, txid: &str) -> bool {
        match self.txid {
            Some(ref held) => held == txid,
            None => self.txid() == txid,
        }
    }

    /// Parses the raw bytes into the transaction, when only the bytes are
    /// held and they parse.
    fn parse_raw(&mut self) {
        if self.tx.is_none() {
            if let Some(Ok(tx)) = self.raw_tx.as_deref().map(Transaction::from_binary) {
                self.tx = Some(tx);
            }
        }
    }

    /// Returns the raw transaction bytes.
    pub fn raw_tx(&self) -> Option<&[u8]> {
        if self.raw_tx.is_some() {
            return self.raw_tx.as_deref();
        }

        None
    }

    /// True when the entry holds bytes or held them before
    /// [`tx_mut`](Self::tx_mut) dropped them: the reference's
    /// `tx._rawTx != null`, the atomic copy's raw branch (`Beef.ts:464-465`).
    pub(crate) fn held_raw(&self) -> bool {
        self.raw_tx.is_some() || self.raw_dropped
    }

    /// Returns raw transaction bytes, computing from parsed tx if needed.
    pub fn raw_tx_or_compute(&mut self) -> Option<Vec<u8>> {
        if let Some(ref raw_tx) = self.raw_tx {
            return Some(raw_tx.clone());
        }

        if let Some(ref tx) = self.tx {
            let bytes = tx.to_binary();
            self.raw_tx = Some(bytes.clone());
            return Some(bytes);
        }

        None
    }

    /// True for a raw transaction whose input count is 0. A txid-only entry
    /// has no bytes to read and is never this.
    ///
    /// Such bytes are no transaction: the node refuses one before any script
    /// runs, so no block holds it and nothing spends it. Since 0.4.1
    /// [`Beef::verify_valid`](super::beef::Beef::verify_valid) refuses a BEEF
    /// that carries one, with or without a BUMP index, as the streaming
    /// reader does (`Kind::NoInputs`).
    pub fn has_no_inputs(&self) -> bool {
        if let Some(ref tx) = self.tx {
            return tx.inputs().is_empty();
        }
        match self.raw_tx {
            // The input count is the varint after the four bytes of version.
            Some(ref raw_tx) => {
                let mut reader = Reader::new(raw_tx);
                reader.read_bytes(4).is_ok() && matches!(reader.read_var_int_num(), Ok(0))
            }
            None => false,
        }
    }

    /// True for a raw transaction with at least one input and an output
    /// count of 0. A txid-only entry has no bytes to read and is never this;
    /// raw bytes that do not parse are not this either (the parse refuses
    /// them first).
    ///
    /// The node refuses such bytes beside a transaction with no input, after
    /// it (bsv-script-lean@87f0461 `lean/BsvScript/TxRules.lean:86`,
    /// `checkTransactionCommon_voutEmpty`). Since 0.4.3
    /// [`Beef::verify_valid`](super::beef::Beef::verify_valid) refuses a BEEF
    /// that carries one, with or without a BUMP index, as the streaming
    /// reader does (`Kind::NoOutputs`).
    pub fn has_no_outputs(&self) -> bool {
        if self.has_no_inputs() {
            return false;
        }
        if let Some(ref tx) = self.tx {
            return tx.outputs().is_empty();
        }
        match self.raw_tx {
            Some(ref raw_tx) => {
                matches!(Transaction::from_binary(raw_tx), Ok(tx) if tx.outputs().is_empty())
            }
            None => false,
        }
    }

    /// Updates the input_txids list based on transaction data.
    fn update_input_txids(&mut self) {
        // Computed afresh: a second call (`set_bump_index`, or a reader that
        // set the parse after the bytes) names each txid once, not again.
        self.input_txids = Vec::new();
        if self.proof_vouches() {
            // A proof that vouches for the inputs means we need not track
            // them. A 64-byte proven entry's proof does NOT vouch
            // (CVE-2017-12842, `proof_ambiguity`): it is judged as unproven,
            // so its input txids are tracked here like any unproven entry's.
            return;
        }

        self.parse_raw();

        if let Some(ref tx) = self.tx {
            self.input_txids = input_txids_of(tx);
        }
    }

    /// Reads a BeefTx from a Reader.
    pub fn from_reader(reader: &mut Reader, version: u32) -> Result<Self> {
        if version == BEEF_V2 {
            let format = reader.read_u8()?;

            match TxDataFormat::from_u8(format) {
                Some(TxDataFormat::TxidOnly) => {
                    // Read txid (reversed)
                    let txid_slice = reader.read_bytes(32)?;
                    let mut txid_bytes = txid_slice.to_vec();
                    txid_bytes.reverse();
                    let txid = to_hex(&txid_bytes);
                    Ok(Self::from_txid(txid))
                }
                Some(TxDataFormat::RawTxAndBumpIndex) => {
                    let bump_index = reader.read_var_int_num()?;
                    let (tx, raw_tx) = read_tx(reader)?;
                    Ok(Self::from_parts(tx, raw_tx, Some(bump_index)))
                }
                Some(TxDataFormat::RawTx) | None => {
                    let (tx, raw_tx) = read_tx(reader)?;
                    Ok(Self::from_parts(tx, raw_tx, None))
                }
            }
        } else {
            // V1 format
            let (tx, raw_tx) = read_tx(reader)?;
            let has_bump = reader.read_u8()? != 0;
            let bump_index = if has_bump {
                Some(reader.read_var_int_num()?)
            } else {
                None
            };
            Ok(Self::from_parts(tx, raw_tx, bump_index))
        }
    }
}

/// The txids `tx`'s inputs name, each once, in input order.
fn input_txids_of(tx: &Transaction) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut txids = Vec::new();
    for input in tx.inputs() {
        // The txid the outpoint names: the source's id where the text does
        // not parse (#869's third fold), as `get_source_txid` otherwise reads.
        if let Some(txid) = crate::transaction::transaction::outpoint_txid_name(input) {
            if !txid.is_empty() && seen.insert(txid.clone()) {
                txids.push(txid);
            }
        }
    }
    txids
}

/// A raw transaction at the reader: its parse and the bytes it took.
fn read_tx(reader: &mut Reader) -> Result<(Transaction, Vec<u8>)> {
    let tx_start = reader.position();
    let tx = Transaction::from_reader(reader)?;
    Ok((tx, reader.consumed_since(tx_start).to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::from_hex;

    // Simple P2PKH transaction hex
    const TEST_TX_HEX: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";

    #[test]
    fn test_from_tx() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let beef_tx = BeefTx::from_tx(tx, None);
        assert!(!beef_tx.is_txid_only());
        assert!(!beef_tx.has_proof());
        assert_eq!(beef_tx.txid().len(), 64);
    }

    #[test]
    fn test_from_raw_tx() {
        let raw_tx = from_hex(TEST_TX_HEX).unwrap();
        let beef_tx = BeefTx::from_raw_tx(raw_tx, Some(0)).expect("the bytes are one transaction");
        assert!(!beef_tx.is_txid_only());
        assert!(beef_tx.has_proof());
        assert_eq!(beef_tx.bump_index(), Some(0));
    }

    #[test]
    fn test_from_txid() {
        let txid = "abc123".repeat(11)[..64].to_string();
        let beef_tx = BeefTx::from_txid(txid.clone());
        assert!(beef_tx.is_txid_only());
        assert!(!beef_tx.has_proof());
        assert_eq!(beef_tx.txid(), txid);
    }

    #[test]
    fn test_input_txids() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let beef_tx = BeefTx::from_tx(tx, None);
        // This transaction has one input, so should have one input txid
        assert_eq!(beef_tx.input_txids.len(), 1);
    }

    #[test]
    fn test_input_txids_cleared_with_proof() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let beef_tx = BeefTx::from_tx(tx, Some(0));
        // With a proof, input_txids should be empty
        assert!(beef_tx.input_txids.is_empty());
    }

    /// Through 0.8.3 the reader computed an unproven entry's input txids
    /// twice (`from_raw_tx`, then again once the parse was set) and kept
    /// both: `input_txids` named each parent twice, and
    /// `SortResult::missing_inputs` a missing parent twice. So did a second
    /// `set_bump_index`.
    #[test]
    fn a_read_entry_names_each_input_txid_once() {
        let raw = from_hex(TEST_TX_HEX).unwrap();
        let mut bytes = raw.clone();
        bytes.push(0); // V1: no BUMP index
        let mut entry = BeefTx::from_reader(&mut Reader::new(&bytes), super::BEEF_V1).unwrap();
        assert_eq!(entry.input_txids.len(), 1);
        entry.set_bump_index(None);
        entry.set_bump_index(None);
        assert_eq!(entry.input_txids.len(), 1);

        let mut v2 = vec![0u8];
        v2.extend_from_slice(&raw);
        let entry = BeefTx::from_reader(&mut Reader::new(&v2), BEEF_V2).unwrap();
        assert_eq!(entry.input_txids.len(), 1);
    }

    #[test]
    fn test_tx_data_format() {
        assert_eq!(TxDataFormat::from_u8(0), Some(TxDataFormat::RawTx));
        assert_eq!(
            TxDataFormat::from_u8(1),
            Some(TxDataFormat::RawTxAndBumpIndex)
        );
        assert_eq!(TxDataFormat::from_u8(2), Some(TxDataFormat::TxidOnly));
        assert_eq!(TxDataFormat::from_u8(3), None);
    }

    // #603: the surviving mutants of the widened oracle (run 41327640129),
    // each killed from the sibling's rule and vector or the reference's.

    /// The sibling's `corpus/chain/mempool/mempool.jsonl` row
    /// `regular-empty-inputs` (bsv-script-lean@387dab3), recorded
    /// `bad-txns-vin-empty` against the node: version 2, no input, one
    /// output.
    const REGULAR_EMPTY_INPUTS: &str = "0200000000018403000000000000015100000000";

    /// The same file's row `regular-empty-outputs`, recorded
    /// `bad-txns-vout-empty`: version 2, one input, no output.
    const REGULAR_EMPTY_OUTPUTS: &str = "020000000101010101010101010101010101010101010101010101010101010101010101010000000000ffffffff0000000000";

    /// `TEST_TX_HEX` is block 170's spend, the first transaction between two
    /// keys; its txid is a recorded chain fact.
    const TEST_TX_ID: &str = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";

    /// An entry of `hex`'s bytes as the BEEF reader holds them: raw bytes
    /// alone under a BUMP index (the proven entry is not parsed), and the
    /// bytes parsed without one.
    fn raw_and_parsed(hex: &str) -> [BeefTx; 2] {
        let raw = from_hex(hex).unwrap();
        let proven =
            BeefTx::from_raw_tx(raw.clone(), Some(0)).expect("the bytes are one transaction");
        assert!(
            proven.tx().is_none(),
            "a proven entry keeps its bytes alone"
        );
        let unproven = BeefTx::from_raw_tx(raw, None).expect("the bytes are one transaction");
        assert!(unproven.tx().is_some(), "an unproven entry is parsed");
        [proven, unproven]
    }

    /// bsv-script-lean@387dab3 `lean/BsvScript/TxRules.lean:88`
    /// (`checkTransactionCommon`: `if tx.inputs.isEmpty then throw .vinEmpty`,
    /// before the output check at `:89`; `checkTransactionCommon_vinEmpty`,
    /// `:220-224`), the vector `regular-empty-inputs` of `corpus/chain/mempool`
    /// recorded `bad-txns-vin-empty`: the entry has no input and is not the
    /// no-output case, read from its bytes and from its parse.
    #[test]
    fn vin_empty_is_has_no_inputs_txrules_chain_mempool_regular_empty_inputs() {
        for entry in raw_and_parsed(REGULAR_EMPTY_INPUTS) {
            assert!(entry.has_no_inputs(), "bad-txns-vin-empty");
            assert!(!entry.has_no_outputs(), "vin-empty is judged first");
        }
    }

    /// bsv-script-lean@387dab3 `lean/BsvScript/TxRules.lean:89`
    /// (`if tx.outputs.isEmpty then throw .voutEmpty`, behind the input
    /// check; `checkTransactionCommon_voutEmpty`, `:227-231`), the vector
    /// `regular-empty-outputs` of `corpus/chain/mempool` recorded
    /// `bad-txns-vout-empty`: one input, so not `has_no_inputs`, and no
    /// output, read from its bytes and from its parse.
    #[test]
    fn vout_empty_is_has_no_outputs_txrules_chain_mempool_regular_empty_outputs() {
        for entry in raw_and_parsed(REGULAR_EMPTY_OUTPUTS) {
            assert!(!entry.has_no_inputs(), "one input");
            assert!(entry.has_no_outputs(), "bad-txns-vout-empty");
        }
    }

    /// The same rule on a transaction it accepts at both checks
    /// (`TxRules.lean:88-89`): one input and two outputs, so neither; and a
    /// txid-only entry, which has no bytes for the rule to read.
    #[test]
    fn a_transaction_with_inputs_and_outputs_is_neither_txrules_check_transaction_common() {
        for entry in raw_and_parsed(TEST_TX_HEX) {
            assert!(!entry.has_no_inputs());
            assert!(!entry.has_no_outputs());
        }
        let known = BeefTx::from_txid(TEST_TX_ID.to_string());
        assert!(!known.has_no_inputs());
        assert!(!known.has_no_outputs());
    }

    /// `ts-stack@edf6e03` `BeefTx.ts:105-116`: an entry's txid is the held one
    /// or the hash of its transaction; `has_txid` answers that comparison
    /// whether the txid is held (a txid-only entry, a read entry) or not (an
    /// entry built from a transaction or bytes).
    #[test]
    fn has_txid_is_the_entry_txid_beef_tx_ts_105_116() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let other = "00".repeat(32);
        let entries = [
            BeefTx::from_tx(tx, None),
            BeefTx::from_raw_tx(from_hex(TEST_TX_HEX).unwrap(), Some(0))
                .expect("the bytes are one transaction"),
            BeefTx::from_txid(TEST_TX_ID.to_string()),
        ];
        for entry in entries {
            assert_eq!(entry.txid(), TEST_TX_ID);
            assert!(entry.has_txid(TEST_TX_ID));
            assert!(!entry.has_txid(&other));
        }
    }

    /// `ts-stack@edf6e03` `BeefTx.ts:144-151` (`getRawTxBytes`): the bytes
    /// held, else the parsed transaction's serialization, kept; a txid-only
    /// entry has none.
    #[test]
    fn raw_tx_or_compute_is_the_held_bytes_or_the_serialization_beef_tx_ts_144_151() {
        let raw = from_hex(TEST_TX_HEX).unwrap();
        let mut read =
            BeefTx::from_raw_tx(raw.clone(), Some(0)).expect("the bytes are one transaction");
        assert_eq!(read.raw_tx_or_compute(), Some(raw.clone()));

        let mut built = BeefTx::from_tx(Transaction::from_hex(TEST_TX_HEX).unwrap(), None);
        assert_eq!(built.raw_tx(), None);
        assert_eq!(built.raw_tx_or_compute(), Some(raw.clone()));
        assert_eq!(built.raw_tx(), Some(raw.as_slice()), "kept");

        let mut known = BeefTx::from_txid(TEST_TX_ID.to_string());
        assert_eq!(known.raw_tx_or_compute(), None);
    }

    /// `ts-stack@edf6e03` `BeefTx.ts:218-233` (`updateInputTxids`, a `Set` of
    /// the inputs' source txids) and `:31-33` (the reader's scan, the same
    /// `Set`): two inputs spending two outputs of one parent name it once.
    /// The entry is the crate's writer's bytes, read as the BEEF reader reads
    /// an unproven entry.
    #[test]
    fn two_inputs_of_one_parent_name_it_once_beef_tx_ts_218_233() {
        use crate::script::{LockingScript, UnlockingScript};
        use crate::transaction::{TransactionInput, TransactionOutput};
        let parent = "e5".repeat(32);
        let mut tx = Transaction::new();
        for vout in 0..2 {
            let mut input = TransactionInput::new(parent.parse().unwrap(), vout);
            input.unlocking_script = Some(UnlockingScript::from_binary(&[]).unwrap());
            tx.inputs_mut().push(input);
        }
        tx.outputs_mut().push(TransactionOutput::new(
            1_000,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ));
        let mut bytes = tx.to_binary();
        bytes.push(0); // V1: no BUMP index
        let entry = BeefTx::from_reader(&mut Reader::new(&bytes), BEEF_V1).unwrap();
        assert_eq!(entry.input_txids, vec![parent.clone()]);
        assert_eq!(BeefTx::from_tx(tx, None).input_txids, vec![parent]);
    }

    /// `ts-stack@edf6e03` `BeefTx.ts:160-177` (`syncRawTxFromTransaction`):
    /// a transaction mutated in place is the entry's reading, its txid the
    /// mutated one's hash and its input list read again, the sync true when
    /// they changed and false when nothing did (`:164`, `:176`). Here the
    /// mutation goes through `tx_mut` and the sync is `refresh` (bsv-rs#171).
    #[test]
    #[allow(deprecated)] // the deprecated `tx_mut` and its `refresh` are what this pins
    fn a_transaction_mutated_through_tx_mut_is_the_entry_reading_beef_tx_ts_160_177() {
        let raw = from_hex(TEST_TX_HEX).unwrap();
        let mut entry = BeefTx::from_raw_tx(raw, None).expect("the bytes are one transaction");
        assert!(!entry.refresh(), "nothing mutated, nothing to sync");
        let before = entry.input_txids.clone();
        assert_eq!(before.len(), 1);

        let parent = "e6".repeat(32);
        let mutated = {
            let tx = entry
                .tx_mut()
                .expect("a parsed entry yields its transaction");
            tx.inputs_mut()[0].source_txid = Some(parent.parse().unwrap());
            tx.clone()
        };
        assert_ne!(mutated.id(), TEST_TX_ID);
        assert_eq!(entry.txid(), mutated.id(), "named by the mutated hash");
        assert!(entry.has_txid(&mutated.id()));
        assert!(!entry.has_txid(TEST_TX_ID));
        assert_eq!(entry.raw_tx_or_compute(), Some(mutated.to_binary()));
        assert_eq!(entry.input_txids, before, "until the sync");

        assert!(entry.refresh(), "the identity and the inputs moved");
        assert_eq!(entry.input_txids, vec![parent]);
        assert!(!entry.refresh(), "synced once");
    }
}
