//! Transaction.
//!
//! Represents a complete Bitcoin transaction with inputs, outputs, and metadata.
//! Provides parsing, serialization, signing, and fee computation functionality.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::beef::{Beef, BeefLinkLimits};
use super::beef_tx::{BeefTx, BEEF_V1, BEEF_V2};
use super::input::TransactionInput;
use super::merkle_path::MerklePath;
use super::output::TransactionOutput;
use super::proof_ambiguity::is_ambiguous_merkle_leaf;
use crate::primitives::{from_hex, sha256d, to_hex, var_int_len, Reader, Writer};
use crate::script::{LockingScript, SigningContext, UnlockingScript};
use crate::Result;

use super::transaction_reader::{refuse_trailing, EF_TRAILING_DATA, TRAILING_DATA};

mod ef_reader;

/// Number of placeholder outputs to fabricate for an EF source transaction whose
/// spent output index is `source_output_index`, or `None` if that many outputs
/// would exceed the fabrication budget (an implausibly large / adversarial vout
/// that no real transaction could have).
///
/// EF (BRC-30) carries only the ONE spent output per input, so `from_ef` builds a
/// stand-in source tx with the real output at position `source_output_index`.
/// That index is an attacker-controlled `u32` (up to `u32::MAX`); fabricating
/// billions of default outputs would OOM-abort the parser.
///
/// The count is computed and compared in **`u64`** so the `+ 1` cannot overflow
/// on any target. On `wasm32` `usize` is 32-bit, so the earlier
/// `source_output_index as usize + 1` wrapped `u32::MAX` to `0` — silently
/// passing the budget check and then indexing a zero-length vec (index-OOB panic
/// ⇒ `panic = abort`). Doing the arithmetic in `u64` and only narrowing *after*
/// the guard (where the value is known ≤ the small budget) closes that.
fn ef_source_placeholder_len(source_output_index: u32) -> Option<usize> {
    const MAX_FABRICATED_BYTES: usize = 16 * 1024 * 1024;
    let max_outputs = MAX_FABRICATED_BYTES / core::mem::size_of::<TransactionOutput>().max(1);
    let needed = source_output_index as u64 + 1; // u64: cannot overflow on 32-bit
    if needed > max_outputs as u64 {
        return None;
    }
    // `needed <= max_outputs` (a small, platform-independent budget), so the
    // narrowing to `usize` is exact on every target.
    Some(needed as usize)
}

/// Represents a complete Bitcoin transaction.
///
/// This struct encapsulates all the details required for creating, signing,
/// and processing a Bitcoin transaction, including inputs, outputs, version,
/// and lock time.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput};
///
/// let mut tx = Transaction::new();
/// tx.add_input(TransactionInput::new("abc123...".to_string(), 0))?;
/// tx.add_output(TransactionOutput::new(100_000, locking_script))?;
/// tx.fee(None, ChangeDistribution::Equal).await?;
/// tx.sign().await?;
/// ```
///
/// `Clone` and `Drop` walk the linked `source_transaction` ancestry with an
/// explicit stack, not by recursion (0.3.35, bsv-stack-lean #57): a chain of
/// unproven links a stranger's BEEF can carry is as deep as the BEEF is long,
/// and the derived glue spent several stack frames per link. `Debug` prints
/// each input's linked source as its txid, not its ancestry (0.3.35, P0-5c).
pub struct Transaction {
    /// Transaction version number.
    ///
    /// Version 1 is standard. Version 2 enables BIP 68/112/113 features.
    pub version: u32,

    /// Transaction inputs.
    pub inputs: Vec<TransactionInput>,

    /// Transaction outputs.
    pub outputs: Vec<TransactionOutput>,

    /// Lock time.
    ///
    /// If non-zero, specifies the earliest time or block height at which
    /// the transaction can be added to the blockchain.
    pub lock_time: u32,

    /// Metadata for attaching additional data to the transaction.
    ///
    /// This is not included in the serialized transaction.
    pub metadata: HashMap<String, Value>,

    /// Merkle path (BRC-74 BUMP) proving this transaction is in a block.
    ///
    /// When set, indicates this transaction has been mined and has SPV proof.
    /// Used by `to_beef()` to determine when to stop walking the ancestry chain.
    pub merkle_path: Option<MerklePath>,

    // Caches for serialization and hashing
    cached_hash: RefCell<Option<[u8; 32]>>,
    raw_bytes_cache: RefCell<Option<Vec<u8>>>,
    hex_cache: RefCell<Option<String>>,
}

/// Specifies how change should be distributed among change outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeDistribution {
    /// Distribute change equally among all change outputs.
    Equal,
    /// Distribute change randomly using Benford's law distribution.
    Random,
}

/// Script offsets for efficient script retrieval from binary transaction data.
#[derive(Debug, Clone)]
pub struct ScriptOffsets {
    /// Offsets for input scripts.
    pub inputs: Vec<ScriptOffset>,
    /// Offsets for output scripts.
    pub outputs: Vec<ScriptOffset>,
}

/// Offset and length of a script within binary transaction data.
#[derive(Debug, Clone)]
pub struct ScriptOffset {
    /// Input/output index.
    pub index: usize,
    /// Byte offset within the transaction.
    pub offset: usize,
    /// Length of the script in bytes.
    pub length: usize,
}

impl Transaction {
    /// Creates a new empty transaction with default version 1.
    pub fn new() -> Self {
        Self {
            version: 1,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: 0,
            metadata: HashMap::new(),
            merkle_path: None,
            cached_hash: RefCell::new(None),
            raw_bytes_cache: RefCell::new(None),
            hex_cache: RefCell::new(None),
        }
    }

    /// Creates a new transaction with the specified parameters.
    pub fn with_params(
        version: u32,
        inputs: Vec<TransactionInput>,
        outputs: Vec<TransactionOutput>,
        lock_time: u32,
    ) -> Self {
        Self {
            version,
            inputs,
            outputs,
            lock_time,
            metadata: HashMap::new(),
            merkle_path: None,
            cached_hash: RefCell::new(None),
            raw_bytes_cache: RefCell::new(None),
            hex_cache: RefCell::new(None),
        }
    }

    /// Parses a transaction from binary data: the bytes are exactly one
    /// transaction.
    ///
    /// A byte after the lock time is refused as
    /// `TransactionError("Serialized transaction contains trailing data")`,
    /// the reference's words (`ts-stack@edf6e03` `Transaction.ts:532-535`);
    /// until #840 such bytes were kept as the cached serialization and hashed
    /// into the txid. To read one transaction from the front of a longer
    /// buffer, use [`from_reader`](Self::from_reader).
    ///
    /// ```
    /// use bsv_rs::transaction::Transaction;
    /// let tx = Transaction::new();
    /// let mut bytes = tx.to_binary();
    /// assert_eq!(Transaction::from_binary(&bytes)?.id(), tx.id());
    /// bytes.push(0);
    /// assert!(Transaction::from_binary(&bytes).is_err());
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    pub fn from_binary(bin: &[u8]) -> Result<Self> {
        let tx = Self::from_whole(bin, TRAILING_DATA)?;
        *tx.raw_bytes_cache.borrow_mut() = Some(bin.to_vec());
        Ok(tx)
    }

    /// One transaction read from `bin`, a byte after it refused in `words`.
    fn from_whole(bin: &[u8], words: &str) -> Result<Self> {
        let mut reader = Reader::new(bin);
        let tx = Self::from_reader(&mut reader)?;
        refuse_trailing(&reader, words)?;
        Ok(tx)
    }

    /// Parses a transaction from a hex string: the text is exactly one
    /// transaction, refused as [`from_binary`](Self::from_binary) refuses
    /// bytes after it (#840).
    pub fn from_hex(hex: &str) -> Result<Self> {
        let bin = from_hex(hex)?;
        let tx = Self::from_whole(&bin, TRAILING_DATA)?;
        *tx.hex_cache.borrow_mut() = Some(hex.to_lowercase());
        *tx.raw_bytes_cache.borrow_mut() = Some(bin);
        Ok(tx)
    }

    /// Parses a transaction from Extended Format (BRC-30).
    ///
    /// The EF format includes source satoshis and locking scripts for each input,
    /// enabling SPV verification without needing the full source transactions.
    ///
    /// # Arguments
    ///
    /// * `ef` - The binary EF data
    ///
    /// # Returns
    ///
    /// The parsed transaction with source transaction data populated.
    /// An input spending output `n` is given a source transaction of `n + 1`
    /// outputs, the spent one at `n`; [`from_ef_bounded`](Self::from_ef_bounded)
    /// reads under a figure for those outputs over every input.
    /// Bytes from a party you do not trust are read through that door, with a
    /// figure your memory allows (each output is
    /// `size_of::<TransactionOutput>()` bytes).
    pub fn from_ef(ef: &[u8]) -> Result<Self> {
        Self::read_ef(ef, None)
    }

    /// Parses a transaction from a hex-encoded Extended Format string.
    ///
    /// # Arguments
    ///
    /// * `hex` - The hex-encoded EF data
    ///
    /// # Returns
    ///
    /// The parsed transaction, as [`from_ef`](Self::from_ef) reads its bytes;
    /// [`from_hex_ef_bounded`](Self::from_hex_ef_bounded) reads under a figure.
    pub fn from_hex_ef(hex: &str) -> Result<Self> {
        let bin = from_hex(hex)?;
        Self::from_ef(&bin)
    }

    /// Parses script offsets from binary transaction data.
    ///
    /// This is useful for efficiently retrieving scripts from stored transaction data
    /// without parsing the entire transaction.
    ///
    /// # Arguments
    ///
    /// * `bin` - The binary transaction data
    ///
    /// # Returns
    ///
    /// The script offsets for inputs and outputs. The bytes are exactly one
    /// transaction: a missing lock time or a byte after it is refused, as the
    /// reference's `parseScriptOffsets` refuses them (#840).
    pub fn parse_script_offsets(bin: &[u8]) -> Result<ScriptOffsets> {
        let mut reader = Reader::new(bin);
        let mut input_offsets = Vec::new();
        let mut output_offsets = Vec::new();

        // Skip version
        reader.read_u32_le()?;

        // Parse input offsets
        let input_count = reader.read_var_int_num()?;
        for i in 0..input_count {
            // Skip txid and vout (36 bytes)
            reader.read_bytes(36)?;

            let script_len = reader.read_var_int_num()?;
            let offset = reader.position();

            input_offsets.push(ScriptOffset {
                index: i,
                offset,
                length: script_len,
            });

            // Skip script and sequence
            reader.read_bytes(script_len)?;
            reader.read_u32_le()?;
        }

        // Parse output offsets
        let output_count = reader.read_var_int_num()?;
        for i in 0..output_count {
            // Skip satoshis
            reader.read_u64_le()?;

            let script_len = reader.read_var_int_num()?;
            let offset = reader.position();

            output_offsets.push(ScriptOffset {
                index: i,
                offset,
                length: script_len,
            });

            // Skip script
            reader.read_bytes(script_len)?;
        }

        // The lock time, then nothing: the reference's `parseScriptOffsets`
        // (`Transaction.ts:460-462`, #840).
        reader.read_u32_le()?;
        refuse_trailing(&reader, TRAILING_DATA)?;

        Ok(ScriptOffsets {
            inputs: input_offsets,
            outputs: output_offsets,
        })
    }

    // ===================
    // BEEF Format Methods
    // ===================

    /// Parses a transaction from BEEF format.
    ///
    /// # Arguments
    ///
    /// * `beef` - The BEEF binary data
    /// * `txid` - Optional txid to extract. If None, returns the last transaction.
    ///
    /// # Returns
    ///
    /// The parsed transaction.
    pub fn from_beef(beef: &[u8], txid: Option<&str>) -> Result<Self> {
        Self::from_beef_with_limits(beef, txid, &BeefLinkLimits::default())
    }

    /// As [`from_beef`](Self::from_beef), but with an explicit
    /// [`BeefLinkLimits`].
    ///
    /// The default `from_beef` refuses an answer whose input ancestry would
    /// re-materialize a shared parent far beyond the BEEF's own size (bsv-rs
    /// #749, a memory-exhaustion denial of service reached through the overlay
    /// lookup resolver and every other door that parses a stranger's BEEF). A
    /// caller linking a large BEEF whose source it TRUSTS passes
    /// [`BeefLinkLimits::unbounded`](crate::transaction::BeefLinkLimits::unbounded)
    /// to restore the old, unbounded linking.
    #[allow(clippy::missing_errors_doc)] // as `from_beef`, its sibling
    pub fn from_beef_with_limits(
        beef: &[u8],
        txid: Option<&str>,
        limits: &BeefLinkLimits,
    ) -> Result<Self> {
        let parsed = Beef::from_binary(beef)?;

        // Route through `find_atomic_transaction` so the returned transaction
        // carries its merkle path and linked input sources, matching the
        // TypeScript `Transaction.fromBEEF` (which resolves the target txid and
        // then calls `Beef.findAtomicTransaction` -> `addInputProof`). Cloning
        // the parsed transaction alone would drop the BUMP, because bumps live
        // in `Beef::bumps` and are referenced by `BeefTx::bump_index` rather
        // than being stored inside the transaction.
        // Target resolution order is the TS SDK's, verbatim
        // (`Transaction.fromAnyBeef`, ts-stack packages/sdk
        // src/transaction/Transaction.ts): `txid ?? beef.atomicTxid ??
        // lastTx.txid`. The middle preference matters: an Atomic BEEF names its
        // subject in the header, and wallet serializers do NOT all place the
        // subject last in wire order. Falling straight to `txs.last()` handed
        // back a PARENT for such beefs — the mis-pick behind the
        // zanaadu#284 stored-BEEF corruption and a wrong-subject hazard for any
        // caller validating "the" transaction of an atomic submit.
        let target = match txid {
            Some(id) => id.to_string(),
            None => match parsed.atomic_txid.clone() {
                Some(atomic) => atomic,
                None => parsed.txs.last().map(BeefTx::txid).ok_or_else(|| {
                    crate::Error::TransactionError("No transactions in BEEF".to_string())
                })?,
            },
        };
        parsed
            .find_atomic_transaction_limited(&target, limits)?
            .ok_or_else(|| {
                crate::Error::TransactionError(format!("Transaction {target} not found in BEEF"))
            })
    }

    /// Parses a transaction from Atomic BEEF format.
    ///
    /// The atomic txid in the BEEF header identifies the transaction to return.
    pub fn from_atomic_beef(beef: &[u8]) -> Result<Self> {
        Self::from_atomic_beef_with_limits(beef, &BeefLinkLimits::default())
    }

    /// As [`from_atomic_beef`](Self::from_atomic_beef), but with an explicit
    /// [`BeefLinkLimits`]; see
    /// [`from_beef_with_limits`](Self::from_beef_with_limits) for the #749 bound.
    #[allow(clippy::missing_errors_doc)] // as `from_atomic_beef`, its sibling
    pub fn from_atomic_beef_with_limits(beef: &[u8], limits: &BeefLinkLimits) -> Result<Self> {
        let parsed = Beef::from_binary(beef)?;

        let txid = parsed.atomic_txid.as_ref().ok_or_else(|| {
            crate::Error::TransactionError("Not an Atomic BEEF format".to_string())
        })?;

        parsed
            .find_atomic_transaction_limited(txid, limits)?
            .ok_or_else(|| {
                crate::Error::TransactionError("Atomic transaction not found".to_string())
            })
    }

    /// Parses a BEEF and returns its SUBJECT alone — the target transaction
    /// with its own fields (txid, outputs), WITHOUT linking its input ancestry.
    ///
    /// Linking populates each input's `source_transaction`; it never changes
    /// the subject's own txid or outputs. A door that reads only the subject (a
    /// lookup resolver caching a txid, or reading an advertisement's output)
    /// therefore gets the same answer here, without paying — or being refused
    /// by — the #749 re-materialization bound that [`from_beef`](Self::from_beef)
    /// applies for the ancestry it does not use. Target resolution is
    /// `from_beef`'s: `txid ?? atomic_txid ?? the last entry`.
    #[allow(clippy::missing_errors_doc)] // as `from_beef`, its sibling
    pub fn from_beef_subject(beef: &[u8], txid: Option<&str>) -> Result<Self> {
        let parsed = Beef::from_binary(beef)?;
        let target = match txid {
            Some(id) => id.to_string(),
            None => match parsed.atomic_txid.clone() {
                Some(atomic) => atomic,
                None => parsed.txs.last().map(BeefTx::txid).ok_or_else(|| {
                    crate::Error::TransactionError("No transactions in BEEF".to_string())
                })?,
            },
        };
        parsed
            .find_txid(&target)
            .and_then(|b| b.tx().cloned())
            .ok_or_else(|| {
                crate::Error::TransactionError(format!("Transaction {target} not found in BEEF"))
            })
    }

    /// Serializes this transaction to BEEF format.
    ///
    /// This method walks the `source_transaction` chain for each input,
    /// collecting all ancestor transactions and their merkle proofs until
    /// it reaches transactions that are proven (have a `merkle_path`).
    /// The entries are written in the order the walk collects them — each
    /// entry's sources above it, this transaction last (BRC-62's rule) —
    /// not the dependency order [`Beef::to_binary`](crate::transaction::Beef)
    /// sorts a BEEF a caller assembles by hand into. Since 0.8.8: until
    /// then the sort could place a proven ancestor after this transaction,
    /// so a reader taking the last entry ([`from_beef`](Self::from_beef)
    /// with no txid) read the ancestor, not this transaction.
    ///
    /// # Arguments
    ///
    /// * `allow_partial` - If true, skips inputs with missing source transactions.
    ///   If false, returns an error if any source transaction is missing.
    ///
    /// # Returns
    ///
    /// The BEEF binary data containing this transaction and all required ancestors.
    ///
    /// # Errors
    ///
    /// Returns an error if `allow_partial` is false and any input is missing
    /// its source transaction.
    pub fn to_beef(&self, allow_partial: bool) -> Result<Vec<u8>> {
        let mut beef = self.ancestry_beef(BEEF_V2, allow_partial)?;
        Ok(beef.to_binary())
    }

    /// Serializes this transaction and its ancestors to BEEF V1 format.
    ///
    /// BEEF V1 (BRC-62) has no TXID-only entries, for a reader that takes no V2 (BRC-96).
    /// This method is identical to `to_beef()` but produces V1 format output: the
    /// entries in the order the walk collects them, this transaction last (BRC-62's
    /// rule; see [`to_beef`](Self::to_beef)).
    ///
    /// # Arguments
    ///
    /// * `allow_partial` - If true, skips inputs with missing source transactions.
    ///   If false, returns an error if any source transaction is missing.
    ///
    /// # Returns
    ///
    /// The BEEF V1 binary data containing all ancestor transactions and merkle proofs.
    ///
    /// # Errors
    ///
    /// Returns an error if `allow_partial` is false and any input is missing
    /// its source transaction.
    pub fn to_beef_v1(&self, allow_partial: bool) -> Result<Vec<u8>> {
        let mut beef = self.ancestry_beef(BEEF_V1, allow_partial)?;
        Ok(beef.to_binary())
    }

    /// Serializes this transaction to Atomic BEEF format.
    ///
    /// The Atomic BEEF format (BRC-95) includes a 4-byte prefix `0x01010101`,
    /// followed by this transaction's TXID, and then the BEEF data containing
    /// only this transaction and its dependencies, this transaction last on the
    /// wire (BRC-62's rule; see [`to_beef`](Self::to_beef)): the closure is
    /// sorted and this transaction then moved last by
    /// [`Beef::to_binary_atomic`].
    ///
    /// # Arguments
    ///
    /// * `allow_partial` - If true, skips inputs with missing source transactions.
    ///   If false, returns an error if any source transaction is missing.
    ///
    /// # Returns
    ///
    /// The Atomic BEEF binary data.
    ///
    /// # Errors
    ///
    /// Returns an error if `allow_partial` is false and any input is missing
    /// its source transaction.
    pub fn to_atomic_beef(&self, allow_partial: bool) -> Result<Vec<u8>> {
        let mut beef = self.ancestry_beef(BEEF_V2, allow_partial)?;
        let txid = self.id();
        beef.to_binary_atomic(&txid)
    }

    /// The BEEF of this transaction and its ancestry under `version`'s word,
    /// the entries in the order [`collect_ancestors`](Self::collect_ancestors)
    /// builds — each entry's sources above it, this transaction last (BRC-62's
    /// rule) — held in that order for writing, without the Beef-level
    /// dependency sort: a BEEF these doors write ends with this transaction,
    /// as the reference's transaction door writes what it collects without a
    /// sort (`ts-stack@edf6e03` `Transaction.ts:1787-1839`), while its
    /// `Beef.toBinary` — and this crate's — still sorts a BEEF a caller
    /// assembles by hand. Until 0.8.8 the doors sorted, so a graph holding
    /// a proven entry beside a missing source wrote the subject before it.
    fn ancestry_beef(&self, version: u32, allow_partial: bool) -> Result<Beef> {
        let mut beef = Beef::with_version(version);

        // Collect all ancestors in dependency order
        let mut seen_txids: HashSet<String> = HashSet::new();
        let mut ancestors: Vec<Transaction> = Vec::new();
        let mut bumps: Vec<MerklePath> = Vec::new();
        let mut bump_index_by_root: HashMap<String, usize> = HashMap::new();

        self.collect_ancestors(
            allow_partial,
            &mut seen_txids,
            &mut ancestors,
            &mut bumps,
            &mut bump_index_by_root,
        )?;

        // Add all collected merkle paths to the BEEF
        for bump in bumps {
            beef.merge_bump(bump);
        }

        // The ancestors as the walk collected them, each entry's sources
        // above it, this transaction last
        for ancestor in ancestors {
            beef.merge_transaction(ancestor);
        }

        beef.hold_order();
        Ok(beef)
    }

    /// Collects ancestor transactions and their merkle proofs.
    ///
    /// This implements the same algorithm as the TypeScript and Go SDKs:
    /// - If this transaction has a merkle_path (is proven), add it and stop descending
    /// - Otherwise, collect ancestors from each input's source_transaction first
    /// - Ancestors are returned in dependency order (oldest first)
    /// - Merkle proofs are deduplicated by block height and computed root
    ///
    /// The walk is depth first with an explicit stack, not recursive (0.3.35,
    /// bsv-stack-lean #57), in the recursive walk's order: inputs from the
    /// last to the first, a txid already collected skipped on entry, a
    /// transaction collected after its sources. Each collected transaction is
    /// a copy WITHOUT its ancestry (the BEEF needs its bytes, not its sources;
    /// an input with no `source_txid` gets its source's id), where the
    /// recursive walk cloned every ancestor's whole ancestry again, which made
    /// `to_beef` quadratic in a chain's depth. The reference walks with an
    /// explicit stack too (`@bsv/sdk` `Transaction.toBEEF`).
    ///
    /// # Arguments
    ///
    /// * `allow_partial` - If true, skip inputs with missing source transactions
    /// * `seen_txids` - Set of already-processed txids (for cycle detection)
    /// * `ancestors` - Output vector of ancestor transactions in dependency order
    /// * `bumps` - Output vector of deduplicated merkle paths
    /// * `bump_index_by_root` - Map from "height:root" to bump index for deduplication
    fn collect_ancestors(
        &self,
        allow_partial: bool,
        seen_txids: &mut HashSet<String>,
        ancestors: &mut Vec<Transaction>,
        bumps: &mut Vec<MerklePath>,
        bump_index_by_root: &mut HashMap<String, usize>,
    ) -> Result<()> {
        /// An unproven transaction whose sources are being collected, and how
        /// many of its inputs (counted from the last) are left to visit.
        struct Frame<'a> {
            tx: &'a Transaction,
            txid: String,
            inputs_left: usize,
        }

        let mut stack: Vec<Frame> = Vec::new();
        let mut entering: Option<&Transaction> = Some(self);
        loop {
            if let Some(tx) = entering.take() {
                let txid = tx.id();
                if seen_txids.contains(&txid) {
                    // Already collected: skip it.
                } else if let Some(ref merkle_path) = tx.merkle_path {
                    // Proven (mined): add the proof and the transaction, and
                    // do not descend. Deduplicate merkle proofs by block
                    // height and computed root.
                    let root = merkle_path.compute_root(Some(&txid)).unwrap_or_default();
                    let key = format!("{}:{}", merkle_path.block_height, root);

                    if let Some(&existing_idx) = bump_index_by_root.get(&key) {
                        // Combine with existing bump at same height/root
                        if bumps[existing_idx].combine(merkle_path).is_err() {
                            // If combine fails, just add as new
                            let new_idx = bumps.len();
                            bumps.push(merkle_path.clone());
                            bump_index_by_root.insert(key, new_idx);
                        }
                    } else {
                        // Add as new bump
                        let new_idx = bumps.len();
                        bumps.push(merkle_path.clone());
                        bump_index_by_root.insert(key, new_idx);
                    }

                    seen_txids.insert(txid);
                    ancestors.push(tx.clone_for_beef());
                } else {
                    // Not proven: collect its sources first, last input first
                    // (like the TypeScript SDK) for the dependency order.
                    stack.push(Frame {
                        tx,
                        txid,
                        inputs_left: tx.inputs.len(),
                    });
                }
            }

            let Some(top) = stack.last_mut() else {
                return Ok(());
            };
            if top.inputs_left == 0 {
                // After processing all ancestors, add this transaction
                let Some(frame) = stack.pop() else {
                    return Ok(());
                };
                seen_txids.insert(frame.txid);
                ancestors.push(frame.tx.clone_for_beef());
                continue;
            }
            top.inputs_left -= 1;
            let i = top.inputs_left;
            let input = &top.tx.inputs[i];
            if let Some(source_tx) = input.source_transaction.as_deref() {
                entering = Some(source_tx);
            } else if !allow_partial {
                // Missing source transaction and not allowing partial
                let source_txid = input.source_txid.as_deref().unwrap_or("unknown");
                return Err(crate::Error::TransactionError(format!(
                    "Missing source transaction for input {} (txid: {}). \
                     Set allow_partial=true to skip missing source transactions.",
                    i, source_txid
                )));
            }
            // If allow_partial and source_transaction is None, just skip this input
        }
    }

    /// The copy of this transaction a BEEF stores: every field but the
    /// ancestry, with each input's `source_txid` filled from its source when
    /// it had none, so its bytes, its txid and its input txids are this
    /// transaction's.
    fn clone_for_beef(&self) -> Transaction {
        let mut copy = self.clone_without_sources();
        for (copy_input, input) in copy.inputs.iter_mut().zip(&self.inputs) {
            if copy_input.source_txid.is_none() {
                if let Some(source) = input.source_transaction.as_deref() {
                    copy_input.source_txid = Some(source.id());
                }
            }
        }
        copy
    }

    /// Invalidates all serialization caches.
    ///
    /// Public because `inputs`/`outputs` are public fields: after mutating
    /// them directly (e.g. setting `outputs[i].satoshis` or an input's
    /// `unlocking_script`), call this so `to_binary()`/`hash()`/`id()` reflect
    /// the mutation instead of returning stale cached bytes.
    pub fn invalidate_caches(&self) {
        *self.cached_hash.borrow_mut() = None;
        *self.raw_bytes_cache.borrow_mut() = None;
        *self.hex_cache.borrow_mut() = None;
    }

    /// Adds an input to the transaction.
    ///
    /// # Arguments
    ///
    /// * `input` - The input to add
    ///
    /// # Errors
    ///
    /// Returns an error if the input has neither a source TXID nor source transaction.
    pub fn add_input(&mut self, mut input: TransactionInput) -> Result<()> {
        if input.source_txid.is_none() && input.source_transaction.is_none() {
            return Err(crate::Error::TransactionError(
                "A reference to an input transaction is required. If the input transaction itself \
                 cannot be referenced, its TXID must still be provided."
                    .to_string(),
            ));
        }

        // Default sequence to final if not set
        if input.sequence == 0 {
            input.sequence = 0xFFFFFFFF;
        }

        self.invalidate_caches();
        self.inputs.push(input);
        Ok(())
    }

    /// Adds an output to the transaction.
    ///
    /// # Arguments
    ///
    /// * `output` - The output to add
    ///
    /// # Errors
    ///
    /// Returns an error if the output is missing required fields.
    pub fn add_output(&mut self, output: TransactionOutput) -> Result<()> {
        if !output.change && output.satoshis.is_none() {
            return Err(crate::Error::TransactionError(
                "Either satoshis must be defined or change must be set to true".to_string(),
            ));
        }

        self.invalidate_caches();
        self.outputs.push(output);
        Ok(())
    }

    /// Adds a P2PKH output to the transaction.
    ///
    /// # Arguments
    ///
    /// * `address` - The P2PKH address (Base58Check encoded)
    /// * `satoshis` - Optional amount; if None, creates a change output
    pub fn add_p2pkh_output(&mut self, address: &str, satoshis: Option<u64>) -> Result<()> {
        use crate::primitives::from_base58_check;
        use crate::script::Script;

        // Decode the address to get the pubkey hash
        let (version, pubkey_hash) = from_base58_check(address)?;

        // Verify it's a P2PKH address (version 0x00 for mainnet)
        if version.len() != 1 || (version[0] != 0x00 && version[0] != 0x6f) {
            return Err(crate::Error::TransactionError(format!(
                "Invalid P2PKH address version: {:?}",
                version
            )));
        }

        if pubkey_hash.len() != 20 {
            return Err(crate::Error::TransactionError(
                "Invalid pubkey hash length".to_string(),
            ));
        }

        // Build P2PKH locking script: OP_DUP OP_HASH160 <pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG
        let mut script = Script::new();
        script
            .write_opcode(0x76) // OP_DUP
            .write_opcode(0xa9) // OP_HASH160
            .write_bin(&pubkey_hash)
            .write_opcode(0x88) // OP_EQUALVERIFY
            .write_opcode(0xac); // OP_CHECKSIG

        let locking_script = LockingScript::from_script(script);

        match satoshis {
            Some(sats) => self.add_output(TransactionOutput::new(sats, locking_script)),
            None => self.add_output(TransactionOutput::new_change(locking_script)),
        }
    }

    /// Adds an OP_FALSE OP_RETURN output with a single data payload.
    ///
    /// Creates a safe data carrier output (unspendable, prunable) with the given data.
    /// The output has 0 satoshis.
    ///
    /// # Arguments
    ///
    /// * `data` - The data to embed in the OP_RETURN output
    pub fn add_op_return_output(&mut self, data: &[u8]) -> Result<()> {
        self.add_op_return_parts_output(&[data])
    }

    /// Adds an OP_FALSE OP_RETURN output with multiple data parts.
    ///
    /// Creates a safe data carrier output (unspendable, prunable) with multiple
    /// push-data segments. The output has 0 satoshis.
    ///
    /// # Arguments
    ///
    /// * `parts` - The data parts to embed in the OP_RETURN output
    pub fn add_op_return_parts_output(&mut self, parts: &[&[u8]]) -> Result<()> {
        use crate::script::Script;

        let mut script = Script::new();
        script
            .write_opcode(0x00) // OP_FALSE
            .write_opcode(0x6a); // OP_RETURN
        for part in parts {
            script.write_bin(part);
        }

        let locking_script = LockingScript::from_script(script);
        self.add_output(TransactionOutput::new(0, locking_script))
    }

    /// Adds a hash puzzle output to the transaction.
    ///
    /// Creates a locking script that requires both knowledge of a secret preimage
    /// and a valid P2PKH signature to spend:
    /// `OP_HASH160 <HASH160(secret)> OP_EQUALVERIFY OP_DUP OP_HASH160 <pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG`
    ///
    /// # Arguments
    ///
    /// * `secret` - The secret string whose HASH160 becomes the puzzle
    /// * `public_key_hash` - Hex-encoded 20-byte public key hash
    /// * `satoshis` - The amount to lock in the output
    pub fn add_hash_puzzle_output(
        &mut self,
        secret: &str,
        public_key_hash: &str,
        satoshis: u64,
    ) -> Result<()> {
        use crate::primitives::{from_hex as decode_hex, hash160};
        use crate::script::Script;

        let pubkey_hash_bytes = decode_hex(public_key_hash)?;
        if pubkey_hash_bytes.len() != 20 {
            return Err(crate::Error::TransactionError(
                "Invalid pubkey hash length, expected 20 bytes".to_string(),
            ));
        }

        let secret_hash = hash160(secret.as_bytes());

        let mut script = Script::new();
        script
            .write_opcode(0xa9) // OP_HASH160
            .write_bin(&secret_hash)
            .write_opcode(0x88) // OP_EQUALVERIFY
            .write_opcode(0x76) // OP_DUP
            .write_opcode(0xa9) // OP_HASH160
            .write_bin(&pubkey_hash_bytes)
            .write_opcode(0x88) // OP_EQUALVERIFY
            .write_opcode(0xac); // OP_CHECKSIG

        let locking_script = LockingScript::from_script(script);
        self.add_output(TransactionOutput::new(satoshis, locking_script))
    }

    /// Adds an input from a source transaction and output index, with an unlocking script template.
    ///
    /// This is a convenience wrapper that creates a `TransactionInput` with a full
    /// source transaction reference and assigns the given unlocking script template,
    /// matching the Go SDK's `AddInputFromTx` method.
    ///
    /// # Arguments
    ///
    /// * `source_tx` - The source transaction containing the output being spent
    /// * `vout` - The index of the output being spent in the source transaction
    /// * `template` - The unlocking script template for signing this input
    ///
    /// # Errors
    ///
    /// Returns an error if the input cannot be added (e.g., missing source data).
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use bsv_rs::transaction::Transaction;
    /// use bsv_rs::script::templates::P2PKH;
    ///
    /// let source_tx = Transaction::from_hex("...")?;
    /// let mut tx = Transaction::new();
    /// tx.add_input_from_tx(source_tx, 0, P2PKH::new().unlock(&private_key, None, None, None)?)?;
    /// ```
    pub fn add_input_from_tx(
        &mut self,
        source_tx: Transaction,
        vout: u32,
        template: crate::script::ScriptTemplateUnlock,
    ) -> Result<()> {
        let mut input = TransactionInput::with_source_transaction(source_tx, vout);
        input.set_unlocking_script_template(template);
        self.add_input(input)
    }

    /// Adds an input from a previous TXID, output index, locking script, and satoshis,
    /// with an unlocking script template.
    ///
    /// This is a convenience wrapper that creates a `TransactionInput` with a minimal
    /// source transaction containing the specified locking script and satoshis at the
    /// correct output index. This allows signing to work without having the full source
    /// transaction available, matching the Go SDK's `AddInputFrom` method.
    ///
    /// # Arguments
    ///
    /// * `prev_txid` - The hex-encoded TXID of the previous transaction
    /// * `vout` - The index of the output being spent
    /// * `prev_locking_script` - The locking script of the output being spent
    /// * `satoshis` - The satoshi value of the output being spent
    /// * `template` - The unlocking script template for signing this input
    ///
    /// # Errors
    ///
    /// Returns an error if the TXID is empty or not valid hex encoding of 32 bytes.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use bsv_rs::transaction::Transaction;
    /// use bsv_rs::script::{LockingScript, templates::P2PKH};
    ///
    /// let mut tx = Transaction::new();
    /// let locking_script = LockingScript::from_hex("76a914...88ac")?;
    /// tx.add_input_from(
    ///     "abc123...",
    ///     0,
    ///     &locking_script,
    ///     100_000,
    ///     P2PKH::new().unlock(&private_key, None, None, None)?,
    /// )?;
    /// ```
    pub fn add_input_from(
        &mut self,
        prev_txid: &str,
        vout: u32,
        prev_locking_script: &LockingScript,
        satoshis: u64,
        template: crate::script::ScriptTemplateUnlock,
    ) -> Result<()> {
        // Validate the TXID
        if prev_txid.is_empty() {
            return Err(crate::Error::TransactionError(
                "Previous TXID must not be empty".to_string(),
            ));
        }

        let txid_bytes = from_hex(prev_txid)?;
        if txid_bytes.len() != 32 {
            return Err(crate::Error::TransactionError(format!(
                "Invalid TXID length: expected 32 bytes (64 hex chars), got {} bytes",
                txid_bytes.len()
            )));
        }

        // Build a minimal source transaction with the correct output at the given index
        let mut source_tx = Transaction::new();
        for _ in 0..vout {
            source_tx
                .outputs
                .push(TransactionOutput::new(0, LockingScript::new()));
        }
        source_tx.outputs.push(TransactionOutput::new(
            satoshis,
            prev_locking_script.clone(),
        ));

        let mut input = TransactionInput::new(prev_txid.to_string(), vout);
        input.source_transaction = Some(Box::new(source_tx));
        input.set_unlocking_script_template(template);
        self.add_input(input)
    }

    /// Adds inputs from a slice of UTXOs.
    ///
    /// For each UTXO, creates a `TransactionInput` with a minimal source transaction
    /// containing the UTXO's locking script and satoshis at the correct output index.
    /// The unlocking script template is **not** set; the caller must set templates on
    /// the inputs separately or provide them during signing.
    ///
    /// This matches the Go SDK's `AddInputsFromUTXOs` method.
    ///
    /// # Arguments
    ///
    /// * `utxos` - The UTXOs to add as inputs
    ///
    /// # Errors
    ///
    /// Returns an error if any UTXO has an empty or invalid TXID.
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use bsv_rs::transaction::{Transaction, Utxo};
    /// use bsv_rs::script::LockingScript;
    ///
    /// let utxos = vec![
    ///     Utxo {
    ///         txid: "abc123...".to_string(),
    ///         vout: 0,
    ///         satoshis: 100_000,
    ///         locking_script: LockingScript::from_hex("76a914...88ac")?,
    ///     },
    /// ];
    /// let mut tx = Transaction::new();
    /// tx.add_inputs_from_utxos(&utxos)?;
    /// ```
    pub fn add_inputs_from_utxos(&mut self, utxos: &[super::input::Utxo]) -> Result<()> {
        for utxo in utxos {
            // Validate the TXID
            if utxo.txid.is_empty() {
                return Err(crate::Error::TransactionError(
                    "UTXO TXID must not be empty".to_string(),
                ));
            }

            let txid_bytes = from_hex(&utxo.txid)?;
            if txid_bytes.len() != 32 {
                return Err(crate::Error::TransactionError(format!(
                    "Invalid UTXO TXID length: expected 32 bytes (64 hex chars), got {} bytes",
                    txid_bytes.len()
                )));
            }

            // Build a minimal source transaction with the correct output at the given index
            let mut source_tx = Transaction::new();
            for _ in 0..utxo.vout {
                source_tx
                    .outputs
                    .push(TransactionOutput::new(0, LockingScript::new()));
            }
            source_tx.outputs.push(TransactionOutput::new(
                utxo.satoshis,
                utxo.locking_script.clone(),
            ));

            let mut input = TransactionInput::new(utxo.txid.clone(), utxo.vout);
            input.source_transaction = Some(Box::new(source_tx));
            self.add_input(input)?;
        }
        Ok(())
    }

    /// Updates the transaction metadata.
    ///
    /// # Arguments
    ///
    /// * `key` - The metadata key
    /// * `value` - The metadata value
    pub fn update_metadata(&mut self, key: &str, value: Value) {
        self.metadata.insert(key.to_string(), value);
    }

    /// Serializes the transaction to binary format.
    pub fn to_binary(&self) -> Vec<u8> {
        if let Some(ref bytes) = *self.raw_bytes_cache.borrow() {
            return bytes.clone();
        }

        let bytes = self.build_serialized_bytes();
        *self.raw_bytes_cache.borrow_mut() = Some(bytes.clone());
        bytes
    }

    /// Serializes the transaction to a hex string.
    pub fn to_hex(&self) -> String {
        if let Some(ref hex) = *self.hex_cache.borrow() {
            return hex.clone();
        }

        let bytes = self.to_binary();
        let hex = to_hex(&bytes);
        *self.hex_cache.borrow_mut() = Some(hex.clone());
        hex
    }

    /// Serializes the transaction to Extended Format (BRC-30).
    ///
    /// The EF format includes source satoshis and locking scripts for each input.
    ///
    /// # Errors
    ///
    /// Returns an error if any input is missing its source transaction.
    pub fn to_ef(&self) -> Result<Vec<u8>> {
        let mut writer = Writer::new();

        writer.write_u32_le(self.version);

        // Write EF marker
        writer.write_bytes(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xEF]);

        // Write inputs with source data
        writer.write_var_int(self.inputs.len() as u64);
        for input in &self.inputs {
            // Get TXID bytes (reversed)
            let txid_bytes = input.get_source_txid_bytes()?;
            writer.write_bytes(&txid_bytes);

            writer.write_u32_le(input.source_output_index);

            // Write unlocking script
            let unlocking_script = input
                .unlocking_script
                .as_ref()
                .ok_or_else(|| {
                    crate::Error::TransactionError("unlockingScript is undefined".to_string())
                })?
                .to_binary();
            writer.write_var_int(unlocking_script.len() as u64);
            writer.write_bytes(&unlocking_script);

            writer.write_u32_le(input.sequence);

            // Get source satoshis and locking script
            let source_tx = input.source_transaction.as_ref().ok_or_else(|| {
                crate::Error::TransactionError(
                    "All inputs must have source transactions when serializing to EF format"
                        .to_string(),
                )
            })?;

            let source_output = source_tx
                .outputs
                .get(input.source_output_index as usize)
                .ok_or_else(|| {
                    crate::Error::TransactionError("Source output index out of bounds".to_string())
                })?;

            writer.write_u64_le(source_output.satoshis.unwrap_or(0));

            let locking_script = source_output.locking_script.to_binary();
            writer.write_var_int(locking_script.len() as u64);
            writer.write_bytes(&locking_script);
        }

        // Write outputs
        writer.write_var_int(self.outputs.len() as u64);
        for output in &self.outputs {
            writer.write_u64_le(output.satoshis.unwrap_or(0));

            let script = output.locking_script.to_binary();
            writer.write_var_int(script.len() as u64);
            writer.write_bytes(&script);
        }

        writer.write_u32_le(self.lock_time);

        Ok(writer.into_bytes())
    }

    /// Serializes the transaction to a hex-encoded Extended Format string.
    pub fn to_hex_ef(&self) -> Result<String> {
        Ok(to_hex(&self.to_ef()?))
    }

    /// Hashes, deepest first, every linked source whose id this transaction's
    /// serialization reads THROUGH the source (an input with no
    /// `source_txid`, the shape `add_input_from_tx` builds), so reading an id
    /// never recurses more than one level: a chain built that way used to
    /// recurse once per link through `id()` (0.3.35, bsv-stack-lean #57). The
    /// reference does the same before it serializes (`@bsv/sdk`
    /// `Transaction.materializeSourceTXIDs`).
    fn hash_sources_without_txids(&self) {
        fn unhashed(input: &TransactionInput) -> Option<&Transaction> {
            if input.source_txid.is_some() {
                return None;
            }
            input
                .source_transaction
                .as_deref()
                .filter(|source| source.cached_hash.borrow().is_none())
        }
        if self.inputs.iter().all(|input| unhashed(input).is_none()) {
            return;
        }
        // Every reachable source to hash, each after the one that links it,
        // so the reversed list hashes a source before anything that reads it.
        let mut order: Vec<&Transaction> = Vec::new();
        let mut stack: Vec<&Transaction> = vec![self];
        while let Some(tx) = stack.pop() {
            for source in tx.inputs.iter().filter_map(unhashed) {
                order.push(source);
                stack.push(source);
            }
        }
        for source in order.into_iter().rev() {
            source.hash();
        }
    }

    /// Builds the serialized bytes for this transaction.
    fn build_serialized_bytes(&self) -> Vec<u8> {
        self.hash_sources_without_txids();
        let mut writer = Writer::new();

        writer.write_u32_le(self.version);

        // Write inputs
        writer.write_var_int(self.inputs.len() as u64);
        for input in &self.inputs {
            // Write TXID (reversed)
            if let Ok(txid_bytes) = input.get_source_txid_bytes() {
                writer.write_bytes(&txid_bytes);
            } else if let Some(ref tx) = input.source_transaction {
                let hash = tx.hash();
                writer.write_bytes(&hash);
            } else {
                writer.write_bytes(&[0u8; 32]);
            }

            writer.write_u32_le(input.source_output_index);

            // Write unlocking script
            if let Some(ref script) = input.unlocking_script {
                let script_bytes = script.to_binary();
                writer.write_var_int(script_bytes.len() as u64);
                writer.write_bytes(&script_bytes);
            } else {
                writer.write_var_int(0);
            }

            writer.write_u32_le(input.sequence);
        }

        // Write outputs
        writer.write_var_int(self.outputs.len() as u64);
        for output in &self.outputs {
            writer.write_u64_le(output.satoshis.unwrap_or(0));

            let script = output.locking_script.to_binary();
            writer.write_var_int(script.len() as u64);
            writer.write_bytes(&script);
        }

        writer.write_u32_le(self.lock_time);

        writer.into_bytes()
    }

    /// Computes the transaction hash (double SHA-256).
    ///
    /// This is the internal byte order hash, not the display TXID.
    pub fn hash(&self) -> [u8; 32] {
        if let Some(hash) = *self.cached_hash.borrow() {
            return hash;
        }

        let bytes = self.to_binary();
        let hash = sha256d(&bytes);
        *self.cached_hash.borrow_mut() = Some(hash);
        hash
    }

    /// Returns the transaction ID (TXID).
    ///
    /// The TXID is the reversed hash displayed as a hex string.
    pub fn id(&self) -> String {
        let hash = self.hash();
        let mut reversed = hash;
        reversed.reverse();
        to_hex(&reversed)
    }

    /// Returns the hash as a hex string (not reversed).
    pub fn hash_hex(&self) -> String {
        to_hex(&self.hash())
    }

    /// Signs the transaction by hydrating unlocking scripts from templates.
    ///
    /// This method processes each input that has an `unlocking_script_template`
    /// and generates the unlocking script by calling the template's sign method.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Any output is missing a satoshi amount (except change outputs)
    /// - Change outputs haven't been computed (call `fee()` first)
    /// - An input's `source_txid` (64 hex digits) is not the id of its linked
    ///   source, and that source has an input or a merkle path (#848, the
    ///   reference's refusal and words, `Transaction.ts:964-984`); no template
    ///   runs and no field moves. A descriptor source (no input, no path) is
    ///   exempt.
    /// - Template signing fails
    pub async fn sign(&mut self) -> Result<()> {
        self.invalidate_caches();

        // Validate all outputs have amounts
        for output in &self.outputs {
            if output.satoshis.is_none() {
                if output.change {
                    return Err(crate::Error::TransactionError(
                        "There are still change outputs with uncomputed amounts. Use the fee() \
                         method to compute the change amounts and transaction fees prior to signing."
                            .to_string(),
                    ));
                } else {
                    return Err(crate::Error::TransactionError(
                        "One or more transaction outputs is missing an amount. Ensure all output \
                         amounts are provided before signing."
                            .to_string(),
                    ));
                }
            }
        }

        // No complete or anchored source linked under another txid is signed
        // (#848): the signature would commit to the named outpoint with the
        // linked source's amount and script.
        super::source_link::refuse_at_sign(&self.inputs)?;

        // Sign each input with a template
        let raw_tx = self.to_binary();

        for i in 0..self.inputs.len() {
            if self.inputs[i].unlocking_script_template.is_some() {
                // Get source data for signing context
                let source_satoshis = self.inputs[i].source_satoshis().ok_or_else(|| {
                    crate::Error::TransactionError(format!(
                        "Input {} is missing source satoshis for signing",
                        i
                    ))
                })?;

                // Clone the locking script to avoid borrow issues
                let locking_script = self.inputs[i]
                    .source_locking_script()
                    .ok_or_else(|| {
                        crate::Error::TransactionError(format!(
                            "Input {} is missing source locking script for signing",
                            i
                        ))
                    })?
                    .clone();

                // Take the template temporarily
                let Some(template) = self.inputs[i].unlocking_script_template.take() else {
                    continue;
                };

                let context =
                    SigningContext::new(&raw_tx, i, source_satoshis, locking_script.as_script());
                let unlocking = template.sign(&context)?;

                self.inputs[i].unlocking_script = Some(unlocking);
                self.inputs[i].unlocking_script_template = Some(template);
            }
        }

        // Invalidate caches after signing
        self.invalidate_caches();

        Ok(())
    }

    /// Computes fees and distributes change.
    ///
    /// # Arguments
    ///
    /// * `model` - Optional fee model. If None, uses a default 1 sat/byte rate.
    /// * `change_distribution` - How to distribute change among change outputs.
    ///
    /// # Errors
    ///
    /// Returns an error if source transactions are missing for inputs.
    pub async fn fee(
        &mut self,
        fee_sats: Option<u64>,
        change_distribution: ChangeDistribution,
    ) -> Result<()> {
        self.invalidate_caches();

        // Calculate fee based on transaction size if not provided
        let fee = match fee_sats {
            Some(f) => f,
            None => {
                // Estimate transaction size and use 1 sat/byte as default
                self.estimate_size() as u64
            }
        };

        // Calculate total input satoshis
        let mut total_in: u64 = 0;
        for input in &self.inputs {
            let sats = input.source_satoshis().ok_or_else(|| {
                crate::Error::TransactionError(
                    "Source transactions are required for all inputs during fee computation"
                        .to_string(),
                )
            })?;
            total_in = super::amount::add_amount(total_in, sats, "Transaction input total")?;
        }

        // Calculate total output satoshis (excluding change)
        let mut total_out: u64 = 0;
        for output in &self.outputs {
            if !output.change {
                let sats = output.satoshis.unwrap_or(0);
                total_out = super::amount::add_amount(total_out, sats, "Transaction output total")?;
            }
        }

        // Calculate change
        let change = total_in.saturating_sub(fee).saturating_sub(total_out);

        if change == 0 {
            // Remove change outputs if no change
            self.outputs.retain(|o| !o.change);
            return Ok(());
        }

        // Distribute change
        self.distribute_change(change, change_distribution);

        Ok(())
    }

    /// Distributes change among change outputs. The random arm is the
    /// reference's `#distributeChange` (`ts-stack@edf6e03` `Transaction.ts:864-897`):
    /// a Benford portion of what remains to each but the last, the rest to the
    /// last, an output at 0 satoshis where the change runs out, as there (#868).
    /// The equal arm writes `change / n` to each and one satoshi more to each of
    /// the first `change % n`, where the reference gives the remainder to the
    /// last (`:886-892`; stated, the root `CLAUDE.md` row).
    fn distribute_change(&mut self, change: u64, distribution: ChangeDistribution) {
        let change_outputs: Vec<usize> = self
            .outputs
            .iter()
            .enumerate()
            .filter(|(_, o)| o.change)
            .map(|(i, _)| i)
            .collect();

        let Some((&last, rest)) = change_outputs.split_last() else {
            return;
        };

        match distribution {
            ChangeDistribution::Equal => {
                let per_output = change / change_outputs.len() as u64;
                let mut remaining = change % change_outputs.len() as u64;

                for &idx in &change_outputs {
                    let extra = if remaining > 0 {
                        remaining -= 1;
                        1
                    } else {
                        0
                    };
                    self.outputs[idx].satoshis = Some(per_output + extra);
                }
            }
            ChangeDistribution::Random => {
                // Benford's law, for privacy: each output but the last a
                // portion of what remains, the last the rest.
                let mut remaining = change;
                for &idx in rest {
                    let portion = Self::benford_number(remaining);
                    self.outputs[idx].satoshis = Some(portion);
                    remaining -= portion;
                }
                self.outputs[last].satoshis = Some(remaining);
            }
        }
    }

    /// The reference's `#benfordNumber(0, max)`: `floor(max * log10(1 + 1/d) / log10(10))`
    /// for a digit `d` of 1 to 9, never above `max` (the factor is at most log10(2)).
    /// The digit is drawn by `gen_range`, where the reference takes `Random(1)[0] % 9 + 1`.
    /// Until #868 it divided by `log10(1)`, zero.
    fn benford_number(max: u64) -> u64 {
        use rand::Rng;
        let d: f64 = rand::thread_rng().gen_range(1..=9) as f64;
        let factor = (1.0 + 1.0 / d).log10() / 10_f64.log10();
        (max as f64 * factor).floor() as u64
    }

    /// Returns the current fee based on inputs and outputs.
    ///
    /// # Errors
    ///
    /// Returns an error if source transactions are missing.
    pub fn get_fee(&self) -> Result<u64> {
        let mut total_in: u64 = 0;
        for input in &self.inputs {
            let sats = input.source_satoshis().ok_or_else(|| {
                crate::Error::TransactionError(
                    "Source transactions or sourceSatoshis are required for all inputs to calculate fee"
                        .to_string(),
                )
            })?;
            total_in = super::amount::add_amount(total_in, sats, "Transaction input total")?;
        }

        let mut total_out: u64 = 0;
        for output in &self.outputs {
            let sats = output.satoshis.unwrap_or(0);
            total_out = super::amount::add_amount(total_out, sats, "Transaction output total")?;
        }

        Ok(total_in.saturating_sub(total_out))
    }

    /// Estimates the transaction size in bytes.
    pub fn estimate_size(&self) -> usize {
        let mut size = 8; // version (4) + locktime (4)

        // Input count varint
        size += var_int_len(self.inputs.len() as u64);

        // Inputs
        for input in &self.inputs {
            size += 32; // TXID
            size += 4; // vout
            size += 4; // sequence

            // Unlocking script
            let script_len = input
                .unlocking_script
                .as_ref()
                .map(|s| s.to_binary().len())
                .or_else(|| {
                    input
                        .unlocking_script_template
                        .as_ref()
                        .map(|t| t.estimate_length())
                })
                .unwrap_or(0);

            size += var_int_len(script_len as u64) + script_len;
        }

        // Output count varint
        size += var_int_len(self.outputs.len() as u64);

        // Outputs
        for output in &self.outputs {
            size += 8; // satoshis
            let script_len = output.locking_script.to_binary().len();
            size += var_int_len(script_len as u64) + script_len;
        }

        size
    }

    /// Returns the number of inputs.
    pub fn input_count(&self) -> usize {
        self.inputs.len()
    }

    /// Returns the number of outputs.
    pub fn output_count(&self) -> usize {
        self.outputs.len()
    }

    /// Returns true if this is a coinbase transaction.
    ///
    /// A coinbase transaction has exactly one input with a null TXID
    /// (all zeros) and output index of 0xFFFFFFFF.
    pub fn is_coinbase(&self) -> bool {
        if self.inputs.len() != 1 {
            return false;
        }
        let input = &self.inputs[0];
        if input.source_output_index != 0xFFFFFFFF {
            return false;
        }
        // Check if source TXID is all zeros
        if let Some(ref txid) = input.source_txid {
            txid.chars().all(|c| c == '0')
        } else {
            false
        }
    }

    /// Returns true if this transaction has any data-only outputs (OP_RETURN).
    ///
    /// Checks each output's locking script using `Script::is_data()`.
    pub fn has_data_outputs(&self) -> bool {
        self.outputs
            .iter()
            .any(|o| o.locking_script.as_script().is_data())
    }

    /// Returns the total satoshis of all inputs that have source transaction data.
    ///
    /// Returns an error if any input is missing its source transaction, since
    /// the satoshi value cannot be determined without it.
    pub fn total_input_satoshis(&self) -> Result<u64> {
        let mut total: u64 = 0;
        for (i, input) in self.inputs.iter().enumerate() {
            match input.source_satoshis() {
                Some(sats) => {
                    total = total.checked_add(sats).ok_or_else(|| {
                        crate::Error::TransactionError("Input satoshis overflow".to_string())
                    })?;
                }
                None => {
                    return Err(crate::Error::TransactionError(format!(
                        "Input {} is missing source transaction data",
                        i
                    )));
                }
            }
        }
        Ok(total)
    }

    /// Returns the total satoshis of all outputs.
    pub fn total_output_satoshis(&self) -> u64 {
        // Saturating: a sum past `u64` panicked in a debug build (#868's class).
        self.outputs
            .iter()
            .filter_map(|o| o.satoshis)
            .fold(0, u64::saturating_add)
    }

    /// Every transaction reachable from `self` through `source_transaction`
    /// links, keyed by txid.
    ///
    /// A txid reached more than once keeps ONE copy: any copy carrying a
    /// merkle path wins outright (a proven transaction needs no ancestry at
    /// all), otherwise the copy with the most linked sources wins, and only
    /// the winner is descended. That makes the gather independent of which
    /// object copy a particular input happens to hold (`Beef::add_input_proof`
    /// links each distinct parent once and hands later inputs a bare stub),
    /// and keeps the work linear even on a graph linked by an older,
    /// duplicating walk.
    fn reachable_by_txid(&self) -> HashMap<String, &Transaction> {
        /// How much ancestry a copy carries: a proof beats every link count.
        fn linkage(tx: &Transaction) -> usize {
            if tx.merkle_path.is_some() {
                usize::MAX
            } else {
                tx.inputs
                    .iter()
                    .filter(|input| input.source_transaction.is_some())
                    .count()
            }
        }

        let mut by_txid: HashMap<String, &Transaction> = HashMap::new();
        let mut stack: Vec<&Transaction> = vec![self];
        while let Some(tx) = stack.pop() {
            match by_txid.entry(tx.id()) {
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    if linkage(tx) <= linkage(slot.get()) {
                        continue; // a copy at least as complete is already in
                    }
                    slot.insert(tx);
                }
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(tx);
                }
            }
            if tx.merkle_path.is_some() {
                continue; // proven: its ancestry is not needed
            }
            for input in &tx.inputs {
                if let Some(source) = input.source_transaction.as_deref() {
                    stack.push(source);
                }
            }
        }
        by_txid
    }

    /// Verifies this transaction using SPV (Simplified Payment Verification).
    ///
    /// The walk is BY TXID, not by object graph: every transaction reachable
    /// through `source_transaction` links is gathered into a map keyed by txid
    /// (see the private `reachable_by_txid` walk) and each txid is then processed
    /// exactly once:
    ///
    /// 1. a transaction carrying a merkle path is checked against the chain
    ///    tracker and is not descended;
    /// 2. an unproven one has its fee checked when a fee model is given, every
    ///    input's script executed with the source looked up BY TXID in the map,
    ///    and the reference's value rule applied (its outputs may not spend
    ///    more than its inputs);
    /// 3. the sources of an unproven transaction are queued by txid.
    ///
    /// Nothing is cloned and nothing depends on which copy of a parent an
    /// input holds, so a BEEF that links each distinct parent once (the linear
    /// structure `Beef::add_input_proof` builds, where later inputs sourcing
    /// the same txid get a bare stub) verifies exactly like one that links
    /// every input in full. The earlier object-graph walk forced that second
    /// structure, which is exponential on a diamond chain (0.3.21).
    ///
    /// An input whose `source_txid` (64 hex digits) names a transaction other
    /// than the one it links as `source_transaction` is refused, whatever the
    /// source holds (#848, the reference's refusal and words,
    /// `Transaction.ts:1423-1432`): it does not spend the coin it links. A
    /// stub that links nothing (its named txid resolved from the map) and an
    /// input whose named txid is its own linked source's id are unaffected.
    ///
    /// Matches the Go SDK's `spv.Verify()` and TS SDK's `Transaction.verify()`,
    /// whose inputs share one source object per txid by reference.
    ///
    /// A transaction the walk reaches with no input, or with an input and no
    /// output, is refused, proven or not: the error names it and the
    /// streaming reader's kind (`NoInputs`, `NoOutputs`), the node's two
    /// checks in their order (bsv-script-lean@87f0461
    /// `lean/BsvScript/TxRules.lean:85-86`). Until 0.4.3 a transaction with no
    /// inputs was a synthetic root, exempt from the value rule; the node
    /// mines no such transaction, so a root carries an input and, to be
    /// judged without its ancestry, a merkle path (bsv-stack-lean #59). The
    /// TS SDK refuses the same two for an unmined transaction, in the same
    /// order (`ts-stack@edf6e03` `Transaction.ts:1336-1342`); this walk asks
    /// it of a proven one too, as the streaming reader does.
    ///
    /// # Arguments
    ///
    /// * `chain_tracker` - The chain tracker for verifying merkle roots
    /// * `fee_model` - Optional fee model for fee validation
    pub async fn verify(
        &self,
        chain_tracker: &dyn super::ChainTracker,
        fee_model: Option<&dyn super::FeeModel>,
    ) -> Result<bool> {
        self.verify_with_memory_limit(chain_tracker, fee_model, None)
            .await
    }

    /// [`verify`](Self::verify) with a caller's LOCAL per-stack memory budget
    /// for the input scripts it runs. `None`, the budget the default `verify`
    /// passes, is this line's 32,000,000-byte default mode; `Some(n)` bounds
    /// each stack to `n` bytes, so an operand — and so the transient an
    /// arithmetic step holds (bsv-rs#374) — stays within it, keeping the peak
    /// under a memory-tight host (a consumer sets a budget at or below a tenth
    /// of its memory ceiling). A budget exhausted, or the allocator refusing a
    /// step's room, is `Error::ScriptEvaluationDeclined` — a decline, never read
    /// as an invalid transaction (bsv-rs#38). Additive: `verify`'s signature is
    /// unchanged.
    pub async fn verify_with_memory_limit(
        &self,
        chain_tracker: &dyn super::ChainTracker,
        fee_model: Option<&dyn super::FeeModel>,
        memory_limit: Option<usize>,
    ) -> Result<bool> {
        use crate::primitives::bsv::sighash::{TxInput, TxOutput, TxSighashCache};
        use crate::script::spend::PreGenesis;
        use crate::script::{p2sh_redeem::Redeem, Spend, TxSpendParams};

        let by_txid = self.reachable_by_txid();
        let genesis_height = genesis_height(chain_tracker, &by_txid).await;
        let overflow = || crate::Error::TransactionError("Input satoshis overflow".to_string());

        let mut verified_txids: HashSet<String> = HashSet::new();
        let mut tx_queue: Vec<String> = vec![self.id()];

        while let Some(txid) = tx_queue.pop() {
            if !verified_txids.insert(txid.clone()) {
                continue;
            }
            let Some(tx) = by_txid.get(&txid).copied() else {
                continue; // only txids found in the map are ever queued
            };
            refuse_no_transaction(tx, &txid)?;

            // If the transaction has a merkle path, verify it — UNLESS its
            // serialized length collides with a merkle inner node
            // (CVE-2017-12842, the fourth way): a 64-byte transaction's txid
            // cannot be told from a merkle inner node, so the path is not used
            // as proof (`proof_ambiguity::is_ambiguous_merkle_leaf`, the shared
            // rule). Such a transaction falls through to the unproven path
            // below, where its inputs' sources must be present and verify, the
            // way any unproven transaction's are. Otherwise the reference's
            // `MerklePath.verify` (`MerklePath.ts:476-500`, #734) asks the
            // tracker's current height at level-0 offset 0 alone and answers
            // false when `block_height + 100 > height`, so an offset-0 proof
            // under 100 blocks deep (a coinbase's maturity) is not proven.
            if let Some(ref merkle_path) = tx.merkle_path {
                if is_ambiguous_merkle_leaf(tx.to_binary().len()) {
                    // CVE-2017-12842: the path is not used as proof, but a path
                    // that does not bind this txid is a false claim, refused in
                    // the words every version used (the compute_root refusal)
                    // before the entry is set aside and judged as unproven.
                    merkle_path.compute_root(Some(&txid))?;
                } else if merkle_path.verify(&txid, chain_tracker).await? {
                    continue;
                } else {
                    return Err(crate::Error::TransactionError(format!(
                        "Invalid merkle path for transaction {}",
                        txid
                    )));
                }
            }

            // Resolve every input's source output BY TXID, and total the
            // inputs. The txid is the one the input names, falling back to the
            // id of whatever source object it holds (TS `Transaction.verify`
            // fills `sourceTXID` in the same way).
            let mut sources: Vec<(String, &TransactionOutput, Option<u64>)> =
                Vec::with_capacity(tx.inputs.len());
            let mut input_total: u64 = 0;
            for (vin, input) in tx.inputs.iter().enumerate() {
                // An input that links a source under another txid (#848) does
                // not spend the coin it links; refuse it, whatever the source
                // holds, as the reference does (`Transaction.ts:1423-1432`).
                if super::source_link::source_named_otherwise(input).is_some() {
                    return Err(crate::Error::TransactionError(format!(
                        "Verification failed because input {} of transaction {} does not \
                         reference its supplied source transaction.",
                        vin,
                        tx.id()
                    )));
                }
                let missing = || {
                    crate::Error::TransactionError(format!(
                        "Input {} has no source transaction",
                        vin
                    ))
                };
                let source_txid = input.get_source_txid().map_err(|_| missing())?;
                let source = by_txid.get(&source_txid).copied().ok_or_else(missing)?;
                // A source with no output is refused as itself, before the
                // index into its outputs could only say "out of bounds".
                refuse_no_transaction(source, &source_txid)?;
                let source_output = source
                    .outputs
                    .get(input.source_output_index as usize)
                    .ok_or_else(|| {
                        crate::Error::TransactionError(format!(
                            "Input {} source output index out of bounds",
                            vin
                        ))
                    })?;
                input_total = input_total
                    .checked_add(source_output.satoshis.unwrap_or(0))
                    .ok_or_else(overflow)?;
                let height = source
                    .merkle_path
                    .as_ref()
                    .map(|p| u64::from(p.block_height));
                sources.push((source_txid, source_output, height));
            }
            let mut output_total: u64 = 0;
            for output in &tx.outputs {
                output_total = output_total
                    .checked_add(output.satoshis.unwrap_or(0))
                    .ok_or_else(overflow)?;
            }

            // Verify fee if fee model is provided
            if let Some(fm) = fee_model {
                let tx_fee = input_total.saturating_sub(output_total);
                let required_fee = fm.compute_fee(tx)?;
                if tx_fee < required_fee {
                    return Err(crate::Error::TransactionError("Fee is too low".to_string()));
                }
            }

            // One input list and one output list per transaction, shared by
            // every input's spend with the sighash midstates (bsv-low #591).
            // Every input names a source txid: the resolution above refused
            // the transaction otherwise.
            let outputs: Vec<TxOutput> = tx
                .outputs
                .iter()
                .map(|o| TxOutput {
                    satoshis: o.satoshis.unwrap_or(0),
                    script: o.locking_script.to_binary(),
                })
                .collect();
            let inputs: Vec<TxInput> = tx
                .inputs
                .iter()
                .map(|inp| {
                    Ok(TxInput {
                        txid: inp.get_source_txid_bytes()?,
                        output_index: inp.source_output_index,
                        script: inp
                            .unlocking_script
                            .as_ref()
                            .map(|s| s.to_binary())
                            .unwrap_or_default(),
                        sequence: inp.sequence,
                    })
                })
                .collect::<Result<_>>()?;
            let shared = std::sync::Arc::new(TxSighashCache::new(
                tx.version as i32,
                inputs,
                outputs,
                tx.lock_time,
            ));

            // Verify each input's script
            for ((vin, input), (source_txid, source_output, height)) in
                tx.inputs.iter().enumerate().zip(sources)
            {
                let source_satoshis = source_output.satoshis.unwrap_or(0);
                let locking_script = &source_output.locking_script;
                let unlocking_script = input.unlocking_script.as_ref().ok_or_else(|| {
                    crate::Error::TransactionError(format!(
                        "Input {} is missing unlocking script",
                        vin
                    ))
                })?;

                let (lock, unlock) = (locking_script.to_binary(), unlocking_script.to_binary());
                let params = TxSpendParams {
                    transaction: shared.clone(),
                    input_index: vin,
                    source_satoshis,
                    locking_script: LockingScript::from_binary(&lock)?,
                    unlocking_script: UnlockingScript::from_binary(&unlock)?,
                    memory_limit,
                    work_limit: None,
                };
                let step = Redeem::of(&lock, &unlock, &params, true);
                let again = PreGenesis::of(&lock, &unlock, &params, height, genesis_height);
                let spend = Spend::with_transaction(params)?;
                let judged = PreGenesis::after(again, Redeem::judge(step, spend, |_| {}));
                judged
                    .0
                    .map_err(|e| super::verify_refusal::script_refusal(vin, e))?;

                // Enqueue unverified source transactions, by txid
                if !verified_txids.contains(&source_txid) {
                    tx_queue.push(source_txid);
                }
            }

            // The reference's value rule: an unmined transaction may not
            // create satoshis (TS `Transaction.verify`, `outputTotal > inputTotal`).
            // Every transaction here has an input (`refuse_no_transaction`).
            if output_total > input_total {
                return Ok(false);
            }
        }

        Ok(true)
    }
}

/// A transaction with no input, or with an input and no output, is no
/// transaction: the streaming reader's refusal (`beef_stream::no_transaction`)
/// for the whole-transaction path, naming the txid and the kind.
fn refuse_no_transaction(tx: &Transaction, txid: &str) -> Result<()> {
    match super::beef_stream::no_transaction(tx.inputs.len(), tx.outputs.len()) {
        Some(reason) => Err(crate::Error::TransactionError(format!(
            "invalid transaction {}: {:?}",
            txid,
            reason.kind()
        ))),
        None => Ok(()),
    }
}

/// The chain's Genesis height for [`Transaction::verify`]: the tracker's
/// [`ChainTip::genesis_height`](super::beef_stream::ChainTip::genesis_height)
/// when its [`mining_tip`](super::ChainTracker::mining_tip) names one,
/// mainnet's otherwise (also when it fails). Asked once, and only when a
/// reachable transaction carries a merkle path (GHSA-h4m7-c6p8-725m).
async fn genesis_height(
    tracker: &dyn super::ChainTracker,
    reachable: &HashMap<String, &Transaction>,
) -> u64 {
    let mainnet = u64::from(crate::script::ProtocolEra::MAINNET_GENESIS_HEIGHT);
    if !reachable.values().any(|tx| tx.merkle_path.is_some()) {
        return mainnet;
    }
    match tracker.mining_tip().await {
        Ok(Some(tip)) => u64::from(tip.genesis_height),
        _ => mainnet,
    }
}

impl Transaction {
    /// A copy of this transaction with every input's `source_transaction`
    /// left `None`: the one level [`Clone`] copies per step of its walk.
    fn clone_without_sources(&self) -> Self {
        Self {
            version: self.version,
            inputs: self
                .inputs
                .iter()
                .map(TransactionInput::clone_without_source)
                .collect(),
            outputs: self.outputs.clone(),
            lock_time: self.lock_time,
            metadata: self.metadata.clone(),
            merkle_path: self.merkle_path.clone(),
            cached_hash: self.cached_hash.clone(),
            raw_bytes_cache: self.raw_bytes_cache.clone(),
            hex_cache: self.hex_cache.clone(),
        }
    }
}

/// The derive's output, field for field; each input prints its linked source
/// as its txid (`TransactionInput`'s `Debug`), so the output is the
/// transaction, not its history.
impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("version", &self.version)
            .field("inputs", &self.inputs)
            .field("outputs", &self.outputs)
            .field("lock_time", &self.lock_time)
            .field("metadata", &self.metadata)
            .field("merkle_path", &self.merkle_path)
            .field("cached_hash", &self.cached_hash)
            .field("raw_bytes_cache", &self.raw_bytes_cache)
            .field("hex_cache", &self.hex_cache)
            .finish()
    }
}

impl Clone for Transaction {
    /// A deep copy, ancestry included, as the derived `Clone` made: every
    /// linked `source_transaction` is copied, and every input's
    /// `unlocking_script_template` is left `None` (templates hold closures).
    /// The ancestry is copied depth first with an explicit stack, so a deep
    /// chain costs heap, not stack.
    #[allow(clippy::expect_used)] // #134: the loop pops only what it pushed and returns at the root; Clone has no Result
    fn clone(&self) -> Self {
        /// One transaction being copied, and the next input to look at.
        struct Frame<'a> {
            original: &'a Transaction,
            copy: Transaction,
            next_input: usize,
        }

        let mut stack = vec![Frame {
            original: self,
            copy: self.clone_without_sources(),
            next_input: 0,
        }];
        loop {
            let top = stack.last_mut().expect("the stack is not empty");
            let original = top.original;
            let next_source = original
                .inputs
                .iter()
                .enumerate()
                .skip(top.next_input)
                .find_map(|(i, input)| input.source_transaction.as_deref().map(|src| (i, src)));
            if let Some((i, source)) = next_source {
                top.next_input = i + 1;
                stack.push(Frame {
                    original: source,
                    copy: source.clone_without_sources(),
                    next_input: 0,
                });
                continue;
            }
            let done = stack.pop().expect("the stack is not empty").copy;
            match stack.last_mut() {
                Some(parent) => {
                    parent.copy.inputs[parent.next_input - 1].source_transaction =
                        Some(Box::new(done));
                }
                None => return done,
            }
        }
    }
}

impl Drop for Transaction {
    /// Drops the linked ancestry one transaction at a time: every
    /// `source_transaction` is taken out before its owner is dropped, so no
    /// drop reaches below the one in hand.
    fn drop(&mut self) {
        let mut ancestry: Vec<Box<Transaction>> = self
            .inputs
            .iter_mut()
            .filter_map(|input| input.source_transaction.take())
            .collect();
        while let Some(mut tx) = ancestry.pop() {
            ancestry.extend(
                tx.inputs
                    .iter_mut()
                    .filter_map(|input| input.source_transaction.take()),
            );
        }
    }
}

impl Default for Transaction {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for Transaction {
    fn eq(&self, other: &Self) -> bool {
        self.to_binary() == other.to_binary()
    }
}

impl Eq for Transaction {}

#[cfg(test)]
mod tests {
    use super::*;

    // Test transaction hex (simple P2PKH spend)
    const TEST_TX_HEX: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";

    // ── Panic-hardening: adversarial count varints must Err, never OOM-abort ──
    //
    // A bogus input/output count varint (e.g. 0xFE FF FF FF FF = u32::MAX) used
    // to reach `Vec::with_capacity(count)` *before* any element was read,
    // aborting the process with a capacity-overflow / OOM panic — a cheap DoS.
    // These parses must now return `Err`. (A panic here fails the test on
    // native; on wasm it would abort, so `bounded_capacity` is load-bearing.)

    #[test]
    fn test_from_binary_bogus_input_count_errs_not_panics() {
        // version(4) + input_count varint 0xFE u32::MAX, then nothing.
        let bin = [
            0x00, 0x00, 0x00, 0x00, // version = 0
            0xFE, 0xFF, 0xFF, 0xFF, 0xFF, // input_count = 0xFFFFFFFF
        ];
        assert!(Transaction::from_binary(&bin).is_err());
    }

    #[test]
    fn test_from_binary_bogus_output_count_errs_not_panics() {
        let bin = [
            0x00, 0x00, 0x00, 0x00, // version = 0
            0x00, // input_count = 0
            0xFE, 0xFF, 0xFF, 0xFF, 0xFF, // output_count = 0xFFFFFFFF
        ];
        assert!(Transaction::from_binary(&bin).is_err());
    }

    #[test]
    fn test_from_beef_bogus_input_count_errs_not_panics() {
        // BEEF V1 (0xEFBE0001, LE) + 0 bumps + 1 tx whose input_count is bogus.
        let beef = [
            0x01, 0x00, 0xBE, 0xEF, // BEEF_V1
            0x00, // bump_count = 0
            0x01, // tx_count = 1
            0x00, 0x00, 0x00, 0x00, // tx version = 0
            0xFE, 0xFF, 0xFF, 0xFF, 0xFF, // input_count = 0xFFFFFFFF
        ];
        assert!(Transaction::from_beef(&beef, None).is_err());
    }

    #[test]
    fn test_from_ef_bogus_source_output_index_errs_not_panics() {
        // A well-formed EF input whose source_output_index is u32::MAX would
        // fabricate ~4.29e9 placeholder outputs; that must be rejected, not
        // OOM-abort.
        let mut ef: Vec<u8> = Vec::new();
        ef.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // version
        ef.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xEF]); // EF marker
        ef.push(0x01); // input_count = 1
        ef.extend_from_slice(&[0u8; 32]); // source txid
        ef.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]); // source_output_index = u32::MAX
        ef.push(0x00); // unlocking script len = 0
        ef.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // sequence
        ef.extend_from_slice(&[0u8; 8]); // source satoshis
        ef.push(0x00); // source locking script len = 0
        assert!(Transaction::from_ef(&ef).is_err());
    }

    /// PURE GUARD — the EF placeholder-length computation is overflow-safe on
    /// EVERY target word size. `ef_source_placeholder_len` computes `needed` in
    /// u64, so `u32::MAX + 1` cannot wrap to `0` (the 32-bit trap the native-only
    /// functional test above masks — on wasm32 `usize` is 32-bit). These
    /// assertions are correct on both widths and would FAIL on a 32-bit build if
    /// the guard regressed to `source_output_index as usize + 1`, which there
    /// returns `Some(0)` → a zero-length placeholder → an index-OOB abort.
    #[test]
    fn test_ef_source_placeholder_len_is_overflow_safe() {
        // The value a 32-bit `usize + 1` would wrap `u32::MAX` to — the bug.
        assert_eq!(u32::MAX.wrapping_add(1), 0);
        // Small, plausible vouts: accepted, sized to exactly index + 1.
        assert_eq!(ef_source_placeholder_len(0), Some(1));
        assert_eq!(ef_source_placeholder_len(4), Some(5));
        assert_eq!(ef_source_placeholder_len(1000), Some(1001));
        // Adversarial vouts: rejected outright, never wrapped to Some(0).
        assert_eq!(ef_source_placeholder_len(u32::MAX), None);
        assert_eq!(ef_source_placeholder_len(u32::MAX - 1), None);
    }

    #[test]
    fn test_new_transaction() {
        let tx = Transaction::new();
        assert_eq!(tx.version, 1);
        assert_eq!(tx.lock_time, 0);
        assert!(tx.inputs.is_empty());
        assert!(tx.outputs.is_empty());
    }

    #[test]
    fn test_from_hex() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();

        assert_eq!(tx.version, 1);
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 2);
        assert_eq!(tx.lock_time, 0);
    }

    #[test]
    fn test_to_hex_roundtrip() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let hex = tx.to_hex();
        assert_eq!(hex.to_lowercase(), TEST_TX_HEX.to_lowercase());
    }

    #[test]
    fn test_to_binary_roundtrip() {
        let original = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let binary = original.to_binary();
        let parsed = Transaction::from_binary(&binary).unwrap();

        assert_eq!(original.to_hex(), parsed.to_hex());
    }

    #[test]
    fn test_hash() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let hash = tx.hash();

        // Verify it's a valid 32-byte hash
        assert_eq!(hash.len(), 32);
    }

    #[test]
    fn test_id() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let txid = tx.id();

        // TXID should be 64 hex characters
        assert_eq!(txid.len(), 64);

        // Hash and ID should be different (reversed)
        let hash_hex = tx.hash_hex();
        assert_ne!(txid, hash_hex);
    }

    #[test]
    fn test_add_input() {
        let mut tx = Transaction::new();

        // Should fail without TXID or source transaction
        let bad_input = TransactionInput::default();
        assert!(tx.add_input(bad_input).is_err());

        // Should succeed with TXID
        let good_input = TransactionInput::new("abc123".repeat(11), 0);
        assert!(tx.add_input(good_input).is_ok());
        assert_eq!(tx.inputs.len(), 1);
    }

    #[test]
    fn test_add_output() {
        let mut tx = Transaction::new();

        // Should fail without satoshis and not being change
        let bad_output = TransactionOutput {
            satoshis: None,
            locking_script: LockingScript::new(),
            change: false,
        };
        assert!(tx.add_output(bad_output).is_err());

        // Should succeed with satoshis
        let good_output = TransactionOutput::new(100_000, LockingScript::new());
        assert!(tx.add_output(good_output).is_ok());

        // Should succeed as change output
        let change_output = TransactionOutput::new_change(LockingScript::new());
        assert!(tx.add_output(change_output).is_ok());

        assert_eq!(tx.outputs.len(), 2);
    }

    #[test]
    fn test_parse_script_offsets() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let offsets = Transaction::parse_script_offsets(&tx.to_binary()).unwrap();

        assert_eq!(offsets.inputs.len(), 1);
        assert_eq!(offsets.outputs.len(), 2);

        // Verify the first input script offset
        assert_eq!(offsets.inputs[0].index, 0);
        assert!(offsets.inputs[0].length > 0);
    }

    #[test]
    fn test_estimate_size() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let estimated = tx.estimate_size();
        let actual = tx.to_binary().len();

        // Estimation should be close to actual
        assert!((estimated as i64 - actual as i64).abs() < 10);
    }

    #[test]
    fn test_equality() {
        let tx1 = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let tx2 = Transaction::from_hex(TEST_TX_HEX).unwrap();

        assert_eq!(tx1, tx2);
    }

    #[test]
    fn test_var_int_len() {
        assert_eq!(var_int_len(0), 1);
        assert_eq!(var_int_len(0xFC), 1);
        assert_eq!(var_int_len(0xFD), 3);
        assert_eq!(var_int_len(0xFFFF), 3);
        assert_eq!(var_int_len(0x10000), 5);
    }

    #[test]
    fn test_ef_format_roundtrip() {
        // Create a transaction with source transaction data
        let mut tx = Transaction::new();

        // Create a source transaction
        let source_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();

        // Create input with source transaction
        let mut input = TransactionInput::with_source_transaction(source_tx, 0);
        input.unlocking_script = Some(UnlockingScript::from_hex("00").unwrap());

        tx.inputs.push(input);

        // Add an output
        let output = TransactionOutput::new(
            50_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        );
        tx.outputs.push(output);

        // Serialize to EF
        let ef_bytes = tx.to_ef().unwrap();

        // Parse from EF
        let parsed = Transaction::from_ef(&ef_bytes).unwrap();

        // Verify the parsed transaction
        assert_eq!(parsed.version, tx.version);
        assert_eq!(parsed.inputs.len(), tx.inputs.len());
        assert_eq!(parsed.outputs.len(), tx.outputs.len());
        assert_eq!(parsed.lock_time, tx.lock_time);

        // Verify input has source satoshis
        assert!(parsed.inputs[0].source_satoshis().is_some());
    }

    #[test]
    fn test_txid_is_reversed_hash() {
        let tx = Transaction::from_hex(TEST_TX_HEX).unwrap();

        // Get hash and TXID
        let hash = tx.hash();
        let txid = tx.id();

        // TXID should be the reversed hash as hex
        let mut reversed_hash = hash;
        reversed_hash.reverse();
        let expected_txid = to_hex(&reversed_hash);

        assert_eq!(txid, expected_txid);
    }

    #[test]
    fn test_metadata() {
        let mut tx = Transaction::new();
        tx.update_metadata("key", serde_json::json!("value"));

        assert_eq!(tx.metadata.get("key"), Some(&serde_json::json!("value")));
    }

    #[test]
    fn test_is_coinbase() {
        // Create a coinbase transaction
        let mut coinbase_tx = Transaction::new();
        coinbase_tx.inputs.push(TransactionInput {
            source_transaction: None,
            source_txid: Some(
                "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            ),
            source_output_index: 0xFFFFFFFF,
            unlocking_script: Some(UnlockingScript::from_hex("03a75e0b").unwrap()),
            unlocking_script_template: None,
            sequence: 0xFFFFFFFF,
        });
        coinbase_tx.outputs.push(TransactionOutput::new(
            5000000000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        assert!(coinbase_tx.is_coinbase());

        // Regular transaction is not coinbase
        let regular_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        assert!(!regular_tx.is_coinbase());

        // Transaction with 2 inputs is not coinbase
        let mut two_input_tx = Transaction::new();
        two_input_tx.inputs.push(TransactionInput {
            source_transaction: None,
            source_txid: Some(
                "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            ),
            source_output_index: 0xFFFFFFFF,
            unlocking_script: None,
            unlocking_script_template: None,
            sequence: 0xFFFFFFFF,
        });
        two_input_tx.inputs.push(TransactionInput {
            source_transaction: None,
            source_txid: Some("abc123".repeat(11)),
            source_output_index: 0,
            unlocking_script: None,
            unlocking_script_template: None,
            sequence: 0xFFFFFFFF,
        });
        assert!(!two_input_tx.is_coinbase());
    }

    #[test]
    fn test_has_data_outputs() {
        // Transaction with no data outputs
        let mut tx = Transaction::new();
        tx.outputs.push(TransactionOutput::new(
            100_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        assert!(!tx.has_data_outputs());

        // Transaction with an OP_RETURN output
        let mut tx_data = Transaction::new();
        tx_data.outputs.push(TransactionOutput::new(
            0,
            LockingScript::from_hex("6a0568656c6c6f").unwrap(), // OP_RETURN "hello"
        ));
        assert!(tx_data.has_data_outputs());

        // Transaction with both data and non-data outputs
        let mut tx_mixed = Transaction::new();
        tx_mixed.outputs.push(TransactionOutput::new(
            100_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        tx_mixed.outputs.push(TransactionOutput::new(
            0,
            LockingScript::from_asm("OP_FALSE OP_RETURN").unwrap(),
        ));
        assert!(tx_mixed.has_data_outputs());

        // Empty outputs
        let tx_empty = Transaction::new();
        assert!(!tx_empty.has_data_outputs());
    }

    #[test]
    fn test_add_op_return_output() {
        let mut tx = Transaction::new();
        tx.add_op_return_output(b"hello world").unwrap();

        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].satoshis, Some(0));
        assert!(tx.outputs[0].locking_script.as_script().is_data());
        assert!(tx.outputs[0]
            .locking_script
            .as_script()
            .is_safe_data_carrier());

        // Verify the script structure: OP_FALSE OP_RETURN <data>
        let asm = tx.outputs[0].locking_script.to_asm();
        assert!(asm.starts_with("0 OP_RETURN"));
    }

    #[test]
    fn test_add_op_return_output_empty_data() {
        let mut tx = Transaction::new();
        tx.add_op_return_output(b"").unwrap();

        assert_eq!(tx.outputs.len(), 1);
        assert!(tx.outputs[0].locking_script.as_script().is_data());
    }

    #[test]
    fn test_add_op_return_parts_output() {
        let mut tx = Transaction::new();
        tx.add_op_return_parts_output(&[b"part1", b"part2", b"part3"])
            .unwrap();

        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].satoshis, Some(0));
        assert!(tx.outputs[0].locking_script.as_script().is_data());
        assert!(tx.outputs[0]
            .locking_script
            .as_script()
            .is_safe_data_carrier());

        // Verify all parts are present in the script
        let asm = tx.outputs[0].locking_script.to_asm();
        assert!(asm.starts_with("0 OP_RETURN"));
    }

    #[test]
    fn test_add_op_return_parts_single_part() {
        let mut tx = Transaction::new();
        tx.add_op_return_parts_output(&[b"single"]).unwrap();

        // Single part should produce same result as add_op_return_output
        let mut tx2 = Transaction::new();
        tx2.add_op_return_output(b"single").unwrap();

        assert_eq!(
            tx.outputs[0].locking_script.to_hex(),
            tx2.outputs[0].locking_script.to_hex()
        );
    }

    #[test]
    fn test_add_op_return_triggers_has_data_outputs() {
        let mut tx = Transaction::new();
        assert!(!tx.has_data_outputs());

        tx.add_op_return_output(b"test").unwrap();
        assert!(tx.has_data_outputs());
    }

    #[test]
    fn test_add_hash_puzzle_output() {
        let mut tx = Transaction::new();
        // 20-byte pubkey hash (hex)
        let pubkey_hash = "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        tx.add_hash_puzzle_output("my secret", pubkey_hash, 50_000)
            .unwrap();

        assert_eq!(tx.outputs.len(), 1);
        assert_eq!(tx.outputs[0].satoshis, Some(50_000));

        // Verify the script structure:
        // OP_HASH160 <hash> OP_EQUALVERIFY OP_DUP OP_HASH160 <pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG
        let asm = tx.outputs[0].locking_script.to_asm();
        assert!(asm.starts_with("OP_HASH160"));
        assert!(asm.contains("OP_EQUALVERIFY OP_DUP OP_HASH160"));
        assert!(asm.ends_with("OP_EQUALVERIFY OP_CHECKSIG"));
    }

    #[test]
    fn test_add_hash_puzzle_output_invalid_pubkey_hash() {
        let mut tx = Transaction::new();
        // Wrong length (not 20 bytes)
        let result = tx.add_hash_puzzle_output("secret", "abcd", 1000);
        assert!(result.is_err());
    }

    #[test]
    fn test_add_hash_puzzle_output_invalid_hex() {
        let mut tx = Transaction::new();
        let result = tx.add_hash_puzzle_output("secret", "not_hex!", 1000);
        assert!(result.is_err());
    }

    #[test]
    fn test_total_output_satoshis() {
        let mut tx = Transaction::new();
        assert_eq!(tx.total_output_satoshis(), 0);

        tx.outputs.push(TransactionOutput::new(
            100_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        assert_eq!(tx.total_output_satoshis(), 100_000);

        tx.outputs.push(TransactionOutput::new(
            50_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        assert_eq!(tx.total_output_satoshis(), 150_000);
    }

    #[test]
    fn test_total_output_satoshis_with_op_return() {
        let mut tx = Transaction::new();
        tx.add_op_return_output(b"data").unwrap();
        tx.outputs.push(TransactionOutput::new(
            100_000,
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap(),
        ));
        // OP_RETURN has 0 satoshis
        assert_eq!(tx.total_output_satoshis(), 100_000);
    }

    #[test]
    fn test_total_input_satoshis() {
        // Parse a known transaction that has source data
        let source_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::with_source_transaction(
            source_tx.clone(),
            0,
        ))
        .unwrap();

        let total = tx.total_input_satoshis().unwrap();
        assert_eq!(total, source_tx.outputs[0].satoshis.unwrap());
    }

    #[test]
    fn test_total_input_satoshis_missing_source() {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new(
            "0000000000000000000000000000000000000000000000000000000000000001".to_string(),
            0,
        ))
        .unwrap();

        // Should error because source transaction is not available
        assert!(tx.total_input_satoshis().is_err());
    }

    #[test]
    fn test_total_input_satoshis_empty() {
        let tx = Transaction::new();
        assert_eq!(tx.total_input_satoshis().unwrap(), 0);
    }

    #[test]
    fn test_add_op_return_large_data() {
        let mut tx = Transaction::new();
        let large_data = vec![0xAB; 10_000];
        tx.add_op_return_output(&large_data).unwrap();

        assert_eq!(tx.outputs.len(), 1);
        assert!(tx.outputs[0].locking_script.as_script().is_data());
    }

    #[test]
    fn test_add_op_return_parts_empty() {
        let mut tx = Transaction::new();
        let empty_parts: &[&[u8]] = &[];
        tx.add_op_return_parts_output(empty_parts).unwrap();

        assert_eq!(tx.outputs.len(), 1);
        assert!(tx.outputs[0].locking_script.as_script().is_data());
        // Should just be OP_FALSE OP_RETURN with no data
        let asm = tx.outputs[0].locking_script.to_asm();
        assert_eq!(asm, "0 OP_RETURN");
    }

    #[test]
    fn test_hash_puzzle_secret_deterministic() {
        // Same secret should produce the same hash puzzle
        let mut tx1 = Transaction::new();
        let mut tx2 = Transaction::new();
        let pubkey_hash = "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        tx1.add_hash_puzzle_output("same_secret", pubkey_hash, 1000)
            .unwrap();
        tx2.add_hash_puzzle_output("same_secret", pubkey_hash, 1000)
            .unwrap();

        assert_eq!(
            tx1.outputs[0].locking_script.to_hex(),
            tx2.outputs[0].locking_script.to_hex()
        );
    }

    #[test]
    fn test_hash_puzzle_different_secrets() {
        let mut tx1 = Transaction::new();
        let mut tx2 = Transaction::new();
        let pubkey_hash = "89abcdefabbaabbaabbaabbaabbaabbaabbaabba";
        tx1.add_hash_puzzle_output("secret1", pubkey_hash, 1000)
            .unwrap();
        tx2.add_hash_puzzle_output("secret2", pubkey_hash, 1000)
            .unwrap();

        assert_ne!(
            tx1.outputs[0].locking_script.to_hex(),
            tx2.outputs[0].locking_script.to_hex()
        );
    }

    // =========================================================
    // Tests for add_input_from_tx, add_input_from, add_inputs_from_utxos
    // =========================================================

    /// Helper: create a dummy ScriptTemplateUnlock for testing.
    fn dummy_template() -> crate::script::ScriptTemplateUnlock {
        crate::script::ScriptTemplateUnlock::new(
            |_ctx| Ok(UnlockingScript::from_hex("00").unwrap()),
            || 1,
        )
    }

    #[test]
    fn test_add_input_from_tx() {
        let source_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();
        let expected_txid = source_tx.id();
        let expected_satoshis = source_tx.outputs[0].satoshis.unwrap();

        let mut tx = Transaction::new();
        tx.add_input_from_tx(source_tx, 0, dummy_template())
            .unwrap();

        assert_eq!(tx.inputs.len(), 1);
        assert!(tx.inputs[0].has_source_transaction());
        assert_eq!(tx.inputs[0].get_source_txid().unwrap(), expected_txid);
        assert_eq!(tx.inputs[0].source_output_index, 0);
        assert_eq!(tx.inputs[0].source_satoshis().unwrap(), expected_satoshis);
    }

    #[test]
    fn test_add_input_from() {
        let prev_txid = "a477af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58458";
        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();
        let satoshis = 50_000u64;

        let mut tx = Transaction::new();
        tx.add_input_from(prev_txid, 0, &locking_script, satoshis, dummy_template())
            .unwrap();

        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.inputs[0].get_source_txid().unwrap(), prev_txid);
        assert_eq!(tx.inputs[0].source_output_index, 0);
        assert_eq!(tx.inputs[0].source_satoshis().unwrap(), satoshis);
        assert_eq!(
            tx.inputs[0].source_locking_script().unwrap().to_hex(),
            locking_script.to_hex()
        );
    }

    #[test]
    fn test_add_input_from_with_nonzero_vout() {
        let prev_txid = "a477af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58458";
        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();
        let satoshis = 75_000u64;

        let mut tx = Transaction::new();
        tx.add_input_from(prev_txid, 3, &locking_script, satoshis, dummy_template())
            .unwrap();

        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.inputs[0].source_output_index, 3);
        // The minimal source transaction should have padding outputs + the real one at index 3
        let source = tx.inputs[0].source_transaction.as_ref().unwrap();
        assert_eq!(source.outputs.len(), 4);
        assert_eq!(source.outputs[3].satoshis.unwrap(), satoshis);
        assert_eq!(
            source.outputs[3].locking_script.to_hex(),
            locking_script.to_hex()
        );
    }

    #[test]
    fn test_add_input_from_invalid_txid_empty() {
        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();

        let mut tx = Transaction::new();
        let result = tx.add_input_from("", 0, &locking_script, 1000, dummy_template());
        assert!(result.is_err());
    }

    #[test]
    fn test_add_input_from_invalid_txid_bad_hex() {
        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();

        let mut tx = Transaction::new();
        let result =
            tx.add_input_from("not_valid_hex!", 0, &locking_script, 1000, dummy_template());
        assert!(result.is_err());
    }

    #[test]
    fn test_add_input_from_invalid_txid_wrong_length() {
        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();

        let mut tx = Transaction::new();
        // Only 16 bytes (32 hex chars) instead of 32 bytes (64 hex chars)
        let result = tx.add_input_from(
            "a477af6b2667c29670467e4e0728b685",
            0,
            &locking_script,
            1000,
            dummy_template(),
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_add_inputs_from_utxos() {
        use crate::transaction::input::Utxo;

        let locking_script =
            LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac").unwrap();

        let utxos = vec![
            Utxo {
                txid: "a477af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58458"
                    .to_string(),
                vout: 0,
                satoshis: 100_000,
                locking_script: locking_script.clone(),
            },
            Utxo {
                txid: "b577af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58459"
                    .to_string(),
                vout: 1,
                satoshis: 200_000,
                locking_script: locking_script.clone(),
            },
            Utxo {
                txid: "c677af6b2667c29670467e4e0728b685ee07b240235771862318e29ddbe58460"
                    .to_string(),
                vout: 2,
                satoshis: 300_000,
                locking_script: locking_script.clone(),
            },
        ];

        let mut tx = Transaction::new();
        tx.add_inputs_from_utxos(&utxos).unwrap();

        assert_eq!(tx.inputs.len(), 3);

        // Verify each input matches its UTXO
        for (i, utxo) in utxos.iter().enumerate() {
            assert_eq!(tx.inputs[i].get_source_txid().unwrap(), utxo.txid);
            assert_eq!(tx.inputs[i].source_output_index, utxo.vout);
            assert_eq!(tx.inputs[i].source_satoshis().unwrap(), utxo.satoshis);
            assert_eq!(
                tx.inputs[i].source_locking_script().unwrap().to_hex(),
                utxo.locking_script.to_hex()
            );
        }

        // Template should NOT be set (add_inputs_from_utxos does not set it)
        for input in &tx.inputs {
            assert!(input.unlocking_script_template.is_none());
        }
    }

    #[test]
    fn test_add_inputs_from_utxos_empty() {
        let utxos: Vec<crate::transaction::input::Utxo> = vec![];
        let mut tx = Transaction::new();
        tx.add_inputs_from_utxos(&utxos).unwrap();

        assert_eq!(tx.inputs.len(), 0);
    }

    #[test]
    fn test_add_input_from_tx_preserves_template() {
        use crate::script::{Script, SigningContext};

        let source_tx = Transaction::from_hex(TEST_TX_HEX).unwrap();

        let mut tx = Transaction::new();
        tx.add_input_from_tx(source_tx, 0, dummy_template())
            .unwrap();

        // The template should be set on the input
        assert!(tx.inputs[0].unlocking_script_template.is_some());

        // Verify the template can produce an unlocking script
        let template = tx.inputs[0].unlocking_script_template.as_ref().unwrap();
        let dummy_tx = Transaction::new();
        let raw_tx = dummy_tx.to_binary();
        let locking_script = Script::new();
        let ctx = SigningContext::new(&raw_tx, 0, 0, &locking_script);
        let result = template.sign(&ctx);
        assert!(result.is_ok());
    }
}

#[cfg(test)]
mod from_beef_subject_tests {
    use super::Transaction;
    use crate::transaction::Beef;

    /// A real two-tx BEEF (parent + child spending it, with a BUMP) — the same
    /// fixture the overlay engine's tests use. Parsed here and re-serialized in
    /// controlled wire orders.
    const CHAIN_BEEF_HEX: &str = "0100beef01fe636d0c0007021400fe507c0c7aa754cef1f7889d5fd395cf1f785dd7de98eed895dbedfe4e5bc70d1502ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e010b00bc4ff395efd11719b277694cface5aa50d085a0bb81f613f70313acd28cf4557010400574b2d9142b8d28b61d88e3b2c3f44d858411356b49a28a4643b6d1a6a092a5201030051a05fc84d531b5d250c23f4f886f6812f9fe3f402d61607f977b4ecd2701c19010000fd781529d58fc2523cf396a7f25440b409857e7e221766c57214b1d38c7b481f01010062f542f45ea3660f86c013ced80534cb5fd4c19d66c56e7e8c5d4bf2d40acc5e010100b121e91836fd7cd5102b654e9f72f3cf6fdbfd0b161c53a9c54b12c841126331020100000001cd4e4cac3c7b56920d1e7655e7e260d31f29d9a388d04910f1bbd72304a79029010000006b483045022100e75279a205a547c445719420aa3138bf14743e3f42618e5f86a19bde14bb95f7022064777d34776b05d816daf1699493fcdf2ef5a5ab1ad710d9c97bfb5b8f7cef3641210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501ea956ec0e786f93e76ffffffff013e660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac0000000001000100000001ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e000000006a47304402203a61a2e931612b4bda08d541cfb980885173b8dcf64a3471238ae7abcd368d6402204cbf24f04b9aa2256d8901f0ed97866603d2be8324c2bfb7a37bf8fc90edd5b441210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501ea956ec0e786f93e76ffffffff013c660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac0000000000";

    /// Re-serialize the fixture chain so the SUBJECT IS NOT LAST in wire order
    /// (the shape real wallet serializers emit — the zanaadu#284 trigger).
    /// `to_writer` on purpose: `to_binary` re-sorts parents-first and hides it.
    fn wire_order_beef(subject_first: bool) -> (Vec<u8>, String, String) {
        let parsed =
            Beef::from_binary(&crate::primitives::encoding::from_hex(CHAIN_BEEF_HEX).unwrap())
                .unwrap();
        let parent = parsed.txs[0].tx().unwrap().clone();
        let child = parsed.txs[1].tx().unwrap().clone();
        let (parent_id, child_id) = (parent.id(), child.id());
        assert_ne!(parent_id, child_id);

        let mut beef = Beef::new();
        if subject_first {
            beef.merge_transaction(child);
            beef.merge_transaction(parent);
        } else {
            beef.merge_transaction(parent);
            beef.merge_transaction(child);
        }

        let mut w = crate::primitives::encoding::Writer::new();
        beef.to_writer(&mut w);
        (w.into_bytes(), child_id, parent_id)
    }

    fn as_atomic(bytes: &[u8], subject: &str) -> Vec<u8> {
        let mut w = crate::primitives::encoding::Writer::new();
        w.write_u32_le(crate::transaction::beef_tx::ATOMIC_BEEF);
        let mut le = crate::primitives::encoding::from_hex(subject).unwrap();
        le.reverse();
        w.write_bytes(&le);
        w.write_bytes(bytes);
        w.into_bytes()
    }

    /// TS parity (`Transaction.fromAnyBeef`, ts-stack packages/sdk): the target
    /// is `txid ?? atomicTxid ?? last`. With the subject FIRST in wire order,
    /// txs.last() is the PARENT — the old behavior returned it.
    #[test]
    fn none_prefers_the_atomic_subject_over_wire_order() {
        let (bytes, child_id, parent_id) = wire_order_beef(true);
        let tx = Transaction::from_beef(&as_atomic(&bytes, &child_id), None).unwrap();
        assert_eq!(tx.id(), child_id, "atomic subject must win over txs.last()");
        assert_ne!(tx.id(), parent_id);
    }

    /// A plain (non-atomic) BEEF has no subject header; the last-tx fallback is
    /// the documented TS behavior and keeps working unchanged.
    #[test]
    fn none_falls_back_to_last_tx_for_plain_beef() {
        let (bytes, child_id, _parent_id) = wire_order_beef(false);
        let tx = Transaction::from_beef(&bytes, None).unwrap();
        assert_eq!(tx.id(), child_id);
    }

    /// An explicit txid outranks both the atomic header and wire order.
    #[test]
    fn explicit_txid_outranks_everything() {
        let (bytes, child_id, parent_id) = wire_order_beef(true);
        let tx = Transaction::from_beef(&as_atomic(&bytes, &child_id), Some(&parent_id)).unwrap();
        assert_eq!(tx.id(), parent_id);
    }
}
