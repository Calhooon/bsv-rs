//! Transaction Input.
//!
//! Represents an input to a Bitcoin transaction, referencing a previous
//! transaction output (UTXO) that is being spent.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{TransactionOutput, Txid};
use crate::script::{LockingScript, ScriptTemplateUnlock, UnlockingScript};

/// Represents an unspent transaction output (UTXO).
///
/// A lightweight struct for referencing a specific output from a previous
/// transaction by its TXID, output index, satoshi value, and locking script.
/// Used with `Transaction::add_inputs_from_utxos` for convenient input creation.
///
/// # Example
///
/// ```
/// use bsv_rs::script::LockingScript;
/// use bsv_rs::transaction::{Txid, Utxo};
///
/// let utxo = Utxo {
///     // Text is parsed where the caller holds it (#843).
///     txid: Txid::from_hex(&"ab".repeat(32))?,
///     vout: 0,
///     satoshis: 100_000,
///     locking_script: LockingScript::from_hex("51")?,
/// };
/// assert_eq!(utxo.txid.to_string(), "ab".repeat(32));
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// The txid is a [`Txid`] since #843, so a text no longer builds one:
///
/// ```compile_fail,E0308
/// use bsv_rs::script::LockingScript;
/// use bsv_rs::transaction::Utxo;
///
/// let utxo = Utxo {
///     txid: "ab".repeat(32),
///     vout: 0,
///     satoshis: 1,
///     locking_script: LockingScript::new(),
/// };
/// ```
#[derive(Debug, Clone)]
pub struct Utxo {
    /// The transaction ID (TXID) of the transaction containing this output.
    ///
    /// A [`Txid`] since #843 (a `String` until then, parsed by
    /// `add_inputs_from_utxos`): a caller with text parses it with
    /// [`Txid::from_hex`].
    pub txid: Txid,

    /// The index of this output in the source transaction.
    pub vout: u32,

    /// The amount of satoshis in this output.
    pub satoshis: u64,

    /// The locking script (scriptPubKey) that defines spending conditions.
    pub locking_script: LockingScript,
}

/// Represents an input to a Bitcoin transaction.
///
/// Each input references a previous transaction output (UTXO) that is being spent.
/// The input provides either a reference to the source transaction itself or its TXID,
/// along with an unlocking script that satisfies the locking script conditions.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::transaction::{TransactionInput, Txid};
///
/// // Create an input referencing a specific UTXO
/// let input = TransactionInput::new(Txid::from_hex("abc123...")?, 0);
/// ```
///
/// `Debug` prints a linked `source_transaction` as its txid
/// (`Some("<txid>")`), never its ancestry: a linked chain is as deep as the
/// BEEF it came from, and printing it whole recursed once per link (0.3.35,
/// bsv-stack-lean #57).
pub struct TransactionInput {
    /// Optional reference to the full source transaction.
    ///
    /// When available, this provides direct access to the source transaction
    /// for obtaining satoshis and locking script without external lookups.
    pub source_transaction: Option<Box<super::Transaction>>,

    /// The transaction ID (TXID) of the source transaction.
    ///
    /// A [`Txid`] since #845 (a `String` nothing checked until then, which
    /// the serializer wrote as 32 zero bytes when it was not 64 hex digits):
    /// text enters through [`Txid::from_hex`], so what is held here is what
    /// is written. Either `source_txid` or `source_transaction` must be
    /// provided; with `None` the serializer writes the linked source's hash.
    pub source_txid: Option<Txid>,

    /// The index of the output being spent in the source transaction.
    pub source_output_index: u32,

    /// The one output this input spends, held aside.
    ///
    /// When set, this carries the spent output's amount and locking script
    /// directly, without a stand-in `source_transaction` built to hold it at
    /// `source_output_index`. The convenience builders
    /// ([`Transaction::add_input_from`](super::Transaction::add_input_from),
    /// [`Transaction::add_inputs_from_utxos`](super::Transaction::add_inputs_from_utxos))
    /// and the Extended Format reader set it, as the Go SDK keeps the spent
    /// output on the input (go-sdk@2ca481c `transaction/txinput.go:81-122`,
    /// `transaction/input.go:231-233`, `SetSourceTxOutput`). When
    /// `source_transaction` is also set it wins (see [`spent_output`](Self::spent_output)).
    pub source_output: Option<TransactionOutput>,

    /// The unlocking script (scriptSig) that satisfies the locking conditions.
    ///
    /// This is `None` before signing and populated after signing.
    pub unlocking_script: Option<UnlockingScript>,

    /// Optional template for generating the unlocking script during signing.
    ///
    /// When present, the `sign()` method will use this template to generate
    /// the unlocking script.
    pub unlocking_script_template: Option<Box<ScriptTemplateUnlock>>,

    /// The sequence number for this input.
    ///
    /// Used for transaction replacement (BIP 125) and relative lock-time (BIP 68).
    /// Default value is 0xFFFFFFFF (final).
    pub sequence: u32,
}

impl TransactionInput {
    /// Creates a new transaction input from a TXID and output index.
    ///
    /// # Arguments
    ///
    /// * `source_txid` - The TXID of the source transaction
    /// * `source_output_index` - The index of the output being spent
    ///
    /// # Example
    ///
    /// ```
    /// use bsv_rs::transaction::{TransactionInput, Txid};
    ///
    /// let txid = Txid::from_hex(&"ab".repeat(32)).unwrap();
    /// let input = TransactionInput::new(txid, 0);
    /// assert_eq!(input.source_txid, Some(txid));
    /// // A text that is no txid never becomes an input's (#845).
    /// assert!(Txid::from_hex("abcd").is_err());
    /// ```
    #[must_use]
    pub fn new(source_txid: Txid, source_output_index: u32) -> Self {
        Self {
            source_transaction: None,
            source_txid: Some(source_txid),
            source_output_index,
            source_output: None,
            unlocking_script: None,
            unlocking_script_template: None,
            sequence: 0xFFFF_FFFF,
        }
    }

    /// Creates a new transaction input from a source transaction and output index.
    ///
    /// This is preferred when the full source transaction is available, as it
    /// provides access to the source satoshis and locking script.
    ///
    /// # Arguments
    ///
    /// * `tx` - The source transaction
    /// * `output_index` - The index of the output being spent
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// let source_tx = Transaction::from_hex("...")?;
    /// let input = TransactionInput::with_source_transaction(source_tx, 0);
    /// ```
    pub fn with_source_transaction(tx: super::Transaction, output_index: u32) -> Self {
        Self {
            source_transaction: Some(Box::new(tx)),
            source_txid: None,
            source_output_index: output_index,
            source_output: None,
            unlocking_script: None,
            unlocking_script_template: None,
            sequence: 0xFFFF_FFFF,
        }
    }

    /// Gets the source transaction ID (TXID).
    ///
    /// Returns the TXID from either `source_txid` or by computing it from
    /// `source_transaction` if available. A [`Txid`] since #843 (its text
    /// until then): a caller that needs the text writes `.to_string()`,
    /// 64 lower-case hex digits, the text this door answered.
    ///
    /// When both are set the named `source_txid` is answered, whatever the
    /// linked source's id; this door does not compare them
    /// (`Transaction::verify` refuses a disagreement, and `Transaction::sign`
    /// one whose source carries inputs or a merkle path).
    ///
    /// ```
    /// use bsv_rs::transaction::{TransactionInput, Txid};
    ///
    /// let txid = Txid::from_hex(&"AB".repeat(32))?;
    /// let input = TransactionInput::new(txid, 0);
    /// assert_eq!(input.get_source_txid()?, txid);
    /// assert_eq!(input.get_source_txid()?.to_string(), "ab".repeat(32));
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// ```compile_fail,E0308
    /// use bsv_rs::transaction::{TransactionInput, Txid};
    ///
    /// let input = TransactionInput::new(Txid::from_hex(&"ab".repeat(32)).unwrap(), 0);
    /// let text: String = input.get_source_txid().unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if neither `source_txid` nor `source_transaction` is set.
    pub fn get_source_txid(&self) -> crate::Result<Txid> {
        if let Some(txid) = self.source_txid {
            return Ok(txid);
        }

        if let Some(ref tx) = self.source_transaction {
            return Ok(tx.txid());
        }

        Err(crate::Error::TransactionError(
            "Input has neither sourceTXID nor sourceTransaction".to_string(),
        ))
    }

    /// Returns the source TXID as internal byte order (not reversed).
    ///
    /// Used for transaction serialization where the TXID is stored in
    /// internal byte order (reversed from display order).
    ///
    /// # Errors
    ///
    /// `Error::TransactionError` when the input holds neither a source txid nor
    /// a source transaction.
    pub fn get_source_txid_bytes(&self) -> crate::Result<[u8; 32]> {
        if let Some(txid) = self.source_txid {
            return Ok(*txid.as_wire_bytes());
        }

        if let Some(ref tx) = self.source_transaction {
            return Ok(tx.hash());
        }

        Err(crate::Error::TransactionError(
            "Input has neither sourceTXID nor sourceTransaction".to_string(),
        ))
    }

    /// The one output this input spends: the output at `source_output_index`
    /// of a linked `source_transaction` when one is set (the source wins, so a
    /// linked source whose output at that index is missing answers `None` and
    /// never falls through), otherwise the held [`source_output`](Self::source_output).
    /// The Go SDK's `SourceTxOutput` falls back to the held output where a
    /// linked source has none at the index (`go-sdk@2ca481c`
    /// `transaction/input.go:43-51`); this method answers `None` there.
    ///
    /// Returns `None` when neither is set.
    pub fn spent_output(&self) -> Option<&TransactionOutput> {
        if let Some(tx) = self.source_transaction.as_deref() {
            return tx.outputs().get(self.source_output_index as usize);
        }
        self.source_output.as_ref()
    }

    /// Returns the satoshi value of the source output.
    ///
    /// Returns `None` if neither a source transaction nor a held source output
    /// is available.
    pub fn source_satoshis(&self) -> Option<u64> {
        self.spent_output().and_then(|out| out.satoshis)
    }

    /// Returns a reference to the locking script of the source output.
    ///
    /// Returns `None` if neither a source transaction nor a held source output
    /// is available.
    pub fn source_locking_script(&self) -> Option<&LockingScript> {
        self.spent_output().map(|out| &out.locking_script)
    }

    /// Holds the one spent output aside, as the Go SDK's `SetSourceTxOutput`
    /// does (`transaction/input.go:231-233`), so the input carries its amount
    /// and locking script without a stand-in `source_transaction`.
    pub fn set_source_output(&mut self, output: TransactionOutput) {
        self.source_output = Some(output);
    }

    /// Sets the unlocking script template for this input.
    ///
    /// The template will be used during signing to generate the unlocking script.
    pub fn set_unlocking_script_template(&mut self, template: ScriptTemplateUnlock) {
        self.unlocking_script_template = Some(Box::new(template));
    }

    /// Sets the unlocking script directly.
    pub fn set_unlocking_script(&mut self, script: UnlockingScript) {
        self.unlocking_script = Some(script);
    }

    /// Returns whether this input has a source transaction available.
    pub fn has_source_transaction(&self) -> bool {
        self.source_transaction.is_some()
    }
}

impl TransactionInput {
    /// A copy of this input with `source_transaction` left `None`.
    pub(crate) fn clone_without_source(&self) -> Self {
        Self {
            source_transaction: None,
            source_txid: self.source_txid,
            source_output_index: self.source_output_index,
            source_output: self.source_output.clone(),
            unlocking_script: self.unlocking_script.clone(),
            // Templates are not cloned - they contain closures
            unlocking_script_template: None,
            sequence: self.sequence,
        }
    }
}

/// Shared across threads: a `RefCell` added under it fails every build (#843d1).
const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<TransactionInput>();
};

impl Clone for TransactionInput {
    fn clone(&self) -> Self {
        Self {
            // `Transaction::clone` copies the whole ancestry without recursion.
            source_transaction: self
                .source_transaction
                .as_deref()
                .map(|source| Box::new(source.clone())),
            ..self.clone_without_source()
        }
    }
}

impl std::fmt::Debug for TransactionInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransactionInput")
            .field(
                "source_transaction",
                &self
                    .source_transaction
                    .as_deref()
                    .map(super::transaction::Transaction::id),
            )
            .field("source_txid", &self.source_txid)
            .field("source_output_index", &self.source_output_index)
            .field("source_output", &self.source_output)
            .field("unlocking_script", &self.unlocking_script)
            .field("unlocking_script_template", &self.unlocking_script_template)
            .field("sequence", &self.sequence)
            .finish()
    }
}

impl Default for TransactionInput {
    fn default() -> Self {
        Self {
            source_transaction: None,
            source_txid: None,
            source_output_index: 0,
            source_output: None,
            unlocking_script: None,
            unlocking_script_template: None,
            sequence: 0xFFFF_FFFF,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TXID: &str = "abc123def456789012345678901234567890123456789012345678901234abcd";

    #[test]
    fn test_new_input() {
        let txid = Txid::from_hex(TXID).unwrap();
        let input = TransactionInput::new(txid, 0);

        assert_eq!(input.source_txid, Some(txid));
        assert_eq!(input.source_output_index, 0);
        assert_eq!(input.sequence, 0xFFFF_FFFF);
        assert!(input.unlocking_script.is_none());
    }

    #[test]
    fn test_get_source_txid() {
        let input = TransactionInput::new(Txid::from_hex(TXID).unwrap(), 0);

        assert_eq!(input.get_source_txid().unwrap(), TXID);
        let mut wire: [u8; 32] = hex::decode(TXID).unwrap().try_into().unwrap();
        wire.reverse();
        assert_eq!(input.get_source_txid_bytes().unwrap(), wire);
    }

    #[test]
    fn test_get_source_txid_missing() {
        let input = TransactionInput::default();
        assert!(input.get_source_txid().is_err());
        assert!(input.get_source_txid_bytes().is_err());
    }

    #[test]
    fn test_source_satoshis_none() {
        let input = TransactionInput::new(Txid::from_hex(TXID).unwrap(), 0);
        assert!(input.source_satoshis().is_none());
    }
}
