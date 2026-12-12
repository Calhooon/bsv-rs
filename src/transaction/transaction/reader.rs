//! `Transaction`'s readers: the binary, hex and EF doors and the script offsets.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{refuse_trailing, ScriptOffset, ScriptOffsets, Transaction, TRAILING_DATA};
use crate::primitives::{bounded_capacity, from_hex, Reader};
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::amount::AmountRule;
use crate::transaction::{TransactionInput, TransactionOutput, Txid};
use crate::Result;

impl Transaction {
    /// Parses a transaction from binary data: the bytes are exactly one
    /// transaction.
    ///
    /// A byte after the lock time is refused as
    /// `TransactionError("Serialized transaction contains trailing data")`,
    /// the reference's words (`ts-stack@edf6e03` `Transaction.ts:532-535`);
    /// until #840 such bytes were kept as the cached serialization and hashed
    /// into the txid. To read one transaction from the front of a longer
    /// buffer, use [`from_reader`](Self::from_reader). An output amount of
    /// 2^53 satoshis or more is refused as `TransactionError("Number can only
    /// safely store up to 53 bits")`, the reference's words (#844).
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
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when the bytes end inside a field, and the
    /// other refusals of the [`Reader`]; `Error::TransactionError` for a byte
    /// after the lock time or an output amount of 2^53 or more, as above.
    pub fn from_binary(bin: &[u8]) -> Result<Self> {
        Self::read_exact(bin.to_vec(), None)
    }

    /// One transaction read from `bin`, a byte after it refused in `words`.
    pub(super) fn from_whole(bin: &[u8], words: &str) -> Result<Self> {
        let mut reader = Reader::new(bin);
        let tx = Self::from_reader(&mut reader)?;
        refuse_trailing(&reader, words)?;
        Ok(tx)
    }

    /// The one-input door's reader (#874): exactly one transaction, as
    /// [`from_binary`](Self::from_binary) reads it, save that an output
    /// amount is any 64-bit value, as the node's consensus library reads it.
    /// Beside the transaction, `from_binary`'s refusal when the only one it
    /// makes is an amount of 2^53 or more; any other refusal is
    /// `from_binary`'s own error (its amount refusal when such an amount
    /// precedes it, as `from_binary` stops there).
    pub(crate) fn from_binary_as_node(bin: &[u8]) -> Result<(Self, Option<crate::Error>)> {
        let mut amounts = AmountRule::node();
        let mut reader = Reader::new(bin);
        let read = Self::read_one(&mut reader, &mut amounts)
            .and_then(|tx| refuse_trailing(&reader, TRAILING_DATA).map(|()| tx));
        let reference = amounts.reference_refusal();
        match read {
            Ok(tx) => Ok((tx, reference)),
            Err(error) => Err(reference.unwrap_or(error)),
        }
    }

    /// Parses a transaction from a hex string: the text is exactly one
    /// transaction, refused as [`from_binary`](Self::from_binary) refuses
    /// bytes after it (#840).
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` for text that is not hexadecimal; then what
    /// [`from_binary`](Self::from_binary) refuses.
    pub fn from_hex(hex: &str) -> Result<Self> {
        Self::read_exact(from_hex(hex)?, Some(hex.to_lowercase()))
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
    /// The parsed transaction with each input's spent output held aside. A
    /// source or output amount of 2^53 satoshis or more is refused in the
    /// reference's words, as [`from_binary`](Self::from_binary) refuses one (#844).
    /// EF carries the one spent output per input; the reader holds it on the
    /// input ([`TransactionInput::source_output`]) rather than building a
    /// stand-in `source_transaction`, as the Go SDK keeps the spent output on
    /// the input.
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when the bytes end inside a field, and the
    /// other refusals of the [`Reader`]; `Error::TransactionError` for a
    /// version not followed by the EF marker, a source or output amount of 2^53
    /// or more, or a byte after the lock time.
    pub fn from_ef(ef: &[u8]) -> Result<Self> {
        Self::read_ef(ef)
    }

    /// Parses a transaction from a hex-encoded Extended Format string.
    ///
    /// # Arguments
    ///
    /// * `hex` - The hex-encoded EF data
    ///
    /// # Returns
    ///
    /// The parsed transaction, as [`from_ef`](Self::from_ef) reads its bytes.
    ///
    /// # Errors
    ///
    /// `Error::InvalidHex` for text that is not hexadecimal; then what
    /// [`from_ef`](Self::from_ef) refuses.
    pub fn from_hex_ef(hex: &str) -> Result<Self> {
        let bin = from_hex(hex)?;
        Self::from_ef(&bin)
    }

    /// Reads one transaction from the front of a reader and leaves the
    /// reader after its lock time, the bytes after it unread: the
    /// reference's `fromReader` (`ts-stack@edf6e03` `Transaction.ts:466-468`).
    /// The door for a transaction at the front of a longer buffer, where
    /// [`from_binary`](Self::from_binary) refuses the bytes after it (#840).
    /// The transaction holds no copy of the reader's bytes: its serialization
    /// and txid are computed from its fields. An output amount of 2^53
    /// satoshis or more is refused in the reference's words, `Number can only
    /// safely store up to 53 bits` (`Transaction.ts:497`, #844), as every
    /// reader of a transaction refuses it.
    ///
    /// ```
    /// use bsv_rs::{primitives::Reader, transaction::Transaction};
    /// let tx = Transaction::new();
    /// let mut bytes = tx.to_binary();
    /// bytes.extend_from_slice(&[1, 2, 3, 4]);
    /// let mut reader = Reader::new(&bytes);
    /// let read = Transaction::from_reader(&mut reader)?;
    /// assert_eq!(read.id(), tx.id());
    /// assert_eq!(read.to_binary(), tx.to_binary());
    /// assert_eq!(reader.remaining(), 4);
    /// # Ok::<(), bsv_rs::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when the bytes end inside a field, and the
    /// other refusals of the [`Reader`]; `Error::TransactionError` for an
    /// output amount of 2^53 or more.
    pub fn from_reader(reader: &mut Reader) -> Result<Self> {
        Self::read_one(reader, &mut AmountRule::Reference)
    }

    /// The one reader of a transaction (#874): `from_reader` under the
    /// reference's amount rule, the door's reader under the node's.
    pub(crate) fn read_one(reader: &mut Reader, amounts: &mut AmountRule) -> Result<Self> {
        let version = reader.read_u32_le()?;

        let input_count = reader.read_var_int_num()?;
        // Each input is >= 41 bytes (txid 32 + vout 4 + script len 1 +
        // sequence 4); bound the pre-allocation so a bogus count varint cannot
        // OOM-abort before any input is read.
        let mut inputs = Vec::with_capacity(bounded_capacity(input_count, reader.remaining(), 41));

        for _ in 0..input_count {
            // Read TXID (stored reversed)
            let mut txid_wire = [0u8; 32];
            txid_wire.copy_from_slice(reader.read_bytes(32)?);
            let source_txid = Txid::from_wire_bytes(txid_wire);

            let source_output_index = reader.read_u32_le()?;

            let script_len = reader.read_var_int_num()?;
            let script_bytes = reader.read_bytes(script_len)?;
            let unlocking_script = UnlockingScript::from_binary(script_bytes)?;

            let sequence = reader.read_u32_le()?;

            inputs.push(TransactionInput {
                source_transaction: None,
                source_txid: Some(source_txid),
                source_output_index,
                source_output: None,
                unlocking_script: Some(unlocking_script),
                unlocking_script_template: None,
                sequence,
            });
        }

        let output_count = reader.read_var_int_num()?;
        // Each output is >= 9 bytes (satoshis 8 + script len 1); bound the
        // pre-allocation so a bogus count cannot OOM-abort before any read.
        let mut outputs = Vec::with_capacity(bounded_capacity(output_count, reader.remaining(), 9));

        for _ in 0..output_count {
            let satoshis = amounts.read(reader)?;
            let script_len = reader.read_var_int_num()?;
            let script_bytes = reader.read_bytes(script_len)?;
            let locking_script = LockingScript::from_binary(script_bytes)?;

            outputs.push(TransactionOutput {
                satoshis: Some(satoshis),
                locking_script,
                change: false,
            });
        }

        let lock_time = reader.read_u32_le()?;

        Ok(Self::with_params(version, inputs, outputs, lock_time))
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
    ///
    /// # Errors
    ///
    /// `Error::ReaderUnderflow` when the bytes end inside a field, and the
    /// other refusals of the [`Reader`]; `Error::TransactionError` for a byte
    /// after the lock time.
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
            // Skip satoshis, unread as the reference's `br.read(8)` skips
            // them (`Transaction.ts:456`): no amount refused here (#844).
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
}
