//! `Transaction`'s writers: the binary, hex and EF bytes and the ids.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::Transaction;
use crate::primitives::{to_hex, Writer};
use crate::transaction::amount::{unnamed_source_amounts, written_amount};
use crate::transaction::Txid;
use crate::Result;

/// A plain transaction's bytes, as a block holds it, from its fields: the one writer of that
/// layout. An input is its outpoint's txid in wire order, the outpoint's index, its unlocking
/// script's bytes and its sequence; an output its amount and its locking script's bytes.
/// [`Transaction`]'s serialization and `SpendingTransaction::plain_bytes` both write through it.
pub(in crate::transaction) fn write_plain(
    version: u32,
    inputs: impl ExactSizeIterator<Item = ([u8; 32], u32, impl AsRef<[u8]>, u32)>,
    outputs: impl ExactSizeIterator<Item = (u64, impl AsRef<[u8]>)>,
    lock_time: u32,
) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32_le(version);
    writer.write_var_int(inputs.len() as u64);
    for (txid, index, script, sequence) in inputs {
        let script = script.as_ref();
        writer.write_bytes(&txid);
        writer.write_u32_le(index);
        writer.write_var_int(script.len() as u64);
        writer.write_bytes(script);
        writer.write_u32_le(sequence);
    }
    writer.write_var_int(outputs.len() as u64);
    for (satoshis, script) in outputs {
        let script = script.as_ref();
        writer.write_u64_le(satoshis);
        writer.write_var_int(script.len() as u64);
        writer.write_bytes(script);
    }
    writer.write_u32_le(lock_time);
    writer.into_bytes()
}

impl Transaction {
    /// Serializes the transaction to binary format.
    pub fn to_binary(&self) -> Vec<u8> {
        self.serialized_bytes().to_vec()
    }

    /// Serializes the transaction to a hex string.
    pub fn to_hex(&self) -> String {
        self.serialized_hex().to_string()
    }

    /// Serializes the transaction to Extended Format (BRC-30).
    ///
    /// The EF format includes source satoshis and locking scripts for each input.
    ///
    /// # Errors
    ///
    /// Returns an error if any input is missing its source transaction, and,
    /// since #843d7, if a linked source output's amount or an output's amount
    /// is 2^53 satoshis or more: `TransactionError("The number is larger than
    /// 2 ^ 53 (unsafe)")`, the reference writer's words, at the amount in
    /// written order, as its `toEF` throws (`from_ef` refuses such bytes).
    /// For an input that names no txid (`TransactionInput::source_txid`
    /// `None`, as `with_source_transaction` and `add_input_from_tx` leave it)
    /// the same refusal for such an amount in ANY output of its source, or of
    /// a source reached through inputs naming no txid, ahead of that input's
    /// other checks: the reference writes such an outpoint from the source's
    /// `hash()`, its plain writer (`Transaction.ts:1137-1138`). This crate's
    /// `to_binary`, `hash` and `id` refuse nothing (the node's serializer).
    pub fn to_ef(&self) -> Result<Vec<u8>> {
        let mut writer = Writer::new();

        writer.write_u32_le(self.version());

        // Write EF marker
        writer.write_bytes(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xEF]);

        // Write inputs with source data
        writer.write_var_int(self.inputs().len() as u64);
        for input in self.inputs() {
            // Get TXID bytes (reversed)
            let txid_bytes = input.get_source_txid_bytes()?;
            // An input naming no txid: the reference writes its source's
            // hash, which refuses an amount of 2^53 or more there (#843d7's fold).
            if input.source_txid.is_none() {
                if let Some(source) = input.source_transaction.as_deref() {
                    unnamed_source_amounts(source)?;
                }
            }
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

            write_ef_spent_output(&mut writer, input)?;
        }

        // Write outputs
        writer.write_var_int(self.outputs().len() as u64);
        for output in self.outputs() {
            writer.write_u64_le(written_amount(output.satoshis.unwrap_or(0))?);

            let script = output.locking_script.to_binary();
            writer.write_var_int(script.len() as u64);
            writer.write_bytes(&script);
        }

        writer.write_u32_le(self.lock_time());

        Ok(writer.into_bytes())
    }

    /// Serializes the transaction to a hex-encoded Extended Format string.
    ///
    /// # Errors
    ///
    /// What [`to_ef`](Self::to_ef) refuses, an amount of 2^53 or more among
    /// them (#843d7).
    pub fn to_hex_ef(&self) -> Result<String> {
        Ok(to_hex(&self.to_ef()?))
    }

    /// Computes the transaction hash (double SHA-256).
    ///
    /// This is the internal byte order hash, not the display TXID.
    pub fn hash(&self) -> [u8; 32] {
        self.serialized_hash()
    }

    /// Returns the transaction ID as a [`Txid`]: the double SHA-256 of the
    /// serialized fields, the value an input that spends this transaction
    /// holds as its `source_txid` (#845).
    pub fn txid(&self) -> Txid {
        Txid::from_wire_bytes(self.hash())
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
}

/// The amount and locking script of the output an input spends, the last
/// part of the input in the Extended Format (BRC-30): the output held aside,
/// or the one at `source_output_index` of a linked source, refused as
/// [`Transaction::to_ef`] documents.
fn write_ef_spent_output(
    writer: &mut Writer,
    input: &crate::transaction::TransactionInput,
) -> Result<()> {
    // The output held aside, or the one at `source_output_index` of a
    // linked source (source wins); an input with a linked source whose
    // output index is out of bounds keeps its own refusal.
    let source_output = match (&input.source_transaction, &input.source_output) {
        (Some(_), _) => input.spent_output().ok_or_else(|| {
            crate::Error::TransactionError("Source output index out of bounds".to_string())
        })?,
        (None, Some(output)) => output,
        (None, None) => {
            return Err(crate::Error::TransactionError(
                "All inputs must have source transactions when serializing to EF format"
                    .to_string(),
            ))
        }
    };

    writer.write_u64_le(written_amount(source_output.satoshis.unwrap_or(0))?);

    let locking_script = source_output.locking_script.to_binary();
    writer.write_var_int(locking_script.len() as u64);
    writer.write_bytes(&locking_script);

    Ok(())
}
