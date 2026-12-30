//! `Transaction`'s readers: the binary, hex and EF doors and the script offsets.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{refuse_trailing, ScriptOffset, ScriptOffsets, Transaction, TRAILING_DATA};
use crate::primitives::{bounded_vec, from_hex, grow_bounded, Reader};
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
    /// `Error::ReaderUnderflow` when the bytes end inside a field,
    /// `Error::CompactSizeTooLarge` for a count or a script length above
    /// `u32::MAX`, and the other refusals of the [`Reader`];
    /// `Error::TransactionError` for a byte
    /// after the lock time or an output amount of 2^53 or more, as above.
    pub fn from_binary(bin: &[u8]) -> Result<Self> {
        Self::read_exact(bin.to_vec(), None)
    }

    /// [`from_binary`](Self::from_binary) reading and refusing exactly as it
    /// does: the bytes are exactly one transaction, a byte after the lock time
    /// or an output amount of 2^53 or more refused in the same words, but
    /// WITHOUT keeping `bin` as the transaction's cached serialization. For a
    /// reader that already holds the bytes (the whole-BEEF collect path), so an
    /// entry does not keep a second whole copy of the serialization it already
    /// holds beside the parse. The serialization, hex and txid are built from
    /// the fields on demand and are byte-identical to `bin` (#840).
    pub(crate) fn from_binary_uncached(bin: &[u8]) -> Result<Self> {
        Self::from_whole(bin, TRAILING_DATA)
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
    /// `Error::ReaderUnderflow` when the bytes end inside a field,
    /// `Error::CompactSizeTooLarge` for a count or a script length above
    /// `u32::MAX`, and the other refusals of the [`Reader`];
    /// `Error::TransactionError` for a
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
    /// `Error::ReaderUnderflow` when the bytes end inside a field,
    /// `Error::CompactSizeTooLarge` for a count or a script length above
    /// `u32::MAX`, and the other refusals of the [`Reader`];
    /// `Error::TransactionError` for an
    /// output amount of 2^53 or more.
    pub fn from_reader(reader: &mut Reader<'_>) -> Result<Self> {
        Self::read_one(reader, &mut AmountRule::Reference)
    }

    /// The one reader of a transaction (#874): `from_reader` under the
    /// reference's amount rule, the door's reader under the node's.
    pub(crate) fn read_one(reader: &mut Reader<'_>, amounts: &mut AmountRule) -> Result<Self> {
        let version = reader.read_u32_le()?;

        let input_count = reader.read_count()?;
        // Each input is >= 41 bytes (txid 32 + vout 4 + script len 1 +
        // sequence 4); bound the pre-allocation so a bogus count varint cannot
        // OOM-abort before any input is read, then grow toward the real count
        // so the capacity ends at the count, each reservation bounded by the
        // bytes left and the heap budget.
        let mut inputs = bounded_vec(input_count, reader.remaining(), 41);

        for _ in 0..input_count {
            grow_bounded(&mut inputs, input_count, reader.remaining(), 41);
            inputs.push(read_input(reader)?);
        }

        let outputs = read_outputs(reader, amounts)?;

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
    /// `Error::ReaderUnderflow` when the bytes end inside a field,
    /// `Error::CompactSizeTooLarge` for a count or a script length above
    /// `u32::MAX`, and the other refusals of the [`Reader`];
    /// `Error::TransactionError` for a byte
    /// after the lock time.
    pub fn parse_script_offsets(bin: &[u8]) -> Result<ScriptOffsets> {
        let mut reader = Reader::new(bin);
        let mut input_offsets = Vec::new();
        let mut output_offsets = Vec::new();

        // Skip version
        reader.read_u32_le()?;

        // Parse input offsets
        let input_count = reader.read_count()?;
        for i in 0..input_count {
            // Skip txid and vout (36 bytes)
            reader.read_bytes(36)?;

            let script_len = reader.read_count()?;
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
        let output_count = reader.read_count()?;
        for i in 0..output_count {
            // Skip satoshis, unread as the reference's `br.read(8)` skips
            // them (`Transaction.ts:456`): no amount refused here (#844).
            reader.read_u64_le()?;

            let script_len = reader.read_count()?;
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

/// One input as every transaction reader reads it, in wire order: the
/// outpoint (the txid stored reversed, then the index), the unlocking script
/// and the sequence. No spent output is held; the EF reader reads its own
/// after these fields.
pub(super) fn read_input(reader: &mut Reader<'_>) -> Result<TransactionInput> {
    let mut txid_wire = [0u8; 32];
    txid_wire.copy_from_slice(reader.read_bytes(32)?);
    let source_txid = Txid::from_wire_bytes(txid_wire);

    let source_output_index = reader.read_u32_le()?;

    let script_len = reader.read_count()?;
    let script_bytes = reader.read_bytes(script_len)?;
    let unlocking_script = UnlockingScript::from_binary(script_bytes)?;

    let sequence = reader.read_u32_le()?;

    Ok(TransactionInput {
        source_transaction: None,
        source_txid: Some(source_txid),
        source_output_index,
        source_output: None,
        unlocking_script: Some(unlocking_script),
        unlocking_script_template: None,
        sequence,
    })
}

/// The output count and the outputs, each amount read under `amounts`: the
/// part of a transaction both the binary and the EF readers read alike.
pub(super) fn read_outputs(
    reader: &mut Reader<'_>,
    amounts: &mut AmountRule,
) -> Result<Vec<TransactionOutput>> {
    let count = reader.read_count()?;
    // Each output is >= 9 bytes (satoshis 8 + script len 1); bound the
    // pre-allocation so a bogus count cannot OOM-abort before any read, then
    // grow toward the real count so the capacity ends at the count.
    let mut outputs = bounded_vec(count, reader.remaining(), 9);

    for _ in 0..count {
        grow_bounded(&mut outputs, count, reader.remaining(), 9);
        let satoshis = amounts.read(reader)?;
        let script_len = reader.read_count()?;
        let script_bytes = reader.read_bytes(script_len)?;
        let locking_script = LockingScript::from_binary(script_bytes)?;

        outputs.push(TransactionOutput {
            satoshis: Some(satoshis),
            locking_script,
            change: false,
        });
    }
    Ok(outputs)
}

#[cfg(test)]
#[path = "index_width_1650_tests.rs"]
mod index_width_1650_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-input, one-output transaction with a short data-carrier script,
    /// serialized by this crate's own writer.
    fn sample_tx_bytes() -> Vec<u8> {
        let mut tx = Transaction::new();
        tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
            .unwrap();
        tx.add_output(TransactionOutput::new(
            1,
            LockingScript::from_binary(&[0x6a, 0x02, 0xab, 0xcd]).unwrap(),
        ))
        .unwrap();
        tx.to_binary()
    }

    /// A transaction built from `inputs` and `outputs` (each output's locking
    /// script the given bytes), serialized by this crate's own writer.
    fn tx_bytes(inputs: usize, outputs: &[(u64, &[u8])]) -> Vec<u8> {
        let mut tx = Transaction::new();
        for i in 0..inputs {
            tx.add_input(TransactionInput::new(
                "11".repeat(32).parse().unwrap(),
                i as u32,
            ))
            .unwrap();
        }
        for (satoshis, script) in outputs {
            tx.add_output(TransactionOutput::new(
                *satoshis,
                LockingScript::from_binary(script).unwrap(),
            ))
            .unwrap();
        }
        tx.to_binary()
    }

    /// [`Transaction::from_binary_uncached`] reads and refuses exactly as
    /// [`Transaction::from_binary`] does: the same `Ok`/`Err`, and when `Ok`
    /// the same serialization, id and hex, differing only in that it keeps no
    /// cached serialization, so the parse rebuilds byte-identical bytes from
    /// its fields (#840, #1607). The cases cover a good transaction, a byte
    /// after the lock time, a lock time cut short, empty bytes, a count varint
    /// in a wider-than-canonical form, an output amount of 2^53 (both refused,
    /// #844), and transactions with no inputs and with no outputs (both read
    /// and rebuilt byte for byte).
    #[test]
    fn from_binary_uncached_agrees_with_from_binary_1607() {
        let good = sample_tx_bytes();
        let mut trailing = good.clone();
        trailing.push(0); // a byte after the lock time
        let mut truncated = good.clone();
        truncated.pop(); // the lock time cut short

        // The input count (1) sits at offset 4, after the four version bytes;
        // rewrite it in the three-byte varint form a canonical reader refuses.
        let mut non_canonical_varint = good.clone();
        non_canonical_varint.splice(4..5, [0xfd, 0x01, 0x00]);
        // An output amount of 2^53, which the plain writer writes and both
        // readers refuse before its script (#844).
        let amount_past_53 = tx_bytes(1, &[(1u64 << 53, &[0x6a])]);
        let no_inputs = tx_bytes(0, &[(1, &[0x6a])]);
        let no_outputs = tx_bytes(1, &[]);
        let cases: [Vec<u8>; 8] = [
            good,
            trailing,
            truncated,
            Vec::new(),
            non_canonical_varint,
            amount_past_53,
            no_inputs,
            no_outputs,
        ];
        for bytes in cases {
            match (
                Transaction::from_binary(&bytes),
                Transaction::from_binary_uncached(&bytes),
            ) {
                (Ok(cached), Ok(uncached)) => {
                    assert_eq!(cached.to_binary(), uncached.to_binary());
                    assert_eq!(cached.id(), uncached.id());
                    assert_eq!(cached.to_hex(), uncached.to_hex());
                    assert_eq!(
                        uncached.to_binary(),
                        bytes,
                        "the rebuilt bytes equal the input"
                    );
                }
                (Err(cached), Err(uncached)) => {
                    assert_eq!(cached, uncached, "the same refusal");
                }
                (cached, uncached) => {
                    panic!("cached {cached:?} and uncached {uncached:?} disagree")
                }
            }
        }
    }

    /// A transaction of `inputs` inputs, each unlocked by `unlocking` (no
    /// unlocking script when `None`), and `outputs` outputs, each locked by
    /// `locking`, built by this crate's own builder and not serialized.
    fn built_tx(
        inputs: usize,
        unlocking: Option<&[u8]>,
        outputs: usize,
        locking: &[u8],
    ) -> Transaction {
        let mut tx = Transaction::new();
        for i in 0..inputs {
            let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), i as u32);
            input.unlocking_script =
                unlocking.map(|bytes| UnlockingScript::from_binary(bytes).unwrap());
            tx.add_input(input).unwrap();
        }
        for i in 0..outputs {
            let script = LockingScript::from_binary(locking).unwrap();
            tx.add_output(TransactionOutput::new(i as u64, script))
                .unwrap();
        }
        tx
    }

    /// Asserts `tx.wire_len()` equals `tx.to_binary().len()`, saying `what`.
    fn assert_wire_len(tx: &Transaction, what: &str) {
        assert_eq!(tx.wire_len(), tx.to_binary().len(), "wire_len of {what}");
    }

    /// [`Transaction::wire_len`] equals `to_binary().len()` for every
    /// transaction, so the whole-BEEF linker can take a parsed transaction's
    /// serialized length from its fields without rebuilding the bytes an entry
    /// no longer caches (#1607). The cases cross each count varint boundary
    /// (252, 253, 65535 and 65536 outputs of the smallest size, and as many
    /// inputs, at most 2.7 MB of bytes), carry scripts of 252, 253 and 65536
    /// bytes as locking and as unlocking scripts, hold an input with no
    /// unlocking script, and follow a transaction changed after it was read
    /// (an input added, a locking script and an unlocking script replaced,
    /// one by a script built from its chunks): the length follows each change.
    #[test]
    fn wire_len_equals_serialized_len_1607() {
        let big_script = vec![0xab; 70_000]; // past the one-byte script-length varint
        let cases = [
            tx_bytes(0, &[]),
            tx_bytes(1, &[(1, &[0x6a, 0x02, 0xab, 0xcd])]),
            tx_bytes(3, &[(1, &[0x6a]), (2, &[]), (3, &big_script)]),
            tx_bytes(253, &[(1, &[0x6a])]), // 253 inputs: a three-byte count varint
            tx_bytes(1, &[(1, &big_script)]),
        ];
        for bytes in cases {
            let tx = Transaction::from_binary(&bytes).unwrap();
            assert_eq!(
                tx.wire_len(),
                tx.to_binary().len(),
                "wire_len matches the serialized length"
            );
            assert_eq!(tx.wire_len(), bytes.len(), "wire_len matches the input");
        }

        // Each count varint boundary, of outputs and of inputs, read back from
        // its bytes and as built.
        for count in [252, 253, 65_535, 65_536] {
            for tx in [built_tx(1, None, count, &[]), built_tx(count, None, 1, &[])] {
                assert_wire_len(&tx, &format!("a count of {count}, as built"));
                let read = Transaction::from_binary(&tx.to_binary()).unwrap();
                assert_wire_len(&read, &format!("a count of {count}, as read"));
            }
        }

        // Each script-length varint boundary, as a locking and as an unlocking
        // script, read back from its bytes and as built.
        for len in [252, 253, 65_536] {
            let script = vec![0xab; len];
            for tx in [
                built_tx(1, None, 1, &script),
                built_tx(1, Some(&script), 1, &[]),
            ] {
                assert_wire_len(&tx, &format!("a script of {len} bytes, as built"));
                let read = Transaction::from_binary(&tx.to_binary()).unwrap();
                assert_wire_len(&read, &format!("a script of {len} bytes, as read"));
            }
        }

        // An input with an unlocking script, and one with none, as a
        // caller-built source holds it.
        let signed = built_tx(1, Some(&[0x51, 0x52]), 1, &[0x6a]);
        assert_wire_len(&signed, "an input with an unlocking script");
        let unsigned = built_tx(1, None, 1, &[0x6a]);
        assert!(unsigned.inputs()[0].unlocking_script.is_none());
        assert_wire_len(&unsigned, "an input with no unlocking script");

        // A transaction changed after it was read: the length follows each
        // change through the field doors.
        let mut tx = Transaction::from_binary(&tx_bytes(252, &[(1, &[0x6a])])).unwrap();
        tx.add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 7))
            .unwrap();
        assert_eq!(tx.inputs().len(), 253);
        assert_wire_len(&tx, "an input added after the read, to 253");
        tx.outputs_mut()[0].locking_script = LockingScript::from_binary(&[0xab; 253]).unwrap();
        assert_wire_len(&tx, "a locking script replaced after the read");
        tx.outputs_mut()[0].locking_script =
            LockingScript::from_asm("OP_DUP OP_HASH160 OP_EQUALVERIFY OP_CHECKSIG").unwrap();
        assert_wire_len(
            &tx,
            "a locking script replaced by one built from its chunks",
        );
        tx.inputs_mut()[0].unlocking_script =
            Some(UnlockingScript::from_binary(&vec![0xab; 65_536]).unwrap());
        assert_wire_len(&tx, "an unlocking script replaced after the read");
    }
}
