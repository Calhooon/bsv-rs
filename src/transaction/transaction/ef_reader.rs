//! The one reader of the Extended Format (BRC-30): [`Transaction::from_ef`]
//! and [`Transaction::from_hex_ef`] both read through
//! [`Transaction::read_ef`]. EF carries the one spent output per input; the
//! reader holds it on the input ([`TransactionInput::source_output`]) rather
//! than building a stand-in source transaction, as the Go SDK keeps the spent
//! output on the input (`transaction/txinput.go:81-122`)
//! (`tests/arch_ef_one_reader.rs` pins the one reader).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{read_amount, refuse_trailing, Transaction, EF_TRAILING_DATA};
use crate::primitives::{bounded_capacity, Reader};
use crate::script::{LockingScript, UnlockingScript};
use crate::transaction::{TransactionInput, TransactionOutput, Txid};
use crate::Result;

impl Transaction {
    /// The one EF reader.
    pub(super) fn read_ef(ef: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(ef);

        let version = reader.read_u32_le()?;

        // Check for EF marker: 6 bytes of 0x0000000000EF
        let marker = reader.read_bytes(6)?;
        if marker != [0x00, 0x00, 0x00, 0x00, 0x00, 0xEF] {
            return Err(crate::Error::TransactionError(
                "Invalid EF marker".to_string(),
            ));
        }

        // Parse inputs with source data
        let input_count = reader.read_var_int_num()?;
        // Bound the pre-allocation by what the buffer can actually hold: a bogus
        // count varint must never trigger a capacity-overflow / OOM abort before
        // any input is read. Each EF input is >= 50 bytes (txid 32 + vout 4 +
        // script len 1 + sequence 4 + source satoshis 8 + source script len 1).
        let mut inputs = Vec::with_capacity(bounded_capacity(input_count, reader.remaining(), 50));
        for _ in 0..input_count {
            inputs.push(read_ef_input(&mut reader)?);
        }

        // Parse outputs
        let output_count = reader.read_var_int_num()?;
        // Each output is >= 9 bytes (satoshis 8 + script len 1); bound the
        // pre-allocation so a bogus count cannot OOM-abort before any read.
        let mut outputs = Vec::with_capacity(bounded_capacity(output_count, reader.remaining(), 9));

        for _ in 0..output_count {
            let satoshis = read_amount(&mut reader)?;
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
        // The reference's words for a byte after the EF frame
        // (`Transaction.ts:419`, #840).
        refuse_trailing(&reader, EF_TRAILING_DATA)?;

        Ok(Self::with_params(version, inputs, outputs, lock_time))
    }
}

/// One EF input, its one spent output held aside on the input.
fn read_ef_input(reader: &mut Reader) -> Result<TransactionInput> {
    // Read TXID (reversed in EF format)
    let mut txid_wire = [0u8; 32];
    txid_wire.copy_from_slice(reader.read_bytes(32)?);
    let source_txid = Txid::from_wire_bytes(txid_wire);

    let source_output_index = reader.read_u32_le()?;

    // Read unlocking script
    let script_len = reader.read_var_int_num()?;
    let script_bytes = reader.read_bytes(script_len)?;
    let unlocking_script = UnlockingScript::from_binary(script_bytes)?;

    let sequence = reader.read_u32_le()?;

    // Read source satoshis
    let source_satoshis = read_amount(reader)?;

    // Read source locking script
    let locking_script_len = reader.read_var_int_num()?;
    let locking_script_bytes = reader.read_bytes(locking_script_len)?;
    let locking_script = LockingScript::from_binary(locking_script_bytes)?;

    // Hold the one spent output aside; no stand-in source transaction is built.
    let spent = TransactionOutput {
        satoshis: Some(source_satoshis),
        locking_script,
        change: false,
    };

    Ok(TransactionInput {
        source_transaction: None,
        source_txid: Some(source_txid),
        source_output_index,
        source_output: Some(spent),
        unlocking_script: Some(unlocking_script),
        unlocking_script_template: None,
        sequence,
    })
}
