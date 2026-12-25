//! The one reader of the Extended Format (BRC-30): [`Transaction::from_ef`]
//! and [`Transaction::from_hex_ef`] both read through
//! [`Transaction::read_ef`]. EF carries the one spent output per input; the
//! reader holds it on the input ([`TransactionInput::source_output`]) rather
//! than building a stand-in source transaction, as the Go SDK keeps the spent
//! output on the input (`transaction/txinput.go:81-122`)
//! (`tests/arch_ef_one_reader.rs` pins the one reader).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::reader::{read_input, read_outputs};
use super::{refuse_trailing, Transaction, EF_TRAILING_DATA};
use crate::primitives::{bounded_capacity, Reader};
use crate::script::LockingScript;
use crate::transaction::amount::AmountRule;
use crate::transaction::{TransactionInput, TransactionOutput};
use crate::Result;

/// The six bytes after the version that mark extended bytes (BRC-30).
const EF_MARKER: [u8; 6] = [0x00, 0x00, 0x00, 0x00, 0x00, 0xEF];

impl Transaction {
    /// The one EF reader.
    pub(super) fn read_ef(ef: &[u8]) -> Result<Self> {
        Self::read_ef_under(ef, &mut AmountRule::Reference)
    }

    /// Plain or extended bytes, exactly one transaction, any 64-bit amount read (#1848): the
    /// transaction, whether the bytes were extended, and the reference reader's refusal of an
    /// amount of 2^53 or more. Extended bytes have the six marker bytes after the version; the one
    /// plain transaction that has them too is 10 bytes long (no input, no output, a lock time that
    /// ends `0xEF`), shorter than any extended one, and is read as plain.
    pub(crate) fn from_plain_or_extended_as_node(
        bytes: &[u8],
    ) -> Result<(Self, bool, Option<crate::Error>)> {
        if bytes.get(4..10) != Some(&EF_MARKER) || bytes.len() == 10 {
            let (tx, refusal) = Self::from_binary_as_node(bytes)?;
            return Ok((tx, false, refusal));
        }
        let mut amounts = AmountRule::node();
        let tx = Self::read_ef_under(bytes, &mut amounts)?;
        Ok((tx, true, amounts.reference_refusal()))
    }

    /// The EF frame, each amount (a spent output's and an output's) read under `amounts`.
    fn read_ef_under(ef: &[u8], amounts: &mut AmountRule) -> Result<Self> {
        let mut reader = Reader::new(ef);

        let version = reader.read_u32_le()?;

        // Check for EF marker: 6 bytes of 0x0000000000EF
        let marker = reader.read_bytes(6)?;
        if marker != EF_MARKER {
            return Err(crate::Error::TransactionError(
                "Invalid EF marker".to_string(),
            ));
        }

        // Parse inputs with source data
        let input_count = reader.read_count()?;
        // Bound the pre-allocation by what the buffer can actually hold: a bogus
        // count varint must never trigger a capacity-overflow / OOM abort before
        // any input is read. Each EF input is >= 50 bytes (txid 32 + vout 4 +
        // script len 1 + sequence 4 + source satoshis 8 + source script len 1).
        let mut inputs = Vec::with_capacity(bounded_capacity(input_count, reader.remaining(), 50));
        for _ in 0..input_count {
            inputs.push(read_ef_input(&mut reader, amounts)?);
        }

        // Parse outputs, each amount under the caller's rule
        let outputs = read_outputs(&mut reader, amounts)?;

        let lock_time = reader.read_u32_le()?;
        // The reference's words for a byte after the EF frame
        // (`Transaction.ts:419`, #840).
        refuse_trailing(&reader, EF_TRAILING_DATA)?;

        Ok(Self::with_params(version, inputs, outputs, lock_time))
    }
}

/// One EF input, its one spent output held aside on the input.
fn read_ef_input(reader: &mut Reader<'_>, amounts: &mut AmountRule) -> Result<TransactionInput> {
    // The outpoint, unlocking script and sequence, as every reader reads them
    let mut input = read_input(reader)?;

    // Read source satoshis
    let source_satoshis = amounts.read(reader)?;

    // Read source locking script
    let locking_script_len = reader.read_count()?;
    let locking_script_bytes = reader.read_bytes(locking_script_len)?;
    let locking_script = LockingScript::from_binary(locking_script_bytes)?;

    // Hold the one spent output aside; no stand-in source transaction is built.
    input.source_output = Some(TransactionOutput {
        satoshis: Some(source_satoshis),
        locking_script,
        change: false,
    });
    Ok(input)
}
