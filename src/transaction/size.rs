//! Transaction sizes from script lengths (#1067).
//!
//! The reference's `varUintSize`, `transactionInputSize`,
//! `transactionOutputSize` and `transactionSize` (`ts-stack@57c5f130`
//! `packages/sdk/src/transaction/transactionSize.ts:8,23,32,58`, exported
//! from its root): the serialized byte length of a transaction computed from
//! the length of each input's unlocking script and each output's locking
//! script, so a fee can be estimated before the transaction is built.
//!
//! The reference refuses a length that is negative or not a safe integer
//! with a `RangeError` and sums JavaScript numbers; here a length is a
//! `usize` and a value a `u64`, so no length is refused (one of 2^53 or more
//! is sized), a total past 2^53 - 1 is exact, and a total past `usize::MAX`
//! (no transaction reaches it) is answered as `usize::MAX` rather than
//! wrapped or panicking.

/// The byte size of `val` encoded as a Bitcoin `VarInt`: 1, 3, 5 or 9;
/// the reference's name for [`crate::primitives::var_int_len`].
///
/// # Example
///
/// ```
/// use bsv_rs::transaction::var_uint_size;
///
/// assert_eq!(var_uint_size(0xfc), 1);
/// assert_eq!(var_uint_size(0xfd), 3);
/// assert_eq!(var_uint_size(0x1_0000), 5);
/// assert_eq!(var_uint_size(0x1_0000_0000), 9);
/// ```
#[must_use]
pub fn var_uint_size(val: u64) -> usize {
    crate::primitives::var_int_len(val)
}

/// The varint size of a length.
fn len_varint_size(len: usize) -> usize {
    // A `usize` is at most 64 bits on every target, so the conversion never fails.
    var_uint_size(u64::try_from(len).unwrap_or(u64::MAX))
}

/// The serialized byte length of an input whose unlocking script is
/// `script_size` bytes: txid, output index, script length, script and
/// sequence number.
///
/// # Example
///
/// ```
/// use bsv_rs::transaction::transaction_input_size;
///
/// assert_eq!(transaction_input_size(107), 148); // a typical P2PKH spend
/// ```
#[must_use]
pub fn transaction_input_size(script_size: usize) -> usize {
    (32 + 4 + 4 + len_varint_size(script_size)).saturating_add(script_size)
}

/// The serialized byte length of an output whose locking script is
/// `script_size` bytes: satoshis, script length and script.
///
/// # Example
///
/// ```
/// use bsv_rs::transaction::transaction_output_size;
///
/// assert_eq!(transaction_output_size(25), 34); // a P2PKH output
/// ```
#[must_use]
pub fn transaction_output_size(script_size: usize) -> usize {
    (8 + len_varint_size(script_size)).saturating_add(script_size)
}

/// The serialized byte size of a transaction from the byte length of each
/// input's unlocking script and each output's locking script, version and
/// lock time included.
///
/// The size is exact for the script lengths given. Before signing, pass the
/// largest unlocking script each input can have, or the fee may fall short
/// once the real script is in place: for P2PKH 107 bytes is typical, and 108
/// covers a 73-byte signature.
///
/// # Example
///
/// ```
/// use bsv_rs::transaction::transaction_size;
///
/// assert_eq!(transaction_size(&[107], &[25, 25]), 226);
/// assert_eq!(transaction_size(&[], &[]), 10);
/// ```
#[must_use]
pub fn transaction_size(inputs: &[usize], outputs: &[usize]) -> usize {
    let mut size = 4usize; // version
    size = size.saturating_add(len_varint_size(inputs.len()));
    for &len in inputs {
        size = size.saturating_add(transaction_input_size(len));
    }
    size = size.saturating_add(len_varint_size(outputs.len()));
    for &len in outputs {
        size = size.saturating_add(transaction_output_size(len));
    }
    size.saturating_add(4) // lock time
}

impl crate::transaction::Transaction {
    /// The serialized byte length of this transaction, summed from its fields
    /// by [`transaction_size`]'s arithmetic without building the bytes and
    /// without hashing any source (an input's outpoint is 32 bytes whatever its
    /// arm): each script's own serialized length read from its cache, never
    /// copied. Equal to `to_binary().len()` for every transaction, pinned by
    /// `wire_len_equals_serialized_len_1607`, so a reader that holds a parsed
    /// transaction's bytes once and needs only the length (the whole-BEEF
    /// linker's CVE-2017-12842 guard and its #749 weights) takes it here,
    /// rather than rebuilding the serialization an entry no longer caches
    /// (#1607).
    pub(crate) fn wire_len(&self) -> usize {
        let mut size = 4usize; // version
        size = size.saturating_add(len_varint_size(self.inputs().len()));
        for input in self.inputs() {
            let script_len = input
                .unlocking_script
                .as_ref()
                .map_or(0, |script| script.as_script().serialized_len());
            size = size.saturating_add(transaction_input_size(script_len));
        }
        size = size.saturating_add(len_varint_size(self.outputs().len()));
        for output in self.outputs() {
            size = size.saturating_add(transaction_output_size(
                output.locking_script.as_script().serialized_len(),
            ));
        }
        size.saturating_add(4) // lock time
    }
}
