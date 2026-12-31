//! [`SpendingTransactionRef`]: a transaction judged from the bytes its caller holds, without a
//! second copy of it (#1851). The rules, the interpreter and the answers are
//! [`SpendingTransaction`]'s: both read the transaction through the one interface the interpreter
//! reads either through (`SighashView`). The owned cache reaches it through `OwnedTxRef`; the
//! reader in place reaches it through [`BorrowedSighashCache`] over a [`SighashTx`] that reads
//! the caller's bytes where they lie and copies no script, so the midstates and the digests are
//! the owned cache's, computed once and shared by every input.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use std::fmt;
use std::ops::Range;

use super::amount::AmountRule;
use super::judge::judge_coins;
use super::spending::verify_one;
use super::transaction::{refuse_trailing, TRAILING_DATA};
use super::{
    CoinFacts, InputRefusal, InputRules, InputVerified, JudgeRefusal, SpendContext,
    TransactionJudged,
};
use crate::primitives::bsv::sighash::{BorrowedSighashCache, SighashTx, SighashView};
use crate::primitives::encoding::{bounded_vec, grow_bounded};
use crate::primitives::Reader;

#[cfg(doc)]
use super::SpendingTransaction;

/// The bytes of an outpoint, which an input begins with: a txid and an index.
const OUTPOINT: usize = 36;

/// Where an input or an output lies in the caller's bytes: its first byte, and its script. An
/// input's sequence is the four bytes after its script; an output ends with its script.
#[derive(Clone, Copy, Debug)]
struct Placed {
    /// The offset of the first byte: an input's outpoint, an output's amount.
    start: usize,
    /// The offset of the script.
    script: usize,
    /// The offset after the script.
    end: usize,
}

/// A transaction read where its bytes lie: the caller's bytes and a table of offsets, no script
/// copied. It implements [`SighashTx`], so [`BorrowedSighashCache`] gives it the owned cache's
/// midstates, digests and work, and the interpreter reads it through [`SighashView`].
struct RefTx<'t> {
    bytes: &'t [u8],
    version: i32,
    inputs: Vec<Placed>,
    outputs: Vec<Placed>,
    locktime: u32,
}

impl<'t> RefTx<'t> {
    /// The bytes at `at`: none past the end, where no table points.
    fn slice(&self, at: Range<usize>) -> &'t [u8] {
        self.bytes.get(at).unwrap_or_default()
    }
}

impl SighashTx for RefTx<'_> {
    fn version(&self) -> i32 {
        self.version
    }
    fn locktime(&self) -> u32 {
        self.locktime
    }
    fn input_count(&self) -> usize {
        self.inputs.len()
    }
    fn input_txid(&self, i: usize) -> [u8; 32] {
        self.inputs
            .get(i)
            .and_then(|p| {
                self.slice(p.start..p.start + 32)
                    .first_chunk::<32>()
                    .copied()
            })
            .unwrap_or([0u8; 32])
    }
    fn input_output_index(&self, i: usize) -> u32 {
        self.inputs
            .get(i)
            .and_then(|p| {
                self.slice(p.start + 32..p.start + OUTPOINT)
                    .first_chunk::<4>()
                    .copied()
            })
            .map_or(0, u32::from_le_bytes)
    }
    fn input_sequence(&self, i: usize) -> u32 {
        self.inputs
            .get(i)
            .and_then(|p| self.slice(p.end..p.end + 4).first_chunk::<4>().copied())
            .map_or(0, u32::from_le_bytes)
    }
    fn input_script(&self, i: usize) -> &[u8] {
        self.inputs
            .get(i)
            .map_or(&[][..], |p| self.slice(p.script..p.end))
    }
    fn output_count(&self) -> usize {
        self.outputs.len()
    }
    fn output_satoshis(&self, i: usize) -> u64 {
        self.outputs
            .get(i)
            .and_then(|p| self.slice(p.start..p.start + 8).first_chunk::<8>().copied())
            .map_or(0, u64::from_le_bytes)
    }
    fn output_script(&self, i: usize) -> &[u8] {
        self.outputs
            .get(i)
            .map_or(&[][..], |p| self.slice(p.script..p.end))
    }
}

/// A transaction read in place, prepared to verify any of its inputs: where its fields lie in
/// the caller's bytes, and one set of sighash midstates for every input.
///
/// It answers what [`SpendingTransaction`] answers and copies no script. Beside the caller's
/// bytes it holds a table of three offsets for each input and each output, 24 bytes on a 64-bit
/// target, and a signature's digest is hashed from the bytes where they lie. For a caller that
/// holds the bytes anyway, a block's say, for as long as it judges; [`SpendingTransaction`] is
/// for one that lets them go. The bytes are a transaction as a block holds it; extended bytes
/// (BRC-30) are read by [`SpendingTransaction::from_plain_or_extended`] alone.
///
/// `Send + Sync`: inputs may be judged on several threads at once.
///
/// ```
/// use bsv_rs::transaction::{InputRules, SpendingTransactionRef};
/// // one input with an empty script, one output
/// let bytes = hex::decode(
///     "0100000001070707070707070707070707070707070707070707070707070707070707070700000000\
///      00ffffffff01e803000000000000015100000000",
/// )?;
/// let tx = SpendingTransactionRef::from_bytes(&bytes)?;
/// // the coin is locked by OP_TRUE
/// let verified = tx.verify_input(0, &[0x51], 1_001, &InputRules::reference_default())?;
/// assert_eq!(verified.work_spent, 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// The bytes are lent for as long as the value lives:
///
/// ```compile_fail,E0505
/// use bsv_rs::transaction::SpendingTransactionRef;
/// let bytes = vec![0; 10];
/// let tx = SpendingTransactionRef::from_bytes(&bytes).unwrap();
/// drop(bytes);
/// tx.input_count();
/// ```
pub struct SpendingTransactionRef<'t> {
    /// The in-place source, wrapped in the owned cache's borrowed twin so the digests, the work
    /// and the interpreter's view are the owned cache's, through [`SighashView`] alone.
    cache: BorrowedSighashCache<RefTx<'t>>,
    /// `from_binary`'s refusal of an amount, the default mode's (#874).
    reference_refusal: Option<crate::Error>,
}

/// Inputs are judged on several threads at once.
const _: () = {
    const fn shareable<T: Send + Sync>() {}
    shareable::<SpendingTransactionRef<'static>>();
};

// The transaction's shape, never its bytes.
impl fmt::Debug for SpendingTransactionRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpendingTransactionRef")
            .field("version", &SighashView::version(&self.cache))
            .field("inputs", &SighashView::input_count(&self.cache))
            .field("outputs", &SighashView::output_count(&self.cache))
            .field("lock_time", &SighashView::locktime(&self.cache))
            .field("reference_refusal", &self.reference_refusal)
            .finish()
    }
}

impl<'t> SpendingTransactionRef<'t> {
    /// Reads one transaction where its bytes lie, as [`SpendingTransaction::from_bytes`] reads
    /// it: the bytes are exactly one transaction, and an output amount is any 64-bit value.
    ///
    /// # Errors
    ///
    /// [`SpendingTransaction::from_bytes`]'s, for the same bytes.
    pub fn from_bytes(bytes: &'t [u8]) -> crate::Result<Self> {
        let mut amounts = AmountRule::node();
        let read = place(bytes, &mut amounts);
        let reference_refusal = amounts.reference_refusal();
        match read {
            Ok(transaction) => Ok(Self {
                cache: BorrowedSighashCache::new(transaction),
                reference_refusal,
            }),
            // `from_binary` stops at the amount, which stands before what refused the bytes
            Err(error) => Err(reference_refusal.unwrap_or(error)),
        }
    }

    /// The number of inputs the transaction carries.
    #[must_use]
    pub fn input_count(&self) -> usize {
        SighashView::input_count(&self.cache)
    }

    /// Verifies input `input_index` against the output it spends, as
    /// [`SpendingTransaction::verify_input`] does: the same answer, words and work.
    ///
    /// # Errors
    ///
    /// [`SpendingTransaction::verify_input`]'s.
    pub fn verify_input(
        &self,
        input_index: usize,
        locking_script: &[u8],
        source_satoshis: u64,
        rules: &InputRules,
    ) -> Result<InputVerified, InputRefusal> {
        verify_one(
            &self.cache,
            self.reference_refusal.as_ref(),
            input_index,
            locking_script,
            source_satoshis,
            rules,
        )
    }

    /// Judges the transaction against one coin for each input, as
    /// [`SpendingTransaction::judge_against_coins`] does: the same rules in the same order, the
    /// same answer.
    ///
    /// ```
    /// use bsv_rs::block::ChainParams;
    /// use bsv_rs::script::Word;
    /// use bsv_rs::transaction::{CoinFacts, CoinOrigin, SpendContext, SpendingTransactionRef};
    /// let bytes = hex::decode(
    ///     "0100000001070707070707070707070707070707070707070707070707070707070707070700000000\
    ///      00ffffffff01e803000000000000015100000000",
    /// )?;
    /// let tx = SpendingTransactionRef::from_bytes(&bytes)?;
    /// let context = SpendContext::new(ChainParams::main(), 950_000, Word::Block);
    /// let coin = CoinFacts::new(1_001, CoinOrigin::MinedAt(949_000));
    /// assert_eq!(tx.judge_against_coins(&[(coin, &[0x51])], &context)?.fee, 1);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`SpendingTransaction::judge_against_coins`]'s, save
    /// [`JudgeRefusal::CarriedCoinDiffers`]: no coin is carried.
    pub fn judge_against_coins(
        &self,
        coins: &[(CoinFacts, &[u8])],
        context: &SpendContext,
    ) -> Result<TransactionJudged, JudgeRefusal> {
        judge_coins(&self.cache, None, coins, context)
    }
}

/// Where the fields of the one transaction in `bytes` lie, read in the order and refused in the
/// words of `Transaction::read_one`.
fn place<'t>(bytes: &'t [u8], amounts: &mut AmountRule) -> crate::Result<RefTx<'t>> {
    let mut reader = Reader::new(bytes);
    let version = reader.read_u32_le()?;
    let count = reader.read_count()?;
    // An input is at least 41 bytes and an output 9: each reservation is bounded by what remains,
    // and the table ends at the count.
    let mut inputs = bounded_vec(count, reader.remaining(), 41);
    for _ in 0..count {
        grow_bounded(&mut inputs, count, reader.remaining(), 41);
        let start = reader.position();
        reader.read_bytes(32)?;
        reader.read_u32_le()?;
        inputs.push(script_after(&mut reader, start)?);
        reader.read_u32_le()?;
    }
    let count = reader.read_count()?;
    let mut outputs = bounded_vec(count, reader.remaining(), 9);
    for _ in 0..count {
        grow_bounded(&mut outputs, count, reader.remaining(), 9);
        let start = reader.position();
        amounts.read(&mut reader)?;
        outputs.push(script_after(&mut reader, start)?);
    }
    let locktime = reader.read_u32_le()?;
    refuse_trailing(&reader, TRAILING_DATA)?;
    let version = version.cast_signed();
    Ok(RefTx {
        bytes,
        version,
        inputs,
        outputs,
        locktime,
    })
}

/// Passes the script at the reader, of the input or output that begins at `start`.
fn script_after(reader: &mut Reader<'_>, start: usize) -> crate::Result<Placed> {
    let len = reader.read_count()?;
    let script = reader.position();
    reader.read_bytes(len)?;
    let end = reader.position();
    Ok(Placed { start, script, end })
}

/// The digest a signature over input `input_index` of the transaction in `bytes` is held to when
/// its bytes are read in place, for this crate's tests and fuzz crate alone; no part of the API.
#[cfg(feature = "internal-test-doors")]
#[doc(hidden)]
#[must_use]
pub fn digest_in_place_for_test(
    bytes: &[u8],
    input_index: usize,
    subscript: &[u8],
    satoshis: u64,
    scope: u32,
) -> Option<[u8; 32]> {
    let tx = SpendingTransactionRef::from_bytes(bytes).ok()?;
    Some(SighashView::sighash_dispatched_for_signing(
        &tx.cache,
        input_index,
        subscript,
        satoshis,
        scope,
    ))
}

#[cfg(test)]
mod tests;
