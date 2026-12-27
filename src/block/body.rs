//! A block judged from its header and its transactions (#1849), without the coins it spends, by
//! the rules of three functions of SV Node at v1.2.3 (`6504a3af`), in the node's order and with
//! the node's reasons.
//!
//! [`check_block`] is `CheckBlock` (`src/validation.cpp:5749-5901`) after its proof of work,
//! [`check_block_in_context`] is `ContextualCheckBlock` (`:6039-6104`) and
//! [`check_coinbase_value`] is `ConnectBlock`'s rule of the coinbase's value (`:3655-3667`). Each
//! rule is cited at its branch.

#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::difficulty::median_or_missing;
use super::{
    block_merkle_root, block_subsidy, BlockHeader, ChainParams, HeaderAncestry, HEADER_SIZE,
};
use crate::primitives::Hash32;
use crate::script::op::{OP_0, OP_1};
use crate::transaction::{
    check_coinbase_transaction, check_regular_transaction, is_final, sig_ops, unlocking, value_out,
    var_uint_size, Transaction, TransactionRefusal,
};

/// `ONE_MEGABYTE` (`src/consensus/consensus.h:15`).
const MEGABYTE: u64 = 1_000_000;
/// `MAX_BLOCK_SIGOPS_PER_MB_BEFORE_GENESIS` (`src/consensus/consensus.h:37`).
const SIG_OPS_PER_MEGABYTE: u64 = 20_000;

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::block::BlockRefusal;
/// Why [`check_block`], [`check_block_in_context`] or [`check_coinbase_value`] does not pass a
/// block. A transaction is named by its index in the block.
///
/// These answers say nothing lasting about the block, so none of them is a reason to mark its
/// header invalid for good:
///
/// - [`Self::MerkleRoot`] and [`Self::RepeatedTransactions`]: the transactions may be a damaged
///   copy of a good block's ([`Self::corruption_possible`]);
/// - [`Self::MissingAncestor`]: the block was not judged ([`Self::is_undecided`]);
/// - [`Self::Oversize`]: the limit is the caller's own setting, and the refusal holds for that
///   limit alone;
/// - [`Self::Transaction`] with [`TransactionRefusal::AmountNotSet`]: the caller built a
///   transaction without an amount, so there is no block to judge yet.
///
/// Every other answer is the node's refusal of the block itself, at the height, the parameters and
/// the fees the caller gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BlockRefusal {
    /// The transactions do not have the header's merkle root (`src/validation.cpp:5768-5774`).
    #[error("bad-txnmrklroot: the header does not carry the transactions' merkle root")]
    MerkleRoot {
        /// The root of the transactions, in internal order.
        computed: Hash32,
    },
    /// A run of transactions is repeated in a way that keeps the root (`:5776-5781`,
    /// CVE-2012-2459).
    #[error("bad-txns-duplicate: a run of transactions is repeated")]
    RepeatedTransactions,
    /// The block has no transaction (`:5788-5792`).
    #[error("bad-cb-missing: the block has no transaction")]
    NoTransactions,
    /// The block is longer than the caller's limit (`:5795-5816`).
    #[error("bad-blk-length: the block is {size} bytes long, above {limit}")]
    Oversize {
        /// The bytes of its serialization.
        size: u64,
        /// The caller's limit.
        limit: u64,
    },
    /// A transaction is refused by itself: the first by [`check_coinbase_transaction`]
    /// (`:5822-5836`), any other by [`check_regular_transaction`] (`:5874-5889`).
    #[error("{refusal} (transaction {index})")]
    Transaction {
        /// The transaction.
        index: usize,
        /// Why it is refused.
        refusal: TransactionRefusal,
    },
    /// Before Genesis, the signature operations up to this transaction are more than the block's
    /// size allows (`:5848-5865`).
    #[error("bad-blk-sigops: {count} signature operations up to transaction {index}, above {limit}")]
    TooManySigOps {
        /// The transaction that takes the count above the limit.
        index: usize,
        /// The operations counted up to it, its own included.
        count: u64,
        /// 20,000 for each started megabyte of the block.
        limit: u64,
    },
    /// A transaction's lock time is not reached (`:6071-6083`, `:5988-5991`).
    #[error("bad-txns-nonfinal: transaction {index} is not final")]
    NotFinal {
        /// The transaction.
        index: usize,
    },
    /// The coinbase's unlocking script does not begin with the block's height
    /// (`:6085-6101`).
    #[error("bad-cb-height: the coinbase does not begin with the height {height}")]
    CoinbaseHeight {
        /// The height it must begin with.
        height: u32,
    },
    /// The coinbase pays more than the subsidy and the fees (`:3655-3667`).
    #[error("bad-cb-amount: the coinbase pays {paid}, above {allowed}")]
    CoinbaseValue {
        /// The sum of its outputs, in satoshis.
        paid: u64,
        /// The subsidy and the fees, in satoshis.
        allowed: u64,
    },
    /// Undecided: the median time past reads an ancestor the caller does not hold.
    #[error("the block's context needs the header at height {height}")]
    MissingAncestor {
        /// Height of the ancestor.
        height: u32,
    },
}
}

impl BlockRefusal {
    /// The reject reason SV Node gives, or `None` where it has none: [`Self::MissingAncestor`],
    /// and an amount that was never set ([`TransactionRefusal::AmountNotSet`]).
    /// ```
    /// use bsv_rs::{block::BlockRefusal, transaction::TransactionRefusal};
    /// assert_eq!(BlockRefusal::NoTransactions.reject_reason(), Some("bad-cb-missing"));
    /// let second = BlockRefusal::Transaction { index: 1, refusal: TransactionRefusal::IsCoinbase };
    /// assert_eq!(second.reject_reason(), Some("bad-tx-coinbase"));
    /// ```
    #[must_use]
    pub fn reject_reason(&self) -> Option<&'static str> {
        Some(match self {
            Self::MerkleRoot { .. } => "bad-txnmrklroot",
            Self::RepeatedTransactions => "bad-txns-duplicate",
            Self::NoTransactions => "bad-cb-missing",
            Self::Oversize { .. } => "bad-blk-length",
            Self::Transaction { refusal, .. } => return refusal.reject_reason(),
            Self::TooManySigOps { .. } => "bad-blk-sigops",
            Self::NotFinal { .. } => "bad-txns-nonfinal",
            Self::CoinbaseHeight { .. } => "bad-cb-height",
            Self::CoinbaseValue { .. } => "bad-cb-amount",
            Self::MissingAncestor { .. } => return None,
        })
    }

    /// The transaction at fault, where the refusal is one transaction's: 0 for the coinbase.
    /// ```
    /// use bsv_rs::block::BlockRefusal;
    /// assert_eq!(BlockRefusal::NotFinal { index: 7 }.transaction_index(), Some(7));
    /// assert_eq!(BlockRefusal::CoinbaseHeight { height: 9 }.transaction_index(), Some(0));
    /// assert_eq!(BlockRefusal::RepeatedTransactions.transaction_index(), None);
    /// ```
    #[must_use]
    pub const fn transaction_index(&self) -> Option<usize> {
        match self {
            Self::Transaction { index, .. }
            | Self::TooManySigOps { index, .. }
            | Self::NotFinal { index } => Some(*index),
            Self::CoinbaseHeight { .. } | Self::CoinbaseValue { .. } => Some(0),
            Self::MerkleRoot { .. }
            | Self::RepeatedTransactions
            | Self::NoTransactions
            | Self::Oversize { .. }
            | Self::MissingAncestor { .. } => None,
        }
    }

    /// Whether the transactions may be a damaged copy of a good block's, as the node says of the
    /// root and of the repeated run (`CorruptionOrDoS`, `src/validation.cpp:5773,5780`,
    /// `src/consensus/validation.h:68-75`): the header may still be a valid block's, and the block
    /// is asked for again.
    /// ```
    /// use bsv_rs::block::BlockRefusal;
    /// assert!(BlockRefusal::RepeatedTransactions.corruption_possible());
    /// assert!(!BlockRefusal::NoTransactions.corruption_possible());
    /// ```
    #[must_use]
    pub const fn corruption_possible(&self) -> bool {
        match self {
            Self::MerkleRoot { .. } | Self::RepeatedTransactions => true,
            Self::NoTransactions
            | Self::Oversize { .. }
            | Self::Transaction { .. }
            | Self::TooManySigOps { .. }
            | Self::NotFinal { .. }
            | Self::CoinbaseHeight { .. }
            | Self::CoinbaseValue { .. }
            | Self::MissingAncestor { .. } => false,
        }
    }

    /// Whether the block was not judged, rather than refused: the question may be asked again
    /// with the ancestor in hand.
    /// ```
    /// use bsv_rs::block::BlockRefusal;
    /// assert!(BlockRefusal::MissingAncestor { height: 7 }.is_undecided());
    /// assert!(!BlockRefusal::NoTransactions.is_undecided());
    /// ```
    #[must_use]
    pub const fn is_undecided(&self) -> bool {
        match self {
            Self::MissingAncestor { .. } => true,
            Self::MerkleRoot { .. }
            | Self::RepeatedTransactions
            | Self::NoTransactions
            | Self::Oversize { .. }
            | Self::Transaction { .. }
            | Self::TooManySigOps { .. }
            | Self::NotFinal { .. }
            | Self::CoinbaseHeight { .. }
            | Self::CoinbaseValue { .. } => false,
        }
    }
}

/// Whether the block of `header` and `txs` may stand at `height`, by itself: SV Node's
/// `CheckBlock` (`src/validation.cpp:5749-5901`).
///
/// The rules, in the node's order, the first broken one answering:
///
/// 1. the header carries the transactions' merkle root (:5768-5774);
/// 2. no run of transactions is repeated in a way that keeps the root (:5776-5781);
/// 3. there is a transaction (:5788-5792);
/// 4. the block is at most `max_block_size` bytes long (:5795-5816), a setting of the node's
///    operator; `None` asks no size;
/// 5. transaction by transaction, the first is a valid coinbase and any other a valid regular
///    transaction ([`check_coinbase_transaction`], [`check_regular_transaction`]; :5822-5836,
///    :5874-5889), and after each, before Genesis, the signature operations so far are at most
///    20,000 for each started megabyte of the block (:5838-5865, `src/config.cpp:831-835`).
///
/// The caller asks for the proof of work first, by [`BlockHeader::check_proof_of_work`], a call of
/// its own as in the node (:5762-5766). The rules of the block's context are
/// [`check_block_in_context`]'s, and the coinbase's value is [`check_coinbase_value`]'s.
///
/// It holds one hash for each transaction, let go before the transactions are judged, and then one
/// transaction's outpoints at a time. A transaction keeps its own bytes and id once they are asked,
/// as [`Transaction::hash`] does.
/// ```
/// use bsv_rs::block::{block_merkle_root, check_block, BlockHeader, BlockRefusal, ChainParams};
/// use bsv_rs::script::{LockingScript, UnlockingScript};
/// use bsv_rs::transaction::{Transaction, TransactionInput, TransactionOutput, Txid};
/// let mut input = TransactionInput::new(Txid::from_wire_bytes([0; 32]), u32::MAX);
/// input.set_unlocking_script(UnlockingScript::from_hex("5152")?);
/// let output = TransactionOutput::new(5_000_000_000, LockingScript::from_hex("51")?);
/// let txs = [Transaction::with_params(1, vec![input], vec![output], 0)];
/// let mut header = BlockHeader::from_binary(&[0; 80])?;
/// header.merkle_root = block_merkle_root(&txs).root;
/// let main = ChainParams::main();
/// assert_eq!(check_block(&header, &txs, 1, &main, None), Ok(()));
///
/// let small = check_block(&header, &txs, 1, &main, Some(100)).unwrap_err();
/// assert_eq!(small, BlockRefusal::Oversize { size: 144, limit: 100 });
/// assert_eq!(small.reject_reason(), Some("bad-blk-length"));
///
/// header.merkle_root = [0; 32];
/// let other = check_block(&header, &txs, 1, &main, None).unwrap_err();
/// assert_eq!(other.reject_reason(), Some("bad-txnmrklroot"));
/// assert!(other.corruption_possible());
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Errors
///
/// The first [`BlockRefusal`] in the node's order.
pub fn check_block(
    header: &BlockHeader,
    txs: &[Transaction],
    height: u32,
    params: &ChainParams,
    max_block_size: Option<u64>,
) -> Result<(), BlockRefusal> {
    let merkle = block_merkle_root(txs);
    if merkle.root != header.merkle_root {
        return Err(BlockRefusal::MerkleRoot {
            computed: merkle.root,
        });
    }
    if merkle.mutated {
        return Err(BlockRefusal::RepeatedTransactions);
    }
    if txs.is_empty() {
        return Err(BlockRefusal::NoTransactions);
    }
    // The node first compares the count with a tenth of the limit (:5803), for the same reason: a
    // transaction is 10 bytes or more, so such a block is above the limit here too.
    let size = block_size(txs);
    if let Some(limit) = max_block_size.filter(|&limit| size > limit) {
        return Err(BlockRefusal::Oversize { size, limit });
    }
    let counted = height < params.genesis_height;
    let limit = sig_ops_limit(size);
    let mut count = 0;
    for (index, tx) in txs.iter().enumerate() {
        let checked = if index == 0 {
            check_coinbase_transaction(tx, height, params)
        } else {
            check_regular_transaction(tx, height, params)
        };
        checked.map_err(|refusal| BlockRefusal::Transaction { index, refusal })?;
        if counted {
            count += sig_ops(tx);
            if count > limit {
                return Err(BlockRefusal::TooManySigOps {
                    index,
                    count,
                    limit,
                });
            }
        }
    }
    Ok(())
}

/// The bytes of a block's serialization: its header, the count of its transactions and each of
/// them (`src/primitives/block.h:103-107`).
fn block_size(txs: &[Transaction]) -> u64 {
    let bytes = |length: usize| length as u64;
    let head = HEADER_SIZE + var_uint_size(bytes(txs.len()));
    let sizes = txs.iter().map(|tx| bytes(tx.wire_len()));
    sizes.fold(bytes(head), u64::saturating_add)
}

/// `GetMaxBlockSigOpsConsensusBeforeGenesis` (`src/config.cpp:831-835`), of a block's size, which
/// is never 0.
const fn sig_ops_limit(size: u64) -> u64 {
    size.div_ceil(MEGABYTE) * SIG_OPS_PER_MEGABYTE
}

/// Whether the block of `header` and `txs` may follow the parent at `prev_height` of `chain`: SV
/// Node's `ContextualCheckBlock` (`src/validation.cpp:6039-6104`).
///
/// The rules, in the node's order, the first broken one answering:
///
/// 1. every transaction, the coinbase included, is final ([`is_final`]) at the block's height
///    (:6071-6083), a lock time that is a time held to the parent's
///    [median time past](super::median_time_past) from [`ChainParams::csv_height`] on and to the
///    block's own time before it (:6046-6069);
/// 2. from [`ChainParams::bip34_height`] on, the coinbase's unlocking script begins with the
///    block's height, pushed as the node pushes a number (:6085-6101,
///    `src/script/script.cpp:228-246`). Other bytes may follow.
///
/// The node asks the block's size here a second time (:6058-6065); [`check_block`] asks it. The
/// caller has called that one first, has checked that `header.prev_hash` is the hash of the parent
/// at `prev_height`, and asks the header's own rules by
/// [`check_header_in_context`](super::check_header_in_context). A genesis block has no parent and
/// is not asked. A block of no transaction, which [`check_block`] refuses, has no coinbase to begin
/// with its height.
/// ```
/// use bsv_rs::block::{check_block_in_context, BlockHeader, BlockRefusal, ChainParams, HeaderLink};
/// use bsv_rs::script::UnlockingScript;
/// use bsv_rs::transaction::{Transaction, TransactionInput, Txid};
/// let params = ChainParams::regtest().with_bip34_height(1).with_csv_height(1);
/// let bits = params.pow_limit_bits();
/// let chain: Vec<_> = (0..=999).map(|height| HeaderLink { height, time: height, bits }).collect();
/// let header = BlockHeader::from_binary(&[0; 80])?;
/// let block = |script: &str| -> bsv_rs::Result<_> {
///     let mut input = TransactionInput::new(Txid::from_wire_bytes([0; 32]), u32::MAX);
///     input.set_unlocking_script(UnlockingScript::from_hex(script)?);
///     Ok([Transaction::with_params(1, vec![input], vec![], 0)])
/// };
/// let check = |txs: &[Transaction]| check_block_in_context(&header, txs, &params, &chain[..], 999);
/// // 1000 is 0x03e8, pushed as two bytes, the lowest first; a miner's own bytes follow
/// assert_eq!(check(&block("02e803")?), Ok(()));
/// assert_eq!(check(&block("02e803ffff")?), Ok(()));
/// assert_eq!(check(&block("02e903")?), Err(BlockRefusal::CoinbaseHeight { height: 1000 }));
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Errors
///
/// A refusal: `BlockRefusal::NotFinal` or `BlockRefusal::CoinbaseHeight`. No answer:
/// `BlockRefusal::MissingAncestor` when the median time past is the cutoff and `chain` does not
/// hold the parent or one of the ten headers before it, the lowest such height given.
pub fn check_block_in_context<C: HeaderAncestry + ?Sized>(
    header: &BlockHeader,
    txs: &[Transaction],
    params: &ChainParams,
    chain: &C,
    prev_height: u32,
) -> Result<(), BlockRefusal> {
    // the node's heights have 31 bits: no block follows the last of these
    let height = prev_height.saturating_add(1);
    let cutoff = if height >= params.csv_height {
        median_or_missing(chain, prev_height)
            .map_err(|height| BlockRefusal::MissingAncestor { height })?
    } else {
        i64::from(header.time)
    };
    if let Some(index) = txs.iter().position(|tx| !is_final(tx, height, cutoff)) {
        return Err(BlockRefusal::NotFinal { index });
    }
    if height >= params.bip34_height && !begins_with_height(coinbase_script(txs), height) {
        return Err(BlockRefusal::CoinbaseHeight { height });
    }
    Ok(())
}

/// The unlocking script of a block's first input (`block.vtx[0]->vin[0].scriptSig`), empty where
/// there is none.
fn coinbase_script(txs: &[Transaction]) -> &[u8] {
    let input = txs.first().and_then(|coinbase| coinbase.inputs().first());
    input.map_or(&[], unlocking)
}

/// Whether `script` begins with the bytes of `CScript() << height`: `push_int64`
/// (`src/script/script.cpp:228-246`), one opcode up to 16, and above it a push of the number's
/// bytes, the lowest first, with a zero byte after them where the highest bit of the last is the
/// sign's (`src/script/int_serialization.h:23-58`).
fn begins_with_height(script: &[u8], height: u32) -> bool {
    let Some((&push, rest)) = script.split_first() else {
        return false;
    };
    let push = u32::from(push);
    match height {
        0 => push == u32::from(OP_0),
        1..=16 => push == u32::from(OP_1) - 1 + height,
        _ => {
            // a byte for each 8 bits started, the sign's bit counted
            let length = (u32::BITS - height.leading_zeros()) / 8 + 1;
            let number = u64::from(height).to_le_bytes();
            let mut number = number.iter().take(length as usize);
            let mut rest = rest.iter();
            push == length && number.all(|byte| rest.next() == Some(byte))
        }
    }
}

/// Whether the coinbase of a block at `height` pays at most the [subsidy](block_subsidy) and
/// `fees`, the sum of the fees of the block's other transactions
/// ([`check_inputs`](crate::transaction::check_inputs) answers each): the rule of the
/// coinbase's value in SV Node's `ConnectBlock` (`src/validation.cpp:3655-3667`). It may pay less.
/// ```
/// use bsv_rs::block::{check_coinbase_value, BlockRefusal, ChainParams};
/// use bsv_rs::script::LockingScript;
/// use bsv_rs::transaction::{Transaction, TransactionOutput};
/// let output = TransactionOutput::new(5_000_000_007, LockingScript::from_hex("51")?);
/// let coinbase = Transaction::with_params(1, vec![], vec![output], 0);
/// let main = ChainParams::main();
/// assert_eq!(check_coinbase_value(&coinbase, 1, 7, &main), Ok(()));
/// let refusal = check_coinbase_value(&coinbase, 1, 6, &main).unwrap_err();
/// assert_eq!(refusal, BlockRefusal::CoinbaseValue { paid: 5_000_000_007, allowed: 5_000_000_006 });
/// assert_eq!(refusal.reject_reason(), Some("bad-cb-amount"));
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Errors
///
/// `BlockRefusal::CoinbaseValue` when it pays more. `BlockRefusal::Transaction` when its outputs
/// have no sum of money, with the reason [`check_block`] gives first.
pub fn check_coinbase_value(
    coinbase: &Transaction,
    height: u32,
    fees: u64,
    params: &ChainParams,
) -> Result<(), BlockRefusal> {
    // at most 21,000,000 coins (`src/primitives/transaction.cpp:97-107`), so a sum of the subsidy
    // and the fees that stops at the last number refuses what the whole sum would
    let paid =
        value_out(coinbase).map_err(|refusal| BlockRefusal::Transaction { index: 0, refusal })?;
    let allowed = block_subsidy(height, params).saturating_add(fees);
    if paid > allowed {
        return Err(BlockRefusal::CoinbaseValue { paid, allowed });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CScript() << height` as the node writes it, a byte at a time: `push_int64`
    /// (`src/script/script.cpp:228-246`), `bsv::serialize` (`src/script/int_serialization.h:23-58`)
    /// and the push of a short vector (`src/script/script.h:104-109`).
    fn node_push(height: u32) -> Vec<u8> {
        if height == 0 {
            return vec![0x00];
        }
        if height <= 16 {
            return vec![0x50 + height as u8];
        }
        let mut number = Vec::new();
        let mut left = height;
        while left != 0 {
            number.push((left & 0xff) as u8);
            left >>= 8;
        }
        if number.last().is_some_and(|last| last & 0x80 != 0) {
            number.push(0);
        }
        let mut script = vec![number.len() as u8];
        script.extend(number);
        script
    }

    #[test]
    fn a_script_begins_with_the_height_the_node_pushes() {
        let edges = [1 << 23, 1 << 24, 1 << 31];
        let edges = edges.into_iter().flat_map(|edge: u32| [edge - 1, edge]);
        for height in (0..=70_000).chain(edges).chain([u32::MAX]) {
            let push = node_push(height);
            assert!(begins_with_height(&push, height), "{height}: {push:02x?}");
            let longer = [&push[..], &[0x51, 0xff]].concat();
            assert!(begins_with_height(&longer, height), "{height}: a prefix");
            for length in 0..push.len() {
                let short = &push[..length];
                assert!(!begins_with_height(short, height), "{height}: {short:02x?}");
                let mut other = longer.clone();
                other[length] ^= 0x80;
                assert!(
                    !begins_with_height(&other, height),
                    "{height}: {other:02x?}"
                );
            }
            assert!(!begins_with_height(&push, height ^ 1), "{height}");
        }
    }
}
