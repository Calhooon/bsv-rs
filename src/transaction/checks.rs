//! The transaction checks of a block, asked of one [`Transaction`] in hand (#1844): the regular
//! and the coinbase transaction, finality, and the inputs against the coins they spend.
//!
//! Each rule is SV Node's at v1.2.3, cited at its branch, and the checks run in the node's order,
//! so a transaction with two faults gets the node's reason. An outpoint is judged as the
//! transaction's bytes hold it: an input that names no txid stands for its linked source's, and
//! for 32 zero bytes with neither. Nothing here runs a script or stores a coin.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use thiserror::Error;

use super::beef_stream::MAX_MONEY;
use super::transaction::outpoint_txid_bytes;
use super::{Transaction, TransactionInput, TransactionOutput, Txid};
use crate::block::ChainParams;
use crate::primitives::{SeededHashSet, SeededState};
use crate::script::cursor::next_op_unfolded;
use crate::script::op::{
    OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_INVALIDOPCODE,
};
use crate::script::Script;

/// `MAX_TX_SIZE_CONSENSUS_BEFORE_GENESIS` (`src/consensus/consensus.h:27`).
const MAX_SIZE_BEFORE_GENESIS: usize = 1_000_000;
/// `MAX_TX_SIZE_CONSENSUS_AFTER_GENESIS` (`src/consensus/consensus.h:29`).
const MAX_SIZE_AFTER_GENESIS: usize = 1_000_000_000;
/// `MAX_TX_SIGOPS_COUNT_BEFORE_GENESIS` (`src/consensus/consensus.h:47`).
const MAX_SIG_OPS: u64 = 20_000;
/// `MAX_PUBKEYS_PER_MULTISIG_BEFORE_GENESIS` (`src/consensus/consensus.h:50`).
const MULTISIG_SIG_OPS: u64 = 20;
/// The lengths a coinbase's unlocking script may have (`src/validation.cpp:587`, its upper bound
/// `MAX_COINBASE_SCRIPTSIG_SIZE`, `src/consensus/consensus.h:69`).
const COINBASE_SCRIPT: std::ops::RangeInclusive<usize> = 2..=100;
/// `COINBASE_MATURITY` (`src/consensus/consensus.h:75`).
const COINBASE_MATURITY: i64 = 100;
/// `CONFISCATION_MATURITY` (`src/consensus/consensus.h:79`).
const CONFISCATION_MATURITY: i64 = 1_000;
/// `MEMPOOL_HEIGHT` (`src/protocol_era.h:14`): the height the node holds a coin in no block at.
const MEMPOOL_HEIGHT: i64 = 0x7FFF_FFFF;
/// `LOCKTIME_THRESHOLD` (`src/script/script.h:36`): a lock time below it is a height.
const LOCK_TIME_THRESHOLD: i64 = 500_000_000;
/// The first bytes of a confiscation transaction's first locking script
/// (`src/frozentxo_db.cpp:625-626`): `OP_FALSE OP_RETURN`, then the 4 bytes `cftx`.
const CONFISCATION: &[u8] = &[0x00, 0x6a, 0x04, b'c', b'f', b't', b'x'];

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::TransactionRefusal;
/// Why [`check_regular_transaction`] or [`check_coinbase_transaction`] refuses a transaction, the
/// variants in the order the node asks. Inputs and outputs are named by their index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[non_exhaustive]
pub enum TransactionRefusal {
    /// Asked as a block's coinbase, it is none: its one input would have a
    /// null outpoint (`src/validation.cpp:577-580`).
    #[error("bad-cb-missing: the transaction is not a coinbase")]
    NotCoinbase,
    /// Asked as a regular transaction, it is a coinbase (`src/validation.cpp:600-602`).
    #[error("bad-tx-coinbase: the transaction is a coinbase")]
    IsCoinbase,
    /// It has no input (`src/validation.cpp:526-528`).
    #[error("bad-txns-vin-empty: the transaction has no input")]
    NoInputs,
    /// It has no output (`src/validation.cpp:530-532`).
    #[error("bad-txns-vout-empty: the transaction has no output")]
    NoOutputs,
    /// Its serialization is longer than 1,000,000 bytes before Genesis, or 1,000,000,000 from it
    /// (`src/validation.cpp:534-537`).
    #[error("bad-txns-oversize: the transaction is {size} bytes long")]
    Oversize {
        /// The bytes of its serialization.
        size: usize,
    },
    /// An output's amount was never set (`TransactionOutput::satoshis` is `None`, a change output
    /// before the fee), so there is no transaction to judge yet. The node has no such state and no
    /// reason for it.
    #[error("the amount of output {output} is not set")]
    AmountNotSet {
        /// The output.
        output: usize,
    },
    /// An output's amount is 2^63 or more, which the node reads as a negative number
    /// (`src/validation.cpp:542-545`).
    #[error("bad-txns-vout-negative: the amount of output {output} is negative")]
    AmountNegative {
        /// The output.
        output: usize,
    },
    /// An output's amount is above 21,000,000 coins (`src/validation.cpp:547-550`).
    #[error("bad-txns-vout-toolarge: the amount of output {output} is above the money limit")]
    AmountTooLarge {
        /// The output.
        output: usize,
    },
    /// The outputs up to this one are worth more than 21,000,000 coins
    /// (`src/validation.cpp:552-556`).
    #[error("bad-txns-txouttotal-toolarge: the outputs up to {output} are above the money limit")]
    TotalTooLarge {
        /// The output that takes the sum above the limit.
        output: usize,
    },
    /// Before Genesis, more than 20,000 signature operations (`src/validation.cpp:559-566`).
    #[error("bad-txn-sigops: the transaction has {count} signature operations")]
    TooManySigOps {
        /// The operations counted in its scripts.
        count: u64,
    },
    /// A coinbase's unlocking script is shorter than 2 bytes or longer than 100
    /// (`src/validation.cpp:587-589`).
    #[error("bad-cb-length: the coinbase's unlocking script is {length} bytes long")]
    CoinbaseScriptLength {
        /// The script's bytes.
        length: usize,
    },
    /// From Genesis on, an output pays to a script hash (`src/validation.cpp:609-622`).
    #[error("bad-txns-vout-p2sh: output {output} pays to a script hash")]
    PayToScriptHash {
        /// The first such output.
        output: usize,
    },
    /// An input names the null outpoint, a coinbase's (`src/validation.cpp:627-630`).
    #[error("bad-txns-prevout-null: input {input} has a null outpoint")]
    NullOutpoint {
        /// The input.
        input: usize,
    },
    /// An input names the outpoint of an earlier one (`src/validation.cpp:632-635`).
    #[error("bad-txns-inputs-duplicate: input {input} repeats the outpoint of an earlier one")]
    DuplicateOutpoint {
        /// The later of the two inputs.
        input: usize,
    },
}
}

impl TransactionRefusal {
    /// The reject reason SV Node gives, or `None` for [`Self::AmountNotSet`], a state the node
    /// does not have.
    ///
    /// ```
    /// use bsv_rs::transaction::TransactionRefusal;
    /// let refusal = TransactionRefusal::NullOutpoint { input: 1 };
    /// assert_eq!(refusal.reject_reason(), Some("bad-txns-prevout-null"));
    /// ```
    #[must_use]
    pub fn reject_reason(&self) -> Option<&'static str> {
        Some(match self {
            Self::NotCoinbase => "bad-cb-missing",
            Self::IsCoinbase => "bad-tx-coinbase",
            Self::NoInputs => "bad-txns-vin-empty",
            Self::NoOutputs => "bad-txns-vout-empty",
            Self::Oversize { .. } => "bad-txns-oversize",
            Self::AmountNotSet { .. } => return None,
            Self::AmountNegative { .. } => "bad-txns-vout-negative",
            Self::AmountTooLarge { .. } => "bad-txns-vout-toolarge",
            Self::TotalTooLarge { .. } => "bad-txns-txouttotal-toolarge",
            Self::TooManySigOps { .. } => "bad-txn-sigops",
            Self::CoinbaseScriptLength { .. } => "bad-cb-length",
            Self::PayToScriptHash { .. } => "bad-txns-vout-p2sh",
            Self::NullOutpoint { .. } => "bad-txns-prevout-null",
            Self::DuplicateOutpoint { .. } => "bad-txns-inputs-duplicate",
        })
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::CoinsRefusal;
/// Why [`check_inputs`] answers no fee, the variants in the order the node asks. Inputs and
/// outputs are named by their index.
///
/// [`Self::ConfiscationNotJudged`] and [`Self::MaturityNotJudged`] are no verdict: the
/// transaction may be valid. A coin that is in no block is a fact the node has a verdict for:
/// [`CoinOrigin::Unmined`] on a coin that must be mature is refused as premature, with the
/// node's reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[non_exhaustive]
pub enum CoinsRefusal {
    /// The caller has no coin for an input: it was never made, or it is spent
    /// (`src/validation.cpp:2558-2560`; the reason is the one the node gives when it connects a
    /// block, `:3326-3331`).
    #[error("bad-txns-inputs-missingorspent: input {input} has no unspent coin")]
    MissingCoin {
        /// The first such input.
        input: usize,
    },
    /// Not judged: this is a confiscation transaction, valid only if it is on a list the caller
    /// holds (`src/validation.cpp:2563-2587`, `src/frozentxo_db.cpp:614-636`).
    #[error("not judged: a confiscation transaction is valid only if it is on the node's list")]
    ConfiscationNotJudged,
    /// A coinbase's coin is spent fewer than 100 blocks after its own
    /// (`src/validation.cpp:2617-2624`), or it is in no block ([`CoinOrigin::Unmined`]).
    #[error("bad-txns-premature-spend-of-coinbase: input {input} spends at depth {depth}")]
    PrematureCoinbase {
        /// The input.
        input: usize,
        /// The spend's height less the coin's, negative when the coin is the later one. A coin in
        /// no block: the node's depth, the spend's height less `0x7FFFFFFF`, up to that height; 0
        /// above it, where the node has no height.
        depth: i64,
    },
    /// A confiscation transaction's coin is spent fewer than 1,000 blocks after its own
    /// (`src/validation.cpp:2628-2635`), or it is in no block ([`CoinOrigin::Unmined`]).
    #[error("bad-txns-premature-spend-of-confiscation: input {input} spends at depth {depth}")]
    PrematureConfiscation {
        /// The input.
        input: usize,
        /// The spend's height less the coin's, negative when the coin is the later one. A coin in
        /// no block: the node's depth, the spend's height less `0x7FFFFFFF`, up to that height; 0
        /// above it, where the node has no height.
        depth: i64,
    },
    /// Not judged: a coinbase or a confiscation transaction made the coin, and its origin is
    /// [`CoinOrigin::Unknown`], so there is nothing to count its depth from. The transaction
    /// may be valid.
    #[error("not judged: the coin of input {input} must be mature and its origin is not known")]
    MaturityNotJudged {
        /// The input.
        input: usize,
    },
    /// A coin's value, or the sum of the coins up to it, is above 21,000,000 coins
    /// (`src/validation.cpp:2639-2643`).
    #[error("bad-txns-inputvalues-outofrange: the coins up to input {input} are above the money limit")]
    ValueOutOfRange {
        /// The input that takes the sum above the limit.
        input: usize,
    },
    /// An output's amount was never set (`TransactionOutput::satoshis` is `None`). The node has no
    /// such state and no reason for it.
    #[error("the amount of output {output} is not set")]
    AmountNotSet {
        /// The output.
        output: usize,
    },
    /// The outputs up to this one are worth more than 21,000,000 coins, which
    /// [`check_regular_transaction`] refuses first. The node's sum throws here and gives no reason
    /// (`src/primitives/transaction.cpp:97-107`).
    #[error("the outputs up to {output} are above the money limit")]
    OutputsOutOfRange {
        /// The output that takes the sum above the limit.
        output: usize,
    },
    /// The outputs are worth more than the coins spent (`src/validation.cpp:2646-2651`).
    #[error("bad-txns-in-belowout: value in ({value_in}) is below value out ({value_out})")]
    InputsBelowOutputs {
        /// The sum of the coins, in satoshis.
        value_in: u64,
        /// The sum of the outputs, in satoshis.
        value_out: u64,
    },
}
}

impl CoinsRefusal {
    /// The reject reason SV Node gives, or `None` where it gives none:
    /// [`Self::ConfiscationNotJudged`], [`Self::MaturityNotJudged`], [`Self::AmountNotSet`] and
    /// [`Self::OutputsOutOfRange`].
    ///
    /// ```
    /// use bsv_rs::transaction::CoinsRefusal;
    /// let refusal = CoinsRefusal::MissingCoin { input: 0 };
    /// assert_eq!(refusal.reject_reason(), Some("bad-txns-inputs-missingorspent"));
    /// assert_eq!(CoinsRefusal::ConfiscationNotJudged.reject_reason(), None);
    /// ```
    #[must_use]
    pub fn reject_reason(&self) -> Option<&'static str> {
        match self {
            Self::MissingCoin { .. } => Some("bad-txns-inputs-missingorspent"),
            Self::PrematureCoinbase { .. } => Some("bad-txns-premature-spend-of-coinbase"),
            Self::PrematureConfiscation { .. } => Some("bad-txns-premature-spend-of-confiscation"),
            Self::ValueOutOfRange { .. } => Some("bad-txns-inputvalues-outofrange"),
            Self::InputsBelowOutputs { .. } => Some("bad-txns-in-belowout"),
            Self::ConfiscationNotJudged
            | Self::MaturityNotJudged { .. }
            | Self::AmountNotSet { .. }
            | Self::OutputsOutOfRange { .. } => None,
        }
    }
}

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::transaction::CoinOrigin;
/// Where a coin stands when it is spent: what [`check_inputs`] counts its depth from.
///
/// The depth is asked only of a coin that must be mature, one a coinbase or a confiscation
/// transaction made (`src/validation.cpp:2616-2636`). Of any other coin the origin is not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CoinOrigin {
    /// A block at this height holds the transaction that made it.
    MinedAt(u32),
    /// An earlier transaction of the block that spends it made it: its height is the spend's,
    /// its depth 0. The node adds the coins of each transaction of a block at the block's own
    /// height before it asks the next (`src/validation.cpp:3436-3444`, `:2494`).
    SameBlock,
    /// A transaction that is in no block made it. The node holds such a coin at the height
    /// `MEMPOOL_HEIGHT`, `0x7FFFFFFF` (`src/protocol_era.h:14`, `src/txmempool.cpp:54`), and
    /// counts its depth from there: the spend's height less `0x7FFFFFFF`, in 32 signed bits,
    /// is 0 or below at every height, under both maturities. A coin that must be mature is
    /// refused as the node refuses it: [`CoinsRefusal::PrematureCoinbase`]
    /// (`src/validation.cpp:2617-2624`) or [`CoinsRefusal::PrematureConfiscation`]
    /// (`:2628-2635`).
    Unmined,
    /// The caller does not know where it stands, which is no fact to judge by. A coin that
    /// must be mature is answered [`CoinsRefusal::MaturityNotJudged`]: never a fee, and never
    /// the node's refusal.
    Unknown,
}
}

/// What the checks of a block need to know of a coin, an unspent output: its value, where it
/// stands and the kind of transaction that made it.
///
/// ```
/// use bsv_rs::transaction::{CoinFacts, CoinOrigin};
/// let coin = CoinFacts::new(5_000_000_000, CoinOrigin::MinedAt(170));
/// assert!(!coin.coinbase && !coin.confiscation);
/// assert!(coin.with_coinbase(true).coinbase);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CoinFacts {
    /// Its value.
    pub satoshis: u64,
    /// Where it stands: the block that holds the transaction that made it, or that it is in none.
    pub origin: CoinOrigin,
    /// Whether a coinbase made it.
    pub coinbase: bool,
    /// Whether a confiscation transaction made it: one whose first locking script begins with the
    /// bytes `00 6a 04 63 66 74 78` (`src/frozentxo_db.cpp:614-636`). A coinbase can be one too.
    pub confiscation: bool,
}

crate::util::non_exhaustive::assert_no_drop!(CoinFacts, bsv_rs::transaction::CoinFacts);

impl CoinFacts {
    /// The coin of a regular transaction.
    #[must_use]
    pub const fn new(satoshis: u64, origin: CoinOrigin) -> Self {
        Self {
            satoshis,
            origin,
            coinbase: false,
            confiscation: false,
        }
    }

    /// This coin, made by a coinbase or not.
    #[must_use]
    pub const fn with_coinbase(mut self, coinbase: bool) -> Self {
        self.coinbase = coinbase;
        self
    }

    /// This coin, made by a confiscation transaction or not.
    #[must_use]
    pub const fn with_confiscation(mut self, confiscation: bool) -> Self {
        self.confiscation = confiscation;
        self
    }
}

/// Whether `tx` may stand in a block at `height` as any transaction but the first, by itself:
/// SV Node's `CheckRegularTransaction` (`src/validation.cpp:594-639`).
///
/// Its counts, its size, its amounts, before Genesis its signature operations, from Genesis on its
/// pay-to-script-hash outputs, and its outpoints. [`is_final`] and [`check_inputs`] ask the rest;
/// no script is run.
///
/// ```
/// use bsv_rs::block::ChainParams;
/// use bsv_rs::script::LockingScript;
/// use bsv_rs::transaction::{
///     check_regular_transaction, Transaction, TransactionInput, TransactionOutput,
///     TransactionRefusal, Txid,
/// };
/// let input = TransactionInput::new(Txid::from_wire_bytes([7; 32]), 0);
/// let output = TransactionOutput::new(1_000, LockingScript::from_hex("51")?);
/// let tx = Transaction::with_params(1, vec![input.clone()], vec![output.clone()], 0);
/// let main = ChainParams::main();
/// assert_eq!(check_regular_transaction(&tx, 900_000, &main), Ok(()));
///
/// let twice = Transaction::with_params(1, vec![input.clone(), input], vec![output], 0);
/// let refusal = check_regular_transaction(&twice, 900_000, &main).unwrap_err();
/// assert_eq!(refusal, TransactionRefusal::DuplicateOutpoint { input: 1 });
/// assert_eq!(refusal.reject_reason(), Some("bad-txns-inputs-duplicate"));
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Errors
///
/// The first [`TransactionRefusal`] in the node's order.
pub fn check_regular_transaction(
    tx: &Transaction,
    height: u32,
    params: &ChainParams,
) -> Result<(), TransactionRefusal> {
    if is_coinbase(tx) {
        return Err(TransactionRefusal::IsCoinbase);
    }
    let genesis = height >= params.genesis_height;
    check_common(tx, genesis)?;
    if genesis {
        let to_script_hash = |output: &TransactionOutput| {
            // `IsP2SH` (`src/script/script.cpp:168-172`): the 23 bytes, whatever the 20 are
            matches!(
                output.locking_script.as_script().serialized(),
                [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20
            )
        };
        if let Some(output) = tx.outputs().iter().position(to_script_hash) {
            return Err(TransactionRefusal::PayToScriptHash { output });
        }
    }
    let count = tx.inputs().len();
    let mut seen = SeededHashSet::with_capacity_and_hasher(count, SeededState::default());
    for (input, spends) in tx.inputs().iter().enumerate() {
        let outpoint = outpoint(spends);
        if outpoint == NULL_OUTPOINT {
            return Err(TransactionRefusal::NullOutpoint { input });
        }
        if !seen.insert(outpoint) {
            return Err(TransactionRefusal::DuplicateOutpoint { input });
        }
    }
    Ok(())
}

/// Whether `tx` may stand first in a block at `height`, by itself: SV Node's `CheckCoinbase`
/// (`src/validation.cpp:571-592`).
///
/// It is a coinbase, its counts, size, amounts and, before Genesis, its signature operations are
/// those any transaction may have, and its unlocking script is of 2 to 100 bytes. A
/// pay-to-script-hash output is allowed at every height. The block height it must begin with and
/// the amount it may take are rules of the block.
///
/// ```
/// use bsv_rs::block::ChainParams;
/// use bsv_rs::script::{LockingScript, UnlockingScript};
/// use bsv_rs::transaction::{
///     check_coinbase_transaction, Transaction, TransactionInput, TransactionOutput,
///     TransactionRefusal, Txid,
/// };
/// let mut input = TransactionInput::new(Txid::from_wire_bytes([0; 32]), u32::MAX);
/// input.set_unlocking_script(UnlockingScript::from_hex("5152")?);
/// let output = TransactionOutput::new(5_000_000_000, LockingScript::from_hex("51")?);
/// let mut tx = Transaction::with_params(1, vec![input], vec![output], 0);
/// let main = ChainParams::main();
/// assert_eq!(check_coinbase_transaction(&tx, 1, &main), Ok(()));
///
/// tx.inputs_mut()[0].set_unlocking_script(UnlockingScript::from_hex("51")?);
/// assert_eq!(
///     check_coinbase_transaction(&tx, 1, &main),
///     Err(TransactionRefusal::CoinbaseScriptLength { length: 1 })
/// );
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Errors
///
/// The first [`TransactionRefusal`] in the node's order.
pub fn check_coinbase_transaction(
    tx: &Transaction,
    height: u32,
    params: &ChainParams,
) -> Result<(), TransactionRefusal> {
    if !is_coinbase(tx) {
        return Err(TransactionRefusal::NotCoinbase);
    }
    check_common(tx, height >= params.genesis_height)?;
    let length = tx.inputs().iter().map(|input| unlocking(input).len()).sum();
    if COINBASE_SCRIPT.contains(&length) {
        Ok(())
    } else {
        Err(TransactionRefusal::CoinbaseScriptLength { length })
    }
}

/// Whether the lock time of `tx` lets it stand in a block at `height`: SV Node's `IsFinalTx`
/// (`src/validation.cpp:227-247`), whose refusal is `bad-txns-nonfinal`.
///
/// A lock time below 500,000,000 is a height and is held to `height`, any other is a time and is
/// held to `lock_time_cutoff`; either must be below it. A lock time of zero is final, and so is a
/// transaction whose sequences are all `0xffffffff`.
///
/// `lock_time_cutoff` is the caller's (`src/validation.cpp:6046-6069`): the
/// [median time past](crate::block::median_time_past) of the block's parent from the height CSV is
/// active at, and the time of the block itself below it. A block's coinbase is held to this too.
///
/// ```
/// use bsv_rs::transaction::{is_final, Transaction, TransactionInput, Txid};
/// let mut input = TransactionInput::new(Txid::from_wire_bytes([7; 32]), 0);
/// input.sequence = 0;
/// let tx = Transaction::with_params(1, vec![input], vec![], 800_000);
/// assert!(!is_final(&tx, 800_000, 1_700_000_000));
/// assert!(is_final(&tx, 800_001, 1_700_000_000));
/// ```
#[must_use]
pub fn is_final(tx: &Transaction, height: u32, lock_time_cutoff: i64) -> bool {
    let lock_time = i64::from(tx.lock_time());
    let limit = if lock_time < LOCK_TIME_THRESHOLD {
        i64::from(height)
    } else {
        lock_time_cutoff
    };
    lock_time == 0
        || lock_time < limit
        || tx.inputs().iter().all(|input| input.sequence == u32::MAX)
}

/// The fee of `tx` in satoshis, when every input has its coin, the coins are mature at
/// `spend_height` and the amounts hold: SV Node's `Consensus::CheckTxInputs`
/// (`src/validation.cpp:2552-2664`).
///
/// `coin_of` answers the unspent coin of an outpoint, or `None`; it is asked once for each input,
/// in order, up to the first with no coin. The checks are those of a transaction
/// [`check_regular_transaction`] took: an outpoint named twice is counted twice here. A coinbase
/// spends no coin: it is not a transaction to ask about.
///
/// Two of the node's checks are the caller's, for they read lists it holds. A confiscation
/// transaction (its first locking script begins with the bytes `00 6a 04 63 66 74 78`) is answered
/// [`CoinsRefusal::ConfiscationNotJudged`], never a fee. A frozen coin is not known here.
///
/// A coin's depth is counted from its [`CoinOrigin`]. One that must be mature and is in no
/// block, [`CoinOrigin::Unmined`], is refused as premature, as the node refuses a coin it holds
/// at `MEMPOOL_HEIGHT`. One whose origin is [`CoinOrigin::Unknown`] is answered
/// [`CoinsRefusal::MaturityNotJudged`], never a fee.
///
/// ```
/// use bsv_rs::script::LockingScript;
/// use bsv_rs::transaction::{
///     check_inputs, CoinFacts, CoinOrigin, CoinsRefusal, Transaction, TransactionInput, TransactionOutput,
///     Txid,
/// };
/// let input = TransactionInput::new(Txid::from_wire_bytes([7; 32]), 0);
/// let output = TransactionOutput::new(900, LockingScript::from_hex("51")?);
/// let tx = Transaction::with_params(1, vec![input], vec![output], 0);
/// let coin = CoinFacts::new(1_000, CoinOrigin::MinedAt(800_000)).with_coinbase(true);
///
/// assert_eq!(check_inputs(&tx, 800_100, |_, _| Some(coin)), Ok(100));
/// let early = check_inputs(&tx, 800_099, |_, _| Some(coin));
/// assert_eq!(early, Err(CoinsRefusal::PrematureCoinbase { input: 0, depth: 99 }));
/// let missing = check_inputs(&tx, 800_100, |_, _| None);
/// assert_eq!(missing, Err(CoinsRefusal::MissingCoin { input: 0 }));
/// let unmined = CoinFacts::new(1_000, CoinOrigin::Unmined);
/// assert_eq!(check_inputs(&tx, 800_100, |_, _| Some(unmined)), Ok(100));
/// let premature = check_inputs(&tx, 800_100, |_, _| Some(unmined.with_confiscation(true)));
/// let depth = 800_100 - 0x7FFF_FFFF;
/// assert_eq!(premature, Err(CoinsRefusal::PrematureConfiscation { input: 0, depth }));
/// let unknown = CoinFacts::new(1_000, CoinOrigin::Unknown).with_coinbase(true);
/// let undecided = check_inputs(&tx, 800_100, |_, _| Some(unknown));
/// assert_eq!(undecided, Err(CoinsRefusal::MaturityNotJudged { input: 0 }));
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Errors
///
/// The first [`CoinsRefusal`] in the node's order: a missing coin of any input before every other
/// answer.
pub fn check_inputs(
    tx: &Transaction,
    spend_height: u32,
    mut coin_of: impl FnMut(&Txid, u32) -> Option<CoinFacts>,
) -> Result<u64, CoinsRefusal> {
    let outpoints = tx.inputs().iter().map(outpoint);
    let amounts = tx.outputs().iter().map(|pays| pays.satoshis);
    let coin_of = |_, txid, index| coin_of(&Txid::from_wire_bytes(txid), index);
    inputs_against_coins(
        outpoints,
        amounts,
        is_confiscation(tx),
        spend_height,
        coin_of,
    )
}

/// [`check_inputs`] of a transaction in any holding, the one statement of its rules: the
/// outpoints of its inputs, the amounts of its outputs and whether it is a confiscation
/// transaction. `coin_of` is asked with the input's index and its outpoint.
pub(super) fn inputs_against_coins(
    outpoints: impl Iterator<Item = ([u8; 32], u32)>,
    amounts: impl Iterator<Item = Option<u64>>,
    confiscation: bool,
    spend_height: u32,
    mut coin_of: impl FnMut(usize, [u8; 32], u32) -> Option<CoinFacts>,
) -> Result<u64, CoinsRefusal> {
    // every coin is looked for before any is judged (`:2558`), so the first refusal of a coin
    // waits until the last input has its own
    let mut judged = Ok(0);
    for (input, (txid, index)) in outpoints.enumerate() {
        let coin = coin_of(input, txid, index).ok_or(CoinsRefusal::MissingCoin { input })?;
        judged = judged.and_then(|before| add_coin(before, coin, input, spend_height));
    }
    if confiscation {
        return Err(CoinsRefusal::ConfiscationNotJudged);
    }
    let value_in = judged?;
    // `CTransaction::GetValueOut` (`src/primitives/transaction.cpp:97-107`)
    let mut value_out = 0;
    for (output, amount) in amounts.enumerate() {
        let amount = amount.ok_or(CoinsRefusal::AmountNotSet { output })?;
        value_out =
            money_sum(value_out, amount).ok_or(CoinsRefusal::OutputsOutOfRange { output })?;
    }
    // The node then asks whether the fee is negative or above the money limit (`:2654-2661`):
    // both sums lie within it, so their difference does.
    value_in
        .checked_sub(value_out)
        .ok_or(CoinsRefusal::InputsBelowOutputs {
            value_in,
            value_out,
        })
}

/// The coins before `input` and its own, when that one is mature and the sum is money
/// (`src/validation.cpp:2616-2643`).
fn add_coin(
    before: u64,
    coin: CoinFacts,
    input: usize,
    spend_height: u32,
) -> Result<u64, CoinsRefusal> {
    if coin.coinbase || coin.confiscation {
        let spent_at = i64::from(spend_height);
        // signed, as the node's heights are: a coin from above the spend has a negative depth
        let depth = match coin.origin {
            CoinOrigin::MinedAt(height) => spent_at - i64::from(height),
            CoinOrigin::SameBlock => 0,
            // The node's `nSpendHeight - coin->GetHeight()` with `MEMPOOL_HEIGHT` for the
            // coin's: two `int32_t`, and the spend's is 0 or above, so the difference lies in
            // `-0x7FFFFFFF..=0` and does not wrap. A height above the node's 31 bits is none
            // of its own: the depth stays at 0 there, never a pass.
            CoinOrigin::Unmined => (spent_at - MEMPOOL_HEIGHT).min(0),
            CoinOrigin::Unknown => return Err(CoinsRefusal::MaturityNotJudged { input }),
        };
        if coin.coinbase && depth < COINBASE_MATURITY {
            return Err(CoinsRefusal::PrematureCoinbase { input, depth });
        }
        if coin.confiscation && depth < CONFISCATION_MATURITY {
            return Err(CoinsRefusal::PrematureConfiscation { input, depth });
        }
    }
    money_sum(before, coin.satoshis).ok_or(CoinsRefusal::ValueOutOfRange { input })
}

/// `before + amount` when both the amount and the sum are in `MoneyRange` (`src/amount.h:132-134`).
fn money_sum(before: u64, amount: u64) -> Option<u64> {
    let sum = before.checked_add(amount)?;
    (sum <= MAX_MONEY).then_some(sum)
}

/// `CheckTransactionCommon` (`src/validation.cpp:519-569`): what a coinbase and a regular
/// transaction are both held to.
fn check_common(tx: &Transaction, genesis: bool) -> Result<(), TransactionRefusal> {
    if tx.inputs().is_empty() {
        return Err(TransactionRefusal::NoInputs);
    }
    if tx.outputs().is_empty() {
        return Err(TransactionRefusal::NoOutputs);
    }
    check_size(tx.wire_len(), genesis)?;
    value_out(tx)?;
    if !genesis {
        let count = sig_ops(tx);
        if count > MAX_SIG_OPS {
            return Err(TransactionRefusal::TooManySigOps { count });
        }
    }
    Ok(())
}

/// The sum of the outputs, each of them and the sum money (`src/validation.cpp:540-557`).
pub(crate) fn value_out(tx: &Transaction) -> Result<u64, TransactionRefusal> {
    let mut total = 0;
    for (output, pays) in tx.outputs().iter().enumerate() {
        let amount = pays
            .satoshis
            .ok_or(TransactionRefusal::AmountNotSet { output })?;
        if i64::try_from(amount).is_err() {
            return Err(TransactionRefusal::AmountNegative { output });
        }
        if amount > MAX_MONEY {
            return Err(TransactionRefusal::AmountTooLarge { output });
        }
        total = money_sum(total, amount).ok_or(TransactionRefusal::TotalTooLarge { output })?;
    }
    Ok(total)
}

/// The signature operations of a transaction before Genesis, in its own scripts alone
/// (`GetSigOpCountWithoutP2SH`, `src/validation.cpp:437-463`).
pub(crate) fn sig_ops(tx: &Transaction) -> u64 {
    let inputs = tx.inputs().iter().map(unlocking);
    let outputs = tx.outputs().iter();
    let outputs = outputs.map(|output| output.locking_script.as_script().serialized());
    inputs.chain(outputs).map(sig_ops_before_genesis).sum()
}

/// The size a transaction may have (`src/validation.cpp:534-537`).
fn check_size(size: usize, genesis: bool) -> Result<(), TransactionRefusal> {
    let limit = if genesis {
        MAX_SIZE_AFTER_GENESIS
    } else {
        MAX_SIZE_BEFORE_GENESIS
    };
    if size > limit {
        return Err(TransactionRefusal::Oversize { size });
    }
    Ok(())
}

/// The signature operations of one script before Genesis, where every multisig counts for 20 keys
/// (`CScript::GetSigOpCount(false, ..)`, `src/script/script.cpp:30-128`). The count ends at the
/// opcode 0xff and at a push the script's end cuts short, both of which the node reads as
/// `OP_INVALIDOPCODE` (`:44-45`, `src/script/instruction_iterator.h:18-80`).
fn sig_ops_before_genesis(script: &[u8]) -> u64 {
    let (mut count, mut at, mut depth) = (0, 0, 0);
    while let Some(op) = next_op_unfolded(script, at, &mut depth) {
        if op.truncated || op.op == OP_INVALIDOPCODE {
            break;
        }
        count += match op.op {
            OP_CHECKSIG | OP_CHECKSIGVERIFY => 1,
            OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY => MULTISIG_SIG_OPS,
            _ => 0,
        };
        at = op.next;
    }
    count
}

/// `COutPoint::IsNull`'s outpoint (`src/primitives/transaction.h:68`).
const NULL_OUTPOINT: ([u8; 32], u32) = ([0; 32], u32::MAX);

/// The outpoint of an input as the transaction's bytes hold it.
fn outpoint(input: &TransactionInput) -> ([u8; 32], u32) {
    (outpoint_txid_bytes(input), input.source_output_index)
}

/// `CTransaction::IsCoinBase` (`src/primitives/transaction.h:323-325`).
fn is_coinbase(tx: &Transaction) -> bool {
    matches!(tx.inputs(), [input] if outpoint(input) == NULL_OUTPOINT)
}

/// `CFrozenTXODB::IsConfiscationTx` (`src/frozentxo_db.cpp:614-636`).
fn is_confiscation(tx: &Transaction) -> bool {
    let first = tx.outputs().first();
    first.is_some_and(|output| {
        is_confiscation_script(output.locking_script.as_script().serialized())
    })
}

/// Whether a transaction's first locking script is a confiscation transaction's.
pub(super) fn is_confiscation_script(script: &[u8]) -> bool {
    script.starts_with(CONFISCATION)
}

/// The bytes of an input's unlocking script, none when it has no script yet.
pub(crate) fn unlocking(input: &TransactionInput) -> &[u8] {
    let script = input.unlocking_script.as_ref();
    script.map_or(&[], |script| Script::serialized(script.as_script()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The limit after Genesis is a billion bytes, which no test holds as a transaction.
    #[test]
    fn the_size_limits_are_the_nodes() {
        for (genesis, limit) in [(false, 1_000_000), (true, 1_000_000_000)] {
            assert_eq!(check_size(limit, genesis), Ok(()));
            let size = limit + 1;
            let refused = Err(TransactionRefusal::Oversize { size });
            assert_eq!(check_size(size, genesis), refused);
        }
    }
}
