//! Header, proof-of-work, chain-work and merkle primitives.
//!
//! Rules follow bitcoin-sv v1.2.3 at `6504a3af`, through
//! bsv-script-lean@50d437b `lean/BsvChain/{Header,Pow,Merkle}.lean`
//! (#63, #64, #65). The difficulty rule (`next_work_required`, with
//! `ChainParams` for main, test and regtest) is the node's `GetNextWorkRequired`
//! at the same pin, and `check_header_in_context` is its
//! `ContextualCheckBlockHeader`. With the `transaction` feature `check_block`,
//! `check_block_in_context` and `check_coinbase_value` ask the rules of the node's
//! `CheckBlock` after the proof of work, of its `ContextualCheckBlock` and of the
//! coinbase's value (#1849); the coins, the order of the transactions in an old block,
//! the clock, chain selection, checkpoints and the store of ancestors belong to the
//! caller. Hash bytes are in internal wire order.
//!
//! ```
//! use bsv_rs::block::{CompactTarget, ChainWork, POW_LIMIT_MAIN};
//! assert!(CompactTarget::from_bits(0x1d00ffff).target <= POW_LIMIT_MAIN);
//! assert!(ChainWork::from_bits(0x1d00ffff) > ChainWork::ZERO);
//! ```

#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

mod activation;
#[cfg(feature = "transaction")]
mod body;
mod context;
pub mod difficulty;
pub mod header;
pub mod merkle;
pub mod params;
mod subsidy;
pub mod target;
pub mod work;

pub use activation::ActivationHeightsError;
#[cfg(feature = "transaction")]
pub use body::{check_block, check_block_in_context, check_coinbase_value, BlockRefusal};
pub use context::{check_header_in_context, HeaderContextRefusal};
pub use difficulty::{
    calculate_next_work_required, chain_work_between, median_time_past, next_cash_work_required,
    next_work_required, DifficultyError, HeaderAncestry, HeaderLink,
};
pub use header::{BlockHeader, HEADER_SIZE};
#[cfg(feature = "transaction")]
pub use merkle::block_merkle_root;
pub use merkle::{merkle_parent, merkle_root, MerkleRoot};
pub use merkle::{merkle_root_of_subtrees, MerkleRootBuilder, SubtreeError};
pub use params::ChainParams;
pub use subsidy::block_subsidy;
pub use target::{
    check_proof_of_work, CompactTarget, PowError, POW_LIMIT_MAIN, POW_LIMIT_REGTEST, POW_LIMIT_STN,
    POW_LIMIT_TEST,
};
pub use work::ChainWork;
