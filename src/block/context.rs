//! A header judged on the chain it extends: `ContextualCheckBlockHeader`,
//! bitcoin-sv@6504a3af `src/validation.cpp:5933-5975` (#1845).

#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{
    median_time_past, next_work_required, BlockHeader, ChainParams, DifficultyError, HeaderAncestry,
};

/// `MAX_FUTURE_BLOCK_TIME`, two hours in seconds (src/block_index.h:31).
const MAX_FUTURE_BLOCK_TIME: i64 = 2 * 60 * 60;

crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::block::HeaderContextRefusal;
/// Why [`check_header_in_context`] does not pass a header.
///
/// The first four are the node's refusals, and the text of each is the
/// node's reason. The last two refuse nothing: the question has no answer
/// from what the caller holds, and the header may be asked again.
/// [`Self::is_undecided`] tells the two groups apart.
/// ```
/// use bsv_rs::block::HeaderContextRefusal;
/// assert_eq!(HeaderContextRefusal::BadVersion { version: 1 }.to_string(), "bad-version(0x00000001)");
/// assert_eq!(HeaderContextRefusal::BadVersion { version: -1 }.to_string(), "bad-version(0xffffffff)");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HeaderContextRefusal {
    /// The bits are not the next work required
    /// (src/validation.cpp:5943-5948).
    #[error("bad-diffbits")]
    BadDiffBits {
        /// The bits the header must carry on this chain.
        required: u32,
    },
    /// The time is not above the median time past of the parent
    /// (src/validation.cpp:5950-5954).
    #[error("time-too-old")]
    TimeTooOld {
        /// The median the time must be above.
        median_time_past: i64,
    },
    /// The time is more than 7,200 seconds after the adjusted time
    /// (src/validation.cpp:5956-5960).
    #[error("time-too-new")]
    TimeTooNew {
        /// The last time the header could carry.
        latest: i64,
    },
    /// The version is below the floor of the header's height
    /// (src/validation.cpp:5962-5972).
    #[error("bad-version(0x{version:08x})")]
    BadVersion {
        /// The version the header carries.
        version: i32,
    },
    /// Undecided: a rule reads an ancestor the caller does not hold.
    #[error("the header's context needs the header at height {height}")]
    MissingAncestor {
        /// Height of the ancestor the rule reads.
        height: u32,
    },
    /// Undecided: the difficulty rule has no answer after this parent, for a
    /// reason other than a missing ancestor.
    #[error("the header's difficulty is undecided: {0}")]
    NoDifficulty(DifficultyError),
}
}

impl HeaderContextRefusal {
    /// Whether the header was not judged, rather than refused.
    /// ```
    /// use bsv_rs::block::HeaderContextRefusal;
    /// assert!(HeaderContextRefusal::MissingAncestor { height: 7 }.is_undecided());
    /// assert!(!HeaderContextRefusal::BadVersion { version: 1 }.is_undecided());
    /// ```
    #[must_use]
    pub const fn is_undecided(&self) -> bool {
        match self {
            Self::MissingAncestor { .. } | Self::NoDifficulty(_) => true,
            Self::BadDiffBits { .. }
            | Self::TimeTooOld { .. }
            | Self::TimeTooNew { .. }
            | Self::BadVersion { .. } => false,
        }
    }
}

/// A rule with no answer refuses no header.
fn undecided(error: DifficultyError) -> HeaderContextRefusal {
    match error {
        DifficultyError::MissingAncestor { height } => {
            HeaderContextRefusal::MissingAncestor { height }
        }
        DifficultyError::ChainTooShort { .. }
        | DifficultyError::InvalidParams
        | DifficultyError::ZeroWork { .. } => HeaderContextRefusal::NoDifficulty(error),
    }
}

/// `ContextualCheckBlockHeader` (src/validation.cpp:5933-5975): whether
/// `header` may follow the parent at `prev_height` of `chain`.
///
/// The rules, in the node's order, the first broken one answering:
///
/// 1. the bits are [`next_work_required`]'s (:5943-5948);
/// 2. the time is above the parent's [`median_time_past`] (:5950-5954);
/// 3. the time is at most `adjusted_time` plus 7,200 seconds (:5956-5960);
/// 4. the version, a signed number, is at least 2, 3 and 4 from
///    [`ChainParams::bip34_height`], [`ChainParams::bip66_height`] and
///    [`ChainParams::bip65_height`] (:5962-5972).
///
/// `adjusted_time` is the caller's clock, the node's network-adjusted time in
/// seconds since the Unix epoch: none is read here.
///
/// The caller has checked that `header.prev_hash` is the hash of the parent
/// at `prev_height`, and asks for the proof of work by
/// [`BlockHeader::check_proof_of_work`], a call of its own as in the node
/// (:5736-5747). Checkpoints are the caller's. A genesis header has no parent
/// and is not asked.
/// ```
/// use bsv_rs::block::{check_header_in_context, BlockHeader, ChainParams, HeaderContextRefusal, HeaderLink};
/// let params = ChainParams::regtest();
/// let bits = params.pow_limit_bits();
/// let chain: Vec<_> = (0..11).map(|height| HeaderLink { height, time: 1000 + height, bits }).collect();
/// // the median of the eleven times is 1005
/// let mut header = BlockHeader::from_binary(&[0; 80])?;
/// (header.version, header.time, header.bits) = (4, 1006, bits);
/// let check = |header: &BlockHeader| check_header_in_context(header, &params, &chain[..], 10, 1006);
/// assert_eq!(check(&header), Ok(()));
/// header.time = 1005;
/// assert_eq!(check(&header), Err(HeaderContextRefusal::TimeTooOld { median_time_past: 1005 }));
/// # Ok::<(), bsv_rs::Error>(())
/// ```
///
/// # Errors
///
/// A refusal: `HeaderContextRefusal::BadDiffBits`,
/// `HeaderContextRefusal::TimeTooOld`, `HeaderContextRefusal::TimeTooNew` or
/// `HeaderContextRefusal::BadVersion`. No answer:
/// `HeaderContextRefusal::MissingAncestor` when `chain` does not hold a header
/// that the next rule in the order reads, and
/// `HeaderContextRefusal::NoDifficulty` with any other error of
/// [`next_work_required`].
pub fn check_header_in_context<C: HeaderAncestry + ?Sized>(
    header: &BlockHeader,
    params: &ChainParams,
    chain: &C,
    prev_height: u32,
    adjusted_time: i64,
) -> Result<(), HeaderContextRefusal> {
    let required =
        next_work_required(params, chain, prev_height, header.time).map_err(undecided)?;
    if header.bits != required {
        return Err(HeaderContextRefusal::BadDiffBits { required });
    }
    let time = i64::from(header.time);
    let median_time_past = median_time_past(chain, prev_height).map_err(undecided)?;
    if time <= median_time_past {
        return Err(HeaderContextRefusal::TimeTooOld { median_time_past });
    }
    let latest = adjusted_time.saturating_add(MAX_FUTURE_BLOCK_TIME);
    if time > latest {
        return Err(HeaderContextRefusal::TimeTooNew { latest });
    }
    // in 64 bits: the header's height is one above its parent's
    let height = u64::from(prev_height) + 1;
    let from = |floor: u32| height >= u64::from(floor);
    let version = header.version;
    if (version < 2 && from(params.bip34_height))
        || (version < 3 && from(params.bip66_height))
        || (version < 4 && from(params.bip65_height))
    {
        return Err(HeaderContextRefusal::BadVersion { version });
    }
    Ok(())
}
