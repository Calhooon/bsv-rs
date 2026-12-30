//! Chain parameters of main, testnet and regtest, as the node sets them.
//!
//! The node's are bitcoin-sv@6504a3af `src/chainparams.cpp`
//! (`CMainParams` 1033-1160, `CTestNetParams` 1329-1428, `CRegTestParams`
//! 1456-1533) and `src/consensus/params.h:19-49`. Checkpoints, the genesis
//! hash and other unused chain parameters belong to the host. Script activation
//! heights are the defaults at bitcoin-sv@879fc8b `src/chainparams.cpp:18-26`.

#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::{POW_LIMIT_MAIN, POW_LIMIT_REGTEST, POW_LIMIT_TEST};
use crate::primitives::U256;

/// Two weeks: `consensus.nPowTargetTimespan` on every chain
/// (src/chainparams.cpp:1050, 1346, 1474).
const TWO_WEEKS: i64 = 14 * 24 * 60 * 60;
/// Ten minutes: `consensus.nPowTargetSpacing` on every chain
/// (src/chainparams.cpp:1051, 1347, 1475).
const TEN_MINUTES: i64 = 10 * 60;

/// Consensus parameters for difficulty, header versions, the subsidy and script
/// activation, per chain.
///
/// The fields are public so a host can describe another chain starting from
/// one of the constructors; the struct is `#[non_exhaustive]`, so a new field
/// is additive and may arrive in any release, a patch included.
/// Genesis activation is authoritative here when a `ChainParams` is supplied; with
/// none, the default paths judge by mainnet's heights (`ChainTip` names no
/// Genesis height since #843, its deprecated copy removed), so a caller on
/// another chain supplies its `ChainParams`.
///
/// STN is not modelled. Nothing in the stack runs on STN, and bitcoin-sv
/// v1.2.2 (`879fc8b`) leaves its BIP65, BIP66 and CSV heights uninitialized
/// (`bsv-script-lean/docs/PARAMETERS.md:205`, finding #39), so a verdict there
/// is not reproducible. Support may be added when a consumer names a use.
/// ```
/// use bsv_rs::block::ChainParams;
/// let main = ChainParams::main();
/// assert_eq!(main.difficulty_adjustment_interval(), 2016);
/// assert_eq!(main.pow_limit_bits(), 0x1d00ffff);
/// ```
///
/// The struct is `#[non_exhaustive]`: no struct expression builds one outside
/// the crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::block::ChainParams) -> bsv_rs::block::ChainParams {
///     bsv_rs::block::ChainParams { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::block::ChainParams) -> bsv_rs::block::ChainParams {
///     value
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChainParams {
    /// `consensus.powLimit`: the easiest target a header may carry.
    pub pow_limit: U256,
    /// `consensus.nPowTargetSpacing`, seconds.
    pub pow_target_spacing: i64,
    /// `consensus.nPowTargetTimespan`, seconds.
    pub pow_target_timespan: i64,
    /// `consensus.fPowAllowMinDifficultyBlocks`: testnet's 20-minute rule.
    pub allow_min_difficulty_blocks: bool,
    /// `consensus.fPowNoRetargeting`: regtest's constant difficulty.
    pub no_retargeting: bool,
    /// `consensus.daaHeight`: the DAA governs a header whose parent is at or
    /// above this height (src/pow.cpp:111).
    pub daa_height: u32,
    /// Genesis activation, inclusive (`chainparams.cpp:18-21` at `879fc8b`).
    /// Match `-genesisactivationheight` (`init.cpp:2473-2477` at that pin)
    /// with [`Self::with_activation_heights`]. The node refuses zero or
    /// negative values (`configscriptpolicy.cpp:310-321`) and, reading the
    /// option as a signed 32-bit integer (`init.cpp:2474`), a height of 2^31
    /// or more, which this `u32` accepts.
    pub genesis_height: u32,
    /// Chronicle activation, inclusive (`chainparams.cpp:23-26` at `879fc8b`).
    /// Match `-chronicleactivationheight` (`init.cpp:2478-2481` at that pin)
    /// with [`Self::with_activation_heights`]. The node refuses zero or
    /// negative values (`configscriptpolicy.cpp:353-364`) and, reading the
    /// option as a signed 32-bit integer (`init.cpp:2478`), a height of 2^31
    /// or more, which this `u32` accepts.
    pub chronicle_height: u32,
    /// `consensus.BIP34Height`: a header from this height carries a version of
    /// at least 2 (src/validation.cpp:5965).
    pub bip34_height: u32,
    /// `consensus.BIP65Height`: a header from this height carries a version of
    /// at least 4 (src/validation.cpp:5967).
    pub bip65_height: u32,
    /// `consensus.BIP66Height`: a header from this height carries a version of
    /// at least 3 (src/validation.cpp:5966).
    pub bip66_height: u32,
    /// `consensus.CSVHeight`: BIP68, BIP112 and BIP113 are active from this
    /// height (src/consensus/params.h:27-28). `check_block_in_context` reads it
    /// for BIP113.
    pub csv_height: u32,
    /// `consensus.nSubsidyHalvingInterval`: the blocks between two halvings of
    /// [`block_subsidy`](super::block_subsidy).
    pub subsidy_halving_interval: u32,
    /// Whether a coin proven below [`Self::genesis_height`] is left not judged;
    /// `false` in every constructor. This is no parameter of the node's and no
    /// setting of the reference SDKs': see
    /// [`Self::with_pre_genesis_coins_not_judged`].
    pub pre_genesis_coins_not_judged: bool,
}

crate::util::non_exhaustive::assert_no_drop!(ChainParams, bsv_rs::block::ChainParams);

/// A setter per field (#843): a chain of a node's own, built from a network's
/// parameters and changed field by field, as an assignment to the public
/// field does. Nothing is judged here.
impl ChainParams {
    /// These parameters with `consensus.powLimit`.
    #[must_use]
    pub fn with_pow_limit(mut self, pow_limit: U256) -> Self {
        self.pow_limit = pow_limit;
        self
    }

    /// These parameters with `consensus.nPowTargetSpacing`, seconds.
    #[must_use]
    pub fn with_pow_target_spacing(mut self, pow_target_spacing: i64) -> Self {
        self.pow_target_spacing = pow_target_spacing;
        self
    }

    /// These parameters with `consensus.nPowTargetTimespan`, seconds.
    #[must_use]
    pub fn with_pow_target_timespan(mut self, pow_target_timespan: i64) -> Self {
        self.pow_target_timespan = pow_target_timespan;
        self
    }

    /// These parameters with `consensus.fPowAllowMinDifficultyBlocks`.
    #[must_use]
    pub fn with_allow_min_difficulty_blocks(mut self, allow_min_difficulty_blocks: bool) -> Self {
        self.allow_min_difficulty_blocks = allow_min_difficulty_blocks;
        self
    }

    /// These parameters with `consensus.fPowNoRetargeting`.
    #[must_use]
    pub fn with_no_retargeting(mut self, no_retargeting: bool) -> Self {
        self.no_retargeting = no_retargeting;
        self
    }

    /// These parameters with `consensus.daaHeight`.
    #[must_use]
    pub fn with_daa_height(mut self, daa_height: u32) -> Self {
        self.daa_height = daa_height;
        self
    }

    /// These parameters with the Genesis activation height, unjudged ([`Self::with_activation_heights`] refuses what the node refuses).
    #[must_use]
    pub fn with_genesis_height(mut self, genesis_height: u32) -> Self {
        self.genesis_height = genesis_height;
        self
    }

    /// These parameters with the Chronicle activation height, unjudged ([`Self::with_activation_heights`] refuses what the node refuses).
    #[must_use]
    pub fn with_chronicle_height(mut self, chronicle_height: u32) -> Self {
        self.chronicle_height = chronicle_height;
        self
    }

    /// These parameters with `consensus.BIP34Height`.
    /// ```
    /// let params = bsv_rs::block::ChainParams::main().with_bip34_height(1_000);
    /// assert_eq!(params.bip34_height, 1_000);
    /// ```
    #[must_use]
    pub fn with_bip34_height(mut self, bip34_height: u32) -> Self {
        self.bip34_height = bip34_height;
        self
    }

    /// These parameters with `consensus.BIP65Height`.
    /// ```
    /// let params = bsv_rs::block::ChainParams::main().with_bip65_height(1_000);
    /// assert_eq!(params.bip65_height, 1_000);
    /// ```
    #[must_use]
    pub fn with_bip65_height(mut self, bip65_height: u32) -> Self {
        self.bip65_height = bip65_height;
        self
    }

    /// These parameters with `consensus.BIP66Height`.
    /// ```
    /// let params = bsv_rs::block::ChainParams::main().with_bip66_height(1_000);
    /// assert_eq!(params.bip66_height, 1_000);
    /// ```
    #[must_use]
    pub fn with_bip66_height(mut self, bip66_height: u32) -> Self {
        self.bip66_height = bip66_height;
        self
    }

    /// These parameters with `consensus.CSVHeight`.
    /// ```
    /// let params = bsv_rs::block::ChainParams::main().with_csv_height(1_000);
    /// assert_eq!(params.csv_height, 1_000);
    /// ```
    #[must_use]
    pub fn with_csv_height(mut self, csv_height: u32) -> Self {
        self.csv_height = csv_height;
        self
    }

    /// These parameters with `consensus.nSubsidyHalvingInterval`.
    /// ```
    /// let params = bsv_rs::block::ChainParams::main().with_subsidy_halving_interval(1_000);
    /// assert_eq!(params.subsidy_halving_interval, 1_000);
    /// ```
    #[must_use]
    pub fn with_subsidy_halving_interval(mut self, subsidy_halving_interval: u32) -> Self {
        self.subsidy_halving_interval = subsidy_halving_interval;
        self
    }

    /// These parameters with a coin proven below the Genesis height left not
    /// judged (`true`), or judged under its own word (`false`, the default).
    ///
    /// The setting holds wherever these parameters decide a coin's word: with
    /// it on, `word_for_input` answers `NotJudgedCause::PreGenesisCoin` for
    /// such a coin, `input_script_flags` refuses it in that cause's words, and
    /// a verifier given these parameters leaves it not judged: neither valid
    /// nor invalid, and the coin's scripts do not run. A door given no chain
    /// parameters (the default mode, `verify_input`, a `Spend` whose word the
    /// caller builds) owes its own height test. A coin with no proof is
    /// unchanged: it never has a word from before Genesis, whatever its
    /// ancestors' heights. The setting is an addition of this crate over the
    /// reference SDKs.
    /// ```
    /// use bsv_rs::block::ChainParams;
    /// assert!(!ChainParams::main().pre_genesis_coins_not_judged);
    /// let params = ChainParams::main().with_pre_genesis_coins_not_judged(true);
    /// assert!(params.pre_genesis_coins_not_judged);
    /// ```
    #[must_use]
    pub fn with_pre_genesis_coins_not_judged(mut self, pre_genesis_coins_not_judged: bool) -> Self {
        self.pre_genesis_coins_not_judged = pre_genesis_coins_not_judged;
        self
    }
}

impl ChainParams {
    /// `CMainParams` (src/chainparams.cpp:1047-1053, `daaHeight` 504031 at 1068,
    /// the subsidy's interval and the version heights at 1037-1046).
    /// ```
    /// assert_eq!(bsv_rs::block::ChainParams::main().daa_height, 504_031);
    /// ```
    #[must_use]
    pub fn main() -> Self {
        Self {
            pow_limit: POW_LIMIT_MAIN,
            pow_target_spacing: TEN_MINUTES,
            pow_target_timespan: TWO_WEEKS,
            allow_min_difficulty_blocks: false,
            no_retargeting: false,
            daa_height: 504_031,
            genesis_height: 620_538,
            chronicle_height: 943_816,
            bip34_height: 227_931,
            bip65_height: 388_381,
            bip66_height: 363_725,
            csv_height: 419_328,
            subsidy_halving_interval: 210_000,
            pre_genesis_coins_not_judged: false,
        }
    }

    /// `CTestNetParams` (src/chainparams.cpp:1343-1349, the minimum-difficulty
    /// rule on; `daaHeight` 1188697 at 1364; the subsidy's interval and the version
    /// heights at 1333-1342).
    /// ```
    /// assert!(bsv_rs::block::ChainParams::test().allow_min_difficulty_blocks);
    /// ```
    #[must_use]
    pub fn test() -> Self {
        Self {
            pow_limit: POW_LIMIT_TEST,
            pow_target_spacing: TEN_MINUTES,
            pow_target_timespan: TWO_WEEKS,
            allow_min_difficulty_blocks: true,
            no_retargeting: false,
            daa_height: 1_188_697,
            genesis_height: 1_344_302,
            chronicle_height: 1_713_168,
            bip34_height: 21_111,
            bip65_height: 581_885,
            bip66_height: 330_776,
            csv_height: 770_112,
            subsidy_halving_interval: 210_000,
            pre_genesis_coins_not_judged: false,
        }
    }

    /// `CRegTestParams` (src/chainparams.cpp:1471-1477, no retargeting;
    /// `daaHeight` 0 at 1490; the subsidy's interval and the version heights at
    /// 1460-1470).
    /// The SV node uses Genesis 10,000 and Chronicle 15,000
    /// (`bitcoin-sv@879fc8b src/chainparams.cpp:21,26`). Teranode's regtest uses
    /// 100 and 200 (`go-chaincfg` v1.6.2 `params.go:475-476`); fixtures against
    /// it use `Self::regtest().with_activation_heights(100, 200)?`.
    /// ```
    /// let regtest = bsv_rs::block::ChainParams::regtest();
    /// assert!(regtest.no_retargeting);
    /// assert_eq!(regtest.pow_limit_bits(), 0x207fffff);
    /// ```
    #[must_use]
    pub fn regtest() -> Self {
        Self {
            pow_limit: POW_LIMIT_REGTEST,
            pow_target_spacing: TEN_MINUTES,
            pow_target_timespan: TWO_WEEKS,
            allow_min_difficulty_blocks: true,
            no_retargeting: true,
            daa_height: 0,
            genesis_height: 10_000,
            chronicle_height: 15_000,
            bip34_height: 100_000_000,
            bip65_height: 1_351,
            bip66_height: 1_251,
            csv_height: 576,
            subsidy_halving_interval: 150,
            pre_genesis_coins_not_judged: false,
        }
    }

    /// `DifficultyAdjustmentInterval()` (src/consensus/params.h:47-49); zero
    /// for a spacing of zero, where the node divides by zero.
    /// ```
    /// assert_eq!(bsv_rs::block::ChainParams::test().difficulty_adjustment_interval(), 2016);
    /// ```
    #[must_use]
    pub fn difficulty_adjustment_interval(&self) -> i64 {
        self.pow_target_timespan
            .checked_div(self.pow_target_spacing)
            .unwrap_or(0)
    }

    /// `GetCompact(powLimit)`: the bits of a minimum-difficulty header, and
    /// `GetNextWorkRequired`'s answer for the genesis (src/pow.cpp:101-104).
    /// ```
    /// assert_eq!(bsv_rs::block::ChainParams::main().pow_limit_bits(), 0x1d00ffff);
    /// ```
    #[must_use]
    pub fn pow_limit_bits(&self) -> u32 {
        self.pow_limit.to_compact()
    }

    /// How many headers, ending at the parent, `next_work_required` may read
    /// for a header whose parent is at `prev_height`: the parent alone under
    /// regtest's rule; 147 under the DAA (the parent back to the median of
    /// three around `prev - 144`); a full interval for the legacy retarget at
    /// a boundary and for testnet's walk back; 17 for the emergency
    /// adjustment (the median time past at `prev - 6`). Never more than the
    /// chain holds.
    /// ```
    /// use bsv_rs::block::ChainParams;
    /// assert_eq!(ChainParams::main().window_depth(886_000), 147);
    /// assert_eq!(ChainParams::regtest().window_depth(886_000), 1);
    /// ```
    #[must_use]
    pub fn window_depth(&self, prev_height: u32) -> u32 {
        let depth = if self.no_retargeting {
            1
        } else if prev_height >= self.daa_height {
            147
        } else {
            let interval = self.difficulty_adjustment_interval();
            if self.allow_min_difficulty_blocks
                || (i64::from(prev_height) + 1).checked_rem(interval) == Some(0)
            {
                u32::try_from(interval).unwrap_or(u32::MAX)
            } else {
                17
            }
        };
        depth.min(prev_height.saturating_add(1))
    }
}
