//! Which outputs no script can ever spend, by the era of the height they were made at (#1847).
//!
//! SV Node never stores an output that is guaranteed to fail when spent: `AddCoin`
//! (`src/coins.cpp:50-65` at v1.2.3) asks the output's script `IsUnspendable`
//! (`src/script/script.h:260-277`) under the era of the coin's own height, and returns before
//! it writes the coin when the answer is yes.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use super::op::{OP_FALSE, OP_RETURN};

/// `MAX_SCRIPT_SIZE_BEFORE_GENESIS` (`src/consensus/consensus.h:58`).
const MAX_SCRIPT_SIZE_BEFORE_GENESIS: usize = 10_000;

/// Whether SV Node leaves an output out of its coin set because no script can ever spend it:
/// the node's `IsUnspendable` (`src/script/script.h:260-277` at v1.2.3), for an output with the
/// script `locking_script` made in a block at the height `made_at`, on a chain whose Genesis
/// rules begin at `genesis_height`.
///
/// The era is the output's own, chosen as the node chooses it (`src/coins.cpp:61`): Genesis is
/// active when `made_at >= genesis_height`, and the height of a later spend is never read.
///
/// | `made_at` | `true` exactly when |
/// |---|---|
/// | `>= genesis_height` | the script is 2 bytes or longer and begins `0x00 0x6a` (`OP_FALSE OP_RETURN`) |
/// | `< genesis_height` | the script begins `0x6a` (`OP_RETURN`), or is 2 bytes or longer and begins `0x00 0x6a`, or is 10,001 bytes or longer |
///
/// So the empty script, the one byte `0x00` and a script of exactly 10,000 bytes that begins
/// neither way are `false` at every height, and with `genesis_height` 0 no height is below it.
/// The answer reads the script's first two bytes and its length: nothing is parsed, nothing is
/// allocated, and no input panics. A push cut short after those bytes changes nothing.
///
/// `false` does not say that a script can be spent. Of the scripts that always fail the node
/// leaves out those of these shapes alone, and a caller that keeps a coin set equal to the
/// node's leaves out the same ones.
///
/// The node holds an output that is in no block at the height `0x7FFF_FFFF` (`MEMPOOL_HEIGHT`,
/// `src/protocol_era.h:14`, `src/txmempool.cpp:54`): pass that as `made_at` for one, which is at
/// or above every Genesis height that is not greater than it.
///
/// [`Script::is_data`](super::Script::is_data) and
/// [`Script::is_safe_data_carrier`](super::Script::is_safe_data_carrier) describe a script's
/// shape and read no height.
///
/// ```
/// use bsv_rs::script::{is_unspendable_output, ProtocolEra};
///
/// let genesis = ProtocolEra::MAINNET_GENESIS_HEIGHT; // 620,538
/// let bare_return = [0x6a];
/// let false_return = [0x00, 0x6a];
///
/// // made in the last block before Genesis: neither is stored
/// assert!(is_unspendable_output(&bare_return, genesis - 1, genesis));
/// assert!(is_unspendable_output(&false_return, genesis - 1, genesis));
/// // made in the Genesis block: `OP_RETURN` alone is stored
/// assert!(!is_unspendable_output(&bare_return, genesis, genesis));
/// assert!(is_unspendable_output(&false_return, genesis, genesis));
/// ```
#[must_use]
pub fn is_unspendable_output(locking_script: &[u8], made_at: u32, genesis_height: u32) -> bool {
    // `size() > 1 && *begin() == OP_FALSE && *(begin() + 1) == OP_RETURN`: in both eras
    // (`src/script/script.h:269,274`)
    if matches!(locking_script, [OP_FALSE, OP_RETURN, ..]) {
        return true;
    }
    // `coin.GetHeight() >= genesisActivationHeight` is `PostGenesis` (`src/coins.cpp:61`), where
    // nothing else is detected (`src/script/script.h:262-269`)
    if made_at >= genesis_height {
        return false;
    }
    // `size() > 0 && *begin() == OP_RETURN`, or `size() > MAX_SCRIPT_SIZE_BEFORE_GENESIS`
    // (`src/script/script.h:273,275`)
    matches!(locking_script, [OP_RETURN, ..])
        || locking_script.len() > MAX_SCRIPT_SIZE_BEFORE_GENESIS
}
