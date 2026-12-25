### Added: a block header judged in its context, and the block subsidy (#1845)

- **What it does.** `block::check_header_in_context` answers whether a header may follow its parent, by SV Node's rules in the node's order (v1.2.3 `src/validation.cpp:5943-5972`): the bits are the next work required, the time is above the median time past, the time is at most 7,200 seconds after the clock the caller passes, and the version is at least 2, 3 and 4 from the BIP34, BIP66 and BIP65 heights. A refusal is a `block::HeaderContextRefusal` whose text is the node's reason (`bad-diffbits`, `time-too-old`, `time-too-new`, `bad-version(0x...)`). An ancestor the caller does not hold is `HeaderContextRefusal::MissingAncestor`, never a pass and never a refusal of the header; `HeaderContextRefusal::is_undecided` tells the two apart.
- **What stays the caller's.** The clock, the hash link to the parent, the proof of work (`BlockHeader::check_proof_of_work`) and the checkpoints.
- **The subsidy.** `block::block_subsidy` answers the satoshis a block creates at a height (`src/validation.cpp:2252-2263`): 50 coins, halved each interval, 0 from the 64th halving. An interval of 0 answers 0.
- **The parameters.** `block::ChainParams` gains `bip34_height`, `bip65_height`, `bip66_height`, `csv_height` and `subsidy_halving_interval`, with the node's values on mainnet, testnet and regtest and a setter each. The struct is `#[non_exhaustive]`, and its documentation now says that a new field may arrive in any release. The change is additive: no existing function's answer moves.

Migration: none.
