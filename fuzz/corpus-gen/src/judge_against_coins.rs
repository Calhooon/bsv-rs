//! `fuzz_judge_against_coins`'s seeds (#1848): byte 0 the context, byte 1 the number of coins,
//! the coins (a byte of facts, the amount, the script's length and the script), then the
//! transaction, plain or extended: a spend its coins make valid, under each word; the same with
//! a coin too few and one too many; each origin; a young coinbase's coin; a coin above the money
//! limit; extended bytes that carry the caller's coin, another amount and another script; and
//! plain bytes cut short.
use super::Corpus;
use std::path::Path;

/// A coin's record: its facts, its amount and its locking script.
fn coin(facts: u8, amount: u64, script: &[u8]) -> Vec<u8> {
    let mut out = vec![facts];
    out.extend_from_slice(&amount.to_le_bytes());
    out.push(script.len() as u8);
    out.extend_from_slice(script);
    out
}

/// One input that spends `[1; 32]:0` with an empty unlocking script and pays 9 to `OP_1`;
/// extended with the coin `carried`.
fn spend(carried: Option<(u64, &[u8])>) -> Vec<u8> {
    let mut out = vec![2, 0, 0, 0];
    if carried.is_some() {
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0xEF]);
    }
    out.push(1);
    out.extend_from_slice(&[1; 32]);
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
    if let Some((amount, script)) = carried {
        out.extend_from_slice(&amount.to_le_bytes());
        out.push(script.len() as u8);
        out.extend_from_slice(script);
    }
    out.extend_from_slice(&[1, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0x51, 0, 0, 0, 0]);
    out
}

pub(crate) fn judge_against_coins_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_judge_against_coins");
    let mut add = |name: &str, context: u8, coins: &[Vec<u8>], tx: &[u8]| {
        let head = [context, coins.len() as u8];
        seeds.add(name, &[&head[..], &coins.concat(), tx].concat());
    };
    // the spend at 16,000 (bits 1 to 3: 6), the block word (bit 0)
    let (block, standard) = (0x0D, 0x0C);
    // mined at 15,000 (bits 4 to 6: 4)
    let mined = coin(0x40, 10, &[0x51]);
    let plain = spend(None);
    add("valid-block", block, std::slice::from_ref(&mined), &plain);
    add(
        "valid-standard",
        standard,
        std::slice::from_ref(&mined),
        &plain,
    );
    add("no-coin", block, &[], &plain);
    add("two-coins", block, &[mined.clone(), mined.clone()], &plain);
    add("same-block", block, &[coin(0x01, 10, &[0x51])], &plain);
    add(
        "unmined-standard",
        standard,
        &[coin(0x02, 10, &[0x51])],
        &plain,
    );
    add("unmined-block", block, &[coin(0x02, 10, &[0x51])], &plain);
    add("unknown", block, &[coin(0x03, 10, &[0x51])], &plain);
    add("before-genesis", block, &[coin(0x10, 10, &[0x51])], &plain);
    // a coinbase's coin mined at 15,950: a depth of 50
    add("young-coinbase", block, &[coin(0x54, 10, &[0x51])], &plain);
    add(
        "above-the-limit",
        block,
        &[coin(0x40, 2_100_000_000_000_001, &[0x51])],
        &plain,
    );
    add(
        "below-the-outputs",
        block,
        &[coin(0x40, 8, &[0x51])],
        &plain,
    );
    add("script-fails", block, &[coin(0x40, 10, &[0x00])], &plain);
    // a Chronicle opcode on a coin mined at 14,999 and at 15,000
    add(
        "era-before",
        block,
        &[coin(0x30, 10, &[0x51, 0x8d, 0x52, 0x87])],
        &plain,
    );
    add(
        "era-after",
        block,
        &[coin(0x40, 10, &[0x51, 0x8d, 0x52, 0x87])],
        &plain,
    );
    add(
        "extended",
        block,
        std::slice::from_ref(&mined),
        &spend(Some((10, &[0x51]))),
    );
    add(
        "extended-other-amount",
        block,
        std::slice::from_ref(&mined),
        &spend(Some((11, &[0x51]))),
    );
    add(
        "extended-other-script",
        block,
        std::slice::from_ref(&mined),
        &spend(Some((10, &[0x52]))),
    );
    add(
        "extended-amount-u64-max",
        block,
        std::slice::from_ref(&mined),
        &spend(Some((u64::MAX, &[0x51]))),
    );
    add("cut-short", block, &[mined], &plain[..plain.len() - 1]);
    seeds.report("fuzz_judge_against_coins");
}
