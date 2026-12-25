//! `is_unspendable_output` against SV Node's `IsUnspendable` (#1847).
//!
//! The rule is `src/script/script.h:260-277` at v1.2.3, under the era `src/coins.cpp:61` chooses
//! from the coin's own height. Held here: the node's own four assertions
//! (`src/test/script_tests.cpp:3936-3943`), every boundary on both sides of the Genesis height,
//! a model written from the node's lines over 459,009 generated scripts, the two shape
//! predicates of `Script` where they must agree, and the script oracle's six verdicts on the
//! spends the predicate speaks of. The specification's `utxo.jsonl` rows are in
//! `tests/spec_corpora.rs`.
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::script::{is_unspendable_output, ProtocolEra, Script};

const OP_FALSE: u8 = 0x00;
const OP_RETURN: u8 = 0x6a;
const OP_NOP: u8 = 0x61;
/// The Genesis height of the tests that name none of a network's.
const GENESIS: u32 = 10;

/// The node's two eras as `src/coins.cpp:61` chooses them from a coin's height.
fn before(script: &[u8]) -> bool {
    is_unspendable_output(script, GENESIS - 1, GENESIS)
}
fn from_genesis(script: &[u8]) -> bool {
    is_unspendable_output(script, GENESIS, GENESIS)
}

/// The node's lines, written as they stand (`src/script/script.h:262-276`).
fn node_is_unspendable(script: &[u8], genesis_active: bool) -> bool {
    let size = script.len();
    if genesis_active {
        size > 1 && script[0] == OP_FALSE && script[1] == OP_RETURN
    } else {
        (size > 0 && script[0] == OP_RETURN)
            || (size > 1 && script[0] == OP_FALSE && script[1] == OP_RETURN)
            || size > 10_000
    }
}

/// The generated scripts are every script of 0, 1 and 2 bytes, and every 2-byte prefix before
/// each of these six tails. The last three are pushes cut short: an `OP_PUSHDATA1` with no
/// length byte, a push of 5 bytes holding 1, and an `OP_PUSHDATA4` whose length says 4 GiB and
/// holds nothing.
const TAILS: [&[u8]; 6] = [
    &[0x51],
    &[0x6a],
    &[0x00, 0x6a],
    &[0x4c],
    &[0x05, 0x01],
    &[0x4e, 0xff, 0xff, 0xff, 0xff],
];

/// `1 + 256 + 65,536 + 6 * 65,536`.
const GENERATED: usize = 459_009;

/// Calls `each` with every generated script, and answers how many there were.
fn for_each_generated(mut each: impl FnMut(&[u8])) -> usize {
    let mut count = 1;
    each(&[]);
    for first in 0..=u8::MAX {
        each(&[first]);
        count += 1;
        for second in 0..=u8::MAX {
            each(&[first, second]);
            count += 1;
            for tail in TAILS {
                let mut script = vec![first, second];
                script.extend_from_slice(tail);
                each(&script);
                count += 1;
            }
        }
    }
    count
}

/// A script of `len` bytes that begins with `head` and goes on with `OP_NOP`.
fn padded(head: &[u8], len: usize) -> Vec<u8> {
    let mut script = head.to_vec();
    script.resize(len, OP_NOP);
    script
}

#[test]
fn the_nodes_own_four_assertions() {
    // `src/test/script_tests.cpp:3938-3939`
    assert!(before(&[OP_RETURN]));
    assert!(before(&[OP_FALSE, OP_RETURN]));
    // `:3941-3943`: "OP_RETURN is no longer unspendable in Genesis"
    assert!(!from_genesis(&[OP_RETURN]));
    assert!(from_genesis(&[OP_FALSE, OP_RETURN]));
}

#[test]
fn every_boundary_on_both_sides_of_the_genesis_height() {
    // (the script, unspendable when made below the Genesis height, and at or above it)
    let rows: [(Vec<u8>, bool, bool); 19] = [
        // lengths 0, 1 and 2
        (vec![], false, false),
        (vec![OP_FALSE], false, false),
        (vec![OP_NOP], false, false),
        (vec![OP_RETURN], true, false),
        (vec![OP_FALSE, OP_RETURN], true, true),
        (vec![OP_FALSE, OP_FALSE], false, false),
        // `OP_RETURN` first, and second after something that is not `OP_FALSE`
        (vec![OP_RETURN, OP_FALSE], true, false),
        (vec![OP_RETURN, OP_RETURN], true, false),
        (vec![OP_NOP, OP_RETURN], false, false),
        (vec![0x51, OP_RETURN], false, false),
        // `OP_RETURN` third
        (vec![OP_FALSE, OP_FALSE, OP_RETURN], false, false),
        (vec![OP_FALSE, OP_RETURN, OP_RETURN], true, true),
        // lengths 10,000 and 10,001
        (padded(&[], 9_999), false, false),
        (padded(&[], 10_000), false, false),
        (padded(&[], 10_001), true, false),
        (padded(&[OP_RETURN], 10_000), true, false),
        (padded(&[OP_RETURN], 10_001), true, false),
        (padded(&[OP_FALSE, OP_RETURN], 10_000), true, true),
        (padded(&[OP_FALSE, OP_RETURN], 10_001), true, true),
    ];
    for (script, below, at_or_above) in &rows {
        let what = format!("{} bytes, {:02x?}", script.len(), script.get(..3));
        // a height equal to the Genesis height, one below it, and the far ends of each side
        for genesis in [1, GENESIS, ProtocolEra::MAINNET_GENESIS_HEIGHT, u32::MAX] {
            for made_at in [0, genesis - 1] {
                let ours = is_unspendable_output(script, made_at, genesis);
                assert_eq!(ours, *below, "{what}: made at {made_at}, {genesis}");
            }
            for made_at in [genesis, genesis.saturating_add(1), 0x7FFF_FFFF, u32::MAX] {
                if made_at < genesis {
                    continue; // `0x7FFF_FFFF` under a Genesis height of `u32::MAX`
                }
                let ours = is_unspendable_output(script, made_at, genesis);
                assert_eq!(ours, *at_or_above, "{what}: made at {made_at}, {genesis}");
            }
        }
        // with the Genesis height 0 no height is below it
        assert_eq!(is_unspendable_output(script, 0, 0), *at_or_above, "{what}");
        assert_eq!(node_is_unspendable(script, false), *below, "{what}");
        assert_eq!(node_is_unspendable(script, true), *at_or_above, "{what}");
    }
}

/// An output in no block is held at `MEMPOOL_HEIGHT` (`src/protocol_era.h:14`), which is at or
/// above the Genesis height of every network, whatever the tip.
#[test]
fn an_output_in_no_block_is_judged_from_genesis_on() {
    for genesis in [GENESIS, ProtocolEra::MAINNET_GENESIS_HEIGHT, 0x7FFF_FFFF] {
        assert!(!is_unspendable_output(&[OP_RETURN], 0x7FFF_FFFF, genesis));
        assert!(!is_unspendable_output(
            &padded(&[], 10_001),
            0x7FFF_FFFF,
            genesis
        ));
        assert!(is_unspendable_output(
            &[OP_FALSE, OP_RETURN],
            0x7FFF_FFFF,
            genesis
        ));
    }
}

#[test]
fn the_generated_scripts_agree_with_the_nodes_lines_and_the_shape_predicates() {
    let mut differences = Vec::new();
    let (mut below, mut at_or_above) = (0_usize, 0_usize);
    let count = for_each_generated(|bytes| {
        let script = Script::from_binary(bytes).unwrap();
        let (ours_below, ours_above) = (before(bytes), from_genesis(bytes));
        below += usize::from(ours_below);
        at_or_above += usize::from(ours_above);
        let agree = ours_above == script.is_safe_data_carrier()
            // below Genesis, and at 10,000 bytes or under, the shape is `is_data`'s
            && ours_below == script.is_data()
            && ours_above == node_is_unspendable(bytes, true)
            && ours_below == node_is_unspendable(bytes, false);
        if !agree {
            differences.push(bytes.to_vec());
        }
    });
    assert_eq!(count, GENERATED);
    assert!(
        differences.is_empty(),
        "{} differences, the first {:02x?}",
        differences.len(),
        differences.first()
    );
    // `00 6a` and its six tails; those, `6a`, the 256 of `6a xx` and their 1,536 tails
    assert_eq!((at_or_above, below), (7, 1_800));
}

/// Past 10,000 bytes the length alone decides below Genesis, and nothing but the first two
/// bytes decides from Genesis on: each 2-byte prefix at 10,001 bytes.
#[test]
fn every_two_byte_prefix_at_10_001_bytes() {
    for first in 0..=u8::MAX {
        for second in 0..=u8::MAX {
            let script = padded(&[first, second], 10_001);
            assert!(before(&script), "{first:02x} {second:02x}");
            let carrier = (first, second) == (OP_FALSE, OP_RETURN);
            assert_eq!(from_genesis(&script), carrier, "{first:02x} {second:02x}");
            let at_limit = &script[..10_000];
            assert_eq!(
                before(at_limit),
                carrier || first == OP_RETURN,
                "{first:02x} {second:02x}"
            );
        }
    }
}

/// The length is read as a `usize`, never narrowed: a script of 4 GiB and one byte, whose
/// length no 32-bit count can say, is over the limit below Genesis and nothing from it on. The
/// bytes are zeroed pages the system's allocator hands out untouched, and the predicate reads
/// the first two.
#[cfg(target_pointer_width = "64")]
#[test]
#[ignore = "by hand: a 4 GiB slice; cargo test --features full --test unspendable_output a_script_of_4_gib_and_a_byte -- --ignored"]
fn a_script_of_4_gib_and_a_byte() {
    let mut long = vec![0_u8; (1 << 32) + 1];
    assert!(before(&long));
    assert!(!from_genesis(&long));
    long[1] = OP_RETURN;
    assert!(before(&long));
    assert!(from_genesis(&long));
}

/// What the script oracle (`forge-oracle script --format hex --locking <script> --unlocking 51
/// --utxo-height <coin's> --spend-height 620600`, the block path) answered for a spend of each
/// output, at `spec@387dab35`: its error's name, or `pass`.
const ORACLE: [(&str, u32, &str); 6] = [
    ("006a", 620_537, "SCRIPT_ERR_OP_RETURN"),
    ("6a", 620_537, "SCRIPT_ERR_OP_RETURN"),
    ("61*10001", 620_537, "SCRIPT_ERR_SCRIPT_SIZE"),
    ("006a", 620_538, "SCRIPT_ERR_EVAL_FALSE"),
    ("6a", 620_538, "pass"),
    ("61*10001", 620_538, "pass"),
];
/// The height every spend of [`ORACLE`] was asked at: after Genesis, whatever the coin's.
const ORACLE_SPEND_HEIGHT: u32 = 620_600;

/// The era is the coin's own: an output made in the last block before Genesis stays unspendable
/// when it is spent after it, and one the node's rules let be spent is never left out.
#[test]
fn the_oracles_six_verdicts_follow_the_coins_height_not_the_spends() {
    let genesis = ProtocolEra::MAINNET_GENESIS_HEIGHT;
    assert!(ORACLE_SPEND_HEIGHT >= genesis);
    for (name, made_at, verdict) in ORACLE {
        let script = match name {
            "006a" => vec![OP_FALSE, OP_RETURN],
            "6a" => vec![OP_RETURN],
            _ => padded(&[], 10_001),
        };
        let ours = is_unspendable_output(&script, made_at, genesis);
        assert_eq!(ours, verdict != "pass", "{name} made at {made_at}");
    }
}
