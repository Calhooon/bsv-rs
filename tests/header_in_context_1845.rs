//! A header judged on the chain it extends and the block subsidy (#1845), against SV Node at
//! v1.2.3 (`6504a3aff65ba97c0f6c80962b033e35ecbfed4b`): `ContextualCheckBlockHeader`
//! (`src/validation.cpp:5933-5975`), `GetBlockSubsidy` (`:2252-2263`) with the node's own tests of
//! it (`src/test/main_tests.cpp:12-63`), and the constants of `src/chainparams.cpp`. The
//! specification's rows and the mined headers are judged by `tests/spec_corpora.rs`.
#![cfg(feature = "block")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::{
    block_subsidy, check_header_in_context, BlockHeader, ChainParams, DifficultyError,
    HeaderAncestry, HeaderContextRefusal, HeaderLink,
};

/// The bits every header of these chains carries: regtest never retargets (`src/pow.cpp:106-109`).
const BITS: u32 = 0x207f_ffff;
/// The time of a chain's median, and the clock of a test that is not about the clock.
const MEDIAN: u32 = 1_500_000_000;

/// Eleven headers up to `prev`, their times 5 below the median to 5 above it and out of order.
fn eleven(prev: u32) -> Vec<HeaderLink> {
    let offsets = [3, -5, 0, 5, -1, 2, -4, 1, 4, -2, -3];
    (prev - 10..=prev)
        .zip(offsets)
        .map(|(height, offset)| HeaderLink {
            height,
            time: MEDIAN.checked_add_signed(offset).unwrap(),
            bits: BITS,
        })
        .collect()
}

fn header(version: i32, time: u32, bits: u32) -> BlockHeader {
    let mut header = BlockHeader::from_binary(&[0; 80]).unwrap();
    (header.version, header.time, header.bits) = (version, time, bits);
    header
}

/// The answer's text for a header after the eleven headers up to `prev`: the node's reason.
fn reason(params: &ChainParams, prev: u32, clock: i64, header: &BlockHeader) -> String {
    match check_header_in_context(header, params, &eleven(prev)[..], prev, clock) {
        Ok(()) => "ok".to_owned(),
        Err(refusal) => refusal.to_string(),
    }
}

/// Fifteen constants, each beside its line of `src/chainparams.cpp`.
#[test]
fn the_five_new_fields_are_the_node_values_on_each_network() {
    let (main, test, regtest) = (
        ChainParams::main(),
        ChainParams::test(),
        ChainParams::regtest(),
    );
    let table = [
        (1037, main.subsidy_halving_interval, 210_000),
        (1038, main.bip34_height, 227_931),
        (1042, main.bip65_height, 388_381),
        (1044, main.bip66_height, 363_725),
        (1046, main.csv_height, 419_328),
        (1333, test.subsidy_halving_interval, 210_000),
        (1334, test.bip34_height, 21_111),
        (1338, test.bip65_height, 581_885),
        (1340, test.bip66_height, 330_776),
        (1342, test.csv_height, 770_112),
        (1460, regtest.subsidy_halving_interval, 150),
        (1463, regtest.bip34_height, 100_000_000),
        (1466, regtest.bip65_height, 1_351),
        (1468, regtest.bip66_height, 1_251),
        (1470, regtest.csv_height, 576),
    ];
    for (line, ours, node) in table {
        assert_eq!(ours, node, "src/chainparams.cpp:{line}");
    }
}

/// `block_subsidy_test` (`src/test/main_tests.cpp:14-48`): main's interval, 150 and 1,000.
#[test]
fn the_subsidy_halves_sixty_four_times() {
    let base = ChainParams::main();
    let mut halvings = 0;
    for interval in [base.subsidy_halving_interval, 150, 1_000] {
        let params = base.clone().with_subsidy_halving_interval(interval);
        let mut previous = 2 * 5_000_000_000;
        for halving in 0..64 {
            let subsidy = block_subsidy(halving * interval, &params);
            assert!(subsidy <= 5_000_000_000);
            assert_eq!(subsidy, previous / 2, "{halving} halvings of {interval}");
            // the interval's last block has the subsidy of its first
            let last = block_subsidy((halving + 1) * interval - 1, &params);
            assert_eq!(last, subsidy, "{halving} halvings of {interval}");
            previous = subsidy;
            halvings += 1;
        }
        // 0 from the 64th halving, where a shift that wraps gives 50 coins again
        for height in [64 * interval, 65 * interval, 128 * interval, u32::MAX] {
            assert_eq!(block_subsidy(height, &params), 0, "{height} of {interval}");
        }
    }
    assert_eq!(halvings, 3 * 64);
}

/// `subsidy_limit_test` (`src/test/main_tests.cpp:50-63`).
#[test]
fn the_subsidies_sum_to_the_limit() {
    let main = ChainParams::main();
    let sum: u64 = (0..14_000_000)
        .step_by(1_000)
        .map(|height| 1_000 * block_subsidy(height, &main))
        .sum();
    assert_eq!(sum, 2_099_999_997_690_000);
}

/// The node divides by the interval (`src/validation.cpp:2253`).
#[test]
fn an_interval_of_zero_answers_zero() {
    let params = ChainParams::main().with_subsidy_halving_interval(0);
    for height in [0, 1, 210_000, u32::MAX] {
        assert_eq!(block_subsidy(height, &params), 0);
    }
}

#[test]
fn the_time_is_above_the_median_and_at_most_two_hours_ahead() {
    let regtest = ChainParams::regtest();
    let median = i64::from(MEDIAN);
    let at = |time: u32, clock: i64| reason(&regtest, 999, clock, &header(4, time, BITS));
    assert_eq!(at(MEDIAN - 1, median), "time-too-old");
    assert_eq!(at(MEDIAN, median), "time-too-old");
    assert_eq!(at(MEDIAN + 1, median), "ok");
    assert_eq!(at(MEDIAN + 7_200, median), "ok");
    assert_eq!(at(MEDIAN + 7_201, median), "time-too-new");
    // the time is an unsigned field, above 2^31 too
    assert_eq!(at(u32::MAX, i64::from(u32::MAX) - 7_200), "ok");
    assert_eq!(at(u32::MAX, i64::from(u32::MAX) - 7_201), "time-too-new");
    // the clock is signed, and its ends do not overflow
    for clock in [-1, -7_200, i64::MIN] {
        assert_eq!(at(MEDIAN + 1, clock), "time-too-new", "{clock}");
    }
    assert_eq!(at(MEDIAN + 1, i64::MAX), "ok");

    // what the answers carry
    let answer = |time, clock| {
        check_header_in_context(
            &header(4, time, BITS),
            &regtest,
            &eleven(999)[..],
            999,
            clock,
        )
    };
    assert_eq!(
        answer(MEDIAN, median),
        Err(HeaderContextRefusal::TimeTooOld {
            median_time_past: median
        })
    );
    assert_eq!(
        answer(MEDIAN + 1, -1),
        Err(HeaderContextRefusal::TimeTooNew { latest: 7_199 })
    );
}

/// Near the genesis the median is over the headers there are (`src/block_index.h:722-737`).
#[test]
fn a_short_chain_is_judged_over_what_it_has() {
    let regtest = ChainParams::regtest();
    let chain = [7, 9].map(|time| HeaderLink {
        height: time / 9,
        time,
        bits: BITS,
    });
    let after = |prev: u32, time: u32| {
        check_header_in_context(&header(1, time, BITS), &regtest, &chain[..], prev, 0)
    };
    let old = |median_time_past| Err(HeaderContextRefusal::TimeTooOld { median_time_past });
    assert_eq!((after(0, 7), after(0, 8)), (old(7), Ok(())));
    assert_eq!((after(1, 9), after(1, 10)), (old(9), Ok(())));
}

/// Each floor at its height and one below, on each network, for every version about it.
#[test]
fn each_version_floor_stands_from_its_height() {
    let clock = i64::from(MEDIAN);
    let mut asked = 0;
    for params in [
        ChainParams::main(),
        ChainParams::test(),
        ChainParams::regtest(),
    ] {
        // the bits are not the subject: every parent carries the header's
        let params = params.with_no_retargeting(true);
        for floor in [
            params.bip34_height,
            params.bip66_height,
            params.bip65_height,
        ] {
            for height in [floor - 1, floor] {
                for version in [i32::MIN, -1, 0, 1, 2, 3, 4, 5, i32::MAX] {
                    let least = [
                        (params.bip34_height, 2),
                        (params.bip66_height, 3),
                        (params.bip65_height, 4),
                    ]
                    .into_iter()
                    .filter_map(|(from, least)| (height >= from).then_some(least))
                    .max()
                    .unwrap_or(i32::MIN);
                    let node = if version < least {
                        format!("bad-version(0x{version:08x})")
                    } else {
                        "ok".to_owned()
                    };
                    let ours = reason(
                        &params,
                        height - 1,
                        clock,
                        &header(version, MEDIAN + 1, BITS),
                    );
                    assert_eq!(ours, node, "version {version} at {height}");
                    asked += 1;
                }
            }
        }
    }
    assert_eq!(asked, 3 * 3 * 2 * 9);

    let main = ChainParams::main().with_no_retargeting(true);
    // a parent at the last height a `u32` holds: the header's own does not fit one
    let far = eleven(u32::MAX);
    let last = check_header_in_context(
        &header(3, MEDIAN + 1, BITS),
        &main.with_bip65_height(u32::MAX),
        &far[..],
        u32::MAX,
        clock,
    );
    assert_eq!(last, Err(HeaderContextRefusal::BadVersion { version: 3 }));
}

/// A header with several faults gets the reason of the node's first.
#[test]
fn the_first_broken_rule_answers() {
    let main = ChainParams::main().with_no_retargeting(true);
    let clock = i64::from(MEDIAN);
    // both time rules are broken by one header when the clock stands behind the median
    let behind = clock - 7_201;
    let bad = BITS - 1;
    for (version, time, bits, clock, node) in [
        (1, MEDIAN, bad, behind, "bad-diffbits"),
        (4, MEDIAN, bad, clock, "bad-diffbits"),
        (4, MEDIAN + 7_201, bad, clock, "bad-diffbits"),
        (1, MEDIAN + 1, bad, clock, "bad-diffbits"),
        (1, MEDIAN, BITS, behind, "time-too-old"),
        (4, MEDIAN, BITS, behind, "time-too-old"),
        (1, MEDIAN, BITS, clock, "time-too-old"),
        (1, MEDIAN + 7_201, BITS, clock, "time-too-new"),
        (1, MEDIAN + 1, BITS, clock, "bad-version(0x00000001)"),
        (4, MEDIAN + 1, BITS, clock, "ok"),
    ] {
        let ours = reason(&main, 499_999, clock, &header(version, time, bits));
        assert_eq!(
            ours, node,
            "version {version}, time {time}, bits {bits:08x}"
        );
    }
    let refusal = check_header_in_context(
        &header(4, MEDIAN + 1, bad),
        &main,
        &eleven(999)[..],
        999,
        clock,
    );
    assert_eq!(
        refusal,
        Err(HeaderContextRefusal::BadDiffBits { required: BITS })
    );
}

/// Testnet's rule below its DAA height (`src/pow.cpp:44-51`): a header more than 1,200 seconds
/// after its parent carries the minimum difficulty, and one at 1,200 seconds the bits of the
/// chain. The time the rule reads is the header's own: the clock stands on the other side of
/// the boundary in every row.
#[test]
fn the_difficulty_rule_reads_the_time_of_the_header() {
    let test = ChainParams::test();
    let (least, kept) = (test.pow_limit_bits(), 0x1c00_ffff);
    assert_eq!(least, 0x1d00_ffff);
    let prev = 580_023;
    let chain: Vec<HeaderLink> = eleven(prev)
        .into_iter()
        .map(|link| HeaderLink { bits: kept, ..link })
        .collect();
    let parent = i64::from(chain.last().unwrap().time);
    let far = i64::from(u32::MAX);
    let mut asked = 0;
    for (after, clock, required) in [
        (1_200, parent + 1_201, kept),
        (1_200, far, kept),
        (1_201, parent + 1_200, least),
        (1_201, parent + 1_201 - 7_200, least),
    ] {
        let time = u32::try_from(parent + after).unwrap();
        for bits in [kept, least] {
            let ours =
                check_header_in_context(&header(4, time, bits), &test, &chain[..], prev, clock);
            let node = if bits == required {
                Ok(())
            } else {
                Err(HeaderContextRefusal::BadDiffBits { required })
            };
            assert_eq!(ours, node, "{after} after the parent, bits {bits:08x}");
            asked += 1;
        }
    }
    assert_eq!(asked, 8);
}

/// A chain with one header gone.
struct Without(Vec<HeaderLink>, u32);

impl HeaderAncestry for Without {
    fn link_at(&self, height: u32) -> Option<HeaderLink> {
        self.0[..].link_at(height).filter(|_| height != self.1)
    }
}

/// An ancestor the caller does not hold is neither a pass nor a refusal, whatever the rules after
/// it would say; a rule before it still answers.
#[test]
fn a_missing_ancestor_is_undecided() {
    let main = ChainParams::main().with_no_retargeting(true);
    let clock = i64::from(MEDIAN);
    for gone in 990..=1_000 {
        let chain = Without(eleven(1_000), gone);
        // a header every rule takes, one too old, one too new and one of a low version
        for (version, time) in [
            (4, MEDIAN + 1),
            (4, 0),
            (4, MEDIAN + 7_201),
            (i32::MIN, MEDIAN + 1),
        ] {
            let ours =
                check_header_in_context(&header(version, time, BITS), &main, &chain, 1_000, clock);
            assert_eq!(
                ours,
                Err(HeaderContextRefusal::MissingAncestor { height: gone })
            );
            assert!(ours.unwrap_err().is_undecided());
        }
        // the bits read the parent alone here, so an older one gone hides nothing
        let bits = check_header_in_context(&header(4, 0, 1), &main, &chain, 1_000, clock);
        let node = if gone == 1_000 {
            HeaderContextRefusal::MissingAncestor { height: gone }
        } else {
            HeaderContextRefusal::BadDiffBits { required: BITS }
        };
        assert_eq!(bits, Err(node));
    }
    // the twelfth is not read
    let chain = Without(eleven(1_000), 989);
    let header = header(4, MEDIAN + 1, BITS);
    assert_eq!(
        check_header_in_context(&header, &main, &chain, 1_000, clock),
        Ok(())
    );
    // the next work of mainnet reads 144 headers back, and the eleven do not hold them
    let ours = check_header_in_context(
        &header,
        &ChainParams::main(),
        &eleven(600_000)[..],
        600_000,
        clock,
    );
    assert_eq!(
        ours,
        Err(HeaderContextRefusal::MissingAncestor { height: 599_854 })
    );
    assert_eq!(
        ours.unwrap_err().to_string(),
        "the header's context needs the header at height 599854"
    );
}

/// The difficulty rule's other errors, where the node asserts or divides by zero, refuse nothing.
#[test]
fn a_difficulty_with_no_answer_is_undecided() {
    let main = ChainParams::main();
    let chain = [HeaderLink {
        height: 3,
        time: 0,
        bits: 0x1c00_ffff,
    }];
    let header = header(4, 1, 0x1c00_ffff);
    // no header the difficulty rule sums carries work, where the node divides by zero
    // (`src/pow.cpp:207`): the caller holds every ancestor, and none is asked for
    let workless: Vec<HeaderLink> = (599_854..=600_000)
        .map(|height| HeaderLink {
            height,
            time: MEDIAN,
            bits: 0,
        })
        .collect();
    let ours = check_header_in_context(&header, &main, &workless[..], 600_000, 0);
    let zero = DifficultyError::ZeroWork {
        first: 599_855,
        last: 599_999,
    };
    assert_eq!(ours, Err(HeaderContextRefusal::NoDifficulty(zero)));
    assert!(ours.unwrap_err().is_undecided());
    for (params, error) in [
        (
            main.clone(),
            DifficultyError::ChainTooShort { prev_height: 3 },
        ),
        (
            main.with_pow_target_spacing(0),
            DifficultyError::InvalidParams,
        ),
    ] {
        let ours = check_header_in_context(&header, &params, &chain[..], 3, 0);
        assert_eq!(ours, Err(HeaderContextRefusal::NoDifficulty(error)));
        assert!(ours.unwrap_err().is_undecided());
    }
    for refusal in [
        HeaderContextRefusal::BadDiffBits { required: 0 },
        HeaderContextRefusal::TimeTooOld {
            median_time_past: 0,
        },
        HeaderContextRefusal::TimeTooNew { latest: 0 },
        HeaderContextRefusal::BadVersion { version: 0 },
    ] {
        assert!(!refusal.is_undecided(), "{refusal}");
    }
}
