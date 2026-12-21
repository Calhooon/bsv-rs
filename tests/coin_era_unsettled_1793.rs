//! An unproven source coin can sit in more than one protocol era (#1793). The
//! era-aware verifiers judge such a coin's input under every era its
//! proven-floor interval touches: taken only when every era agrees it spends,
//! refused when every era refuses, and `CoinEraUnsettled` (never a take) when
//! the eras disagree. These tests drive the streaming and whole-transaction
//! doors over an era-sensitive coin, an era-insensitive control, an
//! all-eras-invalid control, a single-era spend, a proven floor that settles
//! the era over the reachable graph and over an atomic stream, the summed work
//! of the two era runs, the asynchronous door, and the Chronicle boundary.
//!
//! Every fixture is built by this crate's own writer; no network, no ports.
#![cfg(all(feature = "transaction", feature = "block"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;

use bsv_rs::block::ChainParams;
use bsv_rs::script::{LockingScript, NotJudgedCause, UnlockingScript};
use bsv_rs::transaction::beef_stream::{display_hex, ChainTip, Hash32, Headers};
use bsv_rs::transaction::{
    verify_stream_two_pass_with_chain_params, AsyncByteSource, AsyncStreamVerifier, BeefStream,
    Element, MerklePath, MockChainTracker, Progress, StreamVerifier, Transaction, TransactionInput,
    TransactionOutput, Verdict,
};

const OP_2MUL: &str = "8d"; // disabled before Chronicle, enabled after.
const OP_2: &str = "52";
const OP_1: &str = "51";
const OP_FALSE: &str = "00";

struct Facts {
    roots: Vec<(u64, Hash32)>,
    tip: Option<ChainTip>,
}
impl Headers for Facts {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        self.roots.contains(&(height, *root))
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        self.tip
    }
}
fn tip(height: u32) -> ChainTip {
    ChainTip::new(height, 0)
}

/// A proven ancestor at `floor_height`, not a coinbase (a non-null input) so no
/// maturity rule applies, and off exactly 64 bytes so its proof is used
/// (CVE-2017-12842 sets a 64-byte proven entry aside).
fn grandparent(floor_height: u32) -> Transaction {
    let mut g = Transaction::new();
    let mut gin = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    gin.set_unlocking_script(UnlockingScript::new());
    g.add_input(gin).unwrap();
    g.add_output(TransactionOutput::new(
        1_000,
        LockingScript::from_hex(OP_1).unwrap(),
    ))
    .unwrap();
    g.set_lock_time(floor_height);
    if g.to_binary().len() == 64 {
        g.inputs_mut()[0].set_unlocking_script(UnlockingScript::from_binary(&[0x00]).unwrap());
    }
    g.merkle_path = Some(MerklePath::from_coinbase_txid(g.txid(), floor_height));
    g
}

/// The coin whose era is in question: an unproven transaction whose only proven
/// ancestor sits at `floor_height`, carrying `lock` as its output script.
fn unproven_coin(lock: LockingScript, floor_height: u32) -> Transaction {
    let mut p = Transaction::new();
    let mut pin = TransactionInput::with_source_transaction(grandparent(floor_height), 0);
    pin.set_unlocking_script(UnlockingScript::new());
    p.add_input(pin).unwrap();
    p.add_output(TransactionOutput::new(900, lock)).unwrap();
    p
}

/// A transaction spending the unproven coin's output with `unlock`.
fn subject(lock: LockingScript, unlock: UnlockingScript, floor_height: u32) -> Transaction {
    let mut tx = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(unproven_coin(lock, floor_height), 0);
    input.set_unlocking_script(unlock);
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        800,
        LockingScript::from_hex(OP_1).unwrap(),
    ))
    .unwrap();
    tx
}

fn roots_of(bytes: &[u8]) -> Vec<(u64, Hash32)> {
    BeefStream::new(bytes)
        .filter_map(|e| match e.unwrap() {
            Element::Bump(b) => Some((b.block_height, b.root)),
            _ => None,
        })
        .collect()
}

/// Both streaming doors (the one-pass reader and the seek-based two-pass
/// reader) under the mainnet eras; they must agree.
fn stream_verdicts(bytes: &[u8], tip_height: u32, chain: &ChainParams) -> [Verdict; 2] {
    let facts = Facts {
        roots: roots_of(bytes),
        tip: Some(tip(tip_height)),
    };
    let one = StreamVerifier::new(bytes, &facts, None)
        .with_chain_params(chain.clone())
        .run()
        .unwrap();
    let two =
        verify_stream_two_pass_with_chain_params(Cursor::new(bytes), &facts, None, chain).unwrap();
    assert_eq!(one, two, "the two streaming readers disagree");
    [one, two]
}

fn tracker_for(bytes: &[u8], current: u32, mining_tip: u32) -> MockChainTracker {
    let mut tracker = MockChainTracker::new(current).with_mining_tip(Some(tip(mining_tip)));
    for (height, root) in roots_of(bytes) {
        tracker.add_root(height as u32, display_hex(&root));
    }
    tracker
}

// --- The row: an era-sensitive coin whose eras disagree is not judged. ---

#[test]
fn an_unproven_coin_whose_era_scripts_disagree_is_not_judged_1793() {
    let chain = ChainParams::mainnet();
    let floor = chain.genesis_height; // the proven ancestor is pre-Chronicle.
    let tx = subject(
        LockingScript::from_hex(OP_2MUL).unwrap(),
        UnlockingScript::from_hex(OP_2).unwrap(),
        floor,
    );
    let bytes = tx.to_beef(false).unwrap();
    // Spend height = tip + 1, post-Chronicle: OP_2MUL is enabled in the spend
    // era and disabled in the floor era, so the coin's era cannot be settled.
    let tip_height = chain.chronicle_height;
    for v in stream_verdicts(&bytes, tip_height, &chain) {
        assert!(
            matches!(
                v,
                Verdict::NotJudged {
                    cause: NotJudgedCause::CoinEraUnsettled { .. },
                    ..
                }
            ),
            "the streaming door should not judge an era-unsettled coin, got {v:?}"
        );
    }
}

#[tokio::test]
async fn the_whole_transaction_door_refuses_an_unsettled_coin_1793() {
    let chain = ChainParams::mainnet();
    let floor = chain.genesis_height;
    let tx = subject(
        LockingScript::from_hex(OP_2MUL).unwrap(),
        UnlockingScript::from_hex(OP_2).unwrap(),
        floor,
    );
    let bytes = tx.to_beef(false).unwrap();
    let tracker = tracker_for(&bytes, chain.chronicle_height, chain.chronicle_height);
    let answer = tx
        .verify_with_chain_params(&tracker, None, None, &chain)
        .await;
    assert!(
        matches!(
            answer,
            Err(bsv_rs::Error::TransactionNotJudged {
                cause: NotJudgedCause::CoinEraUnsettled { .. },
                ..
            })
        ),
        "the whole-transaction door should not judge an era-unsettled coin, got {answer:?}"
    );
}

// --- Controls: the interval judging neither over- nor under-reaches. ---

#[test]
fn an_era_insensitive_unproven_coin_stays_valid_1793() {
    // OP_1 succeeds in every era, so both eras agree it spends: taken.
    let chain = ChainParams::mainnet();
    let tx = subject(
        LockingScript::from_hex(OP_1).unwrap(),
        UnlockingScript::new(),
        chain.genesis_height,
    );
    let bytes = tx.to_beef(false).unwrap();
    for v in stream_verdicts(&bytes, chain.chronicle_height, &chain) {
        assert!(
            v.is_valid(),
            "an era-insensitive coin must stay valid, got {v:?}"
        );
    }
}

#[test]
fn an_unproven_coin_invalid_in_every_era_is_refused_1793() {
    // OP_FALSE leaves a false top in every era, so both eras refuse: a script
    // refusal, never CoinEraUnsettled (the reconciliation surfaces agreement).
    let chain = ChainParams::mainnet();
    let tx = subject(
        LockingScript::from_hex(OP_FALSE).unwrap(),
        UnlockingScript::new(),
        chain.genesis_height,
    );
    let bytes = tx.to_beef(false).unwrap();
    for v in stream_verdicts(&bytes, chain.chronicle_height, &chain) {
        assert!(
            matches!(v, Verdict::SpendRefused { .. }),
            "a coin invalid in every era must be refused as a spend, got {v:?}"
        );
    }
}

#[test]
fn a_pre_chronicle_spend_judges_one_era_1793() {
    // Spend height below Chronicle: the spend era is itself pre-Chronicle, so no
    // interval straddles and the single era refuses the disabled OP_2MUL.
    let chain = ChainParams::mainnet();
    let tip_height = chain.genesis_height + 1_000; // spend = tip + 1, well below Chronicle.
    let tx = subject(
        LockingScript::from_hex(OP_2MUL).unwrap(),
        UnlockingScript::from_hex(OP_2).unwrap(),
        chain.genesis_height,
    );
    let bytes = tx.to_beef(false).unwrap();
    for v in stream_verdicts(&bytes, tip_height, &chain) {
        assert!(
            matches!(v, Verdict::SpendRefused { .. }),
            "a pre-Chronicle spend judges one era and refuses OP_2MUL, got {v:?}"
        );
    }
}

#[tokio::test]
async fn a_proven_post_chronicle_floor_settles_the_era_1793() {
    // The proven ancestor sits after Chronicle, so the coin cannot predate it:
    // one era (post-Chronicle), OP_2MUL enabled, the coin taken. This exercises
    // the floor descent reading a proven ancestor's height over the graph.
    let chain = ChainParams::mainnet();
    let floor = chain.chronicle_height + 5;
    let tip_height = chain.chronicle_height + 200; // depth over 100; spend post-Chronicle.
    let tx = subject(
        LockingScript::from_hex(OP_2MUL).unwrap(),
        UnlockingScript::from_hex(OP_2).unwrap(),
        floor,
    );
    let bytes = tx.to_beef(false).unwrap();
    let tracker = tracker_for(&bytes, tip_height, tip_height);
    assert!(
        tx.verify_with_chain_params(&tracker, None, None, &chain)
            .await
            .unwrap(),
        "a proven post-Chronicle floor settles the era and the coin is taken"
    );
}

// --- The streaming door descends an atomic BEEF's links to a proven floor. ---

/// A one-element asynchronous source: the whole BEEF in one chunk.
struct Chunk(Option<Vec<u8>>);
impl AsyncByteSource for Chunk {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

/// Drives the one-pass streaming door with the given local work bounds and
/// returns the final verdict with the subject transaction's charged work.
fn stream_work(
    bytes: &[u8],
    tip_height: u32,
    chain: &ChainParams,
    per_input: Option<u64>,
    per_transaction: Option<u64>,
) -> (Verdict, u64) {
    let facts = Facts {
        roots: roots_of(bytes),
        tip: Some(tip(tip_height)),
    };
    let mut reader = StreamVerifier::new(bytes, &facts, None)
        .with_chain_params(chain.clone())
        .with_work_budget(per_input)
        .with_transaction_work_budget(per_transaction);
    loop {
        if let Progress::Verdict(verdict) = reader.step().unwrap() {
            return (verdict, reader.work_spent());
        }
    }
}

#[test]
fn the_atomic_stream_descends_to_a_proven_floor_and_settles_the_era_1793() {
    // Over an atomic BEEF the streaming door descends the subject's atomic
    // `prevs` edges to read a proven ancestor's height. A proven post-Chronicle
    // floor leaves one era, so a Chronicle-gated coin is taken. A non-atomic
    // stream carries no `prevs`, so only an atomic BEEF exercises this descent.
    let chain = ChainParams::mainnet();
    let floor = chain.chronicle_height + 5;
    let tip_height = chain.chronicle_height + 200; // depth over 100; spend post-Chronicle.
    let bytes = subject(
        LockingScript::from_hex(OP_2MUL).unwrap(),
        UnlockingScript::from_hex(OP_2).unwrap(),
        floor,
    )
    .to_atomic_beef(false)
    .unwrap();
    for v in stream_verdicts(&bytes, tip_height, &chain) {
        assert!(
            v.is_valid(),
            "an atomic stream descends to a proven post-Chronicle floor and takes the coin, got {v:?}"
        );
    }
}

// --- A straddling input is charged the sum of the two era runs. ---

#[test]
fn a_straddling_input_is_charged_the_sum_of_both_era_runs_1793() {
    // An era-insensitive coin (OP_1) that still straddles the Chronicle
    // boundary: unproven, its only proven ancestor pre-Chronicle. Both eras
    // take it, so a post-Chronicle spend is judged (and charged) under each.
    let chain = ChainParams::mainnet();
    let bytes = subject(
        LockingScript::from_hex(OP_1).unwrap(),
        UnlockingScript::new(),
        chain.genesis_height,
    )
    .to_beef(false)
    .unwrap();

    // Spent post-Chronicle the input straddles (two runs); spent pre-Chronicle
    // it is one era (one run). A large per-input budget lets both runs finish.
    let (straddle, sum) = stream_work(&bytes, chain.chronicle_height, &chain, Some(u64::MAX), None);
    let (single, one) = stream_work(
        &bytes,
        chain.genesis_height + 1_000,
        &chain,
        Some(u64::MAX),
        None,
    );
    assert!(straddle.is_valid() && single.is_valid());
    assert!(one > 0, "a single-era run must charge some work");
    assert_eq!(
        sum,
        2 * one,
        "a straddling input is charged the sum of the two era runs"
    );

    // A per-transaction budget at the single-run cost takes the one-era spend
    // and declines the straddle: the summed work crosses where one run would not.
    let (taken, _) = stream_work(
        &bytes,
        chain.genesis_height + 1_000,
        &chain,
        None,
        Some(one),
    );
    assert!(taken.is_valid(), "one era run stays within the budget");
    let (declined, _) = stream_work(&bytes, chain.chronicle_height, &chain, None, Some(one));
    assert!(
        matches!(
            declined,
            Verdict::NotJudged {
                cause: NotJudgedCause::TransactionWorkBudgetExceeded { .. },
                ..
            }
        ),
        "the summed work of a straddle crosses a budget one run would not, got {declined:?}"
    );

    // A zero per-transaction budget declines the straddle at the opening charge:
    // the summed work crosses even a zero budget, pinning the degenerate edge
    // beside the one-run-cost edge above.
    let (zero, _) = stream_work(&bytes, chain.chronicle_height, &chain, None, Some(0));
    assert!(
        matches!(
            zero,
            Verdict::NotJudged {
                cause: NotJudgedCause::TransactionWorkBudgetExceeded { .. },
                ..
            }
        ),
        "a zero transaction budget declines a straddle at the first charge, got {zero:?}"
    );
}

#[test]
fn a_spend_era_decline_is_charged_the_spend_run_alone_1793() {
    // A per-input budget one unit under a run's cost declines the spend-era run
    // of a straddling input. A decline is no verdict, so the floor-era run is
    // not performed: the straddle answers the decline and is charged the
    // spend-era run alone, what a one-era spend declined by the same budget is
    // charged.
    let chain = ChainParams::mainnet();
    // `OP_1 OP_DROP` ten times, then `OP_1`: era-insensitive, 21 opcodes of work.
    let lock = format!("{}{OP_1}", format!("{OP_1}75").repeat(10));
    let bytes = subject(
        LockingScript::from_hex(&lock).unwrap(),
        UnlockingScript::new(),
        chain.genesis_height,
    )
    .to_beef(false)
    .unwrap();
    let pre_chronicle = chain.genesis_height + 1_000;
    let (_, one) = stream_work(&bytes, pre_chronicle, &chain, Some(u64::MAX), None);
    assert!(one > 1, "a run charges more than one unit: {one}");
    let budget = Some(one - 1);
    let (straddle, straddle_work) =
        stream_work(&bytes, chain.chronicle_height, &chain, budget, None);
    let (single, single_work) = stream_work(&bytes, pre_chronicle, &chain, budget, None);
    for v in [&straddle, &single] {
        assert!(
            matches!(
                v,
                Verdict::NotJudged {
                    cause: NotJudgedCause::WorkBudgetExceeded { .. },
                    ..
                }
            ),
            "a budget under a run's cost declines the input, got {v:?}"
        );
    }
    assert!(single_work > 0, "a declined run charges the work it did");
    assert_eq!(
        straddle_work, single_work,
        "a spend-era decline is charged the spend-era run alone, never a floor-era run besides"
    );
}

// --- The asynchronous door shares the across-era judging. ---

#[tokio::test]
async fn the_async_door_refuses_an_unsettled_coin_1793() {
    let chain = ChainParams::mainnet();
    let bytes = subject(
        LockingScript::from_hex(OP_2MUL).unwrap(),
        UnlockingScript::from_hex(OP_2).unwrap(),
        chain.genesis_height,
    )
    .to_beef(false)
    .unwrap();
    let tracker = tracker_for(&bytes, chain.chronicle_height, chain.chronicle_height);
    let mut reader = AsyncStreamVerifier::new(None).with_chain_params(chain.clone());
    let verdict = reader.run(&mut Chunk(Some(bytes)), &tracker).await.unwrap();
    assert!(
        matches!(
            verdict,
            Verdict::NotJudged {
                cause: NotJudgedCause::CoinEraUnsettled { .. },
                ..
            }
        ),
        "the asynchronous door should not judge an era-unsettled coin, got {verdict:?}"
    );
}

// --- The Chronicle activation boundary: settle at the floor, straddle below. ---

#[tokio::test]
async fn the_chronicle_boundary_settles_at_the_floor_and_straddles_below_it_1793() {
    let chain = ChainParams::mainnet();
    let lock = || LockingScript::from_hex(OP_2MUL).unwrap();
    let unlock = || UnlockingScript::from_hex(OP_2).unwrap();
    let deep = chain.chronicle_height + 200; // depth over 100; spend well post-Chronicle.

    // A proven floor exactly at the Chronicle height is settled (the
    // `floor >= chronicle_height` edge): one era, the coin taken.
    let settled = subject(lock(), unlock(), chain.chronicle_height);
    let settled_bytes = settled.to_beef(false).unwrap();
    let settled_tracker = tracker_for(&settled_bytes, deep, deep);
    assert!(
        settled
            .verify_with_chain_params(&settled_tracker, None, None, &chain)
            .await
            .unwrap(),
        "a proven floor at the Chronicle height settles the era and the coin is taken"
    );

    // A proven floor one block below the Chronicle height straddles it.
    let below = subject(lock(), unlock(), chain.chronicle_height - 1);
    let below_bytes = below.to_beef(false).unwrap();
    let below_tracker = tracker_for(&below_bytes, deep, deep);
    let answer = below
        .verify_with_chain_params(&below_tracker, None, None, &chain)
        .await;
    assert!(
        matches!(
            answer,
            Err(bsv_rs::Error::TransactionNotJudged {
                cause: NotJudgedCause::CoinEraUnsettled { .. },
                ..
            })
        ),
        "a proven floor one block below Chronicle straddles the boundary, got {answer:?}"
    );

    // The smallest post-Chronicle spend (spend height == Chronicle height, so
    // tip + 1 == Chronicle) straddles an unproven coin's Genesis floor.
    let coin = subject(lock(), unlock(), chain.genesis_height);
    let coin_bytes = coin.to_beef(false).unwrap();
    for v in stream_verdicts(&coin_bytes, chain.chronicle_height - 1, &chain) {
        assert!(
            matches!(
                v,
                Verdict::NotJudged {
                    cause: NotJudgedCause::CoinEraUnsettled { .. },
                    ..
                }
            ),
            "the smallest post-Chronicle spend straddles an unproven coin, got {v:?}"
        );
    }
}

// --- A no-tip straddle pins the diagnostic spend height at the floor era. ---

#[test]
fn a_no_tip_straddle_pins_the_spend_height_at_the_floor_era_boundary_1793() {
    // With no mining tip the spend takes the latest era (post-Chronicle), and an
    // unproven coin whose proven floor is below the Chronicle height straddles.
    // Its diagnostic `spend_height` is then the floor-era boundary
    // `genesis.max(chronicle)`, not a tip + 1 (verification_flags.rs:69 is the
    // no-tip branch of the straddle's spend height).
    let chain = ChainParams::mainnet();
    let floor = chain.genesis_height; // the proven ancestor is pre-Chronicle.
    let bytes = subject(
        LockingScript::from_hex(OP_2MUL).unwrap(),
        UnlockingScript::from_hex(OP_2).unwrap(),
        floor,
    )
    .to_beef(false)
    .unwrap();
    let facts = Facts {
        roots: roots_of(&bytes),
        tip: None, // no mining tip: the spend takes the latest era.
    };
    let one = StreamVerifier::new(bytes.as_slice(), &facts, None)
        .with_chain_params(chain.clone())
        .run()
        .unwrap();
    let two = verify_stream_two_pass_with_chain_params(
        Cursor::new(bytes.as_slice()),
        &facts,
        None,
        &chain,
    )
    .unwrap();
    assert_eq!(one, two, "the two streaming readers disagree");
    let expected = chain.genesis_height.max(chain.chronicle_height);
    assert!(
        matches!(
            one,
            Verdict::NotJudged {
                cause: NotJudgedCause::CoinEraUnsettled {
                    floor: f,
                    spend_height,
                },
                ..
            } if f == floor && spend_height == expected
        ),
        "a no-tip straddle pins spend_height at the floor-era boundary, got {one:?}"
    );
}
