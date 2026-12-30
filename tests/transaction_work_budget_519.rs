//! #519: transaction work is charged in input order, independently of the input bound.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;

use bsv_rs::block::ChainParams;
use bsv_rs::primitives::Writer;
use bsv_rs::script::{LockingScript, NotJudgedCause, Script, Spend, SpendParams, UnlockingScript};
use bsv_rs::transaction::beef_stream::SpendRefusal;
use bsv_rs::transaction::{
    AsyncByteSource, AsyncStreamVerifier, Beef, Cursor, MerklePath, MockChainTracker, Progress,
    StreamVerifier, Timed, Transaction, TransactionInput, TransactionOutput, Verdict, WorkBudget,
    BEEF_V1,
};
use bsv_rs::Error;

struct Fixture {
    tx: Transaction,
    tracker: MockChainTracker,
}

impl Fixture {
    fn new() -> Self {
        let mut parent = Transaction::new();
        let mut dummy = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
        dummy.set_unlocking_script(UnlockingScript::new());
        parent.add_input(dummy).unwrap();
        for _ in 0..3 {
            parent
                .add_output(TransactionOutput::new(
                    1_000,
                    LockingScript::from_asm("OP_SHA256 OP_DROP OP_1").unwrap(),
                ))
                .unwrap();
        }
        // The tip 101 blocks above the parent's lone-leaf proof, 100 above the
        // subject's at 800,001 below: both deep enough (#734), the era the same.
        let mut tracker = MockChainTracker::new(800_101);
        tracker.add_root(800_000, parent.id());
        parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
        let mut tx = Transaction::new();
        tx.set_version(2);
        for (vin, bytes) in [64, 2, 4].into_iter().enumerate() {
            let mut input = TransactionInput::with_source_transaction(parent.clone(), vin as u32);
            let mut unlock = Script::new();
            unlock.write_bin(&vec![7; bytes]);
            input.set_unlocking_script(UnlockingScript::from_script(unlock));
            tx.add_input(input).unwrap();
        }
        tx.add_output(TransactionOutput::new(
            900,
            LockingScript::from_asm("OP_1").unwrap(),
        ))
        .unwrap();
        Self { tx, tracker }
    }

    fn bytes(&self, deferred: bool) -> Vec<u8> {
        let bytes = self.tx.to_beef(false).unwrap();
        if !deferred {
            return bytes;
        }
        let beef = Beef::from_binary(&bytes).unwrap();
        let mut writer = Writer::new();
        writer
            .write_u32_le(BEEF_V1)
            .write_var_int(beef.bumps().len() as u64);
        for bump in beef.bumps() {
            writer.write_bytes(
                &bump
                    .to_binary()
                    .expect("the path holds only states a BUMP writes (#817)"),
            );
        }
        writer.write_var_int(beef.txs().len() as u64);
        for tx in beef.txs().iter().rev() {
            tx.to_writer(&mut writer, BEEF_V1)
                .expect("the BEEF is writable");
        }
        writer.into_bytes()
    }

    async fn whole(&self, budget: WorkBudget, word: bool) -> bsv_rs::Result<bool> {
        if word {
            self.tx
                .verify_with_chain_params_and_work_budgets(
                    &self.tracker,
                    None,
                    None,
                    budget,
                    &ChainParams::mainnet(),
                )
                .await
        } else {
            self.tx
                .verify_with_work_budgets(&self.tracker, None, None, budget)
                .await
        }
    }

    fn sync(&self, bytes: &[u8], budget: WorkBudget, word: bool) -> (Verdict, u64) {
        let mut reader = StreamVerifier::new(bytes, &self.tracker, None)
            .with_work_budget(budget.per_input)
            .with_transaction_work_budget(budget.per_transaction);
        if word {
            reader = reader.with_chain_params(ChainParams::mainnet());
        }
        finish(reader)
    }

    async fn asynchronous(&self, bytes: Vec<u8>, budget: WorkBudget, word: bool) -> (Verdict, u64) {
        let mut reader = AsyncStreamVerifier::new(None)
            .with_work_budget(budget.per_input)
            .with_transaction_work_budget(budget.per_transaction);
        if word {
            reader = reader.with_chain_params(ChainParams::mainnet());
        }
        let verdict = reader
            .run(&mut Chunk(Some(bytes)), &self.tracker)
            .await
            .unwrap();
        (verdict, reader.work_spent())
    }
}

struct Chunk(Option<Vec<u8>>);
impl AsyncByteSource for Chunk {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        std::future::ready(Ok(self.0.take()))
    }
}

fn budget(input: Option<u64>, transaction: Option<u64>) -> WorkBudget {
    WorkBudget::new()
        .with_per_input(input)
        .with_per_transaction(transaction)
}

fn cause() -> NotJudgedCause {
    NotJudgedCause::TransactionWorkBudgetExceeded {
        input: 1,
        limit: 167,
        total: 206,
    }
}

fn finish(mut reader: StreamVerifier<&[u8], &MockChainTracker>) -> (Verdict, u64) {
    loop {
        if let Progress::Verdict(verdict) = reader.step().unwrap() {
            return (verdict, reader.work_spent());
        }
    }
}

fn assert_stream(f: &Fixture, result: (Verdict, u64)) {
    assert_eq!(result.1, 206);
    assert_eq!(result.0.work_spent(), Some(206));
    assert!(!result.0.is_valid());
    match result.0 {
        Verdict::NotJudged {
            txid,
            input,
            offset,
            cause: actual,
        } => {
            assert_eq!(txid, f.tx.hash());
            assert_eq!(input, 1);
            assert!(offset > 0);
            assert_eq!(actual, cause());
        }
        other => panic!("expected transaction work refusal, got {other:?}"),
    }
}

fn assert_whole(f: &Fixture, error: &Error) {
    assert_eq!(
        *error,
        Error::TransactionNotJudged {
            txid: Box::new(f.tx.txid()),
            input_index: 1,
            cause: cause(),
        }
    );
    assert_eq!(*error, error.clone());
    assert_eq!(error.to_string(), format!(
        "transaction {} input 1 not judged: exceeded transaction work budget 167 units after 206 units of work.", f.tx.id(),
    ));
}

#[tokio::test]
async fn individually_green_inputs_cross_the_transaction_budget_in_order_519() {
    let f = Fixture::new();
    for word in [false, true] {
        assert_whole(
            &f,
            &f.whole(budget(Some(165), Some(167)), word)
                .await
                .unwrap_err(),
        );
        for deferred in [false, true] {
            let bytes = f.bytes(deferred);
            assert_stream(&f, f.sync(&bytes, budget(Some(165), Some(167)), word));
            assert_stream(
                &f,
                f.asynchronous(bytes, budget(Some(165), Some(167)), word)
                    .await,
            );
        }
    }
    // The heaviest input is input 0; the crossing input is input 1.
    let measured: Vec<_> =
        f.tx.inputs()
            .iter()
            .enumerate()
            .map(|(vin, input)| {
                let source = input.source_transaction.as_ref().unwrap();
                let mut spend = Spend::new(SpendParams {
                    source_txid: source.hash(),
                    source_output_index: vin as u32,
                    source_satoshis: 1_000,
                    locking_script: source.outputs()[vin].locking_script.clone(),
                    transaction_version: 2,
                    other_inputs: vec![],
                    outputs: vec![],
                    input_index: vin,
                    unlocking_script: input.unlocking_script.clone().unwrap(),
                    input_sequence: u32::MAX,
                    lock_time: 0,
                    memory_limit: None,
                    work_limit: Some(165),
                });
                assert!(spend.validate().unwrap());
                spend.work_spent()
            })
            .collect();
    assert_eq!(measured, [165, 41, 45]);
}

#[tokio::test]
async fn exact_and_higher_totals_preserve_the_verdict_on_every_path_519() {
    let f = Fixture::new();
    for word in [false, true] {
        for total in [Some(251), Some(252), Some(u64::MAX), None] {
            let policy = budget(Some(165), total);
            assert!(f.whole(policy, word).await.unwrap());
            for deferred in [false, true] {
                let bytes = f.bytes(deferred);
                let expected = f.sync(&bytes, WorkBudget::default(), word).0;
                let sync = f.sync(&bytes, policy, word);
                assert_eq!(sync.0, expected);
                assert_eq!(sync.1, 251);
                let asynchronous = f.asynchronous(bytes, policy, word).await;
                assert_eq!(asynchronous.0, expected);
                assert_eq!(asynchronous.1, 251);
            }
        }
    }
}

#[tokio::test]
async fn a_transaction_only_budget_enables_the_same_input_counter_519() {
    let f = Fixture::new();
    for word in [false, true] {
        assert_whole(
            &f,
            &f.whole(budget(None, Some(167)), word).await.unwrap_err(),
        );
        for deferred in [false, true] {
            let bytes = f.bytes(deferred);
            assert_stream(&f, f.sync(&bytes, budget(None, Some(167)), word));
            assert_stream(
                &f,
                f.asynchronous(bytes, budget(None, Some(167)), word).await,
            );
        }
    }
}

#[tokio::test]
async fn the_per_input_refusal_keeps_its_cause_when_both_limits_are_exceeded_519() {
    let f = Fixture::new();
    let expected = NotJudgedCause::WorkBudgetExceeded {
        input: 0,
        budget: 65,
        work_done: 65,
    };
    for word in [false, true] {
        assert_eq!(
            f.whole(budget(Some(65), Some(1)), word).await.unwrap_err(),
            Error::TransactionNotJudged {
                txid: Box::new(f.tx.txid()),
                input_index: 0,
                cause: expected
            }
        );
        for deferred in [false, true] {
            let bytes = f.bytes(deferred);
            for (verdict, spent) in [
                f.sync(&bytes, budget(Some(65), Some(1)), word),
                f.asynchronous(bytes, budget(Some(65), Some(1)), word).await,
            ] {
                assert_eq!(spent, 65);
                assert!(
                    matches!(verdict, Verdict::NotJudged { input: 0, cause, .. } if cause == expected)
                );
            }
        }
    }
}

#[tokio::test]
async fn zero_transaction_budget_charges_the_crossing_input_before_declining_519() {
    let f = Fixture::new();
    let expected = NotJudgedCause::TransactionWorkBudgetExceeded {
        input: 0,
        limit: 0,
        total: 165,
    };
    assert!(matches!(f.whole(budget(None, Some(0)), false).await,
        Err(Error::TransactionNotJudged { cause, .. }) if cause == expected));
    let (verdict, total) = f.sync(&f.bytes(false), budget(None, Some(0)), false);
    assert_eq!(total, 165);
    assert!(matches!(verdict, Verdict::NotJudged { cause, .. } if cause == expected));
}

#[tokio::test]
async fn charged_work_survives_pauses_and_both_cursor_resume_paths_519() {
    let f = Fixture::new();
    for deferred in [false, true] {
        let bytes = f.bytes(deferred);
        let mut reader = StreamVerifier::new(bytes.as_slice(), &f.tracker, None)
            .with_work_budget(Some(165))
            .with_transaction_work_budget(Some(167));
        while reader.work_spent() == 0 {
            if reader.step_until(&mut || true).unwrap() == Timed::Paused {
                break;
            }
        }
        assert_eq!(reader.work_spent(), 165);
        let saved = reader.cursor();
        assert_eq!(saved.input_reached(), Some(1));
        let encoded = saved.to_binary();
        // This version writes BSC6 for a cursor whose spent set is empty
        // (a metered one included), and BSC7 when a folded entry has spent a
        // coin whose maker is not a raw entry of the bundle; this fixture's
        // proven source spends a coin outside the bundle, so its cursor is
        // BSC7. The BSC5 a published
        // version wrote is kept as a read pin in tests/beef_stream_cursor_tip.rs.
        assert!(
            matches!(&encoded[..4], b"BSC6" | b"BSC7"),
            "{:?}",
            &encoded[..4]
        );
        for cursor in [saved, Cursor::from_binary(&encoded).unwrap()] {
            let rest = &bytes[cursor.offset() as usize..];
            let resumed = StreamVerifier::resume(cursor.clone(), rest, &f.tracker)
                .with_work_budget(Some(165))
                .with_transaction_work_budget(Some(167));
            assert_eq!(resumed.work_spent(), 165);
            assert_stream(&f, finish(resumed));
            let mut asynchronous = AsyncStreamVerifier::resume(cursor)
                .with_work_budget(Some(165))
                .with_transaction_work_budget(Some(167));
            let verdict = asynchronous
                .run(&mut Chunk(Some(rest.to_vec())), &f.tracker)
                .await
                .unwrap();
            assert_stream(&f, (verdict, asynchronous.work_spent()));
        }
        assert_stream(&f, finish(reader));
    }
}

#[test]
fn applying_a_budget_to_an_old_unmetered_cursor_replays_its_prefix_519() {
    let f = Fixture::new();
    let bytes = f.bytes(false);
    let mut reader = StreamVerifier::new(bytes.as_slice(), &f.tracker, None);
    while reader.cursor().input_reached().is_none() {
        reader.step_until(&mut || true).unwrap();
    }
    let encoded = reader.cursor().to_binary();
    // This version writes BSC6, and BSC7 when a folded entry has spent a coin
    // whose maker is not a raw entry of the bundle; this fixture's proven
    // source spends a coin outside the bundle, so its cursor is BSC7. The BSC3
    // a published version wrote is kept as a read pin in
    // tests/beef_stream_cursor_tip.rs.
    assert!(
        matches!(&encoded[..4], b"BSC6" | b"BSC7"),
        "{:?}",
        &encoded[..4]
    );
    let cursor = Cursor::from_binary(&encoded).unwrap();
    let resumed = StreamVerifier::resume(
        cursor.clone(),
        &bytes[cursor.offset() as usize..],
        &f.tracker,
    )
    .with_transaction_work_budget(Some(167));
    assert_stream(&f, finish(resumed));
}

#[tokio::test]
async fn each_transaction_gets_its_own_total_including_unproven_ancestors_519() {
    let mut f = Fixture::new();
    let ancestor = f.tx.clone();
    let mut root = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(ancestor.clone(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    root.add_input(input).unwrap();
    root.add_output(TransactionOutput::new(
        800,
        LockingScript::from_asm("OP_1").unwrap(),
    ))
    .unwrap();
    f.tx = root;
    for word in [false, true] {
        assert!(f.whole(budget(Some(165), Some(251)), word).await.unwrap());
        assert_eq!(
            f.whole(budget(Some(165), Some(167)), word)
                .await
                .unwrap_err(),
            Error::TransactionNotJudged {
                txid: Box::new(ancestor.txid()),
                input_index: 1,
                cause: cause()
            }
        );
        let bytes = f.bytes(false);
        let (verdict, total) = f.sync(&bytes, budget(Some(165), Some(251)), word);
        assert!(verdict.is_valid());
        assert_eq!(total, 2);
    }
}

#[tokio::test]
async fn proven_and_structure_only_transactions_still_spend_no_work_519() {
    let mut f = Fixture::new();
    f.tx.merkle_path = Some(MerklePath::from_coinbase_txid(f.tx.txid(), 800_001));
    f.tracker.add_root(800_001, f.tx.id());
    for word in [false, true] {
        assert!(f.whole(budget(Some(0), Some(0)), word).await.unwrap());
        let bytes = f.bytes(false);
        let (verdict, total) = f.sync(&bytes, budget(Some(0), Some(0)), word);
        assert!(verdict.is_valid());
        assert_eq!(total, 0);
    }
    let f = Fixture::new();
    let bytes = f.bytes(false);
    let reader = StreamVerifier::structure_only(bytes.as_slice(), &f.tracker, None)
        .with_work_budget(Some(0))
        .with_transaction_work_budget(Some(0));
    let (verdict, total) = finish(reader);
    assert!(verdict.is_valid());
    assert_eq!(total, 0);
}

#[test]
fn the_cause_keeps_the_error_size_and_the_existing_display_words_519() {
    #[cfg(target_pointer_width = "64")]
    {
        assert_eq!(size_of::<NotJudgedCause>(), 24);
        assert_eq!(size_of::<Error>(), 56);
    }
    assert_eq!(
        budget(Some(68), Some(70)),
        WorkBudget::new()
            .with_per_input(Some(68))
            .with_per_transaction(Some(70))
    );
    let refusal = SpendRefusal::NotJudged {
        input: 1,
        cause: cause(),
    };
    assert_eq!(
        refusal.to_string(),
        "input 1 not judged: exceeded transaction work budget 167 units after 206 units of work."
    );
    println!(
        "size_of: NotJudgedCause = {}, Error = {}",
        size_of::<NotJudgedCause>(),
        size_of::<Error>()
    );
}

#[test]
fn a_new_work_budget_matches_the_unbounded_default_527() {
    let budget = WorkBudget::new();
    assert_eq!(budget, WorkBudget::default());
    assert_eq!(budget.per_input, None);
    assert_eq!(budget.per_transaction, None);
}

#[test]
fn work_budget_field_setters_keep_both_bounds_readable_527() {
    let budget = WorkBudget::new()
        .with_per_input(Some(68))
        .with_per_transaction(Some(70));
    let WorkBudget {
        per_input,
        per_transaction,
        ..
    } = budget;
    assert_eq!(per_input, Some(68));
    assert_eq!(per_transaction, Some(70));
    assert_eq!(
        budget.with_per_input(None).with_per_transaction(None),
        WorkBudget::new()
    );
}

#[test]
fn work_budget_construction_and_both_field_setters_are_const_527() {
    const B: WorkBudget = WorkBudget::new().with_per_input(Some(1));
    const BOTH: WorkBudget = B.with_per_transaction(Some(2));
    assert_eq!(B.per_input, Some(1));
    assert_eq!(B.per_transaction, None);
    assert_eq!(BOTH.per_input, Some(1));
    assert_eq!(BOTH.per_transaction, Some(2));
}

#[tokio::test]
async fn a_host_charging_its_own_inputs_answers_the_verifiers_cause_567() {
    let f = Fixture::new();
    let policy = budget(Some(165), Some(167));
    // The host's path: each input's work, charged by hand in input order.
    let mut total = 0;
    let host = [165, 41, 45]
        .into_iter()
        .enumerate()
        .find_map(|(vin, work)| policy.charge(&mut total, vin as u32, work).err())
        .unwrap();
    assert_eq!(host, cause());
    assert_eq!(total, 206);
    // The verifiers' paths, over inputs that spend the same work.
    let Error::TransactionNotJudged { cause: whole, .. } =
        f.whole(policy, false).await.unwrap_err()
    else {
        panic!("expected a transaction work refusal");
    };
    assert_eq!(whole, host);
    let (verdict, spent) = f.sync(&f.bytes(false), policy, false);
    assert_eq!(spent, total);
    assert!(matches!(verdict, Verdict::NotJudged { cause, .. } if cause == host));
}

/// The ancestor of 68 + 6 + 8 units under a root of 1 unit, both unproven.
fn rooted() -> (Fixture, Transaction) {
    let mut f = Fixture::new();
    let ancestor = f.tx.clone();
    let mut root = Transaction::new();
    let mut input = TransactionInput::with_source_transaction(ancestor.clone(), 0);
    input.set_unlocking_script(UnlockingScript::new());
    root.add_input(input).unwrap();
    root.add_output(TransactionOutput::new(
        800,
        LockingScript::from_asm("OP_1").unwrap(),
    ))
    .unwrap();
    f.tx = root;
    (f, ancestor)
}

fn stream_cause(input: u32, limit: u64, total: u64) -> NotJudgedCause {
    NotJudgedCause::StreamWorkBudgetExceeded {
        input,
        limit,
        total,
    }
}

/// Both stream verifiers under a per-transaction bound of 82 and `stream`:
/// each one's verdict, transaction total and stream total.
async fn streams(f: &Fixture, bytes: &[u8], stream: Option<u64>) -> [(Verdict, u64, u64); 2] {
    let mut sync = StreamVerifier::new(bytes, &f.tracker, None)
        .with_transaction_work_budget(Some(251))
        .with_stream_work_budget(stream);
    let verdict = loop {
        if let Progress::Verdict(verdict) = sync.step().unwrap() {
            break verdict;
        }
    };
    let sync = (verdict, sync.work_spent(), sync.stream_work_spent());
    let mut asynchronous = AsyncStreamVerifier::new(None)
        .with_transaction_work_budget(Some(251))
        .with_stream_work_budget(stream);
    let verdict = asynchronous
        .run(&mut Chunk(Some(bytes.to_vec())), &f.tracker)
        .await
        .unwrap();
    let total = asynchronous.work_spent();
    [sync, (verdict, total, asynchronous.stream_work_spent())]
}

fn assert_stream_refused(f: &Fixture, verdict: &Verdict, input: u32, total: u64) {
    match verdict {
        Verdict::NotJudged {
            txid,
            input: at,
            cause,
            ..
        } => {
            assert_eq!((*txid, *at), (f.tx.hash(), input));
            assert_eq!(*cause, stream_cause(input, 251, total));
            assert_eq!(verdict.work_spent(), None);
        }
        other => panic!("expected a stream work refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn transactions_each_under_their_bound_cross_the_stream_bound_1724() {
    let (f, ancestor) = rooted();
    for deferred in [false, true] {
        let bytes = f.bytes(deferred);
        // Each transaction within its own bound of 251; the stream's sum 253.
        for (verdict, total, stream) in streams(&f, &bytes, Some(251)).await {
            assert_stream_refused(&f, &verdict, 0, 253);
            assert_eq!((total, stream), (2, 253));
        }
        // The reader is the sum of the transactions' totals, at 253 accepted.
        for bound in [Some(253), None] {
            for (verdict, total, stream) in streams(&f, &bytes, bound).await {
                assert!(verdict.is_valid(), "{verdict:?}");
                assert_eq!((total, stream), (2, 251 + 2));
            }
        }
    }
    // The whole walk judges the root first: the ancestor's last input crosses.
    for word in [false, true] {
        let work = budget(None, Some(251)).with_per_stream(Some(251));
        let error = f.whole(work, word).await.unwrap_err();
        assert_eq!(
            error,
            Error::TransactionNotJudged {
                txid: Box::new(ancestor.txid()),
                input_index: 2,
                cause: stream_cause(2, 251, 253),
            }
        );
        assert_eq!(error.to_string(), format!(
            "transaction {} input 2 not judged: exceeded stream work budget 251 units after 253 units of work.", ancestor.id(),
        ));
        assert!(f
            .whole(work.with_per_stream(Some(253)), word)
            .await
            .unwrap());
    }
}

#[tokio::test]
async fn the_stream_refusal_comes_before_the_next_inputs_work_1724() {
    let f = Fixture::new();
    let bytes = f.bytes(false);
    let mut reader =
        StreamVerifier::new(bytes.as_slice(), &f.tracker, None).with_stream_work_budget(Some(167));
    let verdict = loop {
        if let Progress::Verdict(verdict) = reader.step().unwrap() {
            break verdict;
        }
    };
    // 165 + 41 crosses 167 at input 1; input 2's 45 units never run.
    assert!(matches!(verdict, Verdict::NotJudged { input: 1, cause, .. }
        if cause == stream_cause(1, 167, 206)));
    assert_eq!(
        (reader.work_spent(), reader.stream_work_spent()),
        (206, 206)
    );
    let Error::TransactionNotJudged { cause, .. } = f
        .whole(WorkBudget::new().with_per_stream(Some(167)), false)
        .await
        .unwrap_err()
    else {
        panic!("expected a stream work refusal");
    };
    assert_eq!(cause, stream_cause(1, 167, 206));
}

#[tokio::test]
async fn the_stream_total_survives_a_pause_and_both_resume_paths_1724() {
    let (f, _) = rooted();
    let bytes = f.bytes(false);
    // A pause inside the ancestor after its first input, and one between the
    // ancestor and the root.
    for reached in [165, 251] {
        let mut reader = StreamVerifier::new(bytes.as_slice(), &f.tracker, None)
            .with_transaction_work_budget(Some(251));
        // A verdict ends the walk too, so a reader that never reaches the
        // total fails the assertion below instead of stepping forever.
        while reader.stream_work_spent() < reached {
            match reader.step_until(&mut || reached == 165).unwrap() {
                Timed::Paused | Timed::Progress(Progress::Verdict(_)) => break,
                Timed::Progress(_) => {}
            }
        }
        assert_eq!(reader.stream_work_spent(), reached);
        let saved = reader.cursor();
        let encoded = saved.to_binary();
        for cursor in [saved, Cursor::from_binary(&encoded).unwrap()] {
            let rest = &bytes[cursor.offset() as usize..];
            let resumed = StreamVerifier::resume(cursor.clone(), rest, &f.tracker)
                .with_transaction_work_budget(Some(251))
                .with_stream_work_budget(Some(251));
            assert_eq!(resumed.stream_work_spent(), reached);
            let mut resumed = resumed;
            let verdict = loop {
                if let Progress::Verdict(verdict) = resumed.step().unwrap() {
                    break verdict;
                }
            };
            assert_stream_refused(&f, &verdict, 0, 253);
            let mut asynchronous = AsyncStreamVerifier::resume(cursor.clone())
                .with_transaction_work_budget(Some(251))
                .with_stream_work_budget(Some(251));
            let verdict = asynchronous
                .run(&mut Chunk(Some(rest.to_vec())), &f.tracker)
                .await
                .unwrap();
            assert_stream_refused(&f, &verdict, 0, 253);
            assert_eq!(asynchronous.stream_work_spent(), 253);
            // The policy is not cursor state: a resume that sets no stream
            // bound judges the stream.
            let unbounded = AsyncStreamVerifier::resume(cursor)
                .with_transaction_work_budget(Some(251))
                .run(&mut Chunk(Some(rest.to_vec())), &f.tracker)
                .await
                .unwrap();
            assert!(unbounded.is_valid());
        }
    }
}

#[test]
fn a_stream_bound_is_const_readable_and_named_in_its_words_1724() {
    const STREAM: WorkBudget = WorkBudget::new().with_per_stream(Some(3));
    assert_eq!(STREAM.per_stream, Some(3));
    assert_eq!(WorkBudget::new().per_stream, None);
    assert_eq!(STREAM.with_per_stream(None), WorkBudget::default());
    let refusal = SpendRefusal::NotJudged {
        input: 0,
        cause: stream_cause(0, 251, 253),
    };
    assert_eq!(
        refusal.to_string(),
        "input 0 not judged: exceeded stream work budget 251 units after 253 units of work."
    );
}

/// The rooted stream's cursor between the ancestor and the root: its bytes,
/// and where its work presence byte stands (bit 0 the ancestor's hash and
/// total, bit 1 the stream's total, no pause after them).
fn between() -> (Vec<u8>, usize) {
    let (f, _) = rooted();
    let bytes = f.bytes(false);
    let mut reader = StreamVerifier::new(bytes.as_slice(), &f.tracker, None)
        .with_transaction_work_budget(Some(251));
    while reader.stream_work_spent() < 251 {
        if let Timed::Progress(Progress::Verdict(verdict)) =
            reader.step_until(&mut || false).unwrap()
        {
            panic!("the stream ended at {verdict:?} before 251 units");
        }
    }
    let cursor = reader.cursor();
    assert_eq!(cursor.input_reached(), None);
    let encoded = cursor.to_binary();
    let at = encoded.len() - 8 - 8 - 32 - 1;
    assert_eq!(encoded[at], 3, "bit 0 and bit 1 at their place");
    assert_eq!(encoded[encoded.len() - 8..], 251u64.to_le_bytes());
    (encoded, at)
}

fn not_a_cursor(what: &str) -> Error {
    Error::BeefError(format!("not a cursor: {what}"))
}

#[test]
fn a_stream_bit_carrying_a_zero_total_is_refused_1724() {
    let (encoded, _) = between();
    let mut zero = encoded.clone();
    let stream_at = zero.len() - 8;
    zero[stream_at..].copy_from_slice(&0u64.to_le_bytes());
    // The writer sets bit 1 only for a nonzero total: one stored form, one reading.
    assert_eq!(
        Cursor::from_binary(&zero).unwrap_err(),
        not_a_cursor("a stream work total")
    );
    assert_eq!(Cursor::from_binary(&encoded).unwrap().to_binary(), encoded);
}

#[test]
fn a_work_presence_bit_this_version_does_not_know_is_refused_1724() {
    let (encoded, at) = between();
    for presence in 4..=u8::MAX {
        let mut changed = encoded.clone();
        changed[at] = presence;
        assert_eq!(
            Cursor::from_binary(&changed).unwrap_err(),
            not_a_cursor("a metered work presence byte"),
            "presence {presence}"
        );
    }
}

#[test]
fn a_work_value_present_with_its_bit_clear_is_refused_1724() {
    let (encoded, at) = between();
    // Bit 1 clear with the stream's total left: the 8 bytes are read as a pause.
    // Bit 0 clear with the hash and total left: 40 bytes before the stream's.
    // Both clear: 48 bytes no bit names.
    for presence in [1, 2, 0] {
        let mut changed = encoded.clone();
        changed[at] = presence;
        assert!(
            Cursor::from_binary(&changed).is_err(),
            "presence {presence} read"
        );
    }
    // A paused cursor with bit 0 alone (the release before's, below): bit 1
    // set with no stream value takes eight of the pause's 45 bytes.
    let paused = parent_cursor();
    let at = paused.len() - 45 - 8 - 32 - 1;
    assert_eq!((paused[at], paused[at + 41]), (1, 1));
    let mut changed = paused;
    changed[at] = 3;
    assert!(Cursor::from_binary(&changed).is_err());
}

#[test]
fn bytes_after_the_last_work_value_are_refused_1724() {
    let (encoded, _) = between();
    for tail in [&[0u8][..], &[1], &82u64.to_le_bytes(), &[1; 44], &[1; 46]] {
        let mut changed = encoded.clone();
        changed.extend_from_slice(tail);
        assert!(
            Cursor::from_binary(&changed).is_err(),
            "{} bytes after read",
            tail.len()
        );
    }
}

/// A cursor the release before #1724 (0.9.13, `4ada5a1f8`) wrote for this
/// file's fixture paused at input 1 under a 68-unit input bound and a 70-unit
/// transaction bound: its work presence byte 1, the hash and 68 units after
/// it, then the pause. Made by that commit's own `Cursor::to_binary`, built in
/// a scratch copy of it (`git archive 4ada5a1f8`) and printed as hex by a test
/// running the steps of `charged_work_survives_pauses_and_both_cursor_resume_paths_519`.
const PARENT_CURSOR: &str = concat!(
    "42534336010088000000000000000200000000000000020200beef00000000000000000001",
    "000000000000000200000000000000920000000000000001352c980896e73ef8f9f14a81d7",
    "79869bbbe961d27ee88e1dc72c80cfe860864931000000000000005700000000000000010000",
    "000000000000000100350c0000000000352c980896e73ef8f9f14a81d779869bbbe961d27ee8",
    "8e1dc72c80cfe860864901352c980896e73ef8f9f14a81d779869bbbe961d27ee88e1dc72c80",
    "cfe860864900000000000000000001352c980896e73ef8f9f14a81d779869bbbe961d27ee88e",
    "1dc72c80cfe8608649310000000000000002000301e80300000000000003a8755101e8030000",
    "0000000003a8755101e80300000000000003a87551010000000000000000000001208b4def1b",
    "9423c8688af0089dc72b6cee74dc756d7a3cb4cd50c8b201a96bf84400000000000000018900",
    "000000000000208b4def1b9423c8688af0089dc72b6cee74dc756d7a3cb4cd50c8b201a96bf8",
    "01000000",
);

fn parent_cursor() -> Vec<u8> {
    let stored: Vec<u8> = (0..PARENT_CURSOR.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&PARENT_CURSOR[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(stored.len(), 382);
    stored
}

#[tokio::test]
async fn a_cursor_the_release_before_wrote_resumes_as_before_1724() {
    let f = Fixture::new();
    let bytes = f.bytes(false);
    let stored = parent_cursor();
    let cursor = Cursor::from_binary(&stored).unwrap();
    // No stream work recorded: this version writes the same bytes back.
    assert_eq!(cursor.to_binary(), stored);
    assert_eq!(cursor.input_reached(), Some(1));
    let rest = &bytes[cursor.offset() as usize..];
    // The stored prefix carries the work the release before charged (input 0 at
    // 68, before stack writes were counted); the inputs this version runs after
    // the resume are charged the new way, so the two accountings meet at the
    // cursor. The old 68 plus input 1's new 41 crosses the 70-unit transaction
    // bound at input 1, total 109, where a fresh run of the same bytes crosses
    // at 206 (the migration note records this resume boundary).
    let crossed = |result: (Verdict, u64)| {
        assert_eq!(result.1, 109);
        match result.0 {
            Verdict::NotJudged {
                txid, input, cause, ..
            } => {
                assert_eq!((txid, input), (f.tx.hash(), 1));
                assert_eq!(
                    cause,
                    NotJudgedCause::TransactionWorkBudgetExceeded {
                        input: 1,
                        limit: 70,
                        total: 109,
                    }
                );
            }
            other => panic!("expected a transaction work refusal, got {other:?}"),
        }
    };
    let resumed = StreamVerifier::resume(cursor.clone(), rest, &f.tracker)
        .with_work_budget(Some(68))
        .with_transaction_work_budget(Some(70));
    assert_eq!((resumed.work_spent(), resumed.stream_work_spent()), (68, 0));
    crossed(finish(resumed));
    let mut asynchronous = AsyncStreamVerifier::resume(cursor)
        .with_work_budget(Some(68))
        .with_transaction_work_budget(Some(70));
    let verdict = asynchronous
        .run(&mut Chunk(Some(rest.to_vec())), &f.tracker)
        .await
        .unwrap();
    crossed((verdict, asynchronous.work_spent()));
}
