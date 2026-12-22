//! A caller tells a decline ("not judged here") from a verdict by type, with
//! no word of an error's text read: [`Error::is_decline`] answers `true` for
//! every resource or scope decline, and the 0.8 line's default script memory
//! budget has a name, [`LEGACY_DEFAULT_MEMORY_LIMIT`], so a caller passes that
//! figure with no number written by hand. Passed here it bounds what the
//! stacks hold, as 0.8.17's default did, and also a single step's working
//! memory, which 0.8.17 asked of the allocator alone: the two directions each
//! have a test below.
//!
//! Every fixture is built by this crate's own writers. The shape of the
//! memory decline is #38's (`tests/transaction_verify_budget_331.rs`): a child
//! of a proven parent pushes 1,000,000 bytes and the parent's lock `OP_DUP`s
//! it 32 times, so the 33rd copy passes 32,000,000 bytes.
#![cfg(feature = "overlay")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use std::collections::HashMap;

use bsv_rs::script::op::{OP_DROP, OP_DUP};
use bsv_rs::script::{LockingScript, Script, UnlockingScript, LEGACY_DEFAULT_MEMORY_LIMIT};
use bsv_rs::transaction::beef_stream::SpendRefusal;
use bsv_rs::transaction::{
    Beef, BeefParseBudget, HeaderRefusal, MerklePath, MockChainTracker, StreamVerifier,
    Transaction, TransactionInput, TransactionOutput, Verdict,
};
use bsv_rs::Error;

const HEIGHT: u32 = 800_000;

/// The parent locked by 32 `OP_DUP`s and 32 `OP_DROP`s, proven at `HEIGHT`,
/// and a child spending its output 0 with a push of 1,000,000 bytes.
fn the_38_shape() -> Transaction {
    let mut lock = vec![OP_DUP; 32];
    lock.extend(std::iter::repeat_n(OP_DROP, 32));
    let mut parent = Transaction::new();
    let mut funding = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    funding.unlocking_script = Some(UnlockingScript::new());
    parent.inputs_mut().push(funding);
    parent.outputs_mut().push(TransactionOutput::new(
        1_000,
        LockingScript::from_binary(&lock).unwrap(),
    ));
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));

    let mut unlock = Script::new();
    unlock.write_bin(&vec![0x01; 1_000_000]);
    let mut input = TransactionInput::new(parent.txid(), 0);
    input.unlocking_script = Some(UnlockingScript::from_script(unlock));
    input.source_transaction = Some(Box::new(parent));
    let mut child = Transaction::new();
    child.inputs_mut().push(input);
    child.outputs_mut().push(TransactionOutput::new(
        900,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ));
    child
}

fn verify(tx: &Transaction, memory_limit: Option<usize>) -> Result<bool, Error> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(tx.verify(
            &MockChainTracker::always_valid(HEIGHT + 100),
            None,
            memory_limit,
        ))
}

/// The named figure is the 0.8 line's: passed to `Transaction::verify`, the
/// script that line declined by default is declined again, as a decline by
/// type; with no budget it verifies, as in the reference's default.
#[test]
fn the_legacy_default_memory_limit_declines_what_the_0_8_line_declined() {
    assert_eq!(LEGACY_DEFAULT_MEMORY_LIMIT, 32_000_000);
    let tx = the_38_shape();
    assert_eq!(verify(&tx, None), Ok(true));
    let err = verify(&tx, Some(LEGACY_DEFAULT_MEMORY_LIMIT)).unwrap_err();
    assert!(
        matches!(err, Error::ScriptEvaluationDeclined { input_index: 0, .. }),
        "{err:?}"
    );
    assert!(err.is_decline());
}

/// The streaming reader under the named figure declines the same input, a
/// typed `SpendRefusal::Resource` in its verdict.
#[test]
fn the_streaming_reader_under_the_legacy_figure_declines_by_type() {
    let tx = the_38_shape();
    let parent = tx.inputs()[0].source_transaction.as_ref().unwrap();
    let headers = HashMap::from([(u64::from(HEIGHT), parent.hash())]);
    let beef = tx.to_beef(false).unwrap();
    let mut reader = StreamVerifier::new(beef.as_slice(), &headers, None);
    reader.set_memory_limit(Some(LEGACY_DEFAULT_MEMORY_LIMIT));
    let verdict = reader.run().unwrap();
    assert!(
        matches!(
            verdict,
            Verdict::SpendRefused {
                why: SpendRefusal::Resource(_),
                ..
            }
        ),
        "{verdict:?}"
    );
}

/// A proven parent locked by `OP_ADD OP_DROP OP_1` and a child spending it
/// with two pushes of 9,000,000 bytes each: the stacks hold 18,000,000 bytes,
/// under the figure, and `OP_ADD`'s step holds a multiple of that.
fn an_add_of_two_9_mb_operands() -> Transaction {
    use bsv_rs::script::op::{OP_1, OP_ADD};
    let mut parent = Transaction::new();
    let mut funding = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    funding.unlocking_script = Some(UnlockingScript::new());
    parent.inputs_mut().push(funding);
    parent.outputs_mut().push(TransactionOutput::new(
        1_000,
        LockingScript::from_binary(&[OP_ADD, OP_DROP, OP_1]).unwrap(),
    ));
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), HEIGHT));

    let mut unlock = Script::new();
    unlock.write_bin(&vec![0x01; 9_000_000]);
    unlock.write_bin(&vec![0x01; 9_000_000]);
    let mut input = TransactionInput::new(parent.txid(), 0);
    input.unlocking_script = Some(UnlockingScript::from_script(unlock));
    input.source_transaction = Some(Box::new(parent));
    let mut child = Transaction::new();
    child.inputs_mut().push(input);
    child.outputs_mut().push(TransactionOutput::new(
        900,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ));
    child
}

/// The named figure does not give the 0.8 line's answer on every script: it
/// also bounds a step's working memory, which 0.8.17 asked of the allocator
/// alone (`src/script/spend/arithmetic_room.rs:78-91` at `v0.8.17`), so an
/// `OP_ADD` of two 9,000,000-byte operands, judged by 0.8.17 under its
/// default, is declined here under the figure, by type, and verifies with no
/// budget.
#[test]
fn the_legacy_figure_also_bounds_a_step_the_0_8_line_left_to_the_allocator() {
    use bsv_rs::script::ScriptResource;
    let tx = an_add_of_two_9_mb_operands();
    assert_eq!(verify(&tx, None), Ok(true));
    let err = verify(&tx, Some(LEGACY_DEFAULT_MEMORY_LIMIT)).unwrap_err();
    match &err {
        Error::ScriptEvaluationDeclined {
            input_index: 0,
            limit,
        } => {
            assert_eq!(limit.resource, ScriptResource::Stack, "{err:?}");
            assert_eq!(limit.limit, 32_000_000, "{err:?}");
        }
        other => panic!("not a decline of the step: {other:?}"),
    }
    assert!(err.is_decline());
}

/// A raw transaction of 200 outputs, written by this crate.
fn raw_transaction() -> Transaction {
    let mut tx = Transaction::new();
    tx.add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    for _ in 0..200 {
        tx.add_output(TransactionOutput::new(1, LockingScript::new()))
            .unwrap();
    }
    tx
}

/// Every door that takes a parse budget refuses a raw transaction past it as
/// `Error::BeefResourceLimit`, a decline by type: `is_decline` answers `true`
/// at each, with no word of the text read. The text is written to standard
/// output for the record (`--nocapture`).
#[test]
fn a_raw_transaction_past_the_parse_budget_is_a_decline_at_every_door() {
    let tx = raw_transaction();
    let raw = tx.to_binary();
    let mut beef = Beef::new();
    beef.merge_raw_tx(raw.clone(), None).unwrap();
    let beef_bytes = beef.to_binary().unwrap();
    let atomic = beef.to_binary_atomic(tx.txid()).unwrap();
    let budget = BeefParseBudget::per_parse_bytes(Some(64));

    let answers: Vec<(&str, Error)> = vec![
        (
            "Transaction::from_binary_with_parse_budget",
            Transaction::from_binary_with_parse_budget(&raw, &budget).unwrap_err(),
        ),
        (
            "Beef::from_binary_with_parse_budget",
            Beef::from_binary_with_parse_budget(&beef_bytes, &budget).unwrap_err(),
        ),
        (
            "Transaction::from_beef_with_parse_budget",
            Transaction::from_beef_with_parse_budget(&beef_bytes, Some(tx.txid()), &budget)
                .unwrap_err(),
        ),
        (
            "Transaction::from_atomic_beef_with_parse_budget",
            Transaction::from_atomic_beef_with_parse_budget(&atomic, &budget).unwrap_err(),
        ),
        (
            "Transaction::from_beef_subject_with_budget",
            Transaction::from_beef_subject_with_budget(&beef_bytes, Some(tx.txid()), &budget)
                .unwrap_err(),
        ),
    ];
    for (door, err) in answers {
        println!("{door}\t{err:?}\t{err}");
        assert!(
            matches!(err, Error::BeefResourceLimit(_)),
            "{door}: {err:?}"
        );
        assert!(err.is_decline(), "{door}");
    }
    // Under no budget the same bytes read at every door.
    let none = BeefParseBudget::unbounded();
    assert!(Transaction::from_binary_with_parse_budget(&raw, &none).is_ok());
    assert!(Beef::from_binary_with_parse_budget(&beef_bytes, &none).is_ok());
}

/// A verdict is never a decline: a malformed raw transaction answers `false`.
#[test]
fn a_malformed_raw_transaction_is_not_a_decline() {
    let err = Transaction::from_binary(&[0x01, 0x00]).unwrap_err();
    assert!(!err.is_decline(), "{err:?}");
    let err = Beef::from_binary(&[0x00; 4]).unwrap_err();
    assert!(!err.is_decline(), "{err:?}");
}

/// The six decline variants answer `true` and a verdict's variant `false`,
/// each built here as a caller receives it.
#[test]
fn every_decline_variant_answers_true_and_a_verdict_false() {
    use bsv_rs::script::{NotJudgedCause, ScriptResource, ScriptResourceLimit};
    let limit = ScriptResourceLimit::new(ScriptResource::Stack, 10, 11);
    let declines = [
        Error::ScriptResourceLimit(limit),
        Error::ScriptEvaluationDeclined {
            input_index: 0,
            limit,
        },
        Error::BeefResourceLimit("budget".into()),
        Error::BeefElementResourceLimit("budget".into()),
        Error::OverlayResourceLimit("maxOutputs".into()),
        Error::TransactionNotJudged {
            txid: Box::new("11".repeat(32).parse().unwrap()),
            input_index: 0,
            cause: NotJudgedCause::WorkBudgetExceeded {
                input: 0,
                budget: 1,
                work_done: 1,
            },
        },
    ];
    for e in &declines {
        assert!(e.is_decline(), "{e:?}");
    }
    for e in [
        Error::BeefError("bad".into()),
        Error::TransactionError("bad".into()),
        Error::ScriptExecutionError("bad".into()),
        Error::OverlayError("bad".into()),
        // A header window judged the header (#93): a refusal, not a budget.
        Error::HeaderRefused(HeaderRefusal::HeightHeld { height: 1 }),
        Error::HeaderRefused(HeaderRefusal::DoesNotLink {
            height: 2,
            neighbour: 1,
        }),
    ] {
        assert!(!e.is_decline(), "{e:?}");
    }
}

/// The failures a reader could take for a decline answer `false` by name: a
/// transport fault of each class, a busy wallet, a failed way to the wallet, a
/// transport-family wallet fault, an overlay with no host or no broadcast
/// taken, and an auth transport's error. Each is a failure of the way or of a
/// service, where something may be retried; none says a door stopped at its
/// own budget or scope with nothing judged.
#[test]
fn a_transport_or_wait_failure_is_not_a_decline() {
    use bsv_rs::{TransportFault, WalletFault, WalletFaultFamily};
    #[cfg_attr(not(feature = "auth"), allow(unused_mut))] // pushed to under `auth` alone
    let mut near = vec![
        Error::TransportFault {
            fault: TransportFault::NeverSent,
            status: None,
            detail: "x".into(),
        },
        Error::TransportFault {
            fault: TransportFault::MayHaveBeenReceived,
            status: Some(504),
            detail: "timed out".into(),
        },
        Error::TransportFault {
            fault: TransportFault::RateLimited {
                retry_after_ms: Some(1_000),
            },
            status: Some(429),
            detail: "x".into(),
        },
        Error::WalletBusy {
            detail: "x".into(),
            retry_after_ms: None,
        },
        Error::WalletTransport {
            status: Some(503),
            detail: "x".into(),
            retry_after_ms: None,
        },
        Error::WalletFault(WalletFault::new(WalletFaultFamily::Transport, "x")),
        Error::NoHostsFound("x".into()),
        Error::OverlayBroadcastFailed("x".into()),
    ];
    #[cfg(feature = "auth")]
    near.push(Error::TransportError("x".into()));
    // A paid request that gave up with its payment handed back (#1060).
    #[cfg(feature = "auth")]
    near.push(Error::PaymentUnresolved(Box::new(
        bsv_rs::UnresolvedPayment::new(None, String::new(), String::new()),
    )));
    for e in &near {
        assert!(!e.is_decline(), "{e:?}");
    }
}

/// The streaming reader's refusal reads a decline by type the same way:
/// `Resource` and `NotJudged` answer `true`, every verdict `false`.
#[test]
fn a_spend_refusal_reads_a_decline_by_type() {
    use bsv_rs::script::{NotJudgedCause, ScriptResource, ScriptResourceLimit};
    let declines = [
        SpendRefusal::Resource(ScriptResourceLimit::new(ScriptResource::Stack, 10, 11)),
        SpendRefusal::NotJudged {
            input: 0,
            cause: NotJudgedCause::WorkBudgetExceeded {
                input: 0,
                budget: 1,
                work_done: 1,
            },
        },
    ];
    for r in &declines {
        assert!(r.is_decline(), "{r:?}");
    }
    for r in [
        SpendRefusal::ParentIsTxidOnly,
        SpendRefusal::OutputNotAvailable { vout: 0 },
        SpendRefusal::Script("bad".into()),
        SpendRefusal::CreatesValue,
        SpendRefusal::InputValueOutOfRange,
        SpendRefusal::P2shOutput { vout: 0 },
        SpendRefusal::NonFinal { lock_time: 1 },
        SpendRefusal::PrematureCoinbase { height: 1 },
    ] {
        assert!(!r.is_decline(), "{r:?}");
    }
}
