//! #816: the default mode's push-only rule, the reference's default's.
//!
//! Without a flag word this crate requires a push-only unlocking script at a
//! version of 1 or below alone (`src/script/spend/mod.rs`, `Spend::new`'s
//! `require_push_only`, the check at the head of `Spend::validate`), as the
//! reference's default mode does (`ts-stack@edf6e03` `Spend.ts:319-321`,
//! `#isRelaxed()` is `transactionVersion > 1` on the number `readUInt32LE`
//! reads; `:365-369`, `#shouldEnforceSigPushOnly()` is `!this.#isRelaxed()`
//! without flags; the check at `:2059-2063`), and as the node does under
//! Chronicle at a non-malleable version (bitcoin-sv v1.2.2
//! `interpreter.cpp:2321-2334`: `(IsGenesis && !IsChronicle) || (IsChronicle
//! && !IsMalleableTxnVersion)`). Until the owner's word of 2026-11-09 23:5xZ
//! ("yeah relax it") this crate refused at every version; the stated lane's
//! divergent cells (`<sig> OP_DUP OP_DROP` and `OP_1 OP_DROP <sig>` at
//! version 2, refused by `Spend`, `Transaction::verify` and the streaming
//! reader) now agree with the recording.
//!
//! These tests pin both sides against
//! `vectors/script_push_only_default_816.json` (`support/script_push_only_default_816.mjs`,
//! Node v22.18.0): the 24-case grid and the default mode's version edges
//! (0 strict; 2^31 and 2^32 - 1 relaxed, the version read unsigned).
//!
//! The issue's comment of 2026-11-10 (two paths of the relaxed rule with no
//! test) is closed by the last three tests: the two-pass and asynchronous
//! stream readers on the same BEEFs, and an unproven ancestor that is not the
//! subject, judged through `judge_input` at
//! `src/transaction/beef_stream/spends.rs` by the three stream doors and by
//! `Transaction::verify`. They pin landed behaviour: their RED is the tip
//! with `&& !relaxed_by_default(transaction_version)` removed from
//! `Spend::new` (`docs/lanes/fix-816.md`).
//!
//! The issue's comment on the stream inputs those pins leave is closed by the
//! tests after them (`docs/lanes/bkt-816.md`): a BEEF written child ahead of
//! parent (the held entry keeps its version), V2 and Atomic framing, a later
//! input that is not push-only, a reading resumed from every cursor (between
//! elements and between two inputs), and a word through `with_chain_params`.
//! The three stream doors share one judge site, so each is a driver's pin of
//! landed behaviour, RED under the same removal.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use bsv_rs::block::ChainParams;
use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptFlags, Spend, SpendParams, UnlockingScript,
};
use bsv_rs::transaction::beef_stream::{
    verify_stream, verify_stream_async, verify_stream_two_pass,
    verify_stream_two_pass_with_chain_params, AsyncByteSource, AsyncStreamVerifier, ChainTip,
    Cursor, Progress, SpendRefusal, StreamVerifier, Timed, Verdict,
};
use bsv_rs::transaction::{
    MerklePath, MockChainTracker, Transaction, TransactionInput, TransactionOutput,
};
use bsv_rs::Error;
use serde::Deserialize;

/// This crate's words for the refusal: the reference's sentence.
const REFUSAL: &str = "Unlocking scripts can only contain push operations, and no other opcodes.";

#[derive(Deserialize)]
struct Recording {
    reference: String,
    node: String,
    cases: Vec<Case>,
    version_edges: Vec<Case>,
}

#[derive(Clone, Deserialize)]
struct Case {
    mode: String,
    /// The reference's number: the four bytes read unsigned.
    version: u32,
    unlock_name: String,
    unlock: String,
    lock: String,
    push_only: bool,
    valid: Option<bool>,
    error: Option<String>,
}

impl Case {
    /// The reference's verdict: `Ok(true)` or its error words, the
    /// `Script evaluation error: ` prefix removed.
    fn reference(&self) -> Result<bool, String> {
        match (&self.valid, &self.error) {
            (Some(v), None) => Ok(*v),
            (None, Some(e)) => Err(e
                .strip_prefix("Script evaluation error: ")
                .unwrap()
                .to_string()),
            _ => panic!("a case with no answer"),
        }
    }
}

fn recording() -> Recording {
    let r: Recording =
        serde_json::from_str(include_str!("vectors/script_push_only_default_816.json")).unwrap();
    assert_eq!(
        r.reference,
        "ts-stack@edf6e03dad39bd7bc4fc6e73e64de3a2b6f805c9"
    );
    assert_eq!(r.node, "v22.18.0");
    assert_eq!(r.cases.len(), 24);
    assert_eq!(r.version_edges.len(), 9);
    r
}

fn cases(mode: &str) -> Vec<Case> {
    let c: Vec<_> = recording()
        .cases
        .into_iter()
        .filter(|c| c.mode == mode)
        .collect();
    assert_eq!(c.len(), 6, "{mode}");
    c
}

/// Every default-mode cell: the grid's versions 1 and 2 and the edges.
fn default_cells() -> Vec<Case> {
    let mut c = cases("default");
    c.extend(recording().version_edges);
    assert!(c.iter().all(|c| c.mode == "default"));
    c
}

fn spend(c: &Case) -> Spend {
    Spend::new(SpendParams {
        source_txid: [0; 32],
        source_output_index: 0,
        source_satoshis: 1,
        locking_script: LockingScript::from_hex(&c.lock).unwrap(),
        // The parameter's bits are the wire's four bytes.
        transaction_version: c.version as i32,
        other_inputs: vec![],
        outputs: vec![],
        input_index: 0,
        unlocking_script: UnlockingScript::from_hex(&c.unlock).unwrap(),
        input_sequence: u32::MAX,
        lock_time: 0,
        memory_limit: None,
        work_limit: None,
    })
}

fn verdict(mut s: Spend) -> Result<bool, String> {
    s.validate().map_err(|e| {
        assert!(!e.is_resource_limit());
        e.message
    })
}

/// The reference's default relaxes the rule above version 1 (unsigned).
fn relaxed(c: &Case) -> bool {
    c.version > 1
}

#[test]
fn the_recording_is_the_grid_816() {
    let r = recording();
    for c in r.cases.iter().chain(&r.version_edges) {
        assert_eq!(
            UnlockingScript::from_hex(&c.unlock).unwrap().is_push_only(),
            c.push_only,
            "{}",
            c.unlock_name
        );
    }
    // The reference's default runs both non-push-only scripts above version
    // 1, the version read unsigned, and refuses them at 0 and 1.
    let ran: Vec<_> = default_cells()
        .iter()
        .filter(|c| c.reference() == Ok(true) && !c.push_only)
        .map(|c| (c.version, c.unlock_name.clone()))
        .collect();
    let mut expected = vec![];
    for v in [2u32, 2_147_483_648, 4_294_967_295] {
        expected.push((v, "op1-drop-then-push".to_string()));
        expected.push((v, "push-dup-drop".to_string()));
    }
    let mut ran_sorted = ran;
    ran_sorted.sort();
    expected.sort();
    assert_eq!(ran_sorted, expected);
}

/// The default mode, cell by cell, is the reference's default: the push-only
/// script valid at every version; a non-push-only script refused at versions
/// 0 and 1 in the reference's words and run above 1 (2, 2^31, 2^32 - 1).
/// Until #816's relaxing (the owner's word of 2026-11-09 23:5xZ) the cells
/// above 1 were refused here.
#[test]
fn the_default_mode_judges_push_only_as_the_reference_default_816() {
    for c in default_cells() {
        let here = verdict(spend(&c));
        let label = format!("v{} {}", c.version, c.unlock_name);
        assert_eq!(here, c.reference(), "{label}");
        let expected = if c.push_only || relaxed(&c) {
            Ok(true)
        } else {
            Err(REFUSAL.to_string())
        };
        assert_eq!(here, expected, "{label}");
    }
}

/// The switch overrides the derived rule both ways: `true` gives the old
/// refusal above version 1 (this crate's rule until #816's relaxing), `false`
/// runs a non-push-only script at versions 0 and 1.
#[test]
fn the_switch_overrides_the_default_reading_both_ways_816() {
    for c in default_cells().iter().filter(|c| !c.push_only) {
        let label = format!("v{} {}", c.version, c.unlock_name);
        let mut on = spend(c);
        on.set_require_push_only(true);
        assert_eq!(verdict(on), Err(REFUSAL.to_string()), "{label}");
        let mut off = spend(c);
        off.set_require_push_only(false);
        assert_eq!(verdict(off), Ok(true), "{label}");
    }
}

/// Under the node's words: before Chronicle (`SIGPUSHONLY` with `GENESIS`)
/// push-only at both versions; under Chronicle at version 1 alone. Each cell
/// is the reference's under its explicit flags of the same reading
/// (`SIGPUSHONLY` alone, `SIGPUSHONLY,CHRONICLE`).
#[test]
fn the_words_require_push_only_as_the_node_does_816() {
    for (era, mode) in [
        (ProtocolEra::PostGenesis, "SIGPUSHONLY"),
        (ProtocolEra::PostChronicle, "SIGPUSHONLY,CHRONICLE"),
    ] {
        for (word, name) in [
            (ScriptFlags::block(era), "block"),
            (ScriptFlags::standard(era), "standard"),
        ] {
            assert!(word.contains(ScriptFlags::SIGPUSHONLY));
            for c in cases(mode) {
                let mut s = spend(&c);
                s.set_flags(word);
                let here = verdict(s);
                let label = format!("{name}({era:?}) v{} {}", c.version, c.unlock_name);
                assert_eq!(here, c.reference(), "{label}");
                let runs = c.push_only || (era == ProtocolEra::PostChronicle && c.version > 1);
                let expected = if runs {
                    Ok(true)
                } else {
                    Err(REFUSAL.to_string())
                };
                assert_eq!(here, expected, "{label}");
            }
        }
    }
}

/// The reference's explicit flags without `SIGPUSHONLY` run every cell; no
/// word of this crate lacks the bit (the node's `per_input` carries it), so
/// the recording stands as the reference's alone.
#[test]
fn the_reference_without_sigpushonly_runs_every_cell_816() {
    for c in cases("CHRONICLE") {
        assert_eq!(c.reference(), Ok(true), "v{} {}", c.version, c.unlock_name);
    }
}

/// A proven parent whose output 0 is locked by the grid's lock, and a child
/// at `version` spending it with `unlock`.
fn parent_and_child(version: u32, unlock: &str) -> (Transaction, Transaction, MockChainTracker) {
    let lock = cases("default")[0].lock.clone();
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new("11".repeat(32).parse().unwrap(), 0))
        .unwrap();
    parent.inputs_mut()[0].set_unlocking_script(UnlockingScript::from_hex("51").unwrap());
    parent
        .add_output(TransactionOutput::new(
            1000,
            LockingScript::from_hex(&lock).unwrap(),
        ))
        .unwrap();
    let path = MerklePath::from_coinbase_txid(parent.txid(), 800_000);
    let root = path.compute_root(Some(parent.txid())).unwrap();
    parent.merkle_path = Some(path);
    // Past the offset-0 depth rule (#734).
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(800_000, root.to_string());
    let mut child = Transaction::new();
    child.set_version(version);
    let mut input = TransactionInput::with_source_transaction(parent.clone(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex(unlock).unwrap());
    child.add_input(input).unwrap();
    child
        .add_output(TransactionOutput::new(
            900,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    (parent, child, tracker)
}

/// `Transaction::verify` (the default mode, the overlay engine's submit
/// door) on every default-mode cell over a proven parent: the reference's
/// default verdict, so a non-push-only script runs above version 1 (refused
/// there until #816's relaxing) and is refused at versions 0 and 1.
#[tokio::test]
async fn transaction_verify_judges_push_only_as_the_reference_default_816() {
    for c in default_cells() {
        let (_, child, tracker) = parent_and_child(c.version, &c.unlock);
        let got = child.verify(&tracker, None, None).await;
        let label = format!("v{} {}", c.version, c.unlock_name);
        if c.reference() == Ok(true) {
            assert_eq!(got, Ok(true), "{label}");
        } else {
            assert_eq!(
                got,
                Err(Error::TransactionError(format!(
                    "Script validation failed for input 0: {REFUSAL}"
                ))),
                "{label}"
            );
        }
    }
}

/// The streaming reader on the same BEEFs: valid where the reference's
/// default runs the spend (a non-push-only script above version 1 included,
/// `SpendRefused` until #816's relaxing), `SpendRefused` in this crate's words
/// at versions 0 and 1.
#[test]
fn the_stream_judges_push_only_as_the_reference_default_816() {
    for c in default_cells() {
        let (_, child, tracker) = parent_and_child(c.version, &c.unlock);
        let bytes = child.to_beef_v1(false).unwrap();
        let v = verify_stream(bytes.as_slice(), &tracker, None).unwrap();
        let label = format!("v{} {}", c.version, c.unlock_name);
        if c.reference() == Ok(true) {
            assert!(matches!(v, Verdict::Valid { .. }), "{label}: {v:?}");
        } else {
            match v {
                Verdict::SpendRefused {
                    input: Some(0),
                    why: SpendRefusal::Script(words),
                    ..
                } => assert_eq!(words, REFUSAL, "{label}"),
                other => panic!("{label}: {other:?}"),
            }
        }
    }
}

/// The stream doors' verdict on a cell: valid where the reference's default
/// runs the spend, `SpendRefused` at input 0 of `refused` in `REFUSAL`'s
/// words otherwise.
fn assert_stream_verdict(label: &str, c: &Case, v: Verdict, refused: &Transaction) {
    if c.reference() == Ok(true) {
        assert!(matches!(v, Verdict::Valid { .. }), "{label}: {v:?}");
        return;
    }
    assert!(!c.push_only && !relaxed(c), "{label}");
    match v {
        Verdict::SpendRefused {
            txid,
            input: Some(0),
            why: SpendRefusal::Script(words),
            ..
        } => {
            assert_eq!(txid, refused.hash(), "{label}: the transaction named");
            assert_eq!(words, REFUSAL, "{label}");
        }
        other => panic!("{label}: {other:?}"),
    }
}

/// The asynchronous reader's source: the bytes in chunks of `size`.
struct Chunks {
    bytes: Vec<u8>,
    at: usize,
    size: usize,
}

impl AsyncByteSource for Chunks {
    fn next_chunk(
        &mut self,
    ) -> impl std::future::Future<Output = std::io::Result<Option<Vec<u8>>>> {
        if self.at == self.bytes.len() {
            return std::future::ready(Ok(None));
        }
        let end = (self.at + self.size).min(self.bytes.len());
        let chunk = self.bytes[self.at..end].to_vec();
        self.at = end;
        std::future::ready(Ok(Some(chunk)))
    }
}

async fn verify_async(bytes: &[u8], tracker: &MockChainTracker, size: usize) -> Verdict {
    let mut source = Chunks {
        bytes: bytes.to_vec(),
        at: 0,
        size,
    };
    verify_stream_async(&mut source, tracker, None)
        .await
        .unwrap()
}

/// The two-pass reader (`verify_stream_two_pass`, a seekable source) on the
/// BEEFs of `the_stream_judges_push_only_as_the_reference_default_816`: the
/// same verdicts, a non-push-only script run above version 1 and refused at
/// versions 0 and 1 (#816's comment of 2026-11-10: no test reached it).
#[test]
fn the_two_pass_stream_judges_push_only_as_the_reference_default_816() {
    for c in default_cells() {
        let (_, child, tracker) = parent_and_child(c.version, &c.unlock);
        let bytes = child.to_beef_v1(false).unwrap();
        let v = verify_stream_two_pass(std::io::Cursor::new(&bytes), &tracker, None).unwrap();
        let label = format!("two-pass v{} {}", c.version, c.unlock_name);
        assert_stream_verdict(&label, &c, v, &child);
    }
}

/// The asynchronous reader (`verify_stream_async`) on the same bytes and
/// tracker, in chunks of 1, 7 and 4096 bytes: the same verdicts.
#[tokio::test]
async fn the_async_stream_judges_push_only_as_the_reference_default_816() {
    for c in default_cells() {
        let (_, child, tracker) = parent_and_child(c.version, &c.unlock);
        let bytes = child.to_beef_v1(false).unwrap();
        for size in [1, 7, 4096] {
            let v = verify_async(&bytes, &tracker, size).await;
            let label = format!("async({size}) v{} {}", c.version, c.unlock_name);
            assert_stream_verdict(&label, &c, v, &child);
        }
    }
}

/// A proven grandparent, an UNPROVEN parent at `version` spending it with
/// `unlock`, and a version-1 subject spending the parent with the grid's
/// push-only unlocking script: the cell's script sits in an ancestor that is
/// not the subject.
fn unproven_ancestor(version: u32, unlock: &str) -> (Transaction, Transaction, MockChainTracker) {
    let (_, mut parent, tracker) = parent_and_child(version, unlock);
    let grid = cases("default");
    let push_only = grid.iter().find(|c| c.push_only).unwrap();
    parent.outputs_mut()[0] =
        TransactionOutput::new(900, LockingScript::from_hex(&push_only.lock).unwrap());
    assert!(parent.merkle_path.is_none());
    let mut subject = Transaction::new();
    assert_eq!(subject.version(), 1);
    let mut input = TransactionInput::with_source_transaction(parent.clone(), 0);
    input.set_unlocking_script(UnlockingScript::from_hex(&push_only.unlock).unwrap());
    subject.add_input(input).unwrap();
    subject
        .add_output(TransactionOutput::new(
            800,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    (parent, subject, tracker)
}

/// An unproven ancestor that is not the subject is judged by the same rule
/// (`judge_input` at `src/transaction/beef_stream/spends.rs`, and
/// `Transaction::verify`'s descent): valid where the reference's default
/// runs the cell, a version-2 (or 2^31, 2^32 - 1) script that is not
/// push-only included; refused at the PARENT's input 0 in `REFUSAL`'s words
/// at versions 0 and 1, the subject's own version 1 and push-only script
/// deciding nothing. The BEEF is this crate's writer's, read by the three
/// stream doors.
#[tokio::test]
async fn an_unproven_ancestor_is_judged_push_only_as_the_reference_default_816() {
    for c in default_cells() {
        let (parent, subject, tracker) = unproven_ancestor(c.version, &c.unlock);
        let label = format!("ancestor v{} {}", c.version, c.unlock_name);
        let bytes = subject.to_beef_v1(false).unwrap();

        let v = verify_stream(bytes.as_slice(), &tracker, None).unwrap();
        assert_stream_verdict(&format!("stream {label}"), &c, v, &parent);
        let v = verify_stream_two_pass(std::io::Cursor::new(&bytes), &tracker, None).unwrap();
        assert_stream_verdict(&format!("two-pass {label}"), &c, v, &parent);
        for size in [1, 4096] {
            let v = verify_async(&bytes, &tracker, size).await;
            assert_stream_verdict(&format!("async({size}) {label}"), &c, v, &parent);
        }

        let got = subject.verify(&tracker, None, None).await;
        if c.reference() == Ok(true) {
            assert_eq!(got, Ok(true), "{label}");
        } else {
            assert_eq!(
                got,
                Err(Error::TransactionError(format!(
                    "Script validation failed for input 0: {REFUSAL}"
                ))),
                "{label}"
            );
        }
    }
}

/// The three stream doors on `bytes`, the asynchronous one in chunks of 1 and
/// 4096 bytes, each verdict handed to `check` with the door's name.
async fn each_stream_door(
    bytes: &[u8],
    tracker: &MockChainTracker,
    mut check: impl FnMut(&str, Verdict),
) {
    check("stream", verify_stream(bytes, tracker, None).unwrap());
    check(
        "two-pass",
        verify_stream_two_pass(std::io::Cursor::new(bytes), tracker, None).unwrap(),
    );
    for size in [1, 4096] {
        check("async", verify_async(bytes, tracker, size).await);
    }
}

/// `child`'s V2 BEEF (this crate's writer) with the child's entry moved ahead
/// of its proven parent's: the reader holds the child until the parent
/// arrives (`src/transaction/beef_stream/deferred.rs`).
fn child_ahead_of_parent(parent: &Transaction, child: &Transaction) -> Vec<u8> {
    let written = child.to_beef(false).unwrap();
    let find = |raw: Vec<u8>| {
        let at = written.windows(raw.len()).position(|w| w == raw).unwrap();
        (at, at + raw.len())
    };
    // The parent's entry is `01 <bump index 0> <raw>`, the child's `00 <raw>`.
    let (parent_at, parent_end) = find(parent.to_binary());
    let (child_at, child_end) = find(child.to_binary());
    assert_eq!(written[parent_at - 2..parent_at], [1, 0]);
    assert_eq!((written[child_at - 1], child_at - 1), (0, parent_end));
    assert_eq!(child_end, written.len());
    let mut moved = written[..parent_at - 2].to_vec();
    moved.extend_from_slice(&written[parent_end..]);
    moved.extend_from_slice(&written[parent_at - 2..parent_end]);
    moved
}

/// A child written ahead of its parent is held and judged when the parent
/// arrives, at the version it was written with: every default-mode cell the
/// reference's default verdict at the three stream doors.
#[tokio::test]
async fn a_child_written_ahead_of_its_parent_is_judged_push_only_as_the_reference_default_816() {
    for c in default_cells() {
        let (parent, child, tracker) = parent_and_child(c.version, &c.unlock);
        let bytes = child_ahead_of_parent(&parent, &child);
        each_stream_door(&bytes, &tracker, |door, v| {
            let label = format!("held {door} v{} {}", c.version, c.unlock_name);
            assert_stream_verdict(&label, &c, v, &child);
        })
        .await;
    }
}

/// The V2 and the Atomic framing of the same parent and child (the earlier
/// pins read V1 alone): the same verdicts at the three stream doors.
#[tokio::test]
async fn the_v2_and_atomic_framings_are_judged_push_only_as_the_reference_default_816() {
    for c in default_cells() {
        let (_, child, tracker) = parent_and_child(c.version, &c.unlock);
        let v2 = child.to_beef(false).unwrap();
        let atomic = child.to_atomic_beef(false).unwrap();
        assert_eq!(v2[..4], [0x02, 0x00, 0xbe, 0xef]);
        assert_eq!(atomic[..4], [0x01, 0x01, 0x01, 0x01]);
        for (framing, bytes) in [("V2", v2), ("Atomic", atomic)] {
            each_stream_door(&bytes, &tracker, |door, v| {
                let label = format!("{framing} {door} v{} {}", c.version, c.unlock_name);
                assert_stream_verdict(&label, &c, v, &child);
            })
            .await;
        }
    }
}

/// A proven parent of two outputs under the grid's lock and a child at
/// `version` spending both: input 0 with the grid's push-only unlocking
/// script, input 1 with `unlock`.
fn second_input_spends(version: u32, unlock: &str) -> (Transaction, MockChainTracker) {
    let grid = cases("default");
    let push_only = grid.iter().find(|c| c.push_only).unwrap();
    let lock = || LockingScript::from_hex(&push_only.lock).unwrap();
    let mut parent = Transaction::new();
    parent
        .add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
        .unwrap();
    parent.inputs_mut()[0].set_unlocking_script(UnlockingScript::from_hex("51").unwrap());
    for _ in 0..2 {
        parent
            .add_output(TransactionOutput::new(1000, lock()))
            .unwrap();
    }
    let path = MerklePath::from_coinbase_txid(parent.txid(), 800_000);
    let mut tracker = MockChainTracker::new(900_000);
    let root = path.compute_root(Some(parent.txid())).unwrap();
    tracker.add_root(800_000, root.to_string());
    parent.merkle_path = Some(path);
    let mut child = Transaction::new();
    child.set_version(version);
    for (index, script) in [(0, push_only.unlock.as_str()), (1, unlock)] {
        let mut input = TransactionInput::with_source_transaction(parent.clone(), index);
        input.set_unlocking_script(UnlockingScript::from_hex(script).unwrap());
        child.add_input(input).unwrap();
    }
    child
        .add_output(TransactionOutput::new(
            1900,
            LockingScript::from_hex("51").unwrap(),
        ))
        .unwrap();
    (child, tracker)
}

/// The verdict on `second_input_spends`: valid where the reference's default
/// runs the cell, refused at input 1 of `child` in `REFUSAL`'s words
/// otherwise (input 0 is push-only and valid at every version).
fn assert_second_input_verdict(label: &str, c: &Case, v: Verdict, child: &Transaction) {
    if c.reference() == Ok(true) {
        assert!(matches!(v, Verdict::Valid { .. }), "{label}: {v:?}");
        return;
    }
    match v {
        Verdict::SpendRefused {
            txid,
            input: Some(1),
            why: SpendRefusal::Script(words),
            ..
        } => {
            assert_eq!(txid, child.hash(), "{label}: the transaction named");
            assert_eq!(words, REFUSAL, "{label}");
        }
        other => panic!("{label}: {other:?}"),
    }
}

/// The rule is each input's: a later input that is not push-only, behind a
/// push-only one, is refused at ITS index at versions 0 and 1 and run above
/// 1, at the three stream doors and `Transaction::verify`.
#[tokio::test]
async fn a_later_input_that_is_not_push_only_is_judged_as_the_reference_default_816() {
    for c in default_cells() {
        let (child, tracker) = second_input_spends(c.version, &c.unlock);
        let label = format!("second input v{} {}", c.version, c.unlock_name);
        let bytes = child.to_beef_v1(false).unwrap();
        each_stream_door(&bytes, &tracker, |door, v| {
            assert_second_input_verdict(&format!("{door} {label}"), &c, v, &child);
        })
        .await;
        let got = child.verify(&tracker, None, None).await;
        if c.reference() == Ok(true) {
            assert_eq!(got, Ok(true), "{label}");
        } else {
            assert_eq!(
                got,
                Err(Error::TransactionError(format!(
                    "Script validation failed for input 1: {REFUSAL}"
                ))),
                "{label}"
            );
        }
    }
}

/// The cursor after `steps` elements of `bytes`, written and read back, or
/// `None` when the reading ended within them.
fn cursor_after(bytes: &[u8], tracker: &MockChainTracker, steps: usize) -> Option<Cursor> {
    let mut reader = StreamVerifier::new(bytes, tracker, None);
    for _ in 0..steps {
        if let Progress::Verdict(_) = reader.step().unwrap() {
            return None;
        }
    }
    Some(Cursor::from_binary(&reader.cursor().to_binary()).unwrap())
}

/// The verdict of a reading resumed from `cursor` over the rest of `bytes`,
/// by the synchronous and the asynchronous reader, which must agree.
async fn resumed(cursor: &Cursor, bytes: &[u8], tracker: &MockChainTracker) -> Verdict {
    let rest = &bytes[usize::try_from(cursor.offset()).unwrap()..];
    let sync = StreamVerifier::resume(cursor.clone(), rest, tracker)
        .run()
        .unwrap();
    let mut source = Chunks {
        bytes: rest.to_vec(),
        at: 0,
        size: 5,
    };
    let asynchronous = AsyncStreamVerifier::resume(cursor.clone())
        .run(&mut source, tracker)
        .await
        .unwrap();
    assert_eq!(sync, asynchronous, "the two resumed readers");
    sync
}

/// A reading resumed from a cursor gives the verdict of the whole: from
/// every cursor between two elements (the BEEF in wire order and with the
/// child held ahead of its parent, so the cursor carries the held entry and
/// its version), and from the cursor of a reading paused between the two
/// inputs of a transaction, the input reached the one that is not push-only.
#[tokio::test]
async fn a_reading_resumed_from_a_cursor_is_judged_push_only_as_the_reference_default_816() {
    let mut cursors = 0;
    for c in default_cells() {
        let (parent, child, tracker) = parent_and_child(c.version, &c.unlock);
        for (order, bytes) in [
            ("wire order", child.to_beef(false).unwrap()),
            ("child held", child_ahead_of_parent(&parent, &child)),
        ] {
            let mut steps = 0;
            while let Some(cursor) = cursor_after(&bytes, &tracker, steps) {
                let label = format!(
                    "{order}, resumed after {steps} v{} {}",
                    c.version, c.unlock_name
                );
                let v = resumed(&cursor, &bytes, &tracker).await;
                assert_stream_verdict(&label, &c, v, &child);
                steps += 1;
                cursors += 1;
            }
            // The header, the BUMP and at least one entry were each a step.
            assert!(steps >= 3, "{order}: {steps} cursors");
        }

        let (child, tracker) = second_input_spends(c.version, &c.unlock);
        let bytes = child.to_beef_v1(false).unwrap();
        let label = format!("paused at input 1 v{} {}", c.version, c.unlock_name);
        let mut reader = StreamVerifier::new(bytes.as_slice(), &tracker, None);
        let paused = loop {
            match reader.step_until(&mut || true).unwrap() {
                Timed::Paused => break reader.cursor(),
                Timed::Progress(Progress::Stepped) => {}
                Timed::Progress(Progress::Verdict(v)) => panic!("{label}: no pause before {v:?}"),
            }
        };
        assert_eq!(paused.input_reached(), Some(1), "{label}");
        let paused = Cursor::from_binary(&paused.to_binary()).unwrap();
        let v = resumed(&paused, &bytes, &tracker).await;
        assert_second_input_verdict(&label, &c, v, &child);
        cursors += 1;
    }
    assert!(cursors >= 7 * default_cells().len(), "{cursors} cursors");
}

/// Under a word resolved from chain parameters (`with_chain_params` on the
/// stepping and asynchronous readers, `verify_stream_two_pass_with_chain_params`)
/// the rule is the node's, not the default mode's: with Chronicle active a
/// script that is not push-only runs at a version above 1 read as the node's
/// signed number (so refused at 0, 1, 2^31 and 2^32 - 1), and with Genesis
/// alone active it is refused at every version; the push-only script is
/// valid in every cell. The grid's cells under the reference's explicit
/// flags agree where it recorded them (versions 1 and 2).
#[tokio::test]
async fn a_word_through_chain_params_judges_push_only_as_the_node_does_816() {
    let chronicle = ChainParams::regtest()
        .with_activation_heights(1, 2)
        .unwrap();
    let genesis_alone = ChainParams::regtest()
        .with_activation_heights(1, 2_000_000)
        .unwrap();
    for (era, chain, recorded) in [
        ("Chronicle", &chronicle, "SIGPUSHONLY,CHRONICLE"),
        ("Genesis", &genesis_alone, "SIGPUSHONLY"),
    ] {
        for c in default_cells() {
            let (_, child, tracker) = parent_and_child(c.version, &c.unlock);
            let tracker = tracker.with_mining_tip(Some(ChainTip::new(900_000, 1_700_000_000)));
            let bytes = child.to_beef(false).unwrap();
            let runs = c.push_only || (era == "Chronicle" && (c.version as i32) > 1);
            if let Some(flagged) = cases(recorded)
                .iter()
                .find(|r| r.version == c.version && r.unlock_name == c.unlock_name)
            {
                assert_eq!(flagged.reference() == Ok(true), runs, "the recording");
            }
            let mut asynchronous = AsyncStreamVerifier::new(None).with_chain_params(chain.clone());
            let mut source = Chunks {
                bytes: bytes.clone(),
                at: 0,
                size: 7,
            };
            let verdicts = [
                (
                    "stepping",
                    StreamVerifier::new(bytes.as_slice(), &tracker, None)
                        .with_chain_params(chain.clone())
                        .run()
                        .unwrap(),
                ),
                (
                    "two-pass",
                    verify_stream_two_pass_with_chain_params(
                        std::io::Cursor::new(&bytes),
                        &tracker,
                        None,
                        chain,
                    )
                    .unwrap(),
                ),
                (
                    "async",
                    asynchronous.run(&mut source, &tracker).await.unwrap(),
                ),
            ];
            for (door, v) in verdicts {
                let label = format!("{era} {door} v{} {}", c.version, c.unlock_name);
                match v {
                    Verdict::Valid { .. } if runs => {}
                    Verdict::SpendRefused {
                        txid,
                        input: Some(0),
                        why: SpendRefusal::Script(words),
                        ..
                    } if !runs => {
                        assert_eq!(txid, child.hash(), "{label}");
                        assert_eq!(words, REFUSAL, "{label}");
                    }
                    other => panic!("{label}: runs {runs}: {other:?}"),
                }
            }
        }
    }
}
