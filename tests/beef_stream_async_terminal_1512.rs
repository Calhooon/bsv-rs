//! The asynchronous streaming BEEF verifier is terminal once it reaches a
//! verdict (#1512), as the synchronous reader is: a held [`AsyncStreamVerifier`]
//! driven again after it has reached a verdict answers that same verdict and
//! reads no more, and a retry after a transient header-lookup error resumes at
//! the byte it paused on rather than skipping to the next chunk and losing an
//! element.
//!
//! Before this change the asynchronous `run` returned on every terminal (a
//! decoder refusal, a subject mismatch, a fold refusal, a transient
//! header-lookup error, the concluding verdict) without recording the outcome,
//! so a caller that held the verifier and drove it again read on from the next
//! chunk, misaligned, and reached a different or wrong verdict. The focused
//! cases below each drive a held verifier to a terminal and re-drive it; the
//! generated property drives writer-built BEEFs through three readers (the
//! synchronous reader, the asynchronous reader in one pass, and the
//! asynchronous reader re-driven across a transient header failure and small
//! chunks) and checks that all three answer the same verdict, that the verdict
//! agrees with an independent label the generator stamps on each BEEF, and that
//! every later drive is terminal.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};

use bsv_rs::primitives::Writer;
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::beef_stream::{display_hex, AsyncByteSource, Kind, Verdict};
use bsv_rs::transaction::{
    verify_stream, AsyncStreamVerifier, Beef, BeefStream, BeefTx, ChainTracker, ChainTrackerError,
    Cursor, Element, MerkleHash, MerklePath, MerklePathLeaf, MockChainTracker, Transaction,
    TransactionInput, TransactionOutput, Txid, BEEF_V2,
};

const V1: u32 = 4_022_206_465;

// ---------------------------------------------------------------------------
// A chunked asynchronous source that counts how often it is asked for a chunk
// ---------------------------------------------------------------------------

struct Chunks {
    bytes: Vec<u8>,
    at: usize,
    size: usize,
    reads: usize,
}

impl Chunks {
    fn new(bytes: Vec<u8>, size: usize) -> Self {
        Self {
            bytes,
            at: 0,
            size: size.max(1),
            reads: 0,
        }
    }
}

impl AsyncByteSource for Chunks {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        self.reads += 1;
        if self.at == self.bytes.len() {
            return std::future::ready(Ok(None));
        }
        let end = (self.at + self.size).min(self.bytes.len());
        let chunk = self.bytes[self.at..end].to_vec();
        self.at = end;
        std::future::ready(Ok(Some(chunk)))
    }
}

// ---------------------------------------------------------------------------
// A tracker that fails one chosen header lookup once, transiently
// ---------------------------------------------------------------------------

/// Fails the `fail_at`-th call to a header lookup (`is_valid_root_for_height`
/// or `mining_tip`) once with a transient network error, then serves every
/// call from the inner tracker. `fail_at` of 0 never fails.
struct FailOnce {
    inner: MockChainTracker,
    fail_at: usize,
    calls: AtomicUsize,
    fired: AtomicUsize,
}

impl FailOnce {
    fn new(inner: MockChainTracker, fail_at: usize) -> Self {
        Self {
            inner,
            fail_at,
            calls: AtomicUsize::new(0),
            fired: AtomicUsize::new(0),
        }
    }

    fn fail_this_call(&self) -> bool {
        let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if self.fail_at != 0 && n == self.fail_at && self.fired.load(Ordering::SeqCst) == 0 {
            self.fired.fetch_add(1, Ordering::SeqCst);
            return true;
        }
        false
    }
}

#[async_trait::async_trait]
impl ChainTracker for FailOnce {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        if self.fail_this_call() {
            return Err(ChainTrackerError::NetworkError("transient".into()));
        }
        self.inner.is_valid_root_for_height(root, height).await
    }

    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        self.inner.current_height().await
    }

    async fn mining_tip(
        &self,
    ) -> Result<Option<bsv_rs::transaction::beef_stream::ChainTip>, ChainTrackerError> {
        if self.fail_this_call() {
            return Err(ChainTrackerError::NetworkError("transient".into()));
        }
        self.inner.mining_tip().await
    }
}

// ---------------------------------------------------------------------------
// The three readers
// ---------------------------------------------------------------------------

/// The synchronous reader's verdict (a different driver of the same contract:
/// the independent reference the asynchronous reader must match).
fn sync_verdict(bytes: &[u8], tracker: &MockChainTracker) -> Verdict {
    verify_stream(bytes, tracker, None).unwrap()
}

/// The asynchronous reader in one pass over a fresh verifier, no failure.
async fn async_oneshot(bytes: &[u8], size: usize, tracker: &MockChainTracker) -> Verdict {
    let mut src = Chunks::new(bytes.to_vec(), size);
    let mut v = AsyncStreamVerifier::new(None);
    v.run(&mut src, tracker).await.unwrap()
}

/// The asynchronous reader re-driven on one held verifier across a transient
/// header-lookup failure at the `fail_at`-th call, chunked at `size`. Returns
/// the verdict and the verifier and source so the caller can check that a
/// further drive is terminal.
async fn async_redriven(
    bytes: &[u8],
    size: usize,
    tracker: MockChainTracker,
    fail_at: usize,
) -> (Verdict, AsyncStreamVerifier, Chunks, FailOnce) {
    let flaky = FailOnce::new(tracker, fail_at);
    let mut src = Chunks::new(bytes.to_vec(), size);
    let mut v = AsyncStreamVerifier::new(None);
    let mut drives = 0;
    let verdict = loop {
        drives += 1;
        assert!(drives <= 16, "the re-drive loop does not spin: {drives}");
        match v.run(&mut src, &flaky).await {
            Ok(verdict) => break verdict,
            Err(_transient) => {} // retry on the same verifier and source
        }
    };
    (verdict, v, src, flaky)
}

// ---------------------------------------------------------------------------
// Focused cases, each RED before the latch and the kept remainder
// ---------------------------------------------------------------------------

/// A V1 BEEF of one proven transaction, written by this crate's own writers,
/// with the tracker that carries its BUMP's root: a one-shot `Valid`.
fn one_proven_tx() -> (Vec<u8>, MockChainTracker) {
    let mut beef = Beef::new();
    beef.version = V1;
    let mut tx = Transaction::new();
    tx.set_version(1);
    let mut input = TransactionInput::new(Txid::from_display_bytes([0x07; 32]), 0);
    input.set_unlocking_script(UnlockingScript::from_binary(&[0x51]).unwrap());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        546,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    tx.set_lock_time(0);
    let txid = Txid::from_hex(&tx.id()).unwrap();
    let path = MerklePath::new(
        814_435,
        vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new(1, MerkleHash::from_display_bytes([0x22; 32])),
        ]],
    )
    .unwrap();
    let index = beef.merge_bump(path);
    beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
    let bytes = beef.to_binary().unwrap();
    let tracker = tracker_for(&bytes);
    (bytes, tracker)
}

/// A tracker that carries every BUMP root of `bytes` at its height (a working
/// header service), its mining tip set so an unproven spend can be judged.
fn tracker_for(bytes: &[u8]) -> MockChainTracker {
    let mut tracker = MockChainTracker::new(900_000);
    for element in BeefStream::new(std::io::Cursor::new(bytes.to_vec())).flatten() {
        if let Element::Bump(bump) = element {
            tracker.add_root(bump.block_height as u32, display_hex(&bump.root));
        }
    }
    tracker
}

#[tokio::test]
async fn a_retry_after_a_transient_header_error_keeps_the_valid_verdict_1512() {
    let (bytes, tracker) = one_proven_tx();
    let honest = async_oneshot(&bytes, 7, &tracker).await;
    assert!(
        honest.is_valid(),
        "the honest one-shot verdict is Valid: {honest:?}"
    );

    // A held verifier over the same bytes, the first BUMP-root lookup failing
    // once transiently. Before the fix the retry read on from the next chunk,
    // the BUMP never folded, and the verdict came back Invalid.
    let (retried, _v, _src, flaky) = async_redriven(&bytes, 7, tracker, 1).await;
    assert_eq!(
        flaky.fired.load(Ordering::SeqCst),
        1,
        "the transient failure fired"
    );
    assert_eq!(
        retried, honest,
        "a retry after a transient header error re-answers the honest verdict"
    );
    assert!(
        retried.is_valid(),
        "a valid BEEF stays valid on a retry: {retried:?}"
    );
}

#[tokio::test]
async fn a_held_verifier_re_answers_its_valid_verdict_and_reads_no_more_1512() {
    let (bytes, tracker) = one_proven_tx();
    let mut src = Chunks::new(bytes, 5);
    let mut v = AsyncStreamVerifier::new(None);
    let first = v.run(&mut src, &tracker).await.unwrap();
    assert!(first.is_valid(), "the one-shot verdict is Valid: {first:?}");
    let reads_after = src.reads;
    // A re-drive answers the same verdict and does not touch the source again.
    let again = v.run(&mut src, &tracker).await.unwrap();
    assert_eq!(again, first, "a re-driven verifier re-answers its verdict");
    assert_eq!(
        src.reads, reads_after,
        "a terminal verifier does not read from the source again"
    );
}

/// The atomic form of [`one_proven_tx`], the prefix naming its one
/// transaction, with its tracker.
fn one_proven_tx_atomic() -> (Vec<u8>, MockChainTracker) {
    let mut beef = Beef::new();
    beef.version = V1;
    let mut tx = Transaction::new();
    tx.set_version(1);
    let mut input = TransactionInput::new(Txid::from_display_bytes([0x07; 32]), 0);
    input.set_unlocking_script(UnlockingScript::from_binary(&[0x51]).unwrap());
    tx.add_input(input).unwrap();
    tx.add_output(TransactionOutput::new(
        546,
        LockingScript::from_binary(&[0x51]).unwrap(),
    ))
    .unwrap();
    tx.set_lock_time(0);
    let txid = Txid::from_hex(&tx.id()).unwrap();
    let path = MerklePath::new(
        814_435,
        vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new(1, MerkleHash::from_display_bytes([0x22; 32])),
        ]],
    )
    .unwrap();
    let index = beef.merge_bump(path);
    beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
    let atomic = beef.to_binary_atomic(txid).unwrap();
    let tracker = tracker_for(&atomic);
    (atomic, tracker)
}

#[tokio::test]
async fn a_held_verifier_re_answers_a_subject_mismatch_1512() {
    // An atomic BEEF whose prefix names its one transaction; hold the reading
    // to a subject the prefix does not carry, so the header's subject
    // disagrees. The subject is checked once, right after the header.
    let (atomic, tracker) = one_proven_tx_atomic();
    let mut src = Chunks::new(atomic, 7);
    let mut v = AsyncStreamVerifier::new(Some([0xFF; 32]));
    let first = v.run(&mut src, &tracker).await.unwrap();
    assert!(
        matches!(first, Verdict::Invalid { .. }),
        "a named subject the prefix does not carry is refused: {first:?}"
    );
    // Before the fix a re-drive read on past the mismatch (the check already
    // done) and reached a different verdict; now it re-answers the refusal.
    let again = v.run(&mut src, &tracker).await.unwrap();
    assert_eq!(
        again, first,
        "a re-driven verifier re-answers the subject mismatch"
    );
}

#[tokio::test]
async fn a_subject_mismatch_is_answered_before_the_leading_bump_is_folded_1320() {
    // Two rules fail on this reading: the caller names a subject the prefix
    // does not carry, and no header carries the leading BUMP's root. The
    // subject is judged once the header is read, ahead of the fold of the
    // element decoded with it, so the verdict names the subject at the
    // prefix's bytes, never the BUMP's root, from the asynchronous reader at
    // each chunk size below and from the synchronous reader alike.
    let (atomic, _) = one_proven_tx_atomic();
    let no_roots = MockChainTracker::new(900_000);
    let named = [0xFF; 32];
    let sync = verify_stream(atomic.as_slice(), &no_roots, Some(named)).unwrap();
    assert!(
        matches!(
            sync,
            Verdict::Invalid {
                offset: 4,
                kind: Kind::SubjectMissing,
                ..
            }
        ),
        "the synchronous reader names the subject: {sync:?}"
    );
    // Of these sizes the whole-buffer one is the one that decodes the BUMP in
    // the call that reads the header; keep it in the set.
    for size in [1, 7, 36, 37, atomic.len()] {
        let mut src = Chunks::new(atomic.clone(), size);
        let mut v = AsyncStreamVerifier::new(Some(named));
        let verdict = v.run(&mut src, &no_roots).await.unwrap();
        assert_eq!(verdict, sync, "chunks of {size} bytes");
        // The refusal is terminal: a later drive answers it and reads no more.
        let reads = src.reads;
        let again = v.run(&mut src, &no_roots).await.unwrap();
        assert_eq!(again, sync, "a later drive, chunks of {size} bytes");
        assert_eq!(src.reads, reads, "a later drive reads no chunk");
    }
    // The control: with the prefix's own subject named, the same reading is
    // refused for the root, so both rules do fail on these bytes.
    let own = verify_stream(atomic.as_slice(), &no_roots, None).unwrap();
    assert!(
        matches!(
            own,
            Verdict::Invalid {
                kind: Kind::RootNotCarried,
                ..
            }
        ),
        "without the mismatch the root is what is refused: {own:?}"
    );
}

#[tokio::test]
async fn a_held_verifier_re_answers_a_spend_refusal_1512() {
    // A proven parent whose output locks with a script that leaves a false
    // stack, and an unproven child that spends it: the reading refuses the
    // child's spend as it folds the child, a per-element refusal mid-stream. The
    // verdict depends on that refusal, so a held verifier driven again must
    // re-answer it.
    let mut parent = Transaction::new();
    parent.set_version(1);
    let mut pin = TransactionInput::new(Txid::from_display_bytes([0x05; 32]), 0);
    pin.set_unlocking_script(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(pin).unwrap();
    parent
        .add_output(TransactionOutput::new(
            1000,
            LockingScript::from_binary(&[0x00]).unwrap(), // OP_0: a false stack
        ))
        .unwrap();
    parent.set_lock_time(0);
    let parent_txid = Txid::from_hex(&parent.id()).unwrap();

    let mut child = Transaction::new();
    child.set_version(1);
    let mut cin = TransactionInput::new(parent_txid, 0);
    cin.set_unlocking_script(UnlockingScript::from_binary(&[]).unwrap());
    child.add_input(cin).unwrap();
    child
        .add_output(TransactionOutput::new(
            500,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ))
        .unwrap();
    child.set_lock_time(0);

    let mut beef = Beef::new();
    beef.version = V1;
    let path = MerklePath::new(
        814_435,
        vec![vec![
            MerklePathLeaf::new_txid(0, parent_txid),
            MerklePathLeaf::new(1, MerkleHash::from_display_bytes([0x44; 32])),
        ]],
    )
    .unwrap();
    let index = beef.merge_bump(path);
    beef.merge_raw_tx(parent.to_binary(), Some(index)).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    let bytes = beef.to_binary().unwrap();
    let tracker = tracker_for(&bytes);

    let first = async_oneshot(&bytes, 7, &tracker).await;
    assert!(
        !first.is_valid(),
        "a child whose spend leaves a false stack is refused: {first:?}"
    );
    let mut src = Chunks::new(bytes, 7);
    let mut v = AsyncStreamVerifier::new(None);
    let a = v.run(&mut src, &tracker).await.unwrap();
    let b = v.run(&mut src, &tracker).await.unwrap();
    assert_eq!(a, first, "the held verifier reaches the same refusal");
    assert_eq!(b, a, "a re-driven verifier re-answers the spend refusal");
}

/// A BEEF whose unproven child spends its proven parent's output, so the
/// reading asks the mining tip for the child before it runs the child's
/// script: the tip lookup failing once must be retryable with the reading
/// resuming correctly. The child's spend leaves a false stack, so the child's
/// contribution to the verdict matters.
fn proven_parent_unproven_child() -> (Vec<u8>, MockChainTracker) {
    let mut parent = Transaction::new();
    parent.set_version(1);
    let mut pin = TransactionInput::new(Txid::from_display_bytes([0x09; 32]), 0);
    pin.set_unlocking_script(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(pin).unwrap();
    parent
        .add_output(TransactionOutput::new(
            1000,
            LockingScript::from_binary(&[0x00]).unwrap(), // OP_0: the child's spend fails
        ))
        .unwrap();
    parent.set_lock_time(0);
    let parent_txid = Txid::from_hex(&parent.id()).unwrap();

    let mut child = Transaction::new();
    child.set_version(1);
    let mut cin = TransactionInput::new(parent_txid, 0);
    cin.set_unlocking_script(UnlockingScript::from_binary(&[]).unwrap());
    child.add_input(cin).unwrap();
    child
        .add_output(TransactionOutput::new(
            500,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ))
        .unwrap();
    child.set_lock_time(0);

    let mut beef = Beef::new();
    beef.version = V1;
    let path = MerklePath::new(
        814_435,
        vec![vec![
            MerklePathLeaf::new_txid(0, parent_txid),
            MerklePathLeaf::new(1, MerkleHash::from_display_bytes([0x33; 32])),
        ]],
    )
    .unwrap();
    let index = beef.merge_bump(path);
    beef.merge_raw_tx(parent.to_binary(), Some(index)).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    let bytes = beef.to_binary().unwrap();
    let tracker = tracker_for(&bytes).with_mining_tip(None);
    (bytes, tracker)
}

#[tokio::test]
async fn a_retry_during_a_mining_tip_lookup_keeps_the_verdict_1512() {
    let (bytes, tracker) = proven_parent_unproven_child();
    let honest = async_oneshot(&bytes, 64, &tracker).await;
    let sync = sync_verdict(&bytes, &tracker);
    assert_eq!(
        honest, sync,
        "async one-shot agrees with the synchronous reader"
    );
    assert!(
        !honest.is_valid(),
        "the child's spend is refused, so the verdict depends on the child: {honest:?}"
    );

    // The mining-tip lookup for the unproven child is the second header call
    // (after the parent's BUMP root). Fail it once; the retry must resume the
    // reading at the child rather than skipping it.
    let (retried, _v, _src, flaky) = async_redriven(&bytes, 7, tracker, 2).await;
    assert_eq!(
        flaky.fired.load(Ordering::SeqCst),
        1,
        "the transient failure fired"
    );
    assert_eq!(
        retried, honest,
        "a retry during the mining-tip lookup re-answers the verdict"
    );
}

// ---------------------------------------------------------------------------
// A cursor taken at a retryable pause resumes to the same verdict (#1512): the
// checkpoint door of the same reader, the sibling the latch left open. The
// synchronous reader's cursor, taken at its own (budget) pause, rewinds to the
// element in hand and names the input it reached, so a resume re-reads it; the
// asynchronous reader now does the same when a retryable header lookup paused
// it mid-element.
// ---------------------------------------------------------------------------

/// Drives a held verifier once over the first chunk run; on a transient error it
/// takes a cursor at the pause (optionally through the cursor's serialized form)
/// and resumes from it with a fresh verifier, a working tracker, and a source
/// positioned at the cursor's offset. The resumed verdict is what a checkpoint
/// taken mid-reading must come back to.
async fn cursor_resumed(
    bytes: &[u8],
    size: usize,
    tracker: &MockChainTracker,
    fail_at: usize,
    serialize: bool,
) -> Verdict {
    let flaky = FailOnce::new(tracker.clone(), fail_at);
    let mut src = Chunks::new(bytes.to_vec(), size);
    let mut v = AsyncStreamVerifier::new(None);
    let paused = v.run(&mut src, &flaky).await;
    assert!(
        paused.is_err(),
        "the first drive pauses on the transient error: {paused:?}"
    );
    assert_eq!(
        flaky.fired.load(Ordering::SeqCst),
        1,
        "the transient failure fired"
    );
    let cursor = v.cursor();
    let cursor = if serialize {
        Cursor::from_binary(&cursor.to_binary()).unwrap()
    } else {
        cursor
    };
    let off = usize::try_from(cursor.offset()).unwrap();
    let mut resumed = AsyncStreamVerifier::resume(cursor);
    let mut rest = Chunks::new(bytes[off..].to_vec(), size);
    resumed.run(&mut rest, tracker).await.unwrap()
}

/// As [`cursor_resumed`] for the generated property: `None` when the first drive
/// reaches a verdict without pausing (nothing to checkpoint mid-reading), else
/// the verdict a resume from the pause's cursor comes to.
async fn cursor_resumed_if_paused(
    bytes: &[u8],
    size: usize,
    tracker: &MockChainTracker,
    fail_at: usize,
) -> Option<Verdict> {
    let flaky = FailOnce::new(tracker.clone(), fail_at);
    let mut src = Chunks::new(bytes.to_vec(), size);
    let mut v = AsyncStreamVerifier::new(None);
    match v.run(&mut src, &flaky).await {
        Ok(_verdict) => None,
        Err(_transient) => {
            let cursor = v.cursor();
            let off = usize::try_from(cursor.offset()).unwrap();
            let mut resumed = AsyncStreamVerifier::resume(cursor);
            let mut rest = Chunks::new(bytes[off..].to_vec(), size);
            Some(resumed.run(&mut rest, tracker).await.unwrap())
        }
    }
}

#[tokio::test]
async fn a_cursor_at_a_transient_bump_lookup_resumes_to_the_verdict_1512() {
    // The pause stands on a BUMP whose root lookup failed: the held element is
    // the BUMP, which carries no input.
    let (bytes, tracker) = one_proven_tx();
    let honest = async_oneshot(&bytes, 64, &tracker).await;
    assert!(
        honest.is_valid(),
        "the honest one-shot is Valid: {honest:?}"
    );
    let resumed = cursor_resumed(&bytes, 7, &tracker, 1, false).await;
    assert_eq!(
        resumed, honest,
        "a cursor at a transient BUMP lookup resumes to the honest verdict"
    );
}

#[tokio::test]
async fn a_cursor_at_a_transient_mining_tip_lookup_resumes_to_the_verdict_1512() {
    // The pause stands on an unproven transaction whose mining-tip lookup
    // failed: the held element is the transaction, so the cursor names it and
    // the input its scripts resume from.
    let (bytes, tracker) = proven_parent_unproven_child();
    let honest = async_oneshot(&bytes, 64, &tracker).await;
    assert!(
        !honest.is_valid(),
        "the child's spend is refused, so the verdict depends on the child: {honest:?}"
    );
    let resumed = cursor_resumed(&bytes, 7, &tracker, 2, false).await;
    assert_eq!(
        resumed, honest,
        "a cursor at a transient mining-tip lookup resumes to the verdict"
    );
}

#[tokio::test]
async fn a_serialized_cursor_at_a_pause_resumes_to_the_verdict_1512() {
    // The checkpoint a Worker keeps is the cursor's bytes: round-trip it through
    // its own serialized form and resume, so the kept boundary and input survive
    // the persistence a held reader is paused across.
    let (bytes, tracker) = one_proven_tx();
    let honest = async_oneshot(&bytes, 64, &tracker).await;
    let resumed = cursor_resumed(&bytes, 7, &tracker, 1, true).await;
    assert_eq!(
        resumed, honest,
        "a serialized cursor at a pause resumes to the honest verdict"
    );
}

// ---------------------------------------------------------------------------
// The deferred-release retryable path: a held transaction released by its
// parent reaches the tracker once before any pop, so a retry re-drains the same
// ready set. Already terminal by construction; pinned here (#1512).
// ---------------------------------------------------------------------------

/// A V1 BEEF whose unproven child is written BEFORE its proven parent, so the
/// child is held until the parent folds and is then released: the release of the
/// held child asks the mining tip once before it pops. The parent's output
/// leaves a false stack, so the child's spend is refused; the verdict depends on
/// the child being read.
/// Written entry by entry (not through `Beef::to_binary`, which sorts), so the
/// out-of-order wire stands.
fn unproven_child_before_proven_parent() -> (Vec<u8>, MockChainTracker) {
    let mut parent = Transaction::new();
    parent.set_version(1);
    let mut pin = TransactionInput::new(Txid::from_display_bytes([0x0b; 32]), 0);
    pin.set_unlocking_script(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(pin).unwrap();
    parent
        .add_output(TransactionOutput::new(
            1000,
            LockingScript::from_binary(&[0x00]).unwrap(), // OP_0: the child's spend is refused
        ))
        .unwrap();
    parent.set_lock_time(0);
    let parent_raw = parent.to_binary();
    let parent_txid = Txid::from_hex(&parent.id()).unwrap();

    let mut child = Transaction::new();
    child.set_version(1);
    let mut cin = TransactionInput::new(parent_txid, 0);
    cin.set_unlocking_script(UnlockingScript::from_binary(&[]).unwrap());
    child.add_input(cin).unwrap();
    child
        .add_output(TransactionOutput::new(
            500,
            LockingScript::from_binary(&[0x51]).unwrap(),
        ))
        .unwrap();
    child.set_lock_time(0);
    let child_raw = child.to_binary();

    // The parent's BUMP, at a height the tracker will carry.
    let path = MerklePath::new(
        814_435,
        vec![vec![
            MerklePathLeaf::new_txid(0, parent_txid),
            MerklePathLeaf::new(1, MerkleHash::from_display_bytes([0x66; 32])),
        ]],
    )
    .unwrap();

    // Write the wire by hand, the child's raw entry before the parent's, so the
    // child is held for its parent and released when the parent folds.
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(1);
    path.to_writer(&mut w).unwrap();
    w.write_var_int(2);
    BeefTx::from_raw_tx(child_raw, None)
        .unwrap()
        .to_writer(&mut w, BEEF_V2)
        .unwrap();
    BeefTx::from_raw_tx(parent_raw, Some(0))
        .unwrap()
        .to_writer(&mut w, BEEF_V2)
        .unwrap();
    let bytes = w.into_bytes();

    let tracker = tracker_for(&bytes).with_mining_tip(None);
    (bytes, tracker)
}

#[tokio::test]
async fn a_deferred_release_retry_keeps_the_verdict_1512() {
    let (bytes, tracker) = unproven_child_before_proven_parent();
    let honest = async_oneshot(&bytes, 64, &tracker).await;
    let sync = sync_verdict(&bytes, &tracker);
    assert_eq!(
        honest, sync,
        "the async one-shot agrees with the synchronous reader on the out-of-order bundle"
    );
    assert!(
        !honest.is_valid(),
        "the child's spend is refused, so the verdict depends on the child: {honest:?}"
    );

    // The release of the held child asks the mining tip once, after the parent
    // folds and wakes it: the third header call (the BUMP root, then the child's
    // own tip when it is read and held, then this one). Fail that release lookup
    // once; the retry must re-drain the same ready set and keep the refusal.
    let (retried, _v, _src, flaky) = async_redriven(&bytes, 7, tracker, 3).await;
    assert_eq!(
        flaky.fired.load(Ordering::SeqCst),
        1,
        "the transient failure fired"
    );
    assert_eq!(
        retried, honest,
        "a retry during the deferred release re-answers the verdict"
    );
}

#[tokio::test]
async fn a_cursor_at_a_deferred_release_pause_resumes_to_the_verdict_1512() {
    // A cursor taken while the release of a held child is paused on a transient
    // mining-tip lookup: no element is in hand (the child was decoded and
    // deferred, and stands in the index's held set), so the cursor names no
    // input, and a resume re-drains the held child rather than re-reading it
    // from the source.
    let (bytes, tracker) = unproven_child_before_proven_parent();
    let honest = async_oneshot(&bytes, 64, &tracker).await;
    assert!(
        !honest.is_valid(),
        "the honest verdict is a refusal: {honest:?}"
    );

    // Pause on the release lookup (the third header call) and confirm the pause
    // stands between elements (the held child is in the index, not in hand).
    let flaky = FailOnce::new(tracker.clone(), 3);
    let mut src = Chunks::new(bytes.clone(), 7);
    let mut v = AsyncStreamVerifier::new(None);
    let paused = v.run(&mut src, &flaky).await;
    assert!(paused.is_err(), "the release lookup paused: {paused:?}");
    let cursor = v.cursor();
    assert_eq!(
        cursor.input_reached(),
        None,
        "the deferred-release pause stands between elements, no input in hand"
    );

    // The in-memory cursor and its serialized form both resume to the refusal,
    // since the held child travels in the cursor (and in its bytes).
    let resumed = cursor_resumed(&bytes, 7, &tracker, 3, false).await;
    assert_eq!(
        resumed, honest,
        "a cursor at a deferred-release pause resumes to the verdict"
    );
    let serialized = cursor_resumed(&bytes, 7, &tracker, 3, true).await;
    assert_eq!(serialized, honest, "the serialized cursor resumes likewise");
}

// ---------------------------------------------------------------------------
// The generated property: three readers agree, with an independent label
// ---------------------------------------------------------------------------

/// A small deterministic generator, the same sequence on every host (the
/// #1320 oracle's).
struct Draw(u64);

impl Draw {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    fn hash(&mut self) -> [u8; 32] {
        let mut h = [0u8; 32];
        for b in &mut h {
            *b = self.below(256) as u8;
        }
        h
    }
}

const SCRIPTS: &[&[u8]] = &[&[0x51], &[0x51, 0x87], &[0x01, 0xab, 0x75]];

fn transaction(draw: &mut Draw) -> Transaction {
    let mut tx = Transaction::new();
    tx.set_version(1 + draw.below(2) as u32);
    for _ in 0..=draw.below(2) {
        let mut input =
            TransactionInput::new(Txid::from_display_bytes(draw.hash()), draw.below(3) as u32);
        let script = SCRIPTS[draw.below(3) as usize];
        input.set_unlocking_script(UnlockingScript::from_binary(script).unwrap());
        input.sequence = u32::MAX - draw.below(2) as u32;
        tx.add_input(input).unwrap();
    }
    for _ in 0..=draw.below(2) {
        let script = SCRIPTS[draw.below(3) as usize];
        let value = [1, 546, 1_000_000][draw.below(3) as usize];
        tx.add_output(TransactionOutput::new(
            value,
            LockingScript::from_binary(script).unwrap(),
        ))
        .unwrap();
    }
    tx.set_lock_time(draw.below(2) as u32 * 500_000);
    tx
}

fn bump(draw: &mut Draw, txid: Txid, height: u32) -> MerklePath {
    let sibling = MerkleHash::from_display_bytes(draw.hash());
    let path = match draw.below(4) {
        0 => vec![vec![MerklePathLeaf::new_txid(0, txid)]],
        1 => vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new(1, sibling),
        ]],
        2 => vec![vec![
            MerklePathLeaf::new_txid(0, txid),
            MerklePathLeaf::new_duplicate(1),
        ]],
        _ => vec![
            vec![
                MerklePathLeaf::new(2, sibling),
                MerklePathLeaf::new_txid(3, txid),
            ],
            vec![MerklePathLeaf::new(
                0,
                MerkleHash::from_display_bytes(draw.hash()),
            )],
        ],
    };
    MerklePath::new(height, path).unwrap()
}

/// What a generated BEEF is: its bytes, the tracker that carries its roots, and
/// an independent label (`valid`) the generator stamps on it by construction,
/// sharing no code with any reader.
struct Case {
    bytes: Vec<u8>,
    tracker: MockChainTracker,
    valid: bool,
}

/// A BEEF of seed `seed`: one to three proven transactions written by `Beef`'s
/// own writers, then one of four shapes. The proven-and-whole shape is valid by
/// construction; a truncation or a corrupt version word is invalid.
fn generated(seed: u64) -> Case {
    let mut draw = Draw(seed);
    let mut beef = Beef::new();
    beef.version = V1;
    // A distinct block height per BUMP: the mock header service maps one root
    // to a height, so two BUMPs at one height would clobber a root and demote
    // a proven transaction.
    for i in 0..=draw.below(3) {
        let mut tx = transaction(&mut draw);
        // Keep the transaction off the 64-byte length that the CVE-2017-12842
        // rule reads as an unproven entry, so a proven transaction stays
        // proven and the construction label holds.
        while tx.to_binary().len() == 64 {
            tx.add_output(TransactionOutput::new(
                1,
                LockingScript::from_binary(&[0x51]).unwrap(),
            ))
            .unwrap();
        }
        let txid = Txid::from_hex(&tx.id()).unwrap();
        let index = beef.merge_bump(bump(&mut draw, txid, 800_000 + i as u32));
        beef.merge_raw_tx(tx.to_binary(), Some(index)).unwrap();
    }
    let whole = beef.to_binary().unwrap();
    let tracker = tracker_for(&whole);
    match draw.below(3) {
        0 => Case {
            bytes: whole,
            tracker,
            valid: true,
        },
        1 => {
            // A truncation inside the frame: a decoder refusal.
            let cut = 1 + draw.below(whole.len() as u64 - 1) as usize;
            Case {
                bytes: whole[..cut].to_vec(),
                tracker,
                valid: false,
            }
        }
        _ => {
            // A corrupt version word: a refusal on the first field.
            let mut bad = whole;
            bad[0] ^= 0xFF;
            Case {
                bytes: bad,
                tracker,
                valid: false,
            }
        }
    }
}

#[tokio::test]
async fn three_readers_agree_and_every_re_drive_is_terminal_1512() {
    let sizes = [7usize, 23, 4096];
    let mut valids = 0usize;
    let mut invalids = 0usize;
    let mut retries_fired = 0usize;
    let mut cursors_resumed = 0usize;
    for seed in 0..90u64 {
        let Case {
            bytes,
            tracker,
            valid,
        } = generated(seed);
        let size = sizes[(seed as usize) % sizes.len()];

        // The independent label the generator stamped and the two reference
        // readers.
        let oneshot = async_oneshot(&bytes, size, &tracker).await;
        let sync = sync_verdict(&bytes, &tracker);
        assert_eq!(
            oneshot, sync,
            "seed {seed}: the asynchronous one-shot matches the synchronous reader"
        );
        assert_eq!(
            oneshot.is_valid(),
            valid,
            "seed {seed}: the readers agree with the construction label"
        );

        // The re-driven reader across a transient failure at each of the first
        // three header calls, at this seed's chunk size.
        for fail_at in 1..=3usize {
            let (redriven, mut v, mut src, flaky) =
                async_redriven(&bytes, size, tracker.clone(), fail_at).await;
            if flaky.fired.load(Ordering::SeqCst) == 1 {
                retries_fired += 1;
            }
            assert_eq!(
                redriven, oneshot,
                "seed {seed}, fail_at {fail_at}: the re-driven verdict equals the one-shot"
            );
            // Terminal: a further drive re-answers and reads no more.
            let reads_before = src.reads;
            let again = v.run(&mut src, &flaky).await.unwrap();
            assert_eq!(
                again, redriven,
                "seed {seed}, fail_at {fail_at}: a terminal verifier re-answers"
            );
            assert_eq!(
                src.reads, reads_before,
                "seed {seed}, fail_at {fail_at}: a terminal verifier reads no more"
            );

            // The fourth path: a cursor taken at the pause and resumed must
            // reach the one-shot verdict too. Skipped when the first drive
            // reached a verdict without pausing (a refusal before any header
            // lookup, so nothing is checkpointed mid-reading).
            if let Some(resumed) = cursor_resumed_if_paused(&bytes, size, &tracker, fail_at).await {
                assert_eq!(
                    resumed, oneshot,
                    "seed {seed}, fail_at {fail_at}: a cursor at the pause resumes to the one-shot"
                );
                cursors_resumed += 1;
            }
        }
        if valid {
            valids += 1;
        } else {
            invalids += 1;
        }
    }
    assert!(valids > 10, "the generator reaches valid BEEFs: {valids}");
    assert!(
        invalids > 10,
        "the generator reaches invalid BEEFs: {invalids}"
    );
    assert!(
        retries_fired > 20,
        "the transient failure fires on many cases: {retries_fired}"
    );
    assert!(
        cursors_resumed > 10,
        "a cursor is taken at a pause and resumed on many cases: {cursors_resumed}"
    );
}
