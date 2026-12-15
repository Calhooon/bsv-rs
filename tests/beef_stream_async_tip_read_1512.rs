//! The synchronous and asynchronous BEEF streaming readers reach one verdict
//! on one input. The asynchronous reader reads the mining tip whenever it
//! checks spends, as the synchronous reader and its own deferred-release path
//! do, so a fold that judges an entry unproven always has the tip its finality
//! check reads, whatever proof index the entry carried on the wire.
//!
//! A regression witness and a generated property test over a small alphabet of
//! shapes (the entry's length, its proof index, its finality fields, and the
//! order of the two entries), each shape's verdict compared between the two
//! readers and against a plain oracle written from the finality rule itself
//! (sharing no code with the readers).
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::future::Future;

use bsv_rs::primitives::sha256d;
use bsv_rs::transaction::beef_stream::{
    display_hex, AsyncByteSource, BeefStream, Element, Hash32, SpendRefusal, StreamError,
};
use bsv_rs::transaction::{verify_stream, verify_stream_async, MockChainTracker, Verdict};

// ---------------------------------------------------------------------------
// Encoders (this crate's own byte layout, hand-written here because the tip
// turns on the lock time and the input sequence)
// ---------------------------------------------------------------------------

const V1: u32 = 0xEFBE_0001;
const OP_TRUE: u8 = 0x51;
const SEQ_FINAL: u32 = 0xFFFF_FFFF;

/// The chain tip the mock answers (a synthetic mainnet tip at this height):
/// the finality rule compares the lock time against this plus one.
const TIP_HEIGHT: u32 = 900_000;

fn varint(n: u64) -> Vec<u8> {
    if n < 0xFD {
        vec![n as u8]
    } else if n < 0x1_0000 {
        let mut v = vec![0xFD];
        v.extend_from_slice(&(n as u16).to_le_bytes());
        v
    } else if n < 0x1_0000_0000 {
        let mut v = vec![0xFE];
        v.extend_from_slice(&(n as u32).to_le_bytes());
        v
    } else {
        let mut v = vec![0xFF];
        v.extend_from_slice(&n.to_le_bytes());
        v
    }
}

/// A version-1 transaction: each input spends `(prev, vout)` with an empty
/// unlocking script and the given sequence; each output carries its value and
/// locking script; then the lock time.
fn tx(inputs: &[(Hash32, u32, u32)], outputs: &[(u64, Vec<u8>)], lock_time: u32) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.extend(varint(inputs.len() as u64));
    for (prev, vout, seq) in inputs {
        v.extend_from_slice(prev);
        v.extend_from_slice(&vout.to_le_bytes());
        v.push(0); // empty unlocking script
        v.extend_from_slice(&seq.to_le_bytes());
    }
    v.extend(varint(outputs.len() as u64));
    for (value, script) in outputs {
        v.extend_from_slice(&value.to_le_bytes());
        v.extend(varint(script.len() as u64));
        v.extend_from_slice(script);
    }
    v.extend_from_slice(&lock_time.to_le_bytes());
    v
}

fn txid(raw: &[u8]) -> Hash32 {
    sha256d(raw)
}

/// A BUMP of height `block_height` whose only level holds the txid at offset 0
/// (a client leaf) and a duplicate at offset 1.
fn bump_bytes(block_height: u64, leaf_txid: &Hash32) -> Vec<u8> {
    let mut v = varint(block_height);
    v.push(1); // tree height
    v.extend(varint(2)); // two leaves at level 0
    v.extend(varint(0)); // offset 0
    v.push(2); // client-txid leaf
    v.extend_from_slice(leaf_txid);
    v.extend(varint(1)); // offset 1
    v.push(1); // duplicate marker
    v
}

/// A raw transaction entry and its on-wire BUMP index (`None` is no proof).
#[derive(Clone)]
struct Entry {
    raw: Vec<u8>,
    index: Option<u64>,
}

/// The wire of a V1 BEEF: the BUMPs, then each raw entry with its index byte.
fn wire(bumps: &[Vec<u8>], entries: &[Entry]) -> Vec<u8> {
    let mut v = V1.to_le_bytes().to_vec();
    v.extend(varint(bumps.len() as u64));
    for bump in bumps {
        v.extend_from_slice(bump);
    }
    v.extend(varint(entries.len() as u64));
    for entry in entries {
        v.extend_from_slice(&entry.raw);
        match entry.index {
            Some(j) => {
                v.push(1);
                v.extend(varint(j));
            }
            None => v.push(0),
        }
    }
    v
}

/// The root a BUMP's bytes compute, read back through this crate's reader.
fn root_of(bump: &[u8]) -> Hash32 {
    let bytes = wire(std::slice::from_ref(&bump.to_vec()), &[]);
    let mut out = Vec::new();
    for element in BeefStream::new(bytes.as_slice()) {
        match element {
            Ok(e) => out.push(e),
            Err(StreamError::Refused(r)) => {
                panic!("the BUMP reads: {:?} at {}", r.reason, r.offset)
            }
            Err(e) => panic!("a slice does not fail: {e}"),
        }
    }
    match out.as_slice() {
        [Element::Bump(b)] => b.root,
        other => panic!("one BUMP expected, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The anchor: a proven parent whose output 0 the child spends
// ---------------------------------------------------------------------------

/// A proven parent, 61 bytes (not the ambiguous length), output 0 an `OP_TRUE`
/// anyone spends with an empty unlocking script.
fn anchor() -> Vec<u8> {
    tx(&[([0x2A; 32], 0, SEQ_FINAL)], &[(1_000, vec![OP_TRUE])], 0)
}

fn anchor_bump() -> Vec<u8> {
    bump_bytes(800_000, &txid(&anchor()))
}

/// A child spending the anchor's output 0. `pad` is the length of its own
/// output's locking script: 1 gives a 61-byte transaction, 4 the ambiguous
/// merkle-inner-node length, so the child's proof index is set aside and it is
/// judged as an unproven transaction.
fn child(lock_time: u32, seq: u32, pad: usize) -> Vec<u8> {
    tx(
        &[(txid(&anchor()), 0, seq)],
        &[(1, vec![OP_TRUE; pad])],
        lock_time,
    )
}

// ---------------------------------------------------------------------------
// The two readers
// ---------------------------------------------------------------------------

/// The mock tracker that carries the given roots and answers a synthetic tip at
/// [`TIP_HEIGHT`].
fn tracker(roots: &[(u32, Hash32)]) -> MockChainTracker {
    let mut tracker = MockChainTracker::new(TIP_HEIGHT);
    for (height, root) in roots {
        tracker.add_root(*height, display_hex(root));
    }
    tracker
}

struct Chunks {
    bytes: Vec<u8>,
    at: usize,
    size: usize,
}

impl AsyncByteSource for Chunks {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        if self.at == self.bytes.len() {
            return std::future::ready(Ok(None));
        }
        let end = (self.at + self.size).min(self.bytes.len());
        let chunk = self.bytes[self.at..end].to_vec();
        self.at = end;
        std::future::ready(Ok(Some(chunk)))
    }
}

fn sync_verdict(bytes: &[u8], tracker: &MockChainTracker) -> Verdict {
    verify_stream(bytes, tracker, None).expect("a slice does not fail")
}

async fn async_verdict(bytes: &[u8], tracker: &MockChainTracker, size: usize) -> Verdict {
    let mut source = Chunks {
        bytes: bytes.to_vec(),
        at: 0,
        size,
    };
    verify_stream_async(&mut source, tracker, None)
        .await
        .expect("a slice does not fail")
}

// ---------------------------------------------------------------------------
// The category and the oracle
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq, Clone)]
enum Outcome {
    Valid,
    NonFinal,
    Other(String),
}

/// The verdict reduced to the one of three outcomes this invariant turns on.
fn category(verdict: &Verdict) -> Outcome {
    match verdict {
        Verdict::Valid { .. } => Outcome::Valid,
        Verdict::SpendRefused {
            why: SpendRefusal::NonFinal { .. },
            ..
        } => Outcome::NonFinal,
        other => Outcome::Other(format!("{other:?}")),
    }
}

/// The outcome the finality rule alone gives, written from its definition and
/// sharing no code with the readers. An entry is proven only when it carries a
/// proof index and is not of the ambiguous length; a proven entry's spends are
/// not checked. An unproven entry with a non-zero lock time and a non-final
/// input sequence is final for the next block only when its lock time (below
/// 500,000,000) is under the tip height plus one; otherwise it is non-final.
/// Every other well-formed shape here is valid.
fn oracle(len64: bool, has_index: bool, lock_time: u32, seq_non_final: bool) -> Outcome {
    let proven = has_index && !len64;
    if proven {
        return Outcome::Valid;
    }
    if lock_time != 0 && seq_non_final {
        let limit = u64::from(TIP_HEIGHT) + 1;
        if u64::from(lock_time) >= limit {
            return Outcome::NonFinal;
        }
    }
    Outcome::Valid
}

// ---------------------------------------------------------------------------
// A shape and its bytes
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Shape {
    len64: bool,
    has_index: bool,
    lock_time: u32,
    seq_non_final: bool,
    parent_first: bool,
}

impl Shape {
    fn seq(self) -> u32 {
        if self.seq_non_final {
            0
        } else {
            SEQ_FINAL
        }
    }

    fn pad(self) -> usize {
        if self.len64 {
            4
        } else {
            1
        }
    }

    /// The BEEF's bytes and the tracker that carries its roots.
    fn build(self) -> (Vec<u8>, MockChainTracker) {
        let child_raw = child(self.lock_time, self.seq(), self.pad());
        let anchor_entry = Entry {
            raw: anchor(),
            index: Some(0),
        };
        let (bumps, child_index, mut roots) = if self.has_index {
            let child_bump = bump_bytes(800_001, &txid(&child_raw));
            (
                vec![anchor_bump(), child_bump.clone()],
                Some(1),
                vec![
                    (800_000u32, root_of(&anchor_bump())),
                    (800_001u32, root_of(&child_bump)),
                ],
            )
        } else {
            (
                vec![anchor_bump()],
                None,
                vec![(800_000u32, root_of(&anchor_bump()))],
            )
        };
        roots.sort_by_key(|(h, _)| *h);
        let child_entry = Entry {
            raw: child_raw,
            index: child_index,
        };
        let entries = if self.parent_first {
            vec![anchor_entry, child_entry]
        } else {
            vec![child_entry, anchor_entry]
        };
        (wire(&bumps, &entries), tracker(&roots))
    }

    fn label(self) -> String {
        format!(
            "len64={} index={} lock={} non_final_seq={} parent_first={}",
            self.len64, self.has_index, self.lock_time, self.seq_non_final, self.parent_first
        )
    }
}

// ---------------------------------------------------------------------------
// The regression witness
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_two_readers_agree_on_a_set_aside_entry_that_spends_under_a_proof_index_1512() {
    // The entry is of the ambiguous length and carries a proof index whose BUMP
    // holds its txid: the fold sets the proof aside and judges it unproven. It
    // is non-final in shape (a non-zero lock time and a non-final input) but
    // final for the next block under the tip, so the determined verdict is
    // valid. The child is read after its proven parent, so the fold reads it
    // directly (not through the deferred-release path).
    let shape = Shape {
        len64: true,
        has_index: true,
        lock_time: 1,
        seq_non_final: true,
        parent_first: true,
    };
    let (bytes, tracker) = shape.build();

    let sync = sync_verdict(&bytes, &tracker);
    assert_eq!(category(&sync), Outcome::Valid, "sync: {sync:?}");

    for size in [1, 7, 100, 4096] {
        let got = async_verdict(&bytes, &tracker, size).await;
        assert_eq!(
            category(&got),
            Outcome::Valid,
            "async in chunks of {size}: {got:?}"
        );
    }

    // The controls the matter named: the same entry with no proof index, and an
    // entry of a different length proven by its index, both valid on both
    // readers.
    for control in [
        Shape {
            len64: true,
            has_index: false,
            lock_time: 1,
            seq_non_final: true,
            parent_first: true,
        },
        Shape {
            len64: false,
            has_index: true,
            lock_time: 1,
            seq_non_final: true,
            parent_first: true,
        },
    ] {
        let (bytes, tracker) = control.build();
        assert_eq!(
            category(&sync_verdict(&bytes, &tracker)),
            Outcome::Valid,
            "sync control {}",
            control.label()
        );
        assert_eq!(
            category(&async_verdict(&bytes, &tracker, 7).await),
            Outcome::Valid,
            "async control {}",
            control.label()
        );
    }
}

// ---------------------------------------------------------------------------
// The generated property test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_two_readers_and_the_oracle_agree_on_every_shape_1512() {
    let mut checked = 0usize;
    for &len64 in &[true, false] {
        for &has_index in &[true, false] {
            // (lock_time, non-final sequence): a zero lock time (the finality
            // check is skipped), final at the tip, and non-final at the tip.
            for &(lock_time, seq_non_final) in &[(0u32, false), (1u32, true), (1_000_000u32, true)]
            {
                for &parent_first in &[true, false] {
                    let shape = Shape {
                        len64,
                        has_index,
                        lock_time,
                        seq_non_final,
                        parent_first,
                    };
                    let (bytes, tracker) = shape.build();
                    let want = oracle(len64, has_index, lock_time, seq_non_final);

                    let sync = category(&sync_verdict(&bytes, &tracker));
                    assert_eq!(
                        sync,
                        want,
                        "sync disagrees with the oracle: {}",
                        shape.label()
                    );

                    for size in [1usize, 100] {
                        let got = category(&async_verdict(&bytes, &tracker, size).await);
                        assert_eq!(
                            got,
                            want,
                            "async (chunks of {size}) disagrees with the oracle: {}",
                            shape.label()
                        );
                        assert_eq!(
                            got,
                            sync,
                            "the two readers disagree (chunks of {size}): {}",
                            shape.label()
                        );
                    }
                    checked += 1;
                }
            }
        }
    }
    // 2 lengths x 2 index states x 3 finality states x 2 orders.
    assert_eq!(checked, 24);
}
