//! The rows of the Lean definition `BeefOfAnySize` (bsv-stack-lean,
//! `lean/BeefOfAnySize/Scenarios.lean`, the no-limits program NL-1), replayed
//! through the streaming reader under SHA-256: the same shapes from the same
//! encoders, so the same byte layout and the same offsets.
//!
//! Each refusal row asserts the offset of the byte the refusal names and its
//! kind. The rows run for the BEEF's structure alone (the Lean's validity:
//! its shapes carry empty scripts); the spend rows at the end run with
//! scripts. Where the Lean wrote an element's offset by hand (40, 999) the
//! row asserts the offset the wire gives.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::collections::HashMap;

use bsv_rs::primitives::{from_hex, sha256, sha256d};
use bsv_rs::script::{LockingScript, ScriptResource, ScriptResourceLimit, UnlockingScript};
use bsv_rs::transaction::beef_stream::{
    display_hex, AsyncByteSource, BeefDecoder, Hash32, HeadersFn, Progress, SpendRefusal, Step,
};
use bsv_rs::transaction::{
    referenced_outpoints, resume, verify_stream, verify_stream_async, verify_stream_structure,
    verify_stream_two_pass, Beef, BeefStream, Cursor, Element, Kind, MerklePath, MockChainTracker,
    Reason, StreamVerifier, Transaction, TransactionInput, TransactionOutput, Verdict,
};

#[path = "support/element_from_raw_1033.rs"]
mod element_from_raw;

// ---------------------------------------------------------------------------
// The encoders (the Lean's `varintBytes`, `rawTx`, `bumpBytes`)
// ---------------------------------------------------------------------------

const V1: u32 = 0xEFBE_0001;
const V2: u32 = 0xEFBE_0002;
const ATOMIC: u32 = 0x0101_0101;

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

/// A raw transaction: version 1, the inputs with the given unlocking
/// scripts, the outputs, locktime 0.
fn tx_with(inputs: &[(Hash32, u32, &[u8])], outputs: &[(u64, &[u8])]) -> Vec<u8> {
    let mut v = 1u32.to_le_bytes().to_vec();
    v.extend(varint(inputs.len() as u64));
    for (prev, vout, script) in inputs {
        v.extend_from_slice(prev);
        v.extend_from_slice(&vout.to_le_bytes());
        v.extend(varint(script.len() as u64));
        v.extend_from_slice(script);
        v.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    }
    v.extend(varint(outputs.len() as u64));
    for (satoshis, script) in outputs {
        v.extend_from_slice(&satoshis.to_le_bytes());
        v.extend(varint(script.len() as u64));
        v.extend_from_slice(script);
    }
    v.extend_from_slice(&0u32.to_le_bytes());
    v
}

/// The Lean's `rawTx`: empty unlocking scripts, `n_out` outputs of one
/// satoshi with empty locking scripts.
fn raw_tx(inputs: &[(Hash32, u32)], n_out: usize) -> Vec<u8> {
    let inputs: Vec<(Hash32, u32, &[u8])> = inputs.iter().map(|(p, v)| (*p, *v, &[][..])).collect();
    let outputs: Vec<(u64, &[u8])> = (0..n_out).map(|_| (1u64, &[][..])).collect();
    tx_with(&inputs, &outputs)
}

fn txid(raw: &[u8]) -> Hash32 {
    sha256d(raw)
}

#[derive(Clone)]
enum LeafSpec {
    Hash(u64, Hash32, bool),
    Dup(u64),
}

fn bump_bytes(block_height: u64, tree_height: u8, levels: &[Vec<LeafSpec>]) -> Vec<u8> {
    let mut v = varint(block_height);
    v.push(tree_height);
    for level in levels {
        v.extend(varint(level.len() as u64));
        for leaf in level {
            match leaf {
                LeafSpec::Hash(offset, hash, client) => {
                    v.extend(varint(*offset));
                    v.push(if *client { 2 } else { 0 });
                    v.extend_from_slice(hash);
                }
                LeafSpec::Dup(offset) => {
                    v.extend(varint(*offset));
                    v.push(1);
                }
            }
        }
    }
    v
}

/// A transaction as the frame writes it.
#[derive(Clone)]
enum Entry {
    /// A raw transaction and its BUMP index.
    Raw(Vec<u8>, Option<u64>),
    /// A txid-only entry (V2).
    TxidOnly(Hash32),
}

/// The wire of a BEEF and the stream offset of each transaction entry (the
/// raw transaction's leading byte, or the 32 bytes of a txid-only entry).
fn wire(
    version: u32,
    subject: Option<Hash32>,
    bumps: &[Vec<u8>],
    txs: &[Entry],
) -> (Vec<u8>, Vec<u64>) {
    let mut v = Vec::new();
    if let Some(subject) = subject {
        v.extend_from_slice(&ATOMIC.to_le_bytes());
        v.extend_from_slice(&subject);
    }
    v.extend_from_slice(&version.to_le_bytes());
    v.extend(varint(bumps.len() as u64));
    for bump in bumps {
        v.extend_from_slice(bump);
    }
    v.extend(varint(txs.len() as u64));
    let mut offsets = Vec::new();
    for entry in txs {
        match entry {
            Entry::Raw(raw, index) if version == V1 => {
                offsets.push(v.len() as u64);
                v.extend_from_slice(raw);
                match index {
                    Some(j) => {
                        v.push(1);
                        v.extend(varint(*j));
                    }
                    None => v.push(0),
                }
            }
            Entry::Raw(raw, index) => {
                match index {
                    Some(j) => {
                        v.push(1);
                        v.extend(varint(*j));
                    }
                    None => v.push(0),
                }
                offsets.push(v.len() as u64);
                v.extend_from_slice(raw);
            }
            Entry::TxidOnly(txid) => {
                v.push(2);
                offsets.push(v.len() as u64);
                v.extend_from_slice(txid);
            }
        }
    }
    (v, offsets)
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// The elements of a stream, or the refusal that stopped it.
fn elements(bytes: &[u8]) -> Result<Vec<Element>, (u64, Reason)> {
    let mut out = Vec::new();
    for element in BeefStream::new(bytes) {
        match element {
            Ok(e) => out.push(e),
            Err(bsv_rs::transaction::beef_stream::StreamError::Refused(r)) => {
                return Err((r.offset, r.reason))
            }
            Err(e) => panic!("a slice does not fail: {e}"),
        }
    }
    Ok(out)
}

/// The root a BUMP's bytes compute (wire order).
fn root_of(bump: &[u8]) -> Hash32 {
    let (bytes, _) = wire(V1, None, &[bump.to_vec()], &[]);
    match elements(&bytes).expect("the BUMP reads").as_slice() {
        [Element::Bump(b)] => b.root,
        other => panic!("one BUMP expected, got {other:?}"),
    }
}

fn one_header(height: u64, root: Hash32) -> HashMap<u64, Hash32> {
    HashMap::from([(height, root)])
}

fn structure(bytes: &[u8], headers: &HashMap<u64, Hash32>) -> Verdict {
    verify_stream_structure(bytes, headers, None).expect("a slice does not fail")
}

fn refusal(verdict: Verdict) -> (u64, Reason) {
    match verdict {
        Verdict::Invalid {
            offset,
            kind,
            reason,
        } => {
            assert_eq!(kind, reason.kind());
            (offset, reason)
        }
        other => panic!("a refusal expected, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The chain: a proven anchor and `n` links (the Lean's `chain`)
// ---------------------------------------------------------------------------

struct Chain {
    bytes: Vec<u8>,
    /// The anchor, then each link: the txid and the stream offset.
    txs: Vec<(Hash32, u64)>,
    headers: HashMap<u64, Hash32>,
    anchor_root: Hash32,
}

/// The anchor (the Lean's `anchorTx`): one input naming a transaction the
/// BEEF does not carry, which its proof vouches for, and two outputs.
fn anchor_tx() -> Vec<u8> {
    raw_tx(&[([0x2A; 32], 0)], 2)
}

/// The anchor's BUMP: height 1, the anchor at offset 0, the duplicate marker
/// at offset 1.
fn anchor_bump() -> Vec<u8> {
    bump_bytes(
        800_000,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&anchor_tx()), true),
            LeafSpec::Dup(1),
        ]],
    )
}

/// The chain's entries: the anchor with BUMP index 0, then `n` links.
fn chain_entries(n: usize) -> Vec<Entry> {
    let mut entries = vec![Entry::Raw(anchor_tx(), Some(0))];
    let mut prev = txid(&anchor_tx());
    for _ in 0..n {
        let link = raw_tx(&[(prev, 0)], 1);
        prev = txid(&link);
        entries.push(Entry::Raw(link, None));
    }
    entries
}

fn chain_of(entries: &[Entry], subject: Option<Hash32>) -> Chain {
    let (bytes, offsets) = wire(V1, subject, &[anchor_bump()], entries);
    let txs = entries
        .iter()
        .zip(offsets)
        .map(|(e, at)| match e {
            Entry::Raw(raw, _) => (txid(raw), at),
            Entry::TxidOnly(t) => (*t, at),
        })
        .collect();
    let anchor_root = root_of(&anchor_bump());
    Chain {
        bytes,
        txs,
        headers: one_header(800_000, anchor_root),
        anchor_root,
    }
}

fn chain(n: usize, atomic: bool) -> Chain {
    let entries = chain_entries(n);
    let last = match entries.last().unwrap() {
        Entry::Raw(raw, _) => txid(raw),
        Entry::TxidOnly(t) => *t,
    };
    chain_of(&entries, atomic.then_some(last))
}

#[test]
fn the_twenty_eight_kinds_are_twenty_eight_and_distinct() {
    // The Lean's twenty-six lead; `ElementDisagrees` (#1033) and
    // `StepIsTransaction` (BRC-240), this crate's own, follow them.
    let (lean, own) = Kind::ALL.split_at(26);
    assert_eq!(format!("{own:?}"), "[ElementDisagrees, StepIsTransaction]");
    let lean_set: std::collections::HashSet<Kind> = lean.iter().copied().collect();
    assert_eq!(lean_set.len(), 26);
    let all: std::collections::HashSet<Kind> = Kind::ALL.iter().copied().collect();
    assert_eq!(Kind::ALL.len(), 28);
    assert_eq!(all.len(), 28);
    assert!(all.contains(&Kind::DuplicateOffset));
    assert!(all.contains(&Kind::LeftDuplicateBelow));
    assert!(all.contains(&Kind::StepIsTransaction));
    assert!(all.contains(&Kind::ElementDisagrees));
}

#[test]
fn the_small_chain_is_accepted_one_step_per_element() {
    // The Lean's `small`: five elements, five steps (`small_accepted`).
    let c = chain(3, false);
    let mut reader = StreamVerifier::structure_only(c.bytes.as_slice(), &c.headers, None);
    let mut steps = 0;
    let verdict = loop {
        match reader.step().unwrap() {
            Progress::Stepped => steps += 1,
            Progress::Verdict(v) => break v,
        }
    };
    assert_eq!(steps, 5);
    assert_eq!(reader.index().steps(), 5);
    assert_eq!(
        verdict,
        Verdict::Valid {
            subject: None,
            roots: vec![(800_000, c.anchor_root)]
        }
    );
    // The Lean's layout: the BUMP at 5, 43 bytes; the anchor at 49.
    assert_eq!(c.txs[0].1, 49);

    // Atomic on the last link (`small_atomic_accepted`).
    let a = chain(3, true);
    let last = a.txs.last().unwrap().0;
    assert_eq!(
        structure(&a.bytes, &a.headers),
        Verdict::Valid {
            subject: Some(last),
            roots: vec![(800_000, a.anchor_root)]
        }
    );
}

// ---------------------------------------------------------------------------
// The BUMPs
// ---------------------------------------------------------------------------

fn tag(bytes: &[u8]) -> Hash32 {
    sha256(bytes)
}

/// The Lean's `wideBump`: every position of a block of `2^k` at level 0,
/// nothing above.
fn wide_bump(k: u8) -> Vec<u8> {
    let mut levels = vec![(0..1u64 << k)
        .map(|i| LeafSpec::Hash(i, tag(&(i as u32).to_le_bytes()), true))
        .collect::<Vec<_>>()];
    levels.resize(k as usize, Vec::new());
    bump_bytes(800_001, k, &levels)
}

#[test]
fn the_wide_bump_of_four_leaves_is_accepted() {
    // `wide_small_accepted`.
    let bump = wide_bump(2);
    let (bytes, _) = wire(V1, None, std::slice::from_ref(&bump), &[]);
    let leaves: Vec<Hash32> = (0..4u32).map(|i| tag(&i.to_le_bytes())).collect();
    let pair = |a: &Hash32, b: &Hash32| sha256d(&[a.as_slice(), b.as_slice()].concat());
    let root = pair(&pair(&leaves[0], &leaves[1]), &pair(&leaves[2], &leaves[3]));
    assert_eq!(root_of(&bump), root);
    assert!(structure(&bytes, &one_header(800_001, root)).is_valid());
}

/// The Lean's `compoundLevels`: two txids of interest in a block of 16, every
/// sibling the paths need carried.
fn compound_levels() -> Vec<Vec<LeafSpec>> {
    vec![
        vec![
            LeafSpec::Hash(5, tag(&[5]), true),
            LeafSpec::Hash(4, tag(&[4]), false),
            LeafSpec::Hash(9, tag(&[9]), true),
            LeafSpec::Hash(8, tag(&[8]), false),
        ],
        vec![
            LeafSpec::Hash(3, tag(&[1, 3]), false),
            LeafSpec::Hash(5, tag(&[1, 5]), false),
        ],
        vec![
            LeafSpec::Hash(0, tag(&[2, 0]), false),
            LeafSpec::Hash(3, tag(&[2, 3]), false),
        ],
        vec![],
    ]
}

#[test]
fn the_compound_bump_is_accepted_and_a_missing_sibling_is_named() {
    // `compound_accepted`.
    let bump = bump_bytes(800_002, 4, &compound_levels());
    let headers = one_header(800_002, root_of(&bump));
    let (bytes, _) = wire(V1, None, &[bump], &[]);
    assert!(structure(&bytes, &headers).is_valid());

    // `broken_refused`: the level-1 sibling at offset 3 dropped. The refusal
    // names the level-0 leaf whose path breaks (the leading leaf, at stream
    // offset 12) and the node that is missing; never a duplicate assumed.
    let mut levels = compound_levels();
    levels[1] = vec![LeafSpec::Hash(5, tag(&[1, 5]), false)];
    let (bytes, _) = wire(V1, None, &[bump_bytes(800_002, 4, &levels)], &[]);
    assert_eq!(
        refusal(structure(&bytes, &headers)),
        (
            12,
            Reason::MissingSibling {
                level: 1,
                offset: 3
            }
        )
    );
}

#[test]
fn a_tree_height_byte_of_65_is_refused_at_its_offset_and_64_reads() {
    // `height65_refused`, `height65_wire_refused`: the BUMP at 5, a five-byte
    // block height, the tree-height byte at 10.
    let bump = bump_bytes(800_003, 65, &[vec![LeafSpec::Hash(0, tag(&[0]), true)]]);
    let (bytes, _) = wire(V1, None, &[bump], &[]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (10, Reason::TreeHeightOver64 { height: 65 })
    );

    // `height64_parses`: the format's bound, not a size rule.
    let mut levels = vec![vec![LeafSpec::Hash(0, tag(&[0]), true), LeafSpec::Dup(1)]];
    levels.resize(64, vec![LeafSpec::Dup(1)]);
    let bump = bump_bytes(800_003, 64, &levels);
    let headers = one_header(800_003, root_of(&bump));
    let (bytes, _) = wire(V1, None, &[bump], &[]);
    match elements(&bytes).unwrap().as_slice() {
        [Element::Bump(b)] => assert_eq!(b.levels.len(), 64),
        other => panic!("one BUMP expected, got {other:?}"),
    }
    assert!(structure(&bytes, &headers).is_valid());

    // A tree height of 0 has no level 0.
    let (bytes, _) = wire(V1, None, &[bump_bytes(800_003, 0, &[])], &[]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (10, Reason::TreeHeightZero)
    );
}

#[test]
fn a_leaf_outside_its_level_and_a_flag_outside_its_table_are_named() {
    // Level 0 of a tree of height 2 is four wide: offset 4 is outside it.
    let bump = bump_bytes(
        800_003,
        2,
        &[vec![LeafSpec::Hash(4, tag(&[0]), true)], vec![]],
    );
    let (bytes, _) = wire(V1, None, &[bump], &[]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (
            12,
            Reason::OffsetOutsideTree {
                level: 0,
                offset: 4
            }
        )
    );

    // A leaf flag of 3, at the flag's own byte.
    let mut bump = varint(800_003);
    bump.extend_from_slice(&[1, 1, 0, 3]);
    let (bytes, _) = wire(V1, None, &[bump], &[]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (13, Reason::BadFlag { byte: 3 })
    );

    // A level 0 with no hash proves nothing.
    let bump = bump_bytes(800_003, 1, &[vec![LeafSpec::Dup(1)]]);
    let (bytes, _) = wire(V1, None, &[bump], &[]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (5, Reason::NoTxidAtLevelZero)
    );

    // A node the level below determines differs from the one carried.
    let bump = bump_bytes(
        800_003,
        2,
        &[
            vec![
                LeafSpec::Hash(0, tag(&[0]), true),
                LeafSpec::Hash(1, tag(&[1]), false),
            ],
            vec![LeafSpec::Hash(0, tag(&[9]), false), LeafSpec::Dup(1)],
        ],
    );
    let (bytes, _) = wire(V1, None, &[bump], &[]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (
            12,
            Reason::MismatchedNode {
                level: 1,
                offset: 0
            }
        )
    );
}

// ---------------------------------------------------------------------------
// The refusals the charter names, each with its offset
// ---------------------------------------------------------------------------

#[test]
fn an_input_naming_no_element_is_refused_at_its_32_bytes() {
    // `orphan_refused`: the transaction at 6, the previous txid at 11.
    let stranger = tag(&[42]);
    let orphan = raw_tx(&[(stranger, 0)], 1);
    let (bytes, offsets) = wire(V1, None, &[], &[Entry::Raw(orphan.clone(), None)]);
    assert_eq!(offsets, vec![6]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (11, Reason::InputNamesNoElement { txid: stranger })
    );

    // `proven_orphan_accepted`: the same transaction proven by a BUMP; its
    // proof vouches for its inputs (0062.md:178-183).
    let bump = bump_bytes(
        800_004,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&orphan), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_004, root_of(&bump));
    let (bytes, _) = wire(V1, None, &[bump], &[Entry::Raw(orphan, Some(0))]);
    assert!(structure(&bytes, &headers).is_valid());
}

#[test]
fn a_root_the_headers_do_not_carry_is_refused_at_the_bump() {
    // `root_not_carried_refused`, `no_header_refused`.
    let c = chain(3, false);
    let expected = (
        5,
        Reason::RootNotCarried {
            height: 800_000,
            root: c.anchor_root,
        },
    );
    let mut other = c.anchor_root;
    other[0] ^= 1;
    assert_eq!(
        refusal(structure(&c.bytes, &one_header(800_000, other))),
        expected
    );
    assert_eq!(
        refusal(structure(&c.bytes, &one_header(1, [0u8; 32]))),
        expected
    );
}

#[test]
fn a_subject_whose_graph_leaves_a_later_link_out_is_refused() {
    // `wrong_subject_refused`: the second link as the subject of the
    // three-link chain. Under the graph rule (0.8.1, BRC-95) the subject is
    // a raw transaction of the BEEF, so it is not missing; the third link is
    // outside its graph and is the refusal, at its offset. Until 0.8.0 the
    // positional rule named the subject at offset 4, `SubjectMissing`.
    let entries = chain_entries(3);
    let second = match &entries[2] {
        Entry::Raw(raw, _) => txid(raw),
        Entry::TxidOnly(_) => unreachable!(),
    };
    let c = chain_of(&entries, Some(second));
    let (third, third_at) = c.txs[3];
    assert_eq!(
        refusal(structure(&c.bytes, &c.headers)),
        (third_at, Reason::UnrelatedTransaction { txid: third })
    );
    // A subject the BEEF does not carry is still missing, at offset 4.
    let stranger = tag(&[7]);
    let c = chain_of(&entries, Some(stranger));
    assert_eq!(
        refusal(structure(&c.bytes, &c.headers)),
        (4, Reason::SubjectMissing { subject: stranger })
    );
}

/// The Lean's `withSide`: the three-link chain with a side transaction, which
/// spends the anchor's other output and which nothing spends, before the last
/// link.
fn with_side() -> (Vec<Entry>, Hash32, Hash32) {
    let mut entries = chain_entries(3);
    let anchor = txid(&anchor_tx());
    let side = raw_tx(&[(anchor, 1)], 1);
    let side_txid = txid(&side);
    let last = match entries.last().unwrap() {
        Entry::Raw(raw, _) => txid(raw),
        Entry::TxidOnly(_) => unreachable!(),
    };
    entries.insert(3, Entry::Raw(side, None));
    (entries, side_txid, last)
}

#[test]
fn an_unrelated_transaction_is_refused_at_its_offset() {
    // `unrelated_refused`.
    let (entries, side, last) = with_side();
    let c = chain_of(&entries, Some(last));
    let side_at = c.txs[3].1;
    assert_eq!(c.txs[3].0, side);
    assert_eq!(
        refusal(structure(&c.bytes, &c.headers)),
        (side_at, Reason::UnrelatedTransaction { txid: side })
    );

    // `side_without_subject_accepted`: the atomic rule's concern alone.
    let c = chain_of(&entries, None);
    assert!(structure(&c.bytes, &c.headers).is_valid());
}

#[test]
fn a_txid_only_entry_is_accepted_when_a_bump_proves_it() {
    // `stub_proven`, `stub_not_proven`: V2, the BUMP at 5 (43 bytes), the
    // count at 48, the format byte at 49, the 32 bytes at 50.
    let anchor = txid(&anchor_tx());
    let headers = one_header(800_000, root_of(&anchor_bump()));
    let (bytes, offsets) = wire(V2, None, &[anchor_bump()], &[Entry::TxidOnly(anchor)]);
    assert_eq!(offsets, vec![50]);
    assert!(structure(&bytes, &headers).is_valid());

    let stranger = tag(&[42]);
    let (bytes, _) = wire(V2, None, &[anchor_bump()], &[Entry::TxidOnly(stranger)]);
    assert_eq!(
        refusal(structure(&bytes, &headers)),
        (50, Reason::StubNotProven { txid: stranger })
    );

    // A V2 format byte of 3.
    let mut bytes = V2.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0, 1, 3]);
    assert_eq!(
        refusal(structure(&bytes, &headers)),
        (6, Reason::BadFlag { byte: 3 })
    );
}

#[test]
fn a_bump_index_is_held_to_the_bump_it_names() {
    // `bad_index_refused`, `not_in_bump_refused`: the transaction at 49.
    let headers = one_header(800_000, root_of(&anchor_bump()));
    let (bytes, offsets) = wire(
        V1,
        None,
        &[anchor_bump()],
        &[Entry::Raw(anchor_tx(), Some(1))],
    );
    assert_eq!(offsets, vec![49]);
    assert_eq!(
        refusal(structure(&bytes, &headers)),
        (49, Reason::BumpIndexNamesNoBump { index: 1 })
    );

    let side = raw_tx(&[(txid(&anchor_tx()), 1)], 1);
    let (bytes, _) = wire(
        V1,
        None,
        &[anchor_bump()],
        &[Entry::Raw(side.clone(), Some(0))],
    );
    assert_eq!(
        refusal(structure(&bytes, &headers)),
        (
            49,
            Reason::TxidNotInBump {
                index: 0,
                txid: txid(&side)
            }
        )
    );

    // A has-BUMP byte of 2 (V1), at the byte.
    let (mut bytes, _) = wire(V1, None, &[anchor_bump()], &[Entry::Raw(anchor_tx(), None)]);
    let last = bytes.len() - 1;
    bytes[last] = 2;
    assert_eq!(
        refusal(structure(&bytes, &headers)),
        (last as u64, Reason::BadFlag { byte: 2 })
    );
}

#[test]
fn a_claimed_count_is_read_and_the_refusal_is_for_the_bytes() {
    // `huge_count_refused_for_bytes`: nBUMPs of 4,294,967,295 over an empty
    // stream is a bad varint at 9, where the BUMP's block height was due.
    let mut bytes = V1.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0xFE, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (9, Reason::BadVarint)
    );

    // The same for nTransactions, and for a count of 2^64 - 1: a truncated
    // version field at 14, where the transaction was due.
    let mut bytes = V1.to_le_bytes().to_vec();
    bytes.push(0);
    bytes.push(0xFF);
    bytes.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (14, Reason::Truncated { needed: 4 })
    );

    // `bad_version_refused`.
    let mut bytes = 7u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0, 0]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (0, Reason::BadVersion { word: 7 })
    );
    // Behind the atomic prefix the version word sits at 36.
    let mut bytes = ATOMIC.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0u8; 32]);
    bytes.extend_from_slice(&7u32.to_le_bytes());
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (36, Reason::BadVersion { word: 7 })
    );
    // An empty stream: the version word was due.
    assert_eq!(
        refusal(structure(&[], &HashMap::new())),
        (0, Reason::Truncated { needed: 4 })
    );
}

// ---------------------------------------------------------------------------
// The resumption at `k`
// ---------------------------------------------------------------------------

/// The cursor after `k` elements, through its bytes.
fn cursor_at(
    bytes: &[u8],
    headers: &HashMap<u64, Hash32>,
    k: u64,
    scripts: bool,
) -> Option<Cursor> {
    let mut reader = if scripts {
        StreamVerifier::new(bytes, headers, None)
    } else {
        StreamVerifier::structure_only(bytes, headers, None)
    };
    for _ in 0..k {
        match reader.step().unwrap() {
            Progress::Stepped => {}
            Progress::Verdict(_) => return None,
        }
    }
    let cursor = reader.cursor();
    assert_eq!(cursor.elements_read(), k);
    let stored = cursor.to_binary();
    let restored = Cursor::from_binary(&stored).expect("the cursor's bytes read back");
    assert_eq!(restored, cursor);
    assert_eq!(restored.to_binary(), stored);
    Some(restored)
}

fn resumes_at(bytes: &[u8], headers: &HashMap<u64, Hash32>, k: u64) -> bool {
    let whole = structure(bytes, headers);
    let Some(cursor) = cursor_at(bytes, headers, k, false) else {
        return false;
    };
    let rest = &bytes[cursor.offset() as usize..];
    resume(cursor, rest, headers).unwrap() == whole
}

#[test]
fn a_cursor_at_every_k_resumes_to_the_whole_verdict() {
    // `small_resumes`: every k of the five elements.
    let c = chain(3, false);
    assert!(structure(&c.bytes, &c.headers).is_valid());
    for k in 0..=5 {
        assert!(resumes_at(&c.bytes, &c.headers, k), "k = {k}");
    }
    // `small_atomic_resumes`.
    let a = chain(3, true);
    assert!(structure(&a.bytes, &a.headers).is_valid());
    for k in 0..=5 {
        assert!(resumes_at(&a.bytes, &a.headers, k), "atomic, k = {k}");
    }
    // `refusing_resumes`: a cursor into a reading that refuses later yields
    // the same refusal.
    let (entries, side, last) = with_side();
    let c = chain_of(&entries, Some(last));
    assert_eq!(
        structure(&c.bytes, &c.headers),
        Verdict::Invalid {
            offset: c.txs[3].1,
            kind: Kind::UnrelatedTransaction,
            reason: Reason::UnrelatedTransaction { txid: side }
        }
    );
    for k in 0..=6 {
        assert!(resumes_at(&c.bytes, &c.headers, k), "refusing, k = {k}");
    }
    // A reading that refuses inside an element: the cursor before it resumes
    // to the same refusal at the same offset.
    let c = chain(3, false);
    let wrong = one_header(800_000, [7u8; 32]);
    assert!(resumes_at(&c.bytes, &wrong, 0));
}

// ---------------------------------------------------------------------------
// The BRC-62 example at the pin (BRCs@5119a9b transactions/0062.md:150-154)
// ---------------------------------------------------------------------------

const BRC62_EXAMPLE: &str = concat!(
    "0100beef01fe636d0c0007021400fe507c0c7aa754cef1f7889d5fd395cf1f785dd7de98eed895dbedfe4e5b",
    "c70d1502ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e010b00bc4ff395ef",
    "d11719b277694cface5aa50d085a0bb81f613f70313acd28cf4557010400574b2d9142b8d28b61d88e3b2c3f",
    "44d858411356b49a28a4643b6d1a6a092a5201030051a05fc84d531b5d250c23f4f886f6812f9fe3f402d616",
    "07f977b4ecd2701c19010000fd781529d58fc2523cf396a7f25440b409857e7e221766c57214b1d38c7b481f",
    "01010062f542f45ea3660f86c013ced80534cb5fd4c19d66c56e7e8c5d4bf2d40acc5e010100b121e91836fd",
    "7cd5102b654e9f72f3cf6fdbfd0b161c53a9c54b12c841126331020100000001cd4e4cac3c7b56920d1e7655",
    "e7e260d31f29d9a388d04910f1bbd72304a79029010000006b483045022100e75279a205a547c445719420aa",
    "3138bf14743e3f42618e5f86a19bde14bb95f7022064777d34776b05d816daf1699493fcdf2ef5a5ab1ad710",
    "d9c97bfb5b8f7cef3641210263e2dee22b1ddc5e11f6fab8bcd2378bdd19580d640501ea956ec0e786f93e76",
    "ffffffff013e660000000000001976a9146bfd5c7fbe21529d45803dbcf0c87dd3c71efbc288ac0000000001",
    "000100000001ac4e164f5bc16746bb0868404292ac8318bbac3800e4aad13a014da427adce3e000000006a47",
    "304402203a61a2e931612b4bda08d541cfb980885173b8dcf64a3471238ae7abcd368d6402204cbf24f04b9a",
    "a2256d8901f0ed97866603d2be8324c2bfb7a37bf8fc90edd5b441210263e2dee22b1ddc5e11f6fab8bcd237",
    "8bdd19580d640501ea956ec0e786f93e76ffffffff013c660000000000001976a9146bfd5c7fbe21529d4580",
    "3dbcf0c87dd3c71efbc288ac0000000000",
);

fn example() -> Vec<u8> {
    from_hex(BRC62_EXAMPLE).unwrap()
}

#[test]
fn the_brc62_example_is_cut_as_the_lean_cuts_it_and_is_accepted() {
    let bytes = example();
    assert_eq!(bytes.len(), 677);
    // `example_cut`: one BUMP of 285 bytes at 5, the parent (192 bytes, BUMP
    // index 0) at 291, the payment (191 bytes) at 485.
    let els = elements(&bytes).unwrap();
    let shape: Vec<(u64, u64, Option<u64>)> = els
        .iter()
        .map(|e| {
            let index = match e {
                Element::Tx { bump_index, .. } => *bump_index,
                _ => None,
            };
            (e.offset(), e.wire_len(), index)
        })
        .collect();
    assert_eq!(
        shape,
        vec![(5, 285, None), (291, 192, Some(0)), (485, 191, None)]
    );

    // The in-memory reader agrees on the root and on the txids.
    let mut beef = Beef::from_binary(&bytes).unwrap();
    let Element::Bump(bump) = &els[0] else {
        panic!("a BUMP leads")
    };
    assert_eq!(bump.block_height, 814_435);
    assert_eq!(
        display_hex(&bump.root),
        beef.bumps()[0].compute_root(None).unwrap().to_string()
    );
    assert_eq!(
        bump.to_merkle_path()
            .unwrap()
            .to_binary()
            .expect("the path holds only states a BUMP writes (#817)"),
        beef.bumps()[0]
            .to_binary()
            .expect("the path holds only states a BUMP writes (#817)")
    );
    let stream_txids: Vec<String> = els
        .iter()
        .filter_map(|e| match e {
            Element::Tx { txid, .. } => Some(display_hex(txid)),
            _ => None,
        })
        .collect();
    let memory_txids: Vec<String> = beef
        .txs()
        .iter()
        .map(bsv_rs::transaction::BeefTx::id)
        .collect();
    assert_eq!(stream_txids, memory_txids);
    assert!(beef.verify_valid(false).valid);

    // `example_accepted`, under SHA-256: the parent's txid is the hash the
    // BUMP carries, and the payment's signature spends the parent's output.
    let headers = one_header(814_435, bump.root);
    let roots = vec![(814_435, bump.root)];
    assert_eq!(
        structure(&bytes, &headers),
        Verdict::Valid {
            subject: None,
            roots: roots.clone()
        }
    );
    assert_eq!(
        verify_stream(bytes.as_slice(), &headers, None).unwrap(),
        Verdict::Valid {
            subject: None,
            roots: roots.clone()
        }
    );

    // `atomic_example_accepted`, `atomic_example_wrong_subject`.
    let (
        Element::Tx { txid: parent, .. },
        Element::Tx {
            txid: payment,
            offset: payment_at,
            ..
        },
    ) = (&els[1], &els[2])
    else {
        panic!("two transactions follow")
    };
    let atomic = |subject: &Hash32| {
        let mut v = ATOMIC.to_le_bytes().to_vec();
        v.extend_from_slice(subject);
        v.extend_from_slice(&bytes);
        v
    };
    assert_eq!(
        verify_stream(atomic(payment).as_slice(), &headers, None).unwrap(),
        Verdict::Valid {
            subject: Some(*payment),
            roots
        }
    );
    // The parent as the subject: present, so not missing (0.8.1); the
    // payment is outside its graph, at its offset behind the 36-byte prefix.
    assert_eq!(
        refusal(verify_stream(atomic(parent).as_slice(), &headers, None).unwrap()),
        (
            payment_at + 36,
            Reason::UnrelatedTransaction { txid: *payment }
        )
    );

    // `trailing_refused`.
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        refusal(verify_stream(trailing.as_slice(), &headers, None).unwrap()),
        (677, Reason::TrailingBytes)
    );

    // A subject the caller names, without the prefix: the payment's graph
    // holds the parent; the parent's does not hold the payment, and the
    // refusal names it (0.8.1; `SubjectMissing` at the payment until 0.8.0).
    assert!(verify_stream(bytes.as_slice(), &headers, Some(*payment))
        .unwrap()
        .is_valid());
    assert_eq!(*payment_at, 485);
    assert_eq!(
        refusal(verify_stream(bytes.as_slice(), &headers, Some(*parent)).unwrap()),
        (485, Reason::UnrelatedTransaction { txid: *payment })
    );
    // A subject the caller names against a prefix that names another.
    assert_eq!(
        refusal(verify_stream(atomic(payment).as_slice(), &headers, Some(*parent)).unwrap()),
        (4, Reason::SubjectMissing { subject: *parent })
    );
}

#[test]
fn the_example_reads_the_same_in_chunks_of_every_size_and_resumes_at_every_k() {
    let bytes = example();
    let whole = elements(&bytes).unwrap();
    for size in 1..=64usize {
        let mut decoder = BeefDecoder::new();
        let mut got = Vec::new();
        for chunk in bytes.chunks(size) {
            let mut input = chunk;
            while let Step::Element(e) = decoder.next(&mut input).unwrap() {
                got.push(e);
            }
            assert_eq!(input, <[u8; 0]>::default());
        }
        decoder.finish().unwrap();
        assert_eq!(got, whole, "chunks of {size}");
        assert_eq!(decoder.offset(), 677);
    }

    // With scripts: a cursor after each element carries the parent's output
    // the payment spends.
    let Element::Bump(bump) = &whole[0] else {
        panic!("a BUMP leads")
    };
    let headers = one_header(814_435, bump.root);
    let verdict = verify_stream(bytes.as_slice(), &headers, None).unwrap();
    assert!(verdict.is_valid());
    for k in 0..=3 {
        let cursor = cursor_at(&bytes, &headers, k, true).unwrap();
        if k == 2 {
            assert_eq!(cursor.index().retained_outputs(), (1, 25));
        }
        if k == 3 {
            // The parent's one output is spent and gone; the payment's waits.
            assert_eq!(cursor.index().retained_outputs(), (1, 25));
        }
        let rest = &bytes[cursor.offset() as usize..];
        assert_eq!(resume(cursor, rest, &headers).unwrap(), verdict, "k = {k}");
    }
}

#[test]
fn every_truncation_of_the_example_is_a_refusal_at_the_field_that_ran_out() {
    let bytes = example();
    let els = elements(&bytes).unwrap();
    let Element::Bump(bump) = &els[0] else {
        panic!("a BUMP leads")
    };
    let headers = one_header(814_435, bump.root);
    for len in 0..bytes.len() {
        let (offset, reason) = refusal(verify_stream(&bytes[..len], &headers, None).unwrap());
        assert!(
            matches!(reason, Reason::Truncated { .. } | Reason::BadVarint),
            "cut at {len}: {reason:?}"
        );
        assert!(offset <= len as u64, "cut at {len}: named {offset}");
    }
}

// ---------------------------------------------------------------------------
// The one-transaction block: accepted here, refused by the Lean definition
// ---------------------------------------------------------------------------

#[test]
fn a_block_of_one_transaction_has_a_one_leaf_bump_whose_root_is_the_txid() {
    // `MerklePath::from_coinbase_txid` writes one level holding the one leaf
    // (the reference: ts-stack@edf6e03 MerklePath.ts:345,390-391). The root
    // is the txid. The Lean's climb answers `missingSibling 0 1` for these
    // bytes; this reader follows the reference.
    // The one transaction of such a block is its coinbase: one input, the
    // null outpoint (the Lean's `loneTx`).
    let coinbase = raw_tx(&[([0u8; 32], 0xFFFF_FFFF)], 1);
    let id = txid(&coinbase);
    let path = MerklePath::from_coinbase_txid(display_hex(&id).parse().unwrap(), 800_010);
    assert_eq!(path.compute_root(None).unwrap(), display_hex(&id));
    let bump = path
        .to_binary()
        .expect("the path holds only states a BUMP writes (#817)");
    assert_eq!(root_of(&bump), id);
    let (bytes, _) = wire(V1, None, &[bump], &[Entry::Raw(coinbase, Some(0))]);
    assert!(structure(&bytes, &one_header(800_010, id)).is_valid());

    // The one leaf at offset 1 is not that shape: the Lean's rule stands.
    let bump = bump_bytes(800_010, 1, &[vec![LeafSpec::Hash(1, id, true)]]);
    let (bytes, _) = wire(V1, None, &[bump], &[]);
    assert_eq!(
        refusal(structure(&bytes, &HashMap::new())),
        (
            12,
            Reason::MissingSibling {
                level: 0,
                offset: 0
            }
        )
    );
}

// ---------------------------------------------------------------------------
// The spends: the interpreter's verdict, never one of the twenty kinds
// ---------------------------------------------------------------------------

const OP_TRUE: &[u8] = &[0x51];
const OP_FALSE: &[u8] = &[0x00];

/// A proven funding transaction with the given outputs, and its BUMP.
fn funded(outputs: &[(u64, &[u8])]) -> (Vec<u8>, Vec<u8>, HashMap<u64, Hash32>) {
    let funding = tx_with(&[([0xAA; 32], 0, &[])], outputs);
    let bump = bump_bytes(
        800_000,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&funding), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_000, root_of(&bump));
    (funding, bump, headers)
}

fn scripts(bytes: &[u8], headers: &HashMap<u64, Hash32>) -> Verdict {
    verify_stream(bytes, headers, None).unwrap()
}

#[test]
fn a_spend_the_script_allows_is_valid_and_one_it_refuses_is_a_spend_refusal() {
    let (funding, bump, headers) = funded(&[(1_000, OP_TRUE), (1_000, OP_FALSE)]);
    let f = txid(&funding);

    let good = tx_with(&[(f, 0, &[])], &[(1_000, OP_TRUE)]);
    let (bytes, _) = wire(
        V1,
        None,
        std::slice::from_ref(&bump),
        &[Entry::Raw(funding.clone(), Some(0)), Entry::Raw(good, None)],
    );
    assert!(scripts(&bytes, &headers).is_valid());

    // The second output is locked by OP_FALSE: the script refuses, and the
    // structure alone is still a valid BEEF.
    let bad = tx_with(&[(f, 1, &[])], &[(1_000, OP_TRUE)]);
    let (bytes, offsets) = wire(
        V1,
        None,
        std::slice::from_ref(&bump),
        &[
            Entry::Raw(funding.clone(), Some(0)),
            Entry::Raw(bad.clone(), None),
        ],
    );
    match scripts(&bytes, &headers) {
        Verdict::SpendRefused {
            offset,
            txid: spender,
            input,
            why: why @ SpendRefusal::Script(_),
        } => {
            assert_eq!(offset, offsets[1] + 5);
            assert_eq!(spender, txid(&bad));
            assert_eq!(input, Some(0));
            // The interpreter's sentence, verbatim (#213).
            let SpendRefusal::Script(reason) = &why else {
                unreachable!()
            };
            assert_eq!(why.to_string(), *reason);
        }
        other => panic!("a spend refusal expected, got {other:?}"),
    }
    assert!(structure(&bytes, &headers).is_valid());

    // More out than in.
    let rich = tx_with(&[(f, 0, &[])], &[(1_001, OP_TRUE)]);
    let (bytes, offsets) = wire(
        V1,
        None,
        std::slice::from_ref(&bump),
        &[Entry::Raw(funding.clone(), Some(0)), Entry::Raw(rich, None)],
    );
    assert!(matches!(
        scripts(&bytes, &headers),
        Verdict::SpendRefused { offset, input: None, why: SpendRefusal::CreatesValue, .. }
            if offset == offsets[1]
    ));

    // An output index the parent does not have.
    let far = tx_with(&[(f, 2, &[])], &[(1, OP_TRUE)]);
    let (bytes, _) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(funding, Some(0)), Entry::Raw(far, None)],
    );
    assert!(matches!(
        scripts(&bytes, &headers),
        Verdict::SpendRefused {
            why: SpendRefusal::OutputNotAvailable { vout: 2 },
            ..
        }
    ));
}

#[test]
fn an_output_is_kept_until_it_is_spent_and_spent_once() {
    let (funding, bump, headers) = funded(&[(1_000, OP_TRUE), (1_000, OP_TRUE)]);
    let f = txid(&funding);
    let first = tx_with(&[(f, 0, &[])], &[(1_000, OP_TRUE)]);
    let second = tx_with(&[(f, 0, &[])], &[(999, OP_TRUE)]);
    let (bytes, offsets) = wire(
        V1,
        None,
        std::slice::from_ref(&bump),
        &[
            Entry::Raw(funding.clone(), Some(0)),
            Entry::Raw(first.clone(), None),
            Entry::Raw(second, None),
        ],
    );
    // Two transactions spending one output: the second finds it gone.
    assert!(matches!(
        scripts(&bytes, &headers),
        Verdict::SpendRefused { offset, why: SpendRefusal::OutputNotAvailable { vout: 0 }, .. }
            if offset == offsets[2] + 5
    ));
    // The structure alone, which is the Lean's validity, has no such rule.
    assert!(structure(&bytes, &headers).is_valid());

    // The same transaction written twice is read once: judged at its
    // earliest entry, not held to have spent its own inputs.
    let (bytes, _) = wire(
        V1,
        None,
        std::slice::from_ref(&bump),
        &[
            Entry::Raw(funding.clone(), Some(0)),
            Entry::Raw(first.clone(), None),
            Entry::Raw(first.clone(), None),
        ],
    );
    assert!(scripts(&bytes, &headers).is_valid());

    // What the index keeps: after the funding transaction two outputs; after
    // the spend of one, the other and the spender's.
    let (bytes, _) = wire(
        V1,
        None,
        std::slice::from_ref(&bump),
        &[Entry::Raw(funding, Some(0)), Entry::Raw(first, None)],
    );
    assert_eq!(
        cursor_at(&bytes, &headers, 2, true)
            .unwrap()
            .index()
            .retained_outputs(),
        (2, 2)
    );
    assert_eq!(
        cursor_at(&bytes, &headers, 3, true)
            .unwrap()
            .index()
            .retained_outputs(),
        (2, 2)
    );
    assert_eq!(
        cursor_at(&bytes, &headers, 3, false)
            .unwrap()
            .index()
            .retained_outputs(),
        (0, 0)
    );

    // A parent that is a txid-only entry has no output to run a script on.
    let child = tx_with(&[(f, 0, &[])], &[(1, OP_TRUE)]);
    let (bytes, _) = wire(
        V2,
        None,
        &[bump],
        &[Entry::TxidOnly(f), Entry::Raw(child, None)],
    );
    assert!(matches!(
        scripts(&bytes, &headers),
        Verdict::SpendRefused {
            why: SpendRefusal::ParentIsTxidOnly,
            ..
        }
    ));
    assert!(structure(&bytes, &headers).is_valid());
}

/// One pass keeps every unspent output, since it cannot know which will be
/// spent; two passes keep the outputs that are spent and no others.
#[test]
fn two_passes_keep_only_the_outputs_that_are_spent() {
    // A funding transaction with a spendable output and a 5,000-byte output
    // nothing spends (a data carrier: OP_FALSE OP_RETURN and its payload).
    let mut carrier = vec![0x00, 0x6a, 0x4d, 0x84, 0x13];
    carrier.resize(5 + 4_996, 0xEE);
    let (funding, bump, headers) = funded(&[(1_000, OP_TRUE), (0, &carrier)]);
    let f = txid(&funding);
    let child = tx_with(&[(f, 0, &[])], &[(1_000, OP_TRUE), (0, &carrier)]);
    let tip = tx_with(&[(txid(&child), 0, &[])], &[(1_000, OP_TRUE)]);
    let (bytes, _) = wire(
        V1,
        None,
        &[bump],
        &[
            Entry::Raw(funding, Some(0)),
            Entry::Raw(child, None),
            Entry::Raw(tip, None),
        ],
    );

    let one_pass = verify_stream(bytes.as_slice(), &headers, None).unwrap();
    assert!(one_pass.is_valid());
    let two_pass = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
    assert_eq!(two_pass, one_pass);

    // One pass, after every element: both carriers and the tip's output.
    let kept = cursor_at(&bytes, &headers, 4, true).unwrap();
    assert_eq!(kept.index().retained_outputs(), (3, 2 * 5_001 + 1));
    assert_eq!(kept.index().wanted_outpoints(), None);

    // Two passes: the first names the two outpoints that are spent; the
    // second keeps each until its spender arrives and never a carrier.
    let referenced = referenced_outpoints(bytes.as_slice()).unwrap();
    assert_eq!(referenced.len(), 2);
    let mut reader =
        StreamVerifier::retaining(bytes.as_slice(), &headers, None, referenced.clone());
    let mut kept = Vec::new();
    loop {
        match reader.step().unwrap() {
            Progress::Stepped => kept.push((
                reader.index().retained_outputs(),
                reader.index().wanted_outpoints(),
            )),
            Progress::Verdict(v) => {
                assert_eq!(v, one_pass);
                break;
            }
        }
    }
    assert_eq!(
        kept,
        vec![
            ((0, 0), Some(2)),
            ((1, 1), Some(2)),
            ((1, 1), Some(1)),
            ((0, 0), Some(0)),
        ]
    );

    // A cursor carries the outpoints still waited for.
    let mut reader = StreamVerifier::retaining(bytes.as_slice(), &headers, None, referenced);
    reader.step().unwrap();
    reader.step().unwrap();
    let cursor = Cursor::from_binary(&reader.cursor().to_binary()).unwrap();
    assert_eq!(cursor, reader.cursor());
    assert_eq!(cursor.index().wanted_outpoints(), Some(2));
    let rest = &bytes[cursor.offset() as usize..];
    assert_eq!(resume(cursor, rest, &headers).unwrap(), one_pass);

    // A set that names nothing keeps nothing: the spend is refused, never
    // accepted.
    let empty = referenced_outpoints(&wire(V1, None, &[], &[]).0[..]).unwrap();
    assert!(empty.is_empty());
    assert!(matches!(
        StreamVerifier::retaining(bytes.as_slice(), &headers, None, empty)
            .run()
            .unwrap(),
        Verdict::SpendRefused {
            why: SpendRefusal::OutputNotAvailable { vout: 0 },
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// The other sources: a function as the headers, the mock tracker, async
// ---------------------------------------------------------------------------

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

#[tokio::test]
async fn the_asynchronous_reader_gives_the_verdict_of_the_synchronous_one() {
    let bytes = example();
    let Element::Bump(bump) = &elements(&bytes).unwrap()[0] else {
        panic!("a BUMP leads")
    };
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(814_435, display_hex(&bump.root));
    let expected = verify_stream(bytes.as_slice(), &tracker, None).unwrap();
    assert!(expected.is_valid());
    assert_eq!(
        verify_stream(
            bytes.as_slice(),
            HeadersFn(|h, r: &Hash32| h == 814_435 && *r == bump.root),
            None
        )
        .unwrap(),
        expected
    );
    for size in [1, 7, 100, 4096] {
        let mut source = Chunks {
            bytes: bytes.clone(),
            at: 0,
            size,
        };
        let got = verify_stream_async(&mut source, &tracker, None)
            .await
            .unwrap();
        assert_eq!(got, expected, "chunks of {size}");
    }

    // A tracker without the root: the same refusal from both.
    let empty = MockChainTracker::new(900_000);
    let expected = verify_stream(bytes.as_slice(), &empty, None).unwrap();
    assert_eq!(refusal(expected.clone()).1.kind(), Kind::RootNotCarried);
    let mut source = Chunks {
        bytes: bytes.clone(),
        at: 0,
        size: 33,
    };
    assert_eq!(
        verify_stream_async(&mut source, &empty, None)
            .await
            .unwrap(),
        expected
    );
}

// ---------------------------------------------------------------------------
// A transaction with no input: invalid bytes (bsv-stack-lean #58)
// ---------------------------------------------------------------------------

/// The BEEF the middleware's door met (bsv-middleware-rs 0.4.0,
/// `a_transaction_with_no_input_and_no_proof_anchors_nothing`): a proven
/// stranger with its BUMP, an unproven transaction with no input, and a
/// payment spending it. Every root it carries is the header's.
fn beside_a_proven_stranger(version: u32) -> (Vec<u8>, Vec<u64>, HashMap<u64, Hash32>, Hash32) {
    let (stranger, bump, headers) = funded(&[(7, &[0x53])]);
    let parent = tx_with(&[], &[(100, OP_TRUE)]);
    let payment = tx_with(&[(txid(&parent), 0, &[])], &[(100, OP_TRUE)]);
    let subject = txid(&payment);
    let (bytes, offsets) = wire(
        version,
        None,
        &[bump],
        &[
            Entry::Raw(stranger, Some(0)),
            Entry::Raw(parent, None),
            Entry::Raw(payment, None),
        ],
    );
    (bytes, offsets, headers, subject)
}

/// The offset of a refusal whose kind is `NoInputs`.
fn no_inputs_at(verdict: Verdict) -> u64 {
    let (offset, reason) = refusal(verdict);
    assert_eq!(reason, Reason::NoInputs);
    assert_eq!(reason.kind(), Kind::NoInputs);
    offset
}

#[test]
fn a_transaction_with_no_input_is_invalid_bytes_at_its_offset() {
    for version in [V1, V2] {
        let (bytes, offsets, headers, subject) = beside_a_proven_stranger(version);
        let at = offsets[1];

        // With the scripts run, for the structure alone, and under a named
        // subject: the transaction with no input, at its leading byte.
        assert_eq!(no_inputs_at(scripts(&bytes, &headers)), at);
        assert_eq!(no_inputs_at(structure(&bytes, &headers)), at);
        assert_eq!(
            no_inputs_at(verify_stream(bytes.as_slice(), &headers, Some(subject)).unwrap()),
            at
        );
        assert_eq!(
            no_inputs_at(
                verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap()
            ),
            at
        );

        // The stream refuses the element itself: no index, no header.
        assert_eq!(elements(&bytes).unwrap_err(), (at, Reason::NoInputs));

        // The whole-BEEF path refuses the same bytes.
        let mut beef = Beef::from_binary(&bytes).unwrap();
        assert!(!beef.verify_valid(false).valid);
        assert!(!beef.is_valid(true));
    }
}

#[test]
fn a_transaction_with_no_input_is_invalid_under_a_bump_too() {
    // A BUMP that carries the txid does not make it a transaction: the node
    // would not have mined it, so no block holds it and no proof of it is a
    // proof. The refusal is the same one, at the transaction, with the BUMP
    // read and its root carried.
    let nothing_in = raw_tx(&[], 2);
    let bump = bump_bytes(
        800_000,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&nothing_in), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_000, root_of(&bump));
    for version in [V1, V2] {
        let (bytes, offsets) = wire(
            version,
            None,
            std::slice::from_ref(&bump),
            &[Entry::Raw(nothing_in.clone(), Some(0))],
        );
        assert_eq!(no_inputs_at(scripts(&bytes, &headers)), offsets[0]);
        assert_eq!(no_inputs_at(structure(&bytes, &headers)), offsets[0]);
        let mut beef = Beef::from_binary(&bytes).unwrap();
        assert!(!beef.verify_valid(false).valid);
    }

    // The control: the same frame around a transaction with one input, which
    // its proof vouches for.
    let one_in = raw_tx(&[([0x11; 32], 0)], 2);
    let bump = bump_bytes(
        800_000,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&one_in), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_000, root_of(&bump));
    let (bytes, _) = wire(V1, None, &[bump], &[Entry::Raw(one_in, Some(0))]);
    assert!(scripts(&bytes, &headers).is_valid());
    assert!(Beef::from_binary(&bytes).unwrap().verify_valid(false).valid);
}

#[test]
fn the_leans_no_input_rows_have_the_leans_offsets() {
    // `Scenarios.lean`, "The transaction with no input": the same frames from
    // the same encoders (empty scripts, so the structure alone).
    let stranger = raw_tx(&[([0x2A; 32], 0)], 1);
    let bump = bump_bytes(
        800_004,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&stranger), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_004, root_of(&bump));
    let nothing_in = raw_tx(&[], 1);
    let payment = raw_tx(&[(txid(&nothing_in), 0)], 1);
    let entries = [
        Entry::Raw(stranger.clone(), Some(0)),
        Entry::Raw(nothing_in, None),
        Entry::Raw(payment.clone(), None),
    ];
    // `no_input_refused`: the transaction with no input at 111.
    let (bytes, offsets) = wire(V1, None, std::slice::from_ref(&bump), &entries);
    assert_eq!(offsets, [49, 111, 131]);
    assert_eq!(no_inputs_at(structure(&bytes, &headers)), 111);
    // `no_input_atomic_refused`: at 147 behind the prefix and the subject.
    let (bytes, _) = wire(
        V1,
        Some(txid(&payment)),
        std::slice::from_ref(&bump),
        &entries,
    );
    assert_eq!(no_inputs_at(structure(&bytes, &headers)), 147);
    // `stranger_payment_accepted`: the control, three steps.
    let paid = raw_tx(&[(txid(&stranger), 0)], 1);
    let (bytes, _) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(stranger, Some(0)), Entry::Raw(paid, None)],
    );
    assert!(structure(&bytes, &headers).is_valid());

    // `no_input_under_a_bump_refused`: at 49, the BUMP read and carried.
    let nothing_in = raw_tx(&[], 2);
    let bump = bump_bytes(
        800_006,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&nothing_in), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_006, root_of(&bump));
    let (bytes, _) = wire(V1, None, &[bump], &[Entry::Raw(nothing_in, Some(0))]);
    assert_eq!(no_inputs_at(structure(&bytes, &headers)), 49);
}

#[tokio::test]
async fn the_asynchronous_reader_refuses_a_transaction_with_no_input() {
    let (bytes, offsets, headers, _) = beside_a_proven_stranger(V1);
    let (_, bump, _) = funded(&[(7, &[0x53])]);
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(800_000, display_hex(&root_of(&bump)));
    let expected = verify_stream(bytes.as_slice(), &headers, None).unwrap();
    let mut source = Chunks {
        bytes: bytes.clone(),
        at: 0,
        size: 7,
    };
    let got = verify_stream_async(&mut source, &tracker, None)
        .await
        .unwrap();
    assert_eq!(got, expected);
    assert_eq!(no_inputs_at(got), offsets[1]);
}

// ---------------------------------------------------------------------------
// The whole path (`Beef::from_binary` then `verify_valid`) on the reader's
// walk and rules (bsv-stack-lean NL-8 W1 to W5, #61; 0.4.2)
// ---------------------------------------------------------------------------

/// The whole path's bound on one wide BUMP: the reader answers 8,192 leaves
/// in 0.012 s (release, NL-8); 0.4.1's whole path gave no answer in 120 s.
/// A guard against that walk and no measure of speed: thirty seconds, which
/// a debug build on a slow or loaded host does not reach and the walk once
/// per leaf crosses at 8,192 leaves in any build (ten until a tag's run on a
/// slow hosted machine stopped on a timing of another test).
const WHOLE_PATH_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

/// Runs `f` on its own thread and waits at most `bound` for its answer: a
/// walk that gives none is a failure named so, not a hang.
fn within<T: Send + 'static>(
    bound: std::time::Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<(T, std::time::Duration)> {
    let (tx, rx) = std::sync::mpsc::channel();
    let start = std::time::Instant::now();
    std::thread::spawn(move || {
        drop(tx.send(f()));
    });
    rx.recv_timeout(bound).ok().map(|t| (t, start.elapsed()))
}

#[test]
fn the_whole_path_walks_a_wide_bump_in_linear_time() {
    // NL-8 W1: the wide BUMP (`wide_14`'s shape) at 4,096 and 8,192 leaves,
    // every level above 0 empty, so every node of the tree is computed. At
    // 0.4.1 `verify_valid` walked the BUMP once per leaf (29.8 s at 4,096
    // leaves in release; no answer in 120 s at 8,192).
    for k in [12u8, 13] {
        let bump = wide_bump(k);
        let root = root_of(&bump);
        let (bytes, _) = wire(V1, None, &[bump], &[]);
        assert!(structure(&bytes, &one_header(800_001, root)).is_valid());
        let answer = within(WHOLE_PATH_BOUND, move || {
            let mut beef = Beef::from_binary(&bytes).expect("the wide BUMP reads");
            beef.verify_valid(false)
        });
        let Some((r, took)) = answer else {
            panic!("2^{k} leaves: no answer from the whole path within {WHOLE_PATH_BOUND:?}")
        };
        println!("whole path, 2^{k} leaves: {took:?}");
        assert!(r.valid, "2^{k} leaves");
        assert_eq!(r.roots.get(&800_001), Some(&display_hex(&root)));
    }
}

/// The whole path's answer: `Ok(roots)`, or the reader's kind its refusal
/// names (`verify_structure`), or a parse refusal's message. `verify_valid`
/// says the same under both values of the txid-only flag.
fn whole(bytes: &[u8]) -> Result<HashMap<u32, String>, String> {
    let mut beef = Beef::from_binary(bytes).map_err(|e| match e {
        // The parse is the stream's decoder (#86): a BUMP whose walk fails
        // is refused there, in the stream's words, before verify_structure.
        bsv_rs::Error::BeefError(ref message)
            if message.ends_with(": MissingSibling { level: 0, offset: 0 }") =>
        {
            format!("{:?}", Kind::MissingSibling)
        }
        _ => e.to_string(),
    })?;
    let answer = beef.verify_structure().map_err(|k| format!("{k:?}"));
    for allow in [false, true] {
        let r = Beef::from_binary(bytes).unwrap().verify_valid(allow);
        assert_eq!(
            r.valid,
            answer.is_ok(),
            "allow_txid_only {allow}: {answer:?}"
        );
        if let Ok(roots) = &answer {
            assert_eq!(&r.roots, roots);
        }
    }
    answer
}

/// The reader's kind for the same bytes, on headers that carry `roots`.
fn reader_kind(bytes: &[u8], roots: &[(u64, Hash32)]) -> Option<String> {
    let headers: HashMap<u64, Hash32> = roots.iter().copied().collect();
    match structure(bytes, &headers) {
        Verdict::Invalid { kind, .. } => Some(format!("{kind:?}")),
        v => {
            assert!(v.is_valid(), "{v:?}");
            None
        }
    }
}

#[test]
fn the_whole_path_refuses_a_lone_leaf_at_an_offset_other_than_0() {
    // NL-8 W2 (`lone_at_one`): the one-transaction block is the leaf at 0
    // (bsv-stack-lean docs/readings/one-transaction-block-lone-leaf.md); at 1
    // the reader refuses at 12, `MissingSibling`, and 0.4.1's whole path
    // accepted (its walker answered the txid at any offset).
    let coinbase = raw_tx(&[([0u8; 32], 0xFFFF_FFFF)], 1);
    let id = txid(&coinbase);
    let at_one = bump_bytes(800_005, 1, &[vec![LeafSpec::Hash(1, id, true)]]);
    let (bytes, _) = wire(V1, None, &[at_one], &[]);
    assert_eq!(bytes.len(), 47);
    assert_eq!(refusal(structure(&bytes, &one_header(800_005, id))).0, 12);
    assert_eq!(whole(&bytes), Err("MissingSibling".to_string()));
    assert_eq!(
        Beef::from_binary(&bytes).unwrap_err().to_string(),
        "BEEF error: invalid BEEF at byte 12: MissingSibling { level: 0, offset: 0 }"
    );
    assert_eq!(
        reader_kind(&bytes, &[(800_005, id)]).as_deref(),
        Some("MissingSibling")
    );

    // `lone`: the leaf at 0, its root the txid, on both paths.
    let at_zero = bump_bytes(800_005, 1, &[vec![LeafSpec::Hash(0, id, true)]]);
    let (bytes, _) = wire(V1, None, &[at_zero], &[Entry::Raw(coinbase, Some(0))]);
    assert!(structure(&bytes, &one_header(800_005, id)).is_valid());
    assert_eq!(
        whole(&bytes).unwrap().get(&800_005),
        Some(&display_hex(&id))
    );
}

#[test]
fn the_whole_path_refuses_a_byte_after_the_frame() {
    // NL-8 W3 (`example_trailing`): the BRC-62 example and one byte. The
    // reader refuses at 677, `TrailingBytes`; 0.4.1's parse ended after the
    // last transaction and never looked.
    let mut bytes = example();
    let Element::Bump(bump) = &elements(&bytes).unwrap()[0] else {
        panic!("a BUMP leads")
    };
    let headers = one_header(bump.block_height, bump.root);
    assert!(whole(&bytes).is_ok());
    bytes.push(0);
    assert_eq!(bytes.len(), 678);
    assert_eq!(
        refusal(structure(&bytes, &headers)),
        (677, Reason::TrailingBytes)
    );
    let refused = whole(&bytes).unwrap_err();
    assert!(
        refused.ends_with("invalid BEEF at byte 677: TrailingBytes"),
        "{refused}"
    );
    // The hex reader and the transaction readers take the same parse.
    assert!(Beef::from_hex(&bsv_rs::primitives::to_hex(&bytes)).is_err());
    assert!(Transaction::from_beef(&bytes, None).is_err());
}

#[test]
fn the_whole_path_holds_an_atomic_beef_to_its_subject() {
    // NL-8 W4. `wrong_subject`: the second link named as the subject of the
    // three-link chain (the reader, under the graph rule of 0.8.1: the third
    // link's offset, `UnrelatedTransaction`; 4, `SubjectMissing` until 0.8.0).
    let entries = chain_entries(3);
    let second = match &entries[2] {
        Entry::Raw(raw, _) => txid(raw),
        Entry::TxidOnly(_) => unreachable!(),
    };
    let c = chain_of(&entries, Some(second));
    assert_eq!(c.bytes.len(), 339);
    assert_eq!(whole(&c.bytes), Err("UnrelatedTransaction".to_string()));
    assert_eq!(
        reader_kind(&c.bytes, &[(800_000, c.anchor_root)]).as_deref(),
        Some("UnrelatedTransaction")
    );

    // `unrelated`: a side transaction nothing spends (the reader: its offset,
    // `UnrelatedTransaction`).
    let (entries, _, last) = with_side();
    let c = chain_of(&entries, Some(last));
    assert_eq!(c.bytes.len(), 400);
    assert_eq!(whole(&c.bytes), Err("UnrelatedTransaction".to_string()));
    assert_eq!(
        reader_kind(&c.bytes, &[(800_000, c.anchor_root)]).as_deref(),
        Some("UnrelatedTransaction")
    );
    // `side_without_subject`: the atomic rule's concern alone.
    let c = chain_of(&entries, None);
    assert!(whole(&c.bytes).is_ok());

    // `example_atomic_parent`: the BRC-62 example behind a prefix naming its
    // parent; the payment is outside the parent's graph (the reader, under
    // the graph rule of 0.8.1: the payment's offset, `UnrelatedTransaction`;
    // 4, `SubjectMissing` until 0.8.0).
    let els = elements(&example()).unwrap();
    let (Element::Bump(bump), Element::Tx { txid: parent, .. }, Element::Tx { txid: payment, .. }) =
        (&els[0], &els[1], &els[2])
    else {
        panic!("a BUMP and two transactions")
    };
    let atomic = |subject: &Hash32| {
        let mut v = ATOMIC.to_le_bytes().to_vec();
        v.extend_from_slice(subject);
        v.extend(example());
        v
    };
    let bytes = atomic(parent);
    assert_eq!(bytes.len(), 713);
    assert_eq!(whole(&bytes), Err("UnrelatedTransaction".to_string()));
    assert_eq!(
        reader_kind(&bytes, &[(bump.block_height, bump.root)]).as_deref(),
        Some("UnrelatedTransaction")
    );
    // `example_atomic_payment`: the payment is the subject.
    assert!(whole(&atomic(payment)).is_ok());
    // The chain with its last link as the subject, and the same BEEF as this
    // crate writes it (sorted, the subject last).
    let c = chain(3, true);
    assert!(whole(&c.bytes).is_ok());
    let mut beef = Beef::from_binary(&c.bytes).unwrap();
    let subject = beef.atomic_txid.unwrap();
    let written = beef.to_binary_atomic(subject).unwrap();
    assert!(whole(&written).is_ok());
}

#[test]
fn the_whole_path_reads_each_txid_only_entry_as_the_reader_does() {
    // NL-8 W5: a txid-only entry stands when a BUMP of this BEEF proves it,
    // whatever the flag says (`stub_proven`), and is refused when none does
    // (`stub_not_proven`, the reader: 50, `StubNotProven`). At 0.4.1 the flag
    // accepted or refused both alike.
    let anchor = txid(&anchor_tx());
    let anchor_root = root_of(&anchor_bump());
    let (bytes, _) = wire(V2, None, &[anchor_bump()], &[Entry::TxidOnly(anchor)]);
    assert_eq!(bytes.len(), 82);
    assert_eq!(
        whole(&bytes),
        Ok(HashMap::from([(800_000u32, display_hex(&anchor_root))]))
    );
    assert_eq!(reader_kind(&bytes, &[(800_000, anchor_root)]), None);

    let stranger = tag(&[42]);
    let (bytes, _) = wire(V2, None, &[anchor_bump()], &[Entry::TxidOnly(stranger)]);
    assert_eq!(whole(&bytes), Err("StubNotProven".to_string()));
    assert_eq!(
        reader_kind(&bytes, &[(800_000, anchor_root)]).as_deref(),
        Some("StubNotProven")
    );
}

// ---------------------------------------------------------------------------
// A transaction with no output: invalid bytes, as one with no input
// (bsv-stack-lean #59)
// ---------------------------------------------------------------------------
//
// The node refuses a transaction with no output beside one with no input, in
// that order (the sibling's rule, bsv-script-lean@87f0461
// `lean/BsvScript/TxRules.lean:86`, `checkTransactionCommon_voutEmpty`). The
// kind is named by its `Debug` text here, so the base (0.4.2, which has no
// such kind) compiles and answers.

/// The offset and the kind's name of a refusal.
fn refused_as(verdict: Verdict) -> (u64, String) {
    let (offset, reason) = refusal(verdict);
    assert_eq!(format!("{reason:?}"), format!("{:?}", reason.kind()));
    (offset, format!("{:?}", reason.kind()))
}

/// The Lean's `noOutputWire` (`Scenarios.lean`, "The transaction with no
/// output"): the proven stranger with its BUMP, then a transaction spending
/// it that pays nothing to anyone.
fn no_output_beside_a_proven_stranger(
    version: u32,
) -> (Vec<u8>, Vec<u64>, HashMap<u64, Hash32>, Hash32) {
    let (stranger, bump, headers) = funded(&[(7, OP_TRUE)]);
    let nothing_out = tx_with(&[(txid(&stranger), 0, &[])], &[]);
    let subject = txid(&nothing_out);
    let (bytes, offsets) = wire(
        version,
        None,
        &[bump],
        &[Entry::Raw(stranger, Some(0)), Entry::Raw(nothing_out, None)],
    );
    (bytes, offsets, headers, subject)
}

#[test]
fn a_transaction_with_no_output_is_invalid_bytes_at_its_offset() {
    for version in [V1, V2] {
        let (bytes, offsets, headers, subject) = no_output_beside_a_proven_stranger(version);
        let at = (offsets[1], "NoOutputs".to_string());

        // With the scripts run (the stranger's OP_TRUE spent), for the
        // structure alone, under a named subject, in two passes.
        assert_eq!(refused_as(scripts(&bytes, &headers)), at);
        assert_eq!(refused_as(structure(&bytes, &headers)), at);
        assert_eq!(
            refused_as(verify_stream(bytes.as_slice(), &headers, Some(subject)).unwrap()),
            at
        );
        assert_eq!(
            refused_as(
                verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap()
            ),
            at
        );

        // `BeefStream` refuses the element itself: no index, no header.
        let (offset, reason) = elements(&bytes).unwrap_err();
        assert_eq!((offset, format!("{reason:?}")), at);

        // The whole path: not valid, with the reader's kind.
        assert_eq!(whole(&bytes), Err("NoOutputs".to_string()));
        assert!(!Beef::from_binary(&bytes).unwrap().verify_valid(false).valid);
    }
}

#[test]
fn a_transaction_with_no_output_is_invalid_under_a_bump_too() {
    // The BUMP carries its txid and the headers its root: no block holds it
    // all the same, and the refusal is at the transaction, the BUMP read.
    let nothing_out = raw_tx(&[([0x2B; 32], 1)], 0);
    let bump = bump_bytes(
        800_007,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&nothing_out), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_007, root_of(&bump));
    for version in [V1, V2] {
        let (bytes, offsets) = wire(
            version,
            None,
            std::slice::from_ref(&bump),
            &[Entry::Raw(nothing_out.clone(), Some(0))],
        );
        let at = (offsets[0], "NoOutputs".to_string());
        assert_eq!(refused_as(scripts(&bytes, &headers)), at);
        assert_eq!(refused_as(structure(&bytes, &headers)), at);
        assert_eq!(whole(&bytes), Err("NoOutputs".to_string()));
    }
}

#[test]
fn a_transaction_with_neither_is_refused_for_its_inputs_first() {
    // The sibling checks the inputs before the outputs (`TxRules.lean:85-86`):
    // a transaction with neither is `NoInputs`, on every path.
    let (stranger, bump, headers) = funded(&[(7, OP_TRUE)]);
    let neither = tx_with(&[], &[]);
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(stranger, Some(0)), Entry::Raw(neither, None)],
    );
    let at = (offsets[1], "NoInputs".to_string());
    assert_eq!(refused_as(structure(&bytes, &headers)), at);
    assert_eq!(refused_as(scripts(&bytes, &headers)), at);
    assert_eq!(whole(&bytes), Err("NoInputs".to_string()));
}

#[test]
fn the_leans_no_output_rows_have_the_leans_offsets() {
    // `Scenarios.lean`, "The transaction with no output": the same frames from
    // the same encoders (empty scripts, so the structure alone).
    let stranger = raw_tx(&[([0x2A; 32], 0)], 1);
    let bump = bump_bytes(
        800_004,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&stranger), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_004, root_of(&bump));
    let nothing_out = raw_tx(&[(txid(&stranger), 0)], 0);
    assert_eq!(nothing_out.len(), 51);
    let entries = [
        Entry::Raw(stranger.clone(), Some(0)),
        Entry::Raw(nothing_out.clone(), None),
    ];
    // `no_output_refused`: the transaction with no output at 111.
    let (bytes, offsets) = wire(V1, None, std::slice::from_ref(&bump), &entries);
    assert_eq!(offsets, [49, 111]);
    assert_eq!(
        refused_as(structure(&bytes, &headers)),
        (111, "NoOutputs".into())
    );
    // `no_output_atomic_refused`: at 147, the subject the transaction itself.
    let (bytes, _) = wire(
        V1,
        Some(txid(&nothing_out)),
        std::slice::from_ref(&bump),
        &entries,
    );
    assert_eq!(
        refused_as(structure(&bytes, &headers)),
        (147, "NoOutputs".into())
    );
    // `no_input_no_output_refused`: neither, at 111, for its inputs.
    let (bytes, _) = wire(
        V1,
        None,
        std::slice::from_ref(&bump),
        &[
            Entry::Raw(stranger, Some(0)),
            Entry::Raw(raw_tx(&[], 0), None),
        ],
    );
    assert_eq!(
        refused_as(structure(&bytes, &headers)),
        (111, "NoInputs".into())
    );

    // `no_output_under_a_bump_refused`: at 49, the BUMP read and carried.
    let nothing_out = raw_tx(&[([0x2B; 32], 1)], 0);
    let bump = bump_bytes(
        800_007,
        1,
        &[vec![
            LeafSpec::Hash(0, txid(&nothing_out), true),
            LeafSpec::Dup(1),
        ]],
    );
    let headers = one_header(800_007, root_of(&bump));
    let (bytes, _) = wire(V1, None, &[bump], &[Entry::Raw(nothing_out, Some(0))]);
    assert_eq!(
        refused_as(structure(&bytes, &headers)),
        (49, "NoOutputs".into())
    );
}

#[tokio::test]
async fn the_asynchronous_reader_refuses_a_transaction_with_no_output() {
    let (bytes, offsets, headers, _) = no_output_beside_a_proven_stranger(V1);
    let (_, bump, _) = funded(&[(7, OP_TRUE)]);
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(800_000, display_hex(&root_of(&bump)));
    let expected = verify_stream(bytes.as_slice(), &headers, None).unwrap();
    let mut source = Chunks {
        bytes: bytes.clone(),
        at: 0,
        size: 7,
    };
    let got = verify_stream_async(&mut source, &tracker, None)
        .await
        .unwrap();
    assert_eq!(got, expected);
    assert_eq!(refused_as(got), (offsets[1], "NoOutputs".into()));
}

// ---------------------------------------------------------------------------
// The whole-transaction path (`Transaction::verify`, the linked walk): the
// same two refusals with the same kinds (bsv-stack-lean #59)
// ---------------------------------------------------------------------------

/// A transaction of `inputs` (each spending `(source, vout)` with an empty
/// unlocking script) and `outputs` locked by `OP_TRUE`.
fn linked(inputs: &[(&Transaction, u32)], outputs: &[u64]) -> Transaction {
    let mut tx = Transaction::new();
    for (source, vout) in inputs {
        let mut input = TransactionInput::with_source_transaction((*source).clone(), *vout);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    for satoshis in outputs {
        tx.add_output(TransactionOutput::new(
            *satoshis,
            LockingScript::from_binary(OP_TRUE).unwrap(),
        ))
        .unwrap();
    }
    tx
}

/// A transaction proven as the one transaction of its block at 800,000,
/// spending a coin nobody here carries.
fn mined(n_inputs: usize, outputs: &[u64]) -> (Transaction, MockChainTracker) {
    let mut tx = linked(&[], outputs);
    for i in 0..n_inputs {
        let mut input = TransactionInput::new("11".repeat(32).parse().unwrap(), i as u32);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.add_input(input).unwrap();
    }
    let id = tx.id();
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(id.parse().unwrap(), 800_000));
    let mut tracker = MockChainTracker::new(800_100);
    tracker.add_root(800_000, id);
    (tx, tracker)
}

/// `verify`'s answer: `Ok(valid)`, or the error's text.
fn walk(tx: &Transaction, tracker: &MockChainTracker) -> Result<bool, String> {
    futures::executor::block_on(tx.verify(tracker, None, None)).map_err(|e| e.to_string())
}

/// The refusal names the kind and the transaction.
fn refused_for(answer: Result<bool, String>, kind: &str, tx: &Transaction) {
    match answer {
        Err(text) => {
            assert!(text.contains(kind), "{kind} expected in {text:?}");
            assert!(text.contains(&tx.id()), "the txid expected in {text:?}");
        }
        Ok(v) => panic!("a refusal {kind} expected, got Ok({v})"),
    }
}

#[test]
fn verify_refuses_a_root_with_no_input() {
    // The synthetic root the walk exempted until 0.4.3: unproven, no input.
    let root = linked(&[], &[10_000]);
    let spend = linked(&[(&root, 0)], &[9_900]);
    refused_for(walk(&spend, &MockChainTracker::new(0)), "NoInputs", &root);

    // Proven by a merkle path all the same: no block holds it.
    let (root, tracker) = mined(0, &[10_000]);
    let spend = linked(&[(&root, 0)], &[9_900]);
    refused_for(walk(&spend, &tracker), "NoInputs", &root);

    // The transaction verified itself.
    let alone = linked(&[], &[1]);
    refused_for(walk(&alone, &MockChainTracker::new(0)), "NoInputs", &alone);
}

#[test]
fn verify_refuses_a_transaction_with_no_output() {
    let (funding, tracker) = mined(1, &[10_000]);
    // The subject pays nothing to anyone.
    let nothing_out = linked(&[(&funding, 0)], &[]);
    refused_for(walk(&nothing_out, &tracker), "NoOutputs", &nothing_out);
    // An ancestor with no output, proven.
    let (root, tracker) = mined(1, &[]);
    let spend = linked(&[(&root, 0)], &[1]);
    refused_for(walk(&spend, &tracker), "NoOutputs", &root);
    // Neither: the inputs first, as the node.
    let neither = linked(&[], &[]);
    refused_for(
        walk(&neither, &MockChainTracker::new(0)),
        "NoInputs",
        &neither,
    );

    // The control: a proven funding with its input, a spend with its output.
    let spend = linked(&[(&funding, 0)], &[9_900]);
    assert_eq!(walk(&spend, &tracker_for(&funding)), Ok(true));
}

fn tracker_for(tx: &Transaction) -> MockChainTracker {
    let mut tracker = MockChainTracker::new(800_100);
    tracker.add_root(800_000, tx.id());
    tracker
}

// Mining witnesses: bsv-stack-lean #68, reading section 3, sibling@87f0461.

fn mining_invalid(bytes: &[u8], headers: &HashMap<u64, Hash32>, at: u64, name: &str) {
    for answer in [scripts(bytes, headers), structure(bytes, headers)] {
        match answer {
            Verdict::Invalid { offset, kind, .. } => {
                assert_eq!((offset, format!("{kind:?}")), (at, name.into()));
            }
            other => panic!("expected {name} at {at}, got {other:?}"),
        }
    }
}
fn mining_spend(answer: Verdict, at: u64, name: &str) {
    match answer {
        Verdict::SpendRefused { offset, why, .. } => {
            assert_eq!(offset, at);
            assert_eq!(format!("{why:?}"), name);
        }
        Verdict::Unverifiable { offset, check, .. } => {
            assert_eq!(offset, at);
            assert_eq!(format!("Unverifiable {{ check: {check:?} }}"), name);
        }
        other => panic!("expected {name} at {at}, got {other:?}"),
    }
}
fn mining_child(
    inputs: &[(Hash32, u32, &[u8])],
    outputs: &[(u64, &[u8])],
    proven: bool,
) -> (Vec<u8>, Vec<u64>, HashMap<u64, Hash32>) {
    let (parent, bump, mut headers) = funded(&[(2_100_000_000_000_000, OP_TRUE)]);
    let child = tx_with(inputs, outputs);
    let mut bumps = vec![bump];
    if proven {
        let proof = bump_bytes(800_001, 1, &[vec![LeafSpec::Hash(0, txid(&child), true)]]);
        headers.insert(800_001, txid(&child));
        bumps.push(proof);
    }
    wire(
        V1,
        None,
        &bumps,
        &[
            Entry::Raw(parent, Some(0)),
            Entry::Raw(child, proven.then_some(1)),
        ],
    )
    .pipe_headers(headers)
}
trait MiningWire {
    fn pipe_headers(
        self,
        headers: HashMap<u64, Hash32>,
    ) -> (Vec<u8>, Vec<u64>, HashMap<u64, Hash32>);
}
impl MiningWire for (Vec<u8>, Vec<u64>) {
    fn pipe_headers(
        self,
        headers: HashMap<u64, Hash32>,
    ) -> (Vec<u8>, Vec<u64>, HashMap<u64, Hash32>) {
        (self.0, self.1, headers)
    }
}
fn mining_parent_id() -> Hash32 {
    txid(&funded(&[(2_100_000_000_000_000, OP_TRUE)]).0)
}

#[test]
fn mining_row4_proven_coinbase() {
    let raw = raw_tx(&[([0; 32], u32::MAX)], 1);
    let bump = bump_bytes(800_000, 1, &[vec![LeafSpec::Hash(0, txid(&raw), true)]]);
    let headers = one_header(800_000, txid(&raw));
    let (bytes, _) = wire(V1, None, &[bump], &[Entry::Raw(raw, Some(0))]);
    assert!(scripts(&bytes, &headers).is_valid());
}

#[test]
fn mining_row4_unproven_coinbase() {
    for n in [1, 0] {
        let raw = raw_tx(&[([0; 32], u32::MAX)], n);
        for version in [V1, V2] {
            let (bytes, offsets) = wire(version, None, &[], &[Entry::Raw(raw.clone(), None)]);
            mining_invalid(&bytes, &HashMap::new(), offsets[0], "UnprovenCoinbase");
        }
    }
}

#[test]
fn mining_row5b_null_outpoint() {
    let (bytes, offsets, headers) = mining_child(
        &[(mining_parent_id(), 0, &[]), ([0; 32], u32::MAX, &[])],
        &[(1, OP_TRUE)],
        true,
    );
    mining_invalid(&bytes, &headers, offsets[1] + 46, "NullOutpoint");
}

#[test]
fn mining_row5a_null_outpoint() {
    let (bytes, offsets, headers) = mining_child(
        &[(mining_parent_id(), 0, &[]), ([0; 32], u32::MAX, &[])],
        &[(1, OP_TRUE)],
        false,
    );
    mining_invalid(&bytes, &headers, offsets[1] + 46, "NullOutpoint");
}

#[test]
fn mining_row6b_duplicate_structure_only() {
    let f = mining_parent_id();
    let (bytes, offsets, headers) =
        mining_child(&[(f, 0, &[]), (f, 0, &[])], &[(1, OP_TRUE)], false);
    match structure(&bytes, &headers) {
        Verdict::Invalid { offset, kind, .. } => assert_eq!(
            (offset, format!("{kind:?}")),
            (offsets[1] + 46, "DuplicateInput".into())
        ),
        other => panic!("expected DuplicateInput, got {other:?}"),
    }
}

#[test]
fn mining_row6c_duplicate_input() {
    let f = mining_parent_id();
    let (bytes, offsets, headers) =
        mining_child(&[(f, 0, &[]), (f, 0, &[])], &[(1, OP_TRUE)], true);
    mining_invalid(&bytes, &headers, offsets[1] + 46, "DuplicateInput");
}

#[test]
fn mining_row6a_duplicate_input() {
    let f = mining_parent_id();
    let (bytes, offsets, headers) =
        mining_child(&[(f, 0, &[]), (f, 0, &[])], &[(1, OP_TRUE)], false);
    mining_invalid(&bytes, &headers, offsets[1] + 46, "DuplicateInput");
}

#[test]
fn mining_row7g_max_money_boundary() {
    let (bytes, _, headers) = mining_child(
        &[(mining_parent_id(), 0, &[])],
        &[(2_100_000_000_000_000, OP_TRUE)],
        false,
    );
    assert!(scripts(&bytes, &headers).is_valid());
}

#[test]
fn mining_row7e_output_range() {
    let (bytes, offsets, headers) = mining_child(
        &[(mining_parent_id(), 0, &[])],
        &[(2_100_000_000_000_001, OP_TRUE)],
        true,
    );
    mining_invalid(&bytes, &headers, offsets[1] + 47, "ValueOutOfRange");
}

#[test]
fn mining_row7d_output_range() {
    let (bytes, offsets, headers) = mining_child(
        &[(mining_parent_id(), 0, &[])],
        &[(u64::MAX, OP_TRUE), (1, OP_TRUE)],
        false,
    );
    mining_invalid(&bytes, &headers, offsets[1] + 47, "ValueOutOfRange");
}

#[test]
fn mining_row7c_output_range() {
    let (bytes, offsets, headers) = mining_child(
        &[(mining_parent_id(), 0, &[])],
        &[(1 << 63, OP_TRUE)],
        false,
    );
    mining_invalid(&bytes, &headers, offsets[1] + 47, "ValueOutOfRange");
}

#[test]
fn mining_row7b_output_range() {
    let (bytes, offsets, headers) = mining_child(
        &[(mining_parent_id(), 0, &[])],
        &[
            (2_100_000_000_000_000, OP_TRUE),
            (2_100_000_000_000_000, OP_TRUE),
        ],
        false,
    );
    mining_invalid(&bytes, &headers, offsets[1] + 57, "ValueOutOfRange");
}

#[test]
fn mining_row7a_output_range() {
    let (bytes, offsets, headers) = mining_child(
        &[(mining_parent_id(), 0, &[])],
        &[(2_100_000_000_000_001, OP_TRUE)],
        false,
    );
    mining_invalid(&bytes, &headers, offsets[1] + 47, "ValueOutOfRange");
}

#[test]
fn mining_order_output_before_duplicate() {
    let f = mining_parent_id();
    let (bytes, offsets, headers) = mining_child(
        &[(f, 0, &[]), (f, 0, &[])],
        &[(2_100_000_000_000_001, OP_TRUE)],
        false,
    );
    mining_invalid(&bytes, &headers, offsets[1] + 88, "ValueOutOfRange");
}

#[test]
fn mining_row7f_input_range() {
    let p = tx_with(&[([0xAA; 32], 0, &[])], &[(2_100_000_000_000_000, OP_TRUE)]);
    let q = tx_with(&[([0xBB; 32], 0, &[])], &[(2_100_000_000_000_000, OP_TRUE)]);
    let c = tx_with(&[(txid(&p), 0, &[]), (txid(&q), 0, &[])], &[(1, OP_TRUE)]);
    let bumps = [
        bump_bytes(800_000, 1, &[vec![LeafSpec::Hash(0, txid(&p), true)]]),
        bump_bytes(800_001, 1, &[vec![LeafSpec::Hash(0, txid(&q), true)]]),
    ];
    let headers = HashMap::from([(800_000, txid(&p)), (800_001, txid(&q))]);
    let (bytes, offsets) = wire(
        V1,
        None,
        &bumps,
        &[
            Entry::Raw(p, Some(0)),
            Entry::Raw(q, Some(1)),
            Entry::Raw(c, None),
        ],
    );
    mining_spend(
        scripts(&bytes, &headers),
        offsets[2] + 46,
        "InputValueOutOfRange",
    );
}

#[test]
fn mining_row3c_near_p2sh_output() {
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0; 20]);
    p2sh.extend([0x87, 0x75]);
    let (bytes, _, headers) = mining_child(&[(mining_parent_id(), 0, &[])], &[(1, &p2sh)], false);
    assert!(scripts(&bytes, &headers).is_valid());
}

#[test]
fn mining_row3b_proven_p2sh_output() {
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0; 20]);
    p2sh.push(0x87);
    let (bytes, _, headers) = mining_child(&[(mining_parent_id(), 0, &[])], &[(1, &p2sh)], true);
    assert!(scripts(&bytes, &headers).is_valid());
}

#[test]
fn mining_row3a_p2sh_output() {
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0; 20]);
    p2sh.push(0x87);
    let (bytes, offsets, headers) =
        mining_child(&[(mining_parent_id(), 0, &[])], &[(1, &p2sh)], false);
    mining_spend(
        scripts(&bytes, &headers),
        offsets[1] + 47,
        "P2shOutput { vout: 0 }",
    );
    assert!(structure(&bytes, &headers).is_valid());
}

#[test]
fn mining_row8f_no_tip_declines() {
    let (p, bump, headers) = funded(&[(1000, OP_TRUE)]);
    let mut c = tx_with(&[(txid(&p), 0, &[])], &[(1, OP_TRUE)]);
    c[42..46].copy_from_slice(&0u32.to_le_bytes());
    let end = c.len();
    c[end - 4..].copy_from_slice(&800_001u32.to_le_bytes());
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(p, Some(0)), Entry::Raw(c, None)],
    );
    mining_spend(
        scripts(&bytes, &headers),
        offsets[1],
        "Unverifiable { check: Finality }",
    );
    assert!(structure(&bytes, &headers).is_valid());
}

/// The fold reads an unproven transaction's P2SH output rule ahead of its
/// finality rule: one that breaks both is refused for the output at the
/// output's offset, with no tip (where the lock time alone is declined) and
/// with one (where the lock time alone is refused as not final) (#1320).
#[test]
fn an_unproven_p2sh_output_is_refused_ahead_of_the_finality_rule_1320() {
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0; 20]);
    p2sh.push(0x87);
    let (p, bump, headers) = funded(&[(1000, OP_TRUE)]);
    let mut c = tx_with(&[(txid(&p), 0, &[])], &[(1, &p2sh)]);
    c[42..46].copy_from_slice(&0u32.to_le_bytes());
    let end = c.len();
    c[end - 4..].copy_from_slice(&800_001u32.to_le_bytes());
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(p, Some(0)), Entry::Raw(c, None)],
    );
    mining_spend(
        scripts(&bytes, &headers),
        offsets[1] + 47,
        "P2shOutput { vout: 0 }",
    );
    assert!(structure(&bytes, &headers).is_valid());
    // With a tip the lock time is judged and not final: the output is still
    // the refusal.
    let with_tip = verify_stream(
        bytes.as_slice(),
        mining_headers(headers, 800_000, 1_700_000_000),
        None,
    )
    .unwrap();
    mining_spend(with_tip, offsets[1] + 47, "P2shOutput { vout: 0 }");
}

struct MiningHeaders {
    roots: HashMap<u64, Hash32>,
    tip: bsv_rs::transaction::beef_stream::ChainTip,
}
impl bsv_rs::transaction::beef_stream::Headers for MiningHeaders {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        self.roots.get(&height) == Some(root)
    }
    fn mining_tip(&self) -> Option<bsv_rs::transaction::beef_stream::ChainTip> {
        Some(self.tip)
    }
}
fn mining_headers(roots: HashMap<u64, Hash32>, height: u32, mtp: u32) -> MiningHeaders {
    MiningHeaders {
        roots,
        tip: bsv_rs::transaction::beef_stream::ChainTip::new(height, mtp)
            .with_genesis_height(10_000)
            .with_csv_height(0),
    }
}
#[test]
fn mining_row3d_p2sh_before_genesis() {
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0; 20]);
    p2sh.push(0x87);
    let (parent, _, _) = funded(&[(2_100_000_000_000_000, OP_TRUE)]);
    let bump = bump_bytes(9_000, 1, &[vec![LeafSpec::Hash(0, txid(&parent), true)]]);
    let roots = one_header(9_000, txid(&parent));
    let child = tx_with(&[(txid(&parent), 0, &[])], &[(1, &p2sh)]);
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(parent, Some(0)), Entry::Raw(child, None)],
    );
    let mut headers = mining_headers(roots, 9_998, 1_700_000_000);
    assert!(verify_stream(bytes.as_slice(), &headers, None)
        .unwrap()
        .is_valid());
    headers.tip.height = 9_999;
    mining_spend(
        verify_stream(bytes.as_slice(), &headers, None).unwrap(),
        offsets[1] + 47,
        "P2shOutput { vout: 0 }",
    );
}

fn mining_finality(lock_time: u32, sequence: u32, with_tip: bool) -> (Verdict, u64) {
    let (parent, bump, roots) = funded(&[(1000, OP_TRUE)]);
    let mut child = tx_with(&[(txid(&parent), 0, &[])], &[(1, OP_TRUE)]);
    child[42..46].copy_from_slice(&sequence.to_le_bytes());
    let end = child.len();
    child[end - 4..].copy_from_slice(&lock_time.to_le_bytes());
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(parent, Some(0)), Entry::Raw(child, None)],
    );
    let answer = if with_tip {
        verify_stream(
            bytes.as_slice(),
            mining_headers(roots, 800_000, 1_700_000_000),
            None,
        )
        .unwrap()
    } else {
        scripts(&bytes, &roots)
    };
    (answer, offsets[1])
}
#[test]
fn mining_row8a_height_below_next_block() {
    assert!(mining_finality(800_000, 0, true).0.is_valid());
}
#[test]
fn mining_row8b_height_at_next_block() {
    let (v, at) = mining_finality(800_001, 0, true);
    mining_spend(v, at, "NonFinal { lock_time: 800001 }");
}
#[test]
fn mining_row8c_all_sequences_final() {
    assert!(mining_finality(800_001, u32::MAX, true).0.is_valid());
    assert!(mining_finality(800_001, u32::MAX, false).0.is_valid());
}
#[test]
fn mining_row8d_time_below_mtp() {
    assert!(mining_finality(1_699_999_999, 0, true).0.is_valid());
}
#[test]
fn mining_row8e_time_at_mtp() {
    let (v, at) = mining_finality(1_700_000_000, 0, true);
    mining_spend(v, at, "NonFinal { lock_time: 1700000000 }");
}
#[test]
fn mining_row8g_zero_lock_time() {
    assert!(mining_finality(0, 0, false).0.is_valid());
}
#[test]
fn mining_row8_pre_csv_uses_candidate_time_and_declines_without_it() {
    let (p, bump, roots) = funded(&[(1000, OP_TRUE)]);
    let mut c = tx_with(&[(txid(&p), 0, &[])], &[(1, OP_TRUE)]);
    c[42..46].copy_from_slice(&0u32.to_le_bytes());
    let end = c.len();
    c[end - 4..].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(p, Some(0)), Entry::Raw(c, None)],
    );
    let mut headers = mining_headers(roots, 800_000, 1_600_000_000);
    headers.tip.csv_height = 800_002;
    headers.tip.next_block_time = Some(1_700_000_001);
    assert!(verify_stream(bytes.as_slice(), &headers, None)
        .unwrap()
        .is_valid());
    headers.tip.next_block_time = None;
    assert!(
        matches!(verify_stream(bytes.as_slice(),&headers,None).unwrap(),Verdict::Unverifiable { offset, check: bsv_rs::transaction::beef_stream::MiningCheck::Finality, .. } if offset == offsets[1])
    );
}
#[test]
fn mining_maturity_no_tip_declines() {
    let p = tx_with(&[([0; 32], u32::MAX, &[])], &[(1000, OP_TRUE)]);
    let bump = bump_bytes(800_000, 1, &[vec![LeafSpec::Hash(0, txid(&p), true)]]);
    let headers = one_header(800_000, txid(&p));
    let c = tx_with(&[(txid(&p), 0, &[])], &[(1, OP_TRUE)]);
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(p, Some(0)), Entry::Raw(c, None)],
    );
    mining_spend(
        scripts(&bytes, &headers),
        offsets[1] + 5,
        "Unverifiable { check: CoinbaseMaturity }",
    );
}
fn mining_coinbase_spend() -> (Vec<u8>, Vec<u64>, HashMap<u64, Hash32>) {
    let parent = tx_with(&[([0; 32], u32::MAX, &[])], &[(1000, OP_TRUE)]);
    let bump = bump_bytes(800_000, 1, &[vec![LeafSpec::Hash(0, txid(&parent), true)]]);
    let roots = one_header(800_000, txid(&parent));
    let child = tx_with(&[(txid(&parent), 0, &[])], &[(1, OP_TRUE)]);
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(parent, Some(0)), Entry::Raw(child, None)],
    );
    (bytes, offsets, roots)
}
#[test]
fn mining_maturity_at_99_blocks_is_premature() {
    let (bytes, offsets, roots) = mining_coinbase_spend();
    let headers = mining_headers(roots, 800_098, 1_700_000_000);
    mining_spend(
        verify_stream(bytes.as_slice(), &headers, None).unwrap(),
        offsets[1] + 5,
        "PrematureCoinbase { height: 800000 }",
    );
    assert!(verify_stream_structure(bytes.as_slice(), &headers, None)
        .unwrap()
        .is_valid());
}
#[test]
fn mining_maturity_at_100_blocks_is_valid() {
    let (bytes, _, roots) = mining_coinbase_spend();
    let headers = mining_headers(roots, 800_099, 1_700_000_000);
    assert!(verify_stream(bytes.as_slice(), &headers, None)
        .unwrap()
        .is_valid());
}
#[test]
fn mining_maturity_resume_retains_the_verified_height() {
    let (bytes, _, roots) = mining_coinbase_spend();
    let cursor = cursor_at(&bytes, &roots, 2, true).unwrap();
    let encoded = cursor.to_binary();
    let decoded = Cursor::from_binary(&encoded).unwrap();
    assert_eq!(decoded, cursor);
    let mut old = encoded;
    old[..4].copy_from_slice(b"BSC1");
    assert!(Cursor::from_binary(&old).is_err());
    let headers = mining_headers(roots, 800_098, 1_700_000_000);
    let rest = &bytes[decoded.offset() as usize..];
    assert_eq!(
        resume(decoded, rest, &headers).unwrap(),
        verify_stream(bytes.as_slice(), &headers, None).unwrap()
    );
}
#[test]
fn mining_row4b_coinbase_precedes_no_outputs() {
    let raw = raw_tx(&[([0; 32], u32::MAX)], 0);
    let (bytes, offsets) = wire(V1, None, &[], &[Entry::Raw(raw, None)]);
    mining_invalid(&bytes, &HashMap::new(), offsets[0], "UnprovenCoinbase");
}
#[test]
fn mining_handmade_elements_obey_the_decoder_checks() {
    let (p, bump, roots) = funded(&[(1000, OP_TRUE)]);
    let c = tx_with(&[(txid(&p), 0, &[])], &[(1, OP_TRUE)]);
    let funding = (txid(&p), 0, &[][..]);
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(p, Some(0)), Entry::Raw(c, None)],
    );
    let parsed = elements(&bytes).unwrap();
    // Each element is built by hand from bytes of its own, so it agrees with
    // itself (#1033) and the decoder's check is the one that refuses it.
    let null = ([0; 32], u32::MAX, &[][..]);
    for (name, delta, raw) in [
        ("UnprovenCoinbase", 0, raw_tx(&[([0; 32], u32::MAX)], 0)),
        (
            "NullOutpoint",
            46,
            tx_with(&[funding, null], &[(1, OP_TRUE)]),
        ),
        (
            "DuplicateInput",
            46,
            tx_with(&[funding, funding], &[(1, OP_TRUE)]),
        ),
        (
            "ValueOutOfRange",
            47,
            tx_with(&[funding], &[(2_100_000_000_000_001, OP_TRUE)]),
        ),
    ] {
        let child = element_from_raw::element_from_raw(offsets[1], &raw, None);
        let mut index = bsv_rs::transaction::beef_stream::BeefIndex::new();
        index.fold(&parsed[0], &roots).unwrap();
        index.fold(&parsed[1], &roots).unwrap();
        match index.fold(&child, &roots) {
            Err(bsv_rs::transaction::beef_stream::Stop::Invalid(r)) => assert_eq!(
                (r.offset, format!("{:?}", r.kind())),
                (offsets[1] + delta, name.into())
            ),
            other => panic!("expected {name}, got {other:?}"),
        }
    }
}
#[async_trait::async_trait]
impl bsv_rs::transaction::ChainTracker for MiningHeaders {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, bsv_rs::transaction::ChainTrackerError> {
        Ok(self
            .roots
            .get(&u64::from(height))
            .is_some_and(|h| display_hex(h) == root))
    }
    async fn current_height(&self) -> Result<u32, bsv_rs::transaction::ChainTrackerError> {
        Ok(self.tip.height)
    }
    async fn mining_tip(
        &self,
    ) -> Result<
        Option<bsv_rs::transaction::beef_stream::ChainTip>,
        bsv_rs::transaction::ChainTrackerError,
    > {
        Ok(Some(self.tip))
    }
}
#[tokio::test]
async fn mining_async_and_two_pass_enforce_coinbase_maturity() {
    let (bytes, _, roots) = mining_coinbase_spend();
    let headers = mining_headers(roots, 800_098, 1_700_000_000);
    let expected = verify_stream(bytes.as_slice(), &headers, None).unwrap();
    let mut chunks = Chunks {
        bytes: bytes.clone(),
        at: 0,
        size: 7,
    };
    assert_eq!(
        verify_stream_async(&mut chunks, &headers, None)
            .await
            .unwrap(),
        expected
    );
    assert_eq!(
        verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap(),
        expected
    );
    let mut tracker = MockChainTracker::new(800_099).with_mining_tip(None);
    for (height, root) in &headers.roots {
        tracker.add_root(*height as u32, display_hex(root));
    }
    let mut chunks = Chunks {
        bytes,
        at: 0,
        size: 1,
    };
    assert!(matches!(
        verify_stream_async(&mut chunks, &tracker, None)
            .await
            .unwrap(),
        Verdict::Unverifiable {
            check: bsv_rs::transaction::beef_stream::MiningCheck::CoinbaseMaturity,
            ..
        }
    ));
}
// The mock's synthetic mainnet tip (#218): the door reads its height.

fn mock_with(roots: &HashMap<u64, Hash32>, height: u32) -> MockChainTracker {
    let mut tracker = MockChainTracker::new(height);
    for (h, root) in roots {
        tracker.add_root(*h as u32, display_hex(root));
    }
    tracker
}
/// The row 8f spend: sequence 0, lock time the block height 800,001.
fn mining_lock_time_spend() -> (Vec<u8>, Vec<u64>, HashMap<u64, Hash32>) {
    let (p, bump, headers) = funded(&[(1000, OP_TRUE)]);
    let mut c = tx_with(&[(txid(&p), 0, &[])], &[(1, OP_TRUE)]);
    c[42..46].copy_from_slice(&0u32.to_le_bytes());
    let end = c.len();
    c[end - 4..].copy_from_slice(&800_001u32.to_le_bytes());
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(p, Some(0)), Entry::Raw(c, None)],
    );
    (bytes, offsets, headers)
}
async fn mock_both_paths(bytes: &[u8], tracker: &MockChainTracker) -> (Verdict, Verdict) {
    let mut chunks = Chunks {
        bytes: bytes.to_vec(),
        at: 0,
        size: 5,
    };
    (
        verify_stream(bytes, tracker, None).unwrap(),
        verify_stream_async(&mut chunks, tracker, None)
            .await
            .unwrap(),
    )
}
#[tokio::test]
async fn the_mock_tracker_s_tip_lets_a_proven_spend_through_the_door() {
    let (bytes, _, roots) = mining_coinbase_spend();
    let (sync, asynchronous) = mock_both_paths(&bytes, &mock_with(&roots, 800_099)).await;
    assert!(sync.is_valid(), "{sync:?}");
    assert!(asynchronous.is_valid(), "{asynchronous:?}");
    let (bytes, _, roots) = mining_lock_time_spend();
    let (sync, asynchronous) = mock_both_paths(&bytes, &mock_with(&roots, 800_001)).await;
    assert!(sync.is_valid(), "{sync:?}");
    assert!(asynchronous.is_valid(), "{asynchronous:?}");
}
#[tokio::test]
async fn the_mock_tracker_s_tip_is_judged_at_its_height() {
    let (bytes, offsets, roots) = mining_coinbase_spend();
    let both: [_; 2] = mock_both_paths(&bytes, &mock_with(&roots, 800_098))
        .await
        .into();
    for answer in both {
        mining_spend(
            answer,
            offsets[1] + 5,
            "PrematureCoinbase { height: 800000 }",
        );
    }
    let (bytes, offsets, roots) = mining_lock_time_spend();
    let both: [_; 2] = mock_both_paths(&bytes, &mock_with(&roots, 800_000))
        .await
        .into();
    for answer in both {
        mining_spend(answer, offsets[1], "NonFinal { lock_time: 800001 }");
    }
}
#[tokio::test]
async fn the_mock_tracker_set_to_no_tip_holds_at_the_door() {
    let (bytes, offsets, roots) = mining_lock_time_spend();
    let tracker = mock_with(&roots, 800_001).with_mining_tip(None);
    let both: [_; 2] = mock_both_paths(&bytes, &tracker).await.into();
    for answer in both {
        mining_spend(answer, offsets[1], "Unverifiable { check: Finality }");
    }
}
#[tokio::test]
async fn the_mock_tracker_below_genesis_is_a_pre_genesis_tip() {
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([0; 20]);
    p2sh.push(0x87);
    let (p, bump, roots) = funded(&[(1000, OP_TRUE)]);
    let c = tx_with(&[(txid(&p), 0, &[])], &[(1, &p2sh)]);
    let (bytes, offsets) = wire(
        V1,
        None,
        &[bump],
        &[Entry::Raw(p, Some(0)), Entry::Raw(c, None)],
    );
    let (sync, asynchronous) = mock_both_paths(&bytes, &mock_with(&roots, 620_536)).await;
    assert!(sync.is_valid(), "{sync:?}");
    assert!(asynchronous.is_valid(), "{asynchronous:?}");
    let both: [_; 2] = mock_both_paths(&bytes, &mock_with(&roots, 620_537))
        .await
        .into();
    for answer in both {
        mining_spend(answer, offsets[1] + 47, "P2shOutput { vout: 0 }");
    }
    let tracker = mock_with(&roots, 1_000).with_mining_tip(None);
    let both: [_; 2] = mock_both_paths(&bytes, &tracker).await.into();
    for answer in both {
        mining_spend(answer, offsets[1] + 47, "P2shOutput { vout: 0 }");
    }
}
#[test]
fn mining_lean_rows_have_the_same_wire_offsets() {
    let mut previous = [0; 32];
    previous[0] = 42;
    let cases = [
        (raw_tx(&[([0; 32], u32::MAX)], 1), 6, "UnprovenCoinbase"),
        (
            raw_tx(&[(previous, 0), ([0; 32], u32::MAX)], 1),
            52,
            "NullOutpoint",
        ),
        (
            raw_tx(&[(previous, 0), (previous, 0)], 1),
            52,
            "DuplicateInput",
        ),
        (
            tx_with(&[(previous, 0, &[])], &[(2_100_000_000_000_001, &[])]),
            53,
            "ValueOutOfRange",
        ),
    ];
    for (raw, at, name) in cases {
        let (bytes, _) = wire(V1, None, &[], &[Entry::Raw(raw, None)]);
        mining_invalid(&bytes, &HashMap::new(), at, name);
    }
}

// ---------------------------------------------------------------------------
// The refusal's sentence (#213): one text per arm, pinned (a host matches on it)
// ---------------------------------------------------------------------------

#[test]
fn a_spend_refusal_prints_its_rule_for_a_txid_only_parent() {
    assert_eq!(
        SpendRefusal::ParentIsTxidOnly.to_string(),
        "the parent is a txid-only entry: its output is not in the BEEF"
    );
}

#[test]
fn a_spend_refusal_prints_its_rule_for_an_output_not_available() {
    assert_eq!(
        SpendRefusal::OutputNotAvailable { vout: 2 }.to_string(),
        "the parent has no unspent output at vout 2"
    );
}

#[test]
fn a_spend_refusal_prints_the_interpreters_sentence_for_a_script() {
    assert_eq!(
        SpendRefusal::Script("OP_EQUALVERIFY requires the top two stack items to be equal".into())
            .to_string(),
        "OP_EQUALVERIFY requires the top two stack items to be equal"
    );
}

#[test]
fn a_spend_refusal_prints_the_interpreters_sentence_for_a_resource() {
    let limit = |resource, work_spent: Option<u64>| {
        let mut limit = ScriptResourceLimit::new(resource, 1_000, 1_001);
        limit.work_spent = work_spent;
        SpendRefusal::Resource(limit).to_string()
    };
    assert_eq!(
        limit(ScriptResource::Stack, None),
        "Stack memory usage has exceeded 1000 bytes"
    );
    assert_eq!(
        limit(ScriptResource::AltStack, None),
        "Alt stack memory usage has exceeded 1000 bytes"
    );
    assert_eq!(
        limit(ScriptResource::ElementSize, None),
        "Script element allocation has exceeded 1000 bytes"
    );
    assert_eq!(
        limit(ScriptResource::Work, Some(990)),
        "Work budget exhausted: spent 990 units, budget 1000"
    );
}

#[test]
fn a_spend_refusal_prints_its_rule_for_a_spend_creating_value() {
    assert_eq!(
        SpendRefusal::CreatesValue.to_string(),
        "the transaction's outputs are worth more than its inputs"
    );
}

#[test]
fn a_spend_refusal_prints_its_rule_for_an_input_value_out_of_range() {
    assert_eq!(
        SpendRefusal::InputValueOutOfRange.to_string(),
        "an input value or running input total is outside MoneyRange"
    );
}

#[test]
fn a_spend_refusal_prints_its_rule_for_a_p2sh_output() {
    assert_eq!(
        SpendRefusal::P2shOutput { vout: 3 }.to_string(),
        "an exact P2SH output template at vout 3 in a regular transaction mined after Genesis"
    );
}

#[test]
fn a_spend_refusal_prints_its_rule_for_a_non_final_transaction() {
    assert_eq!(
        SpendRefusal::NonFinal { lock_time: 500_000 }.to_string(),
        "the transaction is not final for mining in the next block under the supplied headers: lock_time 500000"
    );
}

#[test]
fn a_spend_refusal_prints_its_rule_for_a_premature_coinbase() {
    assert_eq!(
        SpendRefusal::PrematureCoinbase { height: 800_000 }.to_string(),
        "a proven coinbase output at height 800000 has not matured for the next block"
    );
}

/// A source that records the length of every buffer it is asked to fill.
struct Asked<'a> {
    bytes: &'a [u8],
    asked: Vec<usize>,
}

impl std::io::Read for Asked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.asked.push(buf.len());
        let n = buf.len().min(self.bytes.len());
        buf[..n].copy_from_slice(&self.bytes[..n]);
        self.bytes = &self.bytes[n..];
        Ok(n)
    }
}

/// The stream holds one chunk of its source: it asks for 16 KiB at a time,
/// every read, whatever the BEEF's length. The complete run's survivor at
/// the chunk's size (`16 * 1024` read as `16 + 1024`) asked 1,040 bytes.
#[test]
fn the_stream_asks_its_source_for_sixteen_kib_at_a_time_817() {
    let c = chain(600, false);
    assert!(c.bytes.len() > 2 * 16 * 1024, "{}", c.bytes.len());
    let mut source = Asked {
        bytes: &c.bytes,
        asked: Vec::new(),
    };
    let mut stream = BeefStream::new(&mut source);
    let mut read = 0;
    for element in stream.by_ref() {
        element.unwrap();
        read += 1;
    }
    assert_eq!(read, 602, "the BUMP and every transaction");
    drop(stream);
    assert!(source.asked.len() >= 3, "{:?}", source.asked);
    assert!(
        source.asked.iter().all(|&n| n == 16 * 1024),
        "{:?}",
        source.asked
    );
}
#[test]
fn the_public_fold_checks_the_spend_of_a_child_its_parent_releases_1794() {
    let (parent, bump, roots) = funded(&[(1000, OP_FALSE)]);
    let child = tx_with(&[(txid(&parent), 0, &[])], &[(1, OP_TRUE)]);
    let txs = [Entry::Raw(child, None), Entry::Raw(parent, Some(0))];
    let (bytes, offsets) = wire(V1, None, &[bump], &txs);
    let parsed = elements(&bytes).unwrap();
    let mut index = bsv_rs::transaction::beef_stream::BeefIndex::new();
    index.fold(&parsed[0], &roots).unwrap();
    index.fold(&parsed[1], &roots).unwrap();
    assert_eq!(index.deferred().0, 1, "the child waits for its parent");
    match index.fold(&parsed[2], &roots) {
        Err(bsv_rs::transaction::beef_stream::Stop::Spend { offset, .. }) => {
            assert_eq!(offset, offsets[0] + 5, "the child's input");
        }
        other => panic!("expected a refused spend, got {other:?}"),
    }
}
#[test]
fn the_whole_reader_judges_a_set_aside_coinbase_as_unproven_1794() {
    let raw = tx_with(&[([0; 32], u32::MAX, &[0; 2])], &[(1, &[0x51; 2])]);
    assert_eq!(
        raw.len(),
        64,
        "the ambiguous length: its BUMP proves nothing"
    );
    let leaves = vec![LeafSpec::Hash(0, txid(&raw), true), LeafSpec::Dup(1)];
    let bump = bump_bytes(800_000, 1, &[leaves]);
    let (mut bytes, offsets) = wire(V1, None, &[bump], &[Entry::Raw(raw, Some(0))]);
    assert!(Beef::from_binary(&bytes).is_ok());
    bytes.push(0);
    assert_eq!(
        Beef::from_binary(&bytes).unwrap_err(),
        bsv_rs::Error::BeefError(format!(
            "invalid BEEF at byte {}: UnprovenCoinbase",
            offsets[0]
        ))
    );
}

/// Each non-coinbase coin a streamed bundle names is spent by at most one
/// input across the bundle; a second entry naming a spent coin is refused.
#[test]
fn a_coin_is_spent_at_most_once_across_a_streamed_bundle() {
    // P creates coin O at vout 0. S spends O. A second entry S2 names O.
    let parent = tx_with(&[([0xAA; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let p = txid(&parent);
    let bump_p = bump_bytes(
        800_000,
        1,
        &[vec![LeafSpec::Hash(0, p, true), LeafSpec::Dup(1)]],
    );
    let spender = tx_with(&[(p, 0, &[])], &[(1_000, OP_TRUE)]);
    let s = txid(&spender);
    let bump_s = bump_bytes(
        800_001,
        1,
        &[vec![LeafSpec::Hash(0, s, true), LeafSpec::Dup(1)]],
    );
    let second = tx_with(&[(p, 0, &[])], &[(999, OP_TRUE)]);
    let headers = HashMap::from([(800_000, root_of(&bump_p)), (800_001, root_of(&bump_s))]);

    // One ordering of the bundle (P, S, S2): coin O is named by a second
    // entry and refused.
    let (bytes, _) = wire(
        V1,
        None,
        &[bump_p.clone(), bump_s.clone()],
        &[
            Entry::Raw(parent.clone(), Some(0)),
            Entry::Raw(spender.clone(), Some(1)),
            Entry::Raw(second.clone(), None),
        ],
    );
    assert!(
        matches!(
            scripts(&bytes, &headers),
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "maker-first: {:?}",
        scripts(&bytes, &headers)
    );

    // This ordering of the same bundle names coin O by a second entry; it is
    // refused.
    let (bytes, _) = wire(
        V1,
        None,
        &[bump_p, bump_s],
        &[
            Entry::Raw(spender, Some(1)),
            Entry::Raw(parent, Some(0)),
            Entry::Raw(second, None),
        ],
    );
    assert!(
        matches!(
            scripts(&bytes, &headers),
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "spender-first: {:?}",
        scripts(&bytes, &headers)
    );
}

/// A non-coinbase coin is spent by at most one input when its maker's entry is
/// unproven and reached through a proven ancestor of the bundle; a second entry
/// naming that coin is refused.
#[test]
fn a_coin_from_an_unproven_maker_is_spent_at_most_once() {
    // G: proven, creates G:0.
    let grandparent = tx_with(&[([0xE1; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let g = txid(&grandparent);
    let bump_g = bump_bytes(
        802_000,
        1,
        &[vec![LeafSpec::Hash(0, g, true), LeafSpec::Dup(1)]],
    );
    // P: unproven, spends G:0, creates P:0.
    let parent = tx_with(&[(g, 0, &[])], &[(900, OP_TRUE)]);
    let p = txid(&parent);
    // S: proven, spends P:0.
    let spender = tx_with(&[(p, 0, &[])], &[(900, OP_TRUE)]);
    let s = txid(&spender);
    let bump_s = bump_bytes(
        802_001,
        1,
        &[vec![LeafSpec::Hash(0, s, true), LeafSpec::Dup(1)]],
    );
    // A second entry naming P:0.
    let second = tx_with(&[(p, 0, &[])], &[(899, OP_TRUE)]);
    let headers = HashMap::from([(802_000, root_of(&bump_g)), (802_001, root_of(&bump_s))]);

    // One ordering of the bundle (G, P, S, S2): P:0 is named by a second
    // entry and refused.
    let (ctl, _) = wire(
        V1,
        None,
        &[bump_g.clone(), bump_s.clone()],
        &[
            Entry::Raw(grandparent.clone(), Some(0)),
            Entry::Raw(parent.clone(), None),
            Entry::Raw(spender.clone(), Some(1)),
            Entry::Raw(second.clone(), None),
        ],
    );
    assert!(
        matches!(
            scripts(&ctl, &headers),
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "maker-first: {:?}",
        scripts(&ctl, &headers)
    );

    // This ordering of the same bundle (S, G, P, S2) names P:0 by a second
    // entry; it is refused.
    let (bytes, _) = wire(
        V1,
        None,
        &[bump_s, bump_g],
        &[
            Entry::Raw(spender, Some(0)),
            Entry::Raw(grandparent, Some(1)),
            Entry::Raw(parent, None),
            Entry::Raw(second, None),
        ],
    );
    assert!(
        matches!(
            scripts(&bytes, &headers),
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "spender-first: {:?}",
        scripts(&bytes, &headers)
    );
}

/// A cursor taken while a coin an entry spends is still outstanding carries
/// that coin through its bytes, so a reading resumed from the cursor reaches
/// the verdict the whole reading does: a later entry naming the same coin is
/// refused whether the reading runs straight through or resumes from the
/// cursor.
#[test]
fn a_cursor_carries_an_outstanding_spend_so_a_resume_refuses_the_reuse() {
    // M creates M:0. S spends M:0. S2 names M:0. M's maker is a txid-only stub
    // beside its raw body.
    let maker = tx_with(&[([0xAB; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let m = txid(&maker);
    let bump_m = bump_bytes(
        803_000,
        1,
        &[vec![LeafSpec::Hash(0, m, true), LeafSpec::Dup(1)]],
    );
    let spender = tx_with(&[(m, 0, &[])], &[(1_000, OP_TRUE)]);
    let s = txid(&spender);
    let bump_s = bump_bytes(
        803_001,
        1,
        &[vec![LeafSpec::Hash(0, s, true), LeafSpec::Dup(1)]],
    );
    let second = tx_with(&[(m, 0, &[])], &[(999, OP_TRUE)]);
    let headers = HashMap::from([(803_000, root_of(&bump_m)), (803_001, root_of(&bump_s))]);

    // S first (bumps: S at 0, M at 1), then its maker M, then the reuse S2.
    let (bytes, _) = wire(
        V1,
        None,
        &[bump_s, bump_m],
        &[
            Entry::Raw(spender, Some(0)),
            Entry::Raw(maker, Some(1)),
            Entry::Raw(second, None),
        ],
    );
    let whole = scripts(&bytes, &headers);
    assert!(
        matches!(
            whole,
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "whole: {whole:?}"
    );

    // Every cursor equals its round trip; the cursor taken while M:0 is still
    // outstanding opens with the BSC7 word, and a reading resumed from it
    // reaches the whole reading's verdict.
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None);
    let mut carried = false;
    let mut resumed_from_bsc7 = false;
    while let Progress::Stepped = reader.step().unwrap() {
        let cursor = reader.cursor();
        let stored = cursor.to_binary();
        assert_eq!(
            Cursor::from_binary(&stored).unwrap(),
            cursor,
            "a cursor equals its round trip"
        );
        if &stored[..4] == b"BSC7" {
            carried = true;
            let back = Cursor::from_binary(&stored).unwrap();
            let rest = &bytes[back.offset() as usize..];
            assert_eq!(
                resume(back, rest, &headers).unwrap(),
                whole,
                "resumed verdict"
            );
            resumed_from_bsc7 = true;
        }
    }
    assert!(carried, "a cursor carried the outstanding coin");
    assert!(resumed_from_bsc7, "resumed from a BSC7 cursor");
}

/// A coin whose maker a txid-only stub names and a raw body creates is spent by
/// at most one input: a second entry naming the coin is refused, and the
/// one-pass and two-pass readers agree.
#[test]
fn a_coin_a_txid_only_stub_names_is_spent_at_most_once() {
    let parent = tx_with(&[([0xC1; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let p = txid(&parent);
    let bump_p = bump_bytes(
        804_000,
        1,
        &[vec![LeafSpec::Hash(0, p, true), LeafSpec::Dup(1)]],
    );
    let spender = tx_with(&[(p, 0, &[])], &[(1_000, OP_TRUE)]);
    let s = txid(&spender);
    let bump_s = bump_bytes(
        804_001,
        1,
        &[vec![LeafSpec::Hash(0, s, true), LeafSpec::Dup(1)]],
    );
    let second = tx_with(&[(p, 0, &[])], &[(999, OP_TRUE)]);
    let headers = HashMap::from([(804_000, root_of(&bump_p)), (804_001, root_of(&bump_s))]);

    // V2 entries: the stub of P, then S naming P:0, then P's raw body, then a
    // later entry S2 naming P:0 again.
    let (bytes, _) = wire(
        V2,
        None,
        &[bump_p.clone(), bump_s.clone()],
        &[
            Entry::TxidOnly(p),
            Entry::Raw(spender.clone(), Some(1)),
            Entry::Raw(parent.clone(), Some(0)),
            Entry::Raw(second, None),
        ],
    );
    let one_pass = scripts(&bytes, &headers);
    assert!(
        matches!(
            one_pass,
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "one-pass: {one_pass:?}"
    );
    let two_pass = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
    assert_eq!(two_pass, one_pass, "two-pass agrees with one-pass");

    // Without the reuse the same bundle is valid: the refusal is the reuse,
    // not the shape.
    let (ctl, _) = wire(
        V2,
        None,
        &[bump_p, bump_s],
        &[
            Entry::TxidOnly(p),
            Entry::Raw(spender, Some(1)),
            Entry::Raw(parent, Some(0)),
        ],
    );
    assert!(
        scripts(&ctl, &headers).is_valid(),
        "control: {:?}",
        scripts(&ctl, &headers)
    );
}

/// The same holds under the atomic rule: an atomic subject that names a coin a
/// stubbed maker's raw body creates by a second input is refused.
#[test]
fn a_coin_a_txid_only_stub_names_is_spent_at_most_once_under_the_atomic_rule() {
    let parent = tx_with(&[([0xC2; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let p = txid(&parent);
    let bump_p = bump_bytes(
        805_000,
        1,
        &[vec![LeafSpec::Hash(0, p, true), LeafSpec::Dup(1)]],
    );
    let spender = tx_with(&[(p, 0, &[])], &[(1_000, OP_TRUE)]);
    let s = txid(&spender);
    let bump_s = bump_bytes(
        805_001,
        1,
        &[vec![LeafSpec::Hash(0, s, true), LeafSpec::Dup(1)]],
    );
    // The subject names P:0 again and S:0, so it reaches every entry.
    let second = tx_with(&[(p, 0, &[]), (s, 0, &[])], &[(999, OP_TRUE)]);
    let s2 = txid(&second);
    let headers = HashMap::from([(805_000, root_of(&bump_p)), (805_001, root_of(&bump_s))]);

    let (bytes, _) = wire(
        V2,
        Some(s2),
        &[bump_p, bump_s],
        &[
            Entry::TxidOnly(p),
            Entry::Raw(spender, Some(1)),
            Entry::Raw(parent, Some(0)),
            Entry::Raw(second, None),
        ],
    );
    let v = scripts(&bytes, &headers);
    assert!(
        matches!(
            v,
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "atomic: {v:?}"
    );
}

/// The one-pass and two-pass streaming readers reach the same verdict for a
/// bundle in which one coin is named by two entries, whether its maker stands
/// as a raw body alone or as a txid-only stub beside its raw body: for each
/// permutation the one-pass verdict is valid iff the two-pass verdict is. The
/// two-pass reader gathers each referenced outpoint in its first pass and the
/// one-pass reader folds each entry as it is read; both reach the same
/// acceptance (a single decision in the shared fold settles every door, so
/// this holds whatever the entry's form or place).
#[test]
fn one_pass_acceptance_matches_the_order_independent_two_pass_reader() {
    fn permutations(n: usize) -> Vec<Vec<usize>> {
        // Heap's algorithm.
        let mut out = Vec::new();
        let mut a: Vec<usize> = (0..n).collect();
        let mut c = vec![0usize; n];
        out.push(a.clone());
        let mut i = 0;
        while i < n {
            if c[i] < i {
                if i % 2 == 0 {
                    a.swap(0, i);
                } else {
                    a.swap(c[i], i);
                }
                out.push(a.clone());
                c[i] += 1;
                i = 0;
            } else {
                c[i] = 0;
                i += 1;
            }
        }
        out
    }

    let maker = tx_with(&[([0xD1; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let m = txid(&maker);
    let bump_m = bump_bytes(
        806_000,
        1,
        &[vec![LeafSpec::Hash(0, m, true), LeafSpec::Dup(1)]],
    );
    let spender = tx_with(&[(m, 0, &[])], &[(1_000, OP_TRUE)]);
    let s = txid(&spender);
    let bump_s = bump_bytes(
        806_001,
        1,
        &[vec![LeafSpec::Hash(0, s, true), LeafSpec::Dup(1)]],
    );
    let second = tx_with(&[(m, 0, &[])], &[(999, OP_TRUE)]);
    let s2 = txid(&second);
    let bump_s2 = bump_bytes(
        806_002,
        1,
        &[vec![LeafSpec::Hash(0, s2, true), LeafSpec::Dup(1)]],
    );
    let headers = HashMap::from([
        (806_000, root_of(&bump_m)),
        (806_001, root_of(&bump_s)),
        (806_002, root_of(&bump_s2)),
    ]);
    let bumps = [bump_m, bump_s];

    // Two entry sets, each with a second entry naming M:0; the maker raw, or a
    // txid-only stub beside its raw body. The control drops the reuse.
    let maker_raw = || Entry::Raw(maker.clone(), Some(0));
    let maker_stub = || Entry::TxidOnly(m);
    let spend = || Entry::Raw(spender.clone(), Some(1));
    let reuse = || Entry::Raw(second.clone(), None);

    // `reuse` is true for a set whose two entries name M:0: both readers refuse
    // it in every order. `reuse` is false for a control with no second entry on
    // M:0: both readers accept it in every order. The spender S is proven and
    // the second entry S2 is unproven, so each set exercises both a proven and
    // an unproven entry on M:0 whichever order they fold in.
    let base_sets: Vec<(bool, Vec<Entry>)> = vec![
        (true, vec![maker_raw(), spend(), reuse()]),
        (true, vec![maker_stub(), maker_raw(), spend(), reuse()]),
        (false, vec![maker_raw(), spend()]),
        (false, vec![maker_stub(), maker_raw(), spend()]),
    ];

    let mut checked = 0usize;
    for (reuse_set, set) in &base_sets {
        for order in permutations(set.len()) {
            let entries: Vec<Entry> = order.iter().map(|&i| set[i].clone()).collect();
            let (bytes, _) = wire(V2, None, &bumps, &entries);
            let one = scripts(&bytes, &headers);
            let two = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
            assert_eq!(
                one.is_valid(),
                two.is_valid(),
                "order {order:?} of a {}-entry set: one-pass {one:?} vs two-pass {two:?}",
                set.len()
            );
            if *reuse_set {
                assert!(
                    !one.is_valid(),
                    "order {order:?}: a set naming M:0 twice is valid: {one:?}"
                );
            } else {
                assert!(one.is_valid(), "control order {order:?}: {one:?}");
            }
            checked += 1;
        }
    }
    // A second PROVEN spender of M:0, beside the proven S, over M's raw body:
    // both readers refuse the bundle whichever of the three entries folds first,
    // as they refuse the proven-then-unproven pair above.
    let bumps_pp = [bumps[0].clone(), bumps[1].clone(), bump_s2];
    let spend2 = || Entry::Raw(second.clone(), Some(2));
    let proven_pair = [maker_raw(), spend(), spend2()];
    for order in permutations(proven_pair.len()) {
        let entries: Vec<Entry> = order.iter().map(|&i| proven_pair[i].clone()).collect();
        let (bytes, _) = wire(V2, None, &bumps_pp, &entries);
        let one = scripts(&bytes, &headers);
        let two = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
        assert_eq!(
            one.is_valid(),
            two.is_valid(),
            "proven pair order {order:?}: one-pass {one:?} vs two-pass {two:?}"
        );
        assert!(
            !one.is_valid(),
            "proven pair order {order:?}: two proven inputs name M:0: {one:?}"
        );
        checked += 1;
    }
    assert_eq!(checked, 44, "every ordering of the five sets checked");
}

/// A coin is spent by at most one input however the two entries that name it
/// are proven: a coin a proven entry names that an input of the BEEF already
/// spent is refused (`SpendRefusal::OutputNotAvailable`), as a coin an unproven
/// entry names that is already spent is. The coin's maker stands raw in the
/// bundle; the entry that names the spent coin is refused, and the one-pass and
/// two-pass readers agree.
#[test]
fn a_proven_entry_naming_an_already_spent_coin_is_refused() {
    // P proven creates P:0; two entries name P:0 — an unproven S2 and a
    // proven S — over P's raw body.
    let parent = tx_with(&[([0x5A; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let p = txid(&parent);
    let bump_p = bump_bytes(
        806_000,
        1,
        &[vec![LeafSpec::Hash(0, p, true), LeafSpec::Dup(1)]],
    );
    let spender = tx_with(&[(p, 0, &[])], &[(1_000, OP_TRUE)]);
    let s = txid(&spender);
    let bump_s = bump_bytes(
        806_001,
        1,
        &[vec![LeafSpec::Hash(0, s, true), LeafSpec::Dup(1)]],
    );
    let second = tx_with(&[(p, 0, &[])], &[(999, OP_TRUE)]);
    let headers = HashMap::from([(806_000, root_of(&bump_p)), (806_001, root_of(&bump_s))]);

    // The proven entry read after the unproven one that spent P:0, with P raw
    // first and with the unproven spend first.
    for order in [
        [
            Entry::Raw(parent.clone(), Some(0)),
            Entry::Raw(second.clone(), None),
            Entry::Raw(spender.clone(), Some(1)),
        ],
        [
            Entry::Raw(second.clone(), None),
            Entry::Raw(parent.clone(), Some(0)),
            Entry::Raw(spender.clone(), Some(1)),
        ],
    ] {
        let (bytes, _) = wire(V1, None, &[bump_p.clone(), bump_s.clone()], &order);
        let v = scripts(&bytes, &headers);
        assert!(
            matches!(
                v,
                Verdict::SpendRefused {
                    why: SpendRefusal::OutputNotAvailable { vout: 0 },
                    ..
                }
            ),
            "one-pass: {v:?}"
        );
        let two = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
        assert_eq!(two, v, "two-pass agrees");
    }

    // The control, the proven entry alone naming P:0, is valid: the refusal is
    // the reuse, not the proven entry.
    let (ctl, _) = wire(
        V1,
        None,
        &[bump_p, bump_s],
        &[Entry::Raw(parent, Some(0)), Entry::Raw(spender, Some(1))],
    );
    assert!(
        scripts(&ctl, &headers).is_valid(),
        "control: {:?}",
        scripts(&ctl, &headers)
    );
}

/// Under the atomic rule the inputs across a subject's graph resolve to
/// distinct coins: one coin's spend stands for at most one entry, so when both
/// a proven and an unproven entry name it the entry that folds second is
/// refused (`SpendRefusal::OutputNotAvailable`), and the subject's graph holds
/// one output of that coin.
#[test]
fn an_atomic_subject_resolves_each_coin_to_one_spend() {
    // P proven -> P:0 (1,000). S proven spends P:0 -> S:0 (1,000). S2 unproven
    // spends P:0 -> S2:0 (999). T unproven subject names S:0 and S2:0.
    let parent = tx_with(&[([0x6B; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let p = txid(&parent);
    let bump_p = bump_bytes(
        807_000,
        1,
        &[vec![LeafSpec::Hash(0, p, true), LeafSpec::Dup(1)]],
    );
    let spender = tx_with(&[(p, 0, &[])], &[(1_000, OP_TRUE)]);
    let s = txid(&spender);
    let bump_s = bump_bytes(
        807_001,
        1,
        &[vec![LeafSpec::Hash(0, s, true), LeafSpec::Dup(1)]],
    );
    let second = tx_with(&[(p, 0, &[])], &[(999, OP_TRUE)]);
    let s2 = txid(&second);
    let subject = tx_with(&[(s, 0, &[]), (s2, 0, &[])], &[(1_998, OP_TRUE)]);
    let t = txid(&subject);
    let headers = HashMap::from([(807_000, root_of(&bump_p)), (807_001, root_of(&bump_s))]);

    let (bytes, _) = wire(
        V2,
        Some(t),
        &[bump_p, bump_s],
        &[
            Entry::Raw(parent, Some(0)),
            Entry::Raw(second, None),
            Entry::Raw(spender, Some(1)),
            Entry::Raw(subject, None),
        ],
    );
    let v = scripts(&bytes, &headers);
    assert!(
        matches!(
            v,
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "atomic one-pass: {v:?}"
    );
    // The two-pass reader gives the same refusal.
    let two = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
    assert_eq!(two, v, "atomic two-pass agrees");
    // Every cursor taken mid-read resumes to the same refusal.
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None);
    while let Progress::Stepped = reader.step().unwrap() {
        let stored = reader.cursor().to_binary();
        assert_eq!(Cursor::from_binary(&stored).unwrap(), reader.cursor());
        let back = Cursor::from_binary(&stored).unwrap();
        let rest = &bytes[back.offset() as usize..];
        assert_eq!(resume(back, rest, &headers).unwrap(), v, "atomic resume");
    }
}

// ---------------------------------------------------------------------------
// Two proven entries that each name one coin: the second is refused, whatever
// the maker's own proof and whatever the maker is.
// ---------------------------------------------------------------------------

/// A coin a raw entry of the bundle makes is spent at most once whatever the
/// proofs the two entries that name it carry: two proven entries that each
/// name the coin leave the second refused (`SpendRefusal::OutputNotAvailable`),
/// whether the maker stands ahead of them, behind them, or as a txid-only stub
/// ahead of them, and the one-pass and two-pass readers agree.
#[test]
fn two_proven_entries_naming_one_raw_coin_refuse_the_second() {
    // P (proven) makes P:0; S1 and S2 are both proven and both name P:0.
    let parent = tx_with(&[([0x7C; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let p = txid(&parent);
    let bump_p = bump_bytes(
        808_000,
        1,
        &[vec![LeafSpec::Hash(0, p, true), LeafSpec::Dup(1)]],
    );
    let s1 = tx_with(&[(p, 0, &[])], &[(1_000, OP_TRUE)]);
    let s1id = txid(&s1);
    let bump_s1 = bump_bytes(
        808_001,
        1,
        &[vec![LeafSpec::Hash(0, s1id, true), LeafSpec::Dup(1)]],
    );
    let s2 = tx_with(&[(p, 0, &[])], &[(999, OP_TRUE)]);
    let s2id = txid(&s2);
    let bump_s2 = bump_bytes(
        808_002,
        1,
        &[vec![LeafSpec::Hash(0, s2id, true), LeafSpec::Dup(1)]],
    );
    let headers = HashMap::from([
        (808_000, root_of(&bump_p)),
        (808_001, root_of(&bump_s1)),
        (808_002, root_of(&bump_s2)),
    ]);
    let bumps = [bump_p.clone(), bump_s1.clone(), bump_s2.clone()];

    // Maker ahead of both spenders; maker behind both spenders; a txid-only
    // stub of the maker ahead of both, its raw body behind them. In each the
    // second proven spender finds P:0 gone.
    let orders: [Vec<Entry>; 3] = [
        vec![
            Entry::Raw(parent.clone(), Some(0)),
            Entry::Raw(s1.clone(), Some(1)),
            Entry::Raw(s2.clone(), Some(2)),
        ],
        vec![
            Entry::Raw(s1.clone(), Some(1)),
            Entry::Raw(s2.clone(), Some(2)),
            Entry::Raw(parent.clone(), Some(0)),
        ],
        vec![
            Entry::TxidOnly(p),
            Entry::Raw(s1.clone(), Some(1)),
            Entry::Raw(s2.clone(), Some(2)),
            Entry::Raw(parent.clone(), Some(0)),
        ],
    ];
    for order in &orders {
        let version = if matches!(order[0], Entry::TxidOnly(_)) {
            V2
        } else {
            V1
        };
        let (bytes, _) = wire(version, None, &bumps, order);
        let one = scripts(&bytes, &headers);
        assert!(
            matches!(
                one,
                Verdict::SpendRefused {
                    why: SpendRefusal::OutputNotAvailable { vout: 0 },
                    ..
                }
            ),
            "one-pass: {one:?}"
        );
        let two = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
        assert_eq!(two, one, "two-pass agrees");
    }

    // The maker-last order resumes to the same refusal from every cursor,
    // including one taken while P:0 is still an outstanding spend (BSC7).
    let (bytes, _) = wire(V1, None, &bumps, &orders[1]);
    let whole = scripts(&bytes, &headers);
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None);
    let mut carried = false;
    while let Progress::Stepped = reader.step().unwrap() {
        let stored = reader.cursor().to_binary();
        assert_eq!(Cursor::from_binary(&stored).unwrap(), reader.cursor());
        if &stored[..4] == b"BSC7" {
            carried = true;
            let back = Cursor::from_binary(&stored).unwrap();
            let rest = &bytes[back.offset() as usize..];
            assert_eq!(
                resume(back, rest, &headers).unwrap(),
                whole,
                "resumed verdict"
            );
        }
    }
    assert!(carried, "a cursor carried the outstanding coin");

    // Control: one proven spender of the raw coin is valid.
    let (ctl, _) = wire(
        V1,
        None,
        &[bump_p, bump_s1],
        &[Entry::Raw(parent, Some(0)), Entry::Raw(s1, Some(1))],
    );
    assert!(
        scripts(&ctl, &headers).is_valid(),
        "control: {:?}",
        scripts(&ctl, &headers)
    );
}

/// A coin no entry of the bundle makes is spent at most once across the bundle
/// too: two proven entries that each spend the same external coin leave the
/// second refused (`SpendRefusal::OutputNotAvailable`), in the one-pass and
/// two-pass readers, while one proven spender of the coin is valid.
#[test]
fn two_proven_entries_spending_one_external_coin_refuse_the_second() {
    // E:0 is external: no entry of the BEEF makes it.
    let e = [0x9E; 32];
    let s1 = tx_with(&[(e, 0, &[])], &[(1_000, OP_TRUE)]);
    let s1id = txid(&s1);
    let bump_s1 = bump_bytes(
        809_001,
        1,
        &[vec![LeafSpec::Hash(0, s1id, true), LeafSpec::Dup(1)]],
    );
    let s2 = tx_with(&[(e, 0, &[])], &[(999, OP_TRUE)]);
    let s2id = txid(&s2);
    let bump_s2 = bump_bytes(
        809_002,
        1,
        &[vec![LeafSpec::Hash(0, s2id, true), LeafSpec::Dup(1)]],
    );
    let headers = HashMap::from([(809_001, root_of(&bump_s1)), (809_002, root_of(&bump_s2))]);

    let (bytes, _) = wire(
        V1,
        None,
        &[bump_s1.clone(), bump_s2.clone()],
        &[Entry::Raw(s1.clone(), Some(0)), Entry::Raw(s2, Some(1))],
    );
    let one = scripts(&bytes, &headers);
    assert!(
        matches!(
            one,
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "one-pass: {one:?}"
    );
    let two = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
    assert_eq!(two, one, "two-pass agrees");

    // Control: one proven spender of the external coin is valid.
    let (ctl, _) = wire(V1, None, &[bump_s1], &[Entry::Raw(s1, Some(0))]);
    assert!(
        scripts(&ctl, &headers).is_valid(),
        "control: {:?}",
        scripts(&ctl, &headers)
    );
}

/// Under the atomic rule two proven entries that each name one coin resolve to
/// one spend of it: the subject names both, the entry that folds second is
/// refused (`SpendRefusal::OutputNotAvailable`), in the one-pass and two-pass
/// readers.
#[test]
fn an_atomic_subject_over_two_proven_spends_of_one_coin_is_refused() {
    let parent = tx_with(&[([0xAC; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let p = txid(&parent);
    let bump_p = bump_bytes(
        810_000,
        1,
        &[vec![LeafSpec::Hash(0, p, true), LeafSpec::Dup(1)]],
    );
    let s1 = tx_with(&[(p, 0, &[])], &[(1_000, OP_TRUE)]);
    let s1id = txid(&s1);
    let bump_s1 = bump_bytes(
        810_001,
        1,
        &[vec![LeafSpec::Hash(0, s1id, true), LeafSpec::Dup(1)]],
    );
    let s2 = tx_with(&[(p, 0, &[])], &[(999, OP_TRUE)]);
    let s2id = txid(&s2);
    let bump_s2 = bump_bytes(
        810_002,
        1,
        &[vec![LeafSpec::Hash(0, s2id, true), LeafSpec::Dup(1)]],
    );
    let subject = tx_with(&[(s1id, 0, &[]), (s2id, 0, &[])], &[(1_999, OP_TRUE)]);
    let t = txid(&subject);
    let headers = HashMap::from([
        (810_000, root_of(&bump_p)),
        (810_001, root_of(&bump_s1)),
        (810_002, root_of(&bump_s2)),
    ]);

    let (bytes, _) = wire(
        V2,
        Some(t),
        &[bump_p, bump_s1, bump_s2],
        &[
            Entry::Raw(s1, Some(1)),
            Entry::Raw(s2, Some(2)),
            Entry::Raw(parent, Some(0)),
            Entry::Raw(subject, None),
        ],
    );
    let one = scripts(&bytes, &headers);
    assert!(
        matches!(
            one,
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "atomic one-pass: {one:?}"
    );
    let two = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
    assert_eq!(two, one, "two-pass agrees");
}

/// Two distinct proven coinbases share the null outpoint and name no prior
/// coin, so both are accepted (`Verdict::Valid`): a coinbase is exempt from the
/// single-spend check, in the one-pass and two-pass readers.
#[test]
fn two_proven_coinbases_sharing_the_null_outpoint_are_accepted() {
    let cb1 = tx_with(&[([0; 32], u32::MAX, &[])], &[(1_000, OP_TRUE)]);
    let c1 = txid(&cb1);
    let bump_c1 = bump_bytes(
        811_000,
        1,
        &[vec![LeafSpec::Hash(0, c1, true), LeafSpec::Dup(1)]],
    );
    let cb2 = tx_with(&[([0; 32], u32::MAX, &[])], &[(999, OP_TRUE)]);
    let c2 = txid(&cb2);
    let bump_c2 = bump_bytes(
        811_001,
        1,
        &[vec![LeafSpec::Hash(0, c2, true), LeafSpec::Dup(1)]],
    );
    let headers = HashMap::from([(811_000, root_of(&bump_c1)), (811_001, root_of(&bump_c2))]);

    let (bytes, _) = wire(
        V1,
        None,
        &[bump_c1, bump_c2],
        &[Entry::Raw(cb1, Some(0)), Entry::Raw(cb2, Some(1))],
    );
    let one = scripts(&bytes, &headers);
    assert!(one.is_valid(), "one-pass: {one:?}");
    let two = verify_stream_two_pass(std::io::Cursor::new(&bytes), &headers, None).unwrap();
    assert_eq!(two, one, "two-pass agrees");
    // A coinbase records no coin, so every cursor keeps the empty-set magic
    // BSC6 and never BSC7.
    let mut reader = StreamVerifier::new(bytes.as_slice(), &headers, None);
    while let Progress::Stepped = reader.step().unwrap() {
        let stored = reader.cursor().to_binary();
        assert_eq!(
            &stored[..4],
            b"BSC6",
            "a coinbase leaves the spent set empty"
        );
        assert_eq!(Cursor::from_binary(&stored).unwrap(), reader.cursor());
    }
}

/// The asynchronous reader gives the same refusal on two proven entries that
/// name one coin a raw entry of the bundle makes.
#[tokio::test]
async fn the_async_reader_refuses_a_second_proven_spend_of_one_coin() {
    let parent = tx_with(&[([0x3D; 32], 0, &[])], &[(1_000, OP_TRUE)]);
    let p = txid(&parent);
    let bump_p = bump_bytes(
        812_000,
        1,
        &[vec![LeafSpec::Hash(0, p, true), LeafSpec::Dup(1)]],
    );
    let s1 = tx_with(&[(p, 0, &[])], &[(1_000, OP_TRUE)]);
    let s1id = txid(&s1);
    let bump_s1 = bump_bytes(
        812_001,
        1,
        &[vec![LeafSpec::Hash(0, s1id, true), LeafSpec::Dup(1)]],
    );
    let s2 = tx_with(&[(p, 0, &[])], &[(999, OP_TRUE)]);
    let s2id = txid(&s2);
    let bump_s2 = bump_bytes(
        812_002,
        1,
        &[vec![LeafSpec::Hash(0, s2id, true), LeafSpec::Dup(1)]],
    );
    let (bytes, _) = wire(
        V1,
        None,
        &[bump_p.clone(), bump_s1.clone(), bump_s2.clone()],
        &[
            Entry::Raw(s1, Some(1)),
            Entry::Raw(s2, Some(2)),
            Entry::Raw(parent, Some(0)),
        ],
    );
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(812_000, display_hex(&root_of(&bump_p)));
    tracker.add_root(812_001, display_hex(&root_of(&bump_s1)));
    tracker.add_root(812_002, display_hex(&root_of(&bump_s2)));
    let expected = verify_stream(bytes.as_slice(), &tracker, None).unwrap();
    assert!(
        matches!(
            expected,
            Verdict::SpendRefused {
                why: SpendRefusal::OutputNotAvailable { vout: 0 },
                ..
            }
        ),
        "sync: {expected:?}"
    );
    for size in [1, 33, 4096] {
        let mut source = Chunks {
            bytes: bytes.clone(),
            at: 0,
            size,
        };
        let got = verify_stream_async(&mut source, &tracker, None)
            .await
            .unwrap();
        assert_eq!(got, expected, "chunks of {size}");
    }
}
