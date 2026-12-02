//! The era a 64-byte set-aside source gives a spend, at each reader
//! (CVE-2017-12842).
//!
//! A transaction that serializes to exactly 64 bytes has a txid that cannot be
//! told from a merkle inner node, so its merkle path proves nothing and every
//! reader judges it as an unproven transaction. A source's block height drives
//! the era a spend that follows it is judged under. These witnesses pin
//! that neither reader reads a height from such a source: the gathering reader
//! (`Transaction::verify`), the streaming reader (`verify_stream`) and a
//! streaming reader that pauses and resumes over the source all judge the
//! spend as an unproven source's; and the in-memory structure door
//! (`Beef::verify_structure`) judges a set-aside entry's content as an
//! unproven transaction's, so a coinbase-shaped set-aside entry is refused as
//! an unproven coinbase, with the same reason and at the same stage as the
//! streaming reader. A source one byte longer is proven by its path and its
//! height is read, unchanged.
//!
//! The fixtures are this crate's own writers' (`Transaction`, `MerklePath`,
//! `Beef`, `to_beef`) and a `MockChainTracker` of the test's own making. No
//! network, no wall clock, no path or line-ending dependence. The witnesses
//! assert the verdict each door gives, not an agreement between doors.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code: a failed unwrap is the test failing

#[path = "support/beef_frame.rs"]
mod beef_frame;

use bsv_rs::transaction::beef_stream::{Kind, Progress};
use bsv_rs::transaction::{
    verify_stream, BeefTx, Cursor, MerklePath, MerklePathLeaf, MockChainTracker, StreamVerifier,
    Transaction, Verdict,
};

// The mainnet Genesis height a source's claimed height is put below.
const BELOW_GENESIS: u32 = 600_000;

// A proven parent of 61 bytes with an anyone-can-spend (OP_1) output of 1000
// satoshis. Not 64 bytes, so its own proof is used normally.
const PARENT_TX: &str = concat!(
    "01000000",
    "01",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "00000000",
    "00",
    "ffffffff",
    "01",
    "e803000000000000",
    "01",
    "51",
    "00000000",
);

// A 64-byte coinbase-shaped entry (single null-outpoint input) with a 4-byte
// output script. 4 + 1 + (32+4+1+4) + 1 + (8+1+4) + 4 = 64.
const SIXTYFOUR_BYTE_COINBASE: &str = concat!(
    "01000000",
    "01",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "ffffffff",
    "00",
    "ffffffff",
    "01",
    "0000000000000000",
    "04",
    "51515151",
    "00000000",
);

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn tx_from_hex(hex: &str) -> Transaction {
    let bytes = hex_bytes(hex);
    let tx = Transaction::from_binary(&bytes).expect("a valid transaction parses");
    assert_eq!(
        tx.to_binary().len(),
        bytes.len(),
        "re-serializes to its length"
    );
    tx
}

fn leaf_txid(offset: u64, hash: &str) -> MerklePathLeaf {
    MerklePathLeaf::new_txid(offset, hash.to_string().parse().unwrap())
}
fn leaf_hash(offset: u64, hash: &str) -> MerklePathLeaf {
    MerklePathLeaf::new(offset, hash.to_string().parse().unwrap())
}
fn path(bh: u32, levels: Vec<Vec<MerklePathLeaf>>) -> MerklePath {
    MerklePath::new(bh, levels.clone())
        .unwrap_or_else(|_| MerklePath::new_unchecked(bh, levels).unwrap())
}

// A short single-level path that treats `leaf` (a display txid) at offset 0 as
// a level-0 txid, and returns it with the root the tracker must carry for it.
fn proof_of(leaf: &str, bh: u32) -> (MerklePath, String) {
    let sib = "ab".repeat(32);
    let p = path(bh, vec![vec![leaf_txid(0, leaf), leaf_hash(1, &sib)]]);
    let root = p.compute_root(Some(leaf.parse().unwrap())).expect("root");
    (p, root.to_string())
}

// The reversed-txid prevout string for an input that spends `parent`'s output 0.
fn prevout_of(parent: &Transaction) -> String {
    let mut wire = hex_bytes(&parent.id());
    wire.reverse();
    wire.iter().map(|b| format!("{b:02x}")).collect()
}

// A transaction spending `parent`'s output 0 (empty unlocking script) with one
// zero-value output of `out_script_hex`. A 4-byte output script gives exactly
// 64 bytes; a 5-byte one gives 65.
fn spender(parent: &Transaction, out_script_hex: &str) -> Transaction {
    let len_byte = format!("{:02x}", out_script_hex.len() / 2);
    let hex = format!(
        "{}{}{}{}{}{}{}{}{}{}{}",
        "01000000",
        "01",
        prevout_of(parent),
        "00000000",
        "00",
        "ffffffff",
        "01",
        "0000000000000000",
        len_byte,
        out_script_hex,
        "00000000",
    );
    tx_from_hex(&hex)
}

// A version-2 transaction spending `parent`'s output 0 with `unlock_hex`, one
// zero-value anyone-can-spend output. Version 2 so the relaxed rules leave the
// extra stack item from the unlock's push, the top item truthy.
fn spender_v2(parent: &Transaction, unlock_hex: &str) -> Transaction {
    let len = unlock_hex.len() / 2;
    let varint = if len < 0xfd {
        format!("{len:02x}")
    } else {
        format!("fd{:02x}{:02x}", len & 0xff, len >> 8)
    };
    let hex = format!(
        "{}{}{}{}{}{}{}{}{}{}",
        "02000000",
        "01",
        prevout_of(parent),
        "00000000",
        varint,
        unlock_hex,
        "ffffffff",
        "01",
        "000000000000000001",
        "5100000000",
    );
    tx_from_hex(&hex)
}

// One push of 521 bytes: valid under the post-Genesis rules, refused under the
// rules of a coin created before Genesis (a push of at most 520 bytes), so the
// combined spend is sensitive to the era read from the source's height.
fn push_of_521() -> String {
    format!("4d0902{}", "07".repeat(521))
}

// C (version 2) spends M's output 0 with `unlock_hex`; M (of `mid_out`) spends
// proven P (700_000) and carries a hand-attached path binding M at
// `claim_height`, its source linked. M is 64 bytes for `mid_out = "51616161"`
// and 65 for `"5152535455"`. The tracker holds every root, so only the rule
// decides whether M's path is proof.
fn claimed_height_graph(
    mid_out: &str,
    claim_height: u32,
    unlock_hex: &str,
) -> (Transaction, MockChainTracker) {
    let mut parent = tx_from_hex(PARENT_TX);
    let (pp, proot) = proof_of(&parent.id(), 700_000);
    parent.merkle_path = Some(pp);
    let mut m = spender(&parent, mid_out);
    m.inputs_mut()[0].source_transaction = Some(Box::new(parent));
    let (mp, mroot) = proof_of(&m.id(), claim_height);
    m.merkle_path = Some(mp);
    let mut c = spender_v2(&m, unlock_hex);
    c.inputs_mut()[0].source_transaction = Some(Box::new(m));
    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(700_000, proot);
    tracker.add_root(claim_height, mroot);
    (c, tracker)
}

fn mid_len(c: &Transaction) -> usize {
    c.inputs()[0]
        .source_transaction
        .as_ref()
        .unwrap()
        .to_binary()
        .len()
}

// The wire (internal, byte-reversed) form of M's display txid.
fn mid_wire(c: &Transaction) -> [u8; 32] {
    let mut wire = hex_bytes(&c.inputs()[0].source_transaction.as_ref().unwrap().id());
    wire.reverse();
    wire.try_into().unwrap()
}

// ---------------------------------------------------------------------------
// The gathering reader (`Transaction::verify`): a set-aside source gives no era
// height, so a spend of it is judged as an unproven source's.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_set_aside_sixty_four_byte_source_gives_verify_no_height() {
    // The same answer whatever height the path names: below Genesis (where a
    // height read would put the coin under the pre-Genesis rules and refuse the
    // 521-byte push) and above it.
    for claim in [BELOW_GENESIS, 800_000] {
        let (c, tracker) = claimed_height_graph("51616161", claim, &push_of_521());
        assert_eq!(mid_len(&c), 64);
        let whole = c.verify(&tracker, None, None).await;
        assert!(
            matches!(whole, Ok(true)),
            "claim at {claim}: verify judges the coin as an unproven source's, got {whole:?}"
        );
    }
}

#[tokio::test]
async fn a_claim_below_genesis_on_a_sixty_four_byte_source_moves_no_verdict_under_chain_params() {
    let chain = bsv_rs::block::ChainParams::mainnet();
    for claim in [BELOW_GENESIS, 800_000] {
        let (c, tracker) = claimed_height_graph("51616161", claim, "");
        assert_eq!(mid_len(&c), 64);
        let whole = c
            .verify_with_chain_params(&tracker, None, None, &chain)
            .await;
        assert!(
            matches!(whole, Ok(true)),
            "claim at {claim}: the coin takes the spend's era, got {whole:?}"
        );
    }
}

#[tokio::test]
async fn the_same_claim_on_a_sixty_five_byte_source_is_proof_and_its_height_is_read() {
    // The control: one byte longer, the path proves the source, its height is
    // read, and the coin below Genesis is judged under the pre-Genesis rules,
    // refusing the push. Unchanged on every version.
    let (c, tracker) = claimed_height_graph("5152535455", BELOW_GENESIS, &push_of_521());
    assert_eq!(mid_len(&c), 65);
    match c.verify(&tracker, None, None).await {
        Err(bsv_rs::Error::TransactionError(m)) => assert!(
            m.starts_with("Script validation failed for input 0"),
            "the pre-Genesis rules refuse the push: {m}"
        ),
        other => panic!("expected the pre-Genesis refusal, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The streaming reader (`verify_stream`): a set-aside source gives no era
// height.
// ---------------------------------------------------------------------------

#[test]
fn the_streaming_reader_reads_no_era_height_from_a_set_aside_source() {
    let (c, tracker) = claimed_height_graph("51616161", BELOW_GENESIS, &push_of_521());
    assert_eq!(mid_len(&c), 64);
    let beef = c.to_beef(false).expect("to_beef");
    let verdict = verify_stream(&beef[..], &tracker, None).expect("a slice never fails to read");
    assert!(
        verdict.is_valid(),
        "the streaming reader judges the spend of a set-aside source as an unproven source's, got {verdict:?}"
    );
}

#[test]
fn the_streaming_reader_reads_a_sixty_five_byte_sources_era() {
    // The control: the 65-byte source is proven, its below-Genesis height is
    // read, and the stream refuses the push under the pre-Genesis rules.
    let (c, tracker) = claimed_height_graph("5152535455", BELOW_GENESIS, &push_of_521());
    assert_eq!(mid_len(&c), 65);
    let beef = c.to_beef(false).expect("to_beef");
    let verdict = verify_stream(&beef[..], &tracker, None).expect("reads");
    assert!(
        !verdict.is_valid(),
        "a proven source below Genesis is judged under the era's rules at the stream too, got {verdict:?}"
    );
}

// ---------------------------------------------------------------------------
// A streaming reader that pauses after the set-aside source and resumes over
// the spend keeps the source's era absent across the cursor (the mark rides the
// BSC6 flags byte's bit 0).
// ---------------------------------------------------------------------------

#[test]
fn a_resumed_reading_keeps_a_set_aside_sources_era_absent() {
    let (c, tracker) = claimed_height_graph("51616161", BELOW_GENESIS, &push_of_521());
    assert_eq!(mid_len(&c), 64);
    let m_wire = mid_wire(&c);
    let beef = c.to_beef(false).expect("to_beef");

    let mut reader = StreamVerifier::new(&beef[..], &tracker, None);
    let mut guard = 0;
    while reader.cursor().tip().map(|t| t.txid()) != Some(m_wire) {
        assert!(
            matches!(reader.step().unwrap(), Progress::Stepped),
            "the set-aside source is reached"
        );
        guard += 1;
        assert!(
            guard < 16,
            "the set-aside source is reached within the bundle"
        );
    }
    let stored = reader.cursor().to_binary();
    let restored = Cursor::from_binary(&stored).expect("the cursor reads back");
    let rest = &beef[restored.offset() as usize..];
    let verdict = StreamVerifier::resume(restored, rest, &tracker)
        .run()
        .expect("resumes");
    assert!(
        verdict.is_valid(),
        "a resumed reader keeps the set-aside source's era absent, got {verdict:?}"
    );
}

// ---------------------------------------------------------------------------
// The in-memory structure door (`Beef::verify_structure`): a set-aside entry's
// content is judged as an unproven transaction's, so a coinbase-shaped
// set-aside entry is refused as an unproven coinbase, the same reason and stage
// as the streaming reader.
// ---------------------------------------------------------------------------

#[test]
fn the_structure_door_refuses_a_set_aside_coinbase_shaped_entry_as_unproven() {
    let e = tx_from_hex(SIXTYFOUR_BYTE_COINBASE);
    assert_eq!(e.to_binary().len(), 64);
    let p = MerklePath::from_coinbase_txid(e.txid(), BELOW_GENESIS);
    let root = p.compute_root(Some(e.txid())).expect("root");
    let mut beef = beef_frame::beef_of(vec![p], vec![BeefTx::from_tx(e, Some(0))]);

    assert_eq!(
        beef.verify_structure(),
        Err(Kind::UnprovenCoinbase),
        "the structure door refuses a set-aside coinbase-shaped entry as an unproven coinbase"
    );

    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(BELOW_GENESIS, root.to_string());
    let wire = beef.to_binary().expect("beef bytes");
    match verify_stream(&wire[..], &tracker, None).expect("reads") {
        Verdict::Invalid { kind, .. } => assert_eq!(
            kind,
            Kind::UnprovenCoinbase,
            "the streaming reader refuses it with the same reason at the same stage"
        ),
        other => panic!("the streaming reader must refuse UnprovenCoinbase, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The boundary the one shared rule draws: it reads a transaction's serialized
// length, so it is applied only where the bytes are present. A 64-byte
// transaction carried by a BUMP as a txid-only stub (its bytes not in the
// bundle) is proven by that BUMP at both BEEF readers, since a hash alone
// carries no length to set aside. A hash-only source has no output for a later
// input to check, so a 64-byte source is never read at a BUMP era through a
// spend: it is set aside where its bytes are present and unspendable where they
// are not. This pins the documented `proof_ambiguity` boundary so a later edit
// cannot set a hash-only stub aside.
// ---------------------------------------------------------------------------

#[test]
fn a_sixty_four_byte_txid_only_stub_is_proven_by_its_bump() {
    // T is a real 64-byte transaction; only its txid rides in the bundle.
    let t = tx_from_hex(SIXTYFOUR_BYTE_COINBASE);
    assert_eq!(t.to_binary().len(), 64);
    let (p, root) = proof_of(&t.id(), BELOW_GENESIS);
    let mut beef = beef_frame::beef_of(vec![p], vec![BeefTx::from_txid(t.txid())]);

    let structure = beef.verify_structure();
    assert!(
        structure.is_ok(),
        "the structure door proves a 64-byte txid-only stub by its BUMP, got {structure:?}"
    );

    let mut tracker = MockChainTracker::new(900_000);
    tracker.add_root(BELOW_GENESIS, root);
    let wire = beef.to_binary().expect("beef bytes");
    let verdict = verify_stream(&wire[..], &tracker, None).expect("reads");
    assert!(
        verdict.is_valid(),
        "the streaming reader proves a 64-byte txid-only stub by its BUMP, got {verdict:?}"
    );
}
