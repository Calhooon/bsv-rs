//! The confiscation form the streaming BEEF reader declines ahead of an
//! unproven transaction's spends (`refuse_confiscation` of
//! `src/transaction/beef_stream/index.rs`), held on every reader it has: the
//! one-pass `verify_stream`, the two-pass `verify_stream_two_pass*` and the
//! `AsyncStreamVerifier`, with a mining tip and without one, and the whole-tx
//! `check_inputs` beside them (#1900).
//!
//! A transaction whose first locking script begins with the bytes
//! `00 6a 04 63 66 74 78` is a confiscation transaction (bitcoin-sv v1.2.3
//! `src/frozentxo_db.cpp:614-636`). SV Node takes one only when it is on its
//! confiscation whitelist (`src/validation.cpp:2562-2587`), which no library
//! holds; so the reader declines it ([`NotJudgedCause::Confiscation`], a
//! decline, never an invalid verdict) rather than take it, whatever the tip.
//! The decline names the transaction's first input; its first output's offset
//! is the place. A first output one byte short of the form is no confiscation
//! transaction and is judged as before.
//!
//! Every BEEF here is written by this crate's own writers (`Transaction`,
//! `MerklePath`, `Beef`): a proven ancestor and one or two unproven
//! descendants spending it.
//!
//! Beside the confiscation checks, this file pins two rules of the streaming
//! readers that no test held by name: that the confiscation maturity byte
//! round-trips through a suspended and resumed cursor, and that a bundle whose
//! two unproven transactions spend one coin is refused by every streaming
//! reader (the coin's output is consumed by the first spender, or its parent is
//! not a spendable in-bundle output at all), where the default
//! `Transaction::verify` and `Beef::verify_valid` leave that check to a caller.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::collections::HashMap;
use std::io::{self, Read};

use bsv_rs::block::ChainParams;
use bsv_rs::script::{LockingScript, NotJudgedCause, UnlockingScript};
use bsv_rs::transaction::beef_stream::{
    display_hex, ChainTip, Hash32, Headers, Kind, MiningCheck, Progress, SpendRefusal, Verdict,
};
use bsv_rs::transaction::{
    verify_stream, verify_stream_two_pass, verify_stream_two_pass_with_chain_params,
    AsyncByteSource, AsyncStreamVerifier, Beef, BeefStream, Cursor, Element, MerklePath,
    MockChainTracker, StreamVerifier, Transaction, TransactionInput, TransactionOutput, Txid,
    BEEF_V1, BEEF_V2,
};

const OP_TRUE: u8 = 0x51;
/// The confiscation marker: `OP_FALSE OP_RETURN` and a push of `cftx`.
const MARKER: &[u8] = &[0x00, 0x6a, 0x04, b'c', b'f', b't', b'x'];
/// The height a proven ancestor stands at, below every tip read here.
const PARENT_HEIGHT: u32 = 700_000;

fn locking(script: &[u8]) -> LockingScript {
    let parsed = LockingScript::from_binary(script).unwrap();
    assert_eq!(parsed.to_binary(), script, "the script is written as given");
    parsed
}

/// The output as it stands on the wire: its amount, its script's length (one
/// byte here, every script being short) and its script.
fn output_bytes(satoshis: u64, script: &[u8]) -> Vec<u8> {
    [
        satoshis.to_le_bytes().as_slice(),
        &[u8::try_from(script.len()).unwrap()],
        script,
    ]
    .concat()
}

/// The one offset at which `part` stands in `bytes`.
fn offset_of(bytes: &[u8], part: &[u8]) -> u64 {
    let mut at = (0..bytes.len()).filter(|at| bytes[*at..].starts_with(part));
    let found = at.next().expect("the bytes hold the part");
    assert_eq!(at.next(), None, "the part stands once");
    found as u64
}

// ---------------------------------------------------------------------------
// The fixture, by this crate's writers
// ---------------------------------------------------------------------------

/// A proven parent alone in its block at `PARENT_HEIGHT` with one spendable
/// output, and an unproven child spending it, whose outputs are `scripts`.
struct Case {
    bytes: Vec<u8>,
    roots: HashMap<u64, Hash32>,
    child_id: Hash32,
    outputs_at: Vec<u64>,
}

fn case(scripts: &[&[u8]]) -> Case {
    let funding = TransactionInput::new(Txid::from_wire_bytes([0xAA; 32]), 0);
    let parent = Transaction::with_params(
        1,
        vec![funding],
        vec![TransactionOutput::new(1_000, locking(&[OP_TRUE]))],
        0,
    );
    let path = MerklePath::from_coinbase_txid(parent.txid(), PARENT_HEIGHT);
    let root = *path.compute_root(None).unwrap().as_wire_bytes();

    let input = TransactionInput::new(parent.txid(), 0);
    let outputs = scripts
        .iter()
        .map(|script| TransactionOutput::new(1, locking(script)))
        .collect();
    let child = Transaction::with_params(1, vec![input], outputs, 0);
    let raw = child.to_binary();

    let mut beef = Beef::with_version(BEEF_V1);
    let bump = beef.merge_bump(path);
    beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
    beef.merge_raw_tx(raw, None).unwrap();
    let bytes = beef.to_binary().unwrap();

    let outputs_at = scripts
        .iter()
        .map(|script| offset_of(&bytes, &output_bytes(1, script)))
        .collect();
    Case {
        bytes,
        roots: HashMap::from([(u64::from(PARENT_HEIGHT), root)]),
        child_id: *child.txid().as_wire_bytes(),
        outputs_at,
    }
}

struct Chain<'a> {
    roots: &'a HashMap<u64, Hash32>,
    tip: Option<ChainTip>,
}

impl Headers for Chain<'_> {
    fn carries(&self, height: u64, root: &Hash32) -> bool {
        self.roots.get(&height) == Some(root)
    }
    fn mining_tip(&self) -> Option<ChainTip> {
        self.tip
    }
}

fn tip_at(height: u32) -> ChainTip {
    ChainTip::new(height, 1_700_000_000)
}

/// The whole BEEF as one chunk.
struct Whole(Option<Vec<u8>>);

impl AsyncByteSource for Whole {
    async fn next_chunk(&mut self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.0.take())
    }
}

/// The verdicts of the one-pass, the two-pass and the async verifier on
/// `bytes`, every root carried, with mainnet's chain parameters or without.
async fn three_verifiers(
    bytes: &[u8],
    subject: Option<Hash32>,
    tip: Option<ChainTip>,
    with_params: bool,
) -> [(&'static str, Verdict); 3] {
    let mut roots = HashMap::new();
    let mut tracker = MockChainTracker::new(900_000).with_mining_tip(tip);
    for element in BeefStream::new(bytes) {
        if let Element::Bump(bump) = element.unwrap() {
            roots.insert(bump.block_height, bump.root);
            let height = u32::try_from(bump.block_height).unwrap();
            tracker.add_root(height, display_hex(&bump.root));
        }
    }
    let chain = Chain { roots: &roots, tip };
    let params = ChainParams::mainnet();
    let seekable = io::Cursor::new(bytes);
    let mut one_pass = StreamVerifier::new(bytes, &chain, subject);
    let mut asynchronous = AsyncStreamVerifier::new(subject);
    let two_pass = if with_params {
        one_pass = one_pass.with_chain_params(params.clone());
        asynchronous = asynchronous.with_chain_params(params.clone());
        verify_stream_two_pass_with_chain_params(seekable, &chain, subject, &params)
    } else {
        verify_stream_two_pass(seekable, &chain, subject)
    };
    let mut source = Whole(Some(bytes.to_vec()));
    [
        ("one-pass", one_pass.run().unwrap()),
        ("two-pass", two_pass.unwrap()),
        (
            "async",
            asynchronous.run(&mut source, &tracker).await.unwrap(),
        ),
    ]
}

// ---------------------------------------------------------------------------
// The confiscation form as the subject
// ---------------------------------------------------------------------------

/// Every tip and chain-parameter setting a BEEF is read under here. The
/// confiscation decline does not depend on any of them.
fn settings() -> Vec<(Option<ChainTip>, bool)> {
    let mut all = Vec::new();
    for tip in [None, Some(tip_at(800_000))] {
        for with_params in [false, true] {
            all.push((tip, with_params));
        }
    }
    all
}

#[test]
fn an_unproven_confiscation_transaction_is_declined_as_its_first_input_1900() {
    let case = case(&[MARKER]);
    let expected = Verdict::NotJudged {
        offset: case.outputs_at[0],
        txid: case.child_id,
        input: 0,
        cause: NotJudgedCause::Confiscation,
    };
    for tip in [None, Some(tip_at(800_000))] {
        let chain = Chain {
            roots: &case.roots,
            tip,
        };
        assert_eq!(
            verify_stream(case.bytes.as_slice(), chain, None).unwrap(),
            expected,
            "the subject confiscation transaction, tip {tip:?}"
        );
    }
}

#[tokio::test]
async fn the_three_readers_decline_a_subject_confiscation_transaction_alike_1900() {
    let case = case(&[MARKER]);
    let expected = Verdict::NotJudged {
        offset: case.outputs_at[0],
        txid: case.child_id,
        input: 0,
        cause: NotJudgedCause::Confiscation,
    };
    let mut answers = 0;
    for (tip, with_params) in settings() {
        for (door, verdict) in three_verifiers(&case.bytes, None, tip, with_params).await {
            assert_eq!(
                verdict, expected,
                "{door}, tip {tip:?}, chain parameters {with_params}"
            );
            answers += 1;
        }
    }
    // Two tips, with and without chain parameters, three readers.
    assert_eq!(answers, 12);
}

#[test]
fn the_form_declines_before_an_invalid_verdict_from_the_other_rules_1900() {
    // A confiscation transaction that also carries a P2SH output (the P2SH
    // output rule would refuse it invalid) and is non-final (the finality rule
    // would refuse it invalid). The confiscation decline is reached first, so
    // no invalid verdict is given for a transaction the reader cannot judge.
    let mut p2sh = vec![0xa9, 0x14];
    p2sh.extend([OP_TRUE; 20]);
    p2sh.push(0x87);

    let funding = TransactionInput::new(Txid::from_wire_bytes([0xAA; 32]), 0);
    let parent = Transaction::with_params(
        1,
        vec![funding],
        vec![TransactionOutput::new(1_000, locking(&[OP_TRUE]))],
        0,
    );
    let path = MerklePath::from_coinbase_txid(parent.txid(), PARENT_HEIGHT);
    let root = *path.compute_root(None).unwrap().as_wire_bytes();
    let mut input = TransactionInput::new(parent.txid(), 0);
    input.sequence = 0; // not final
    let child = Transaction::with_params(
        1,
        vec![input],
        vec![
            TransactionOutput::new(1, locking(MARKER)),
            TransactionOutput::new(1, locking(&p2sh)),
        ],
        1, // a set lock time the next block does not meet
    );
    let mut beef = Beef::with_version(BEEF_V1);
    let bump = beef.merge_bump(path);
    beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
    beef.merge_raw_tx(child.to_binary(), None).unwrap();
    let bytes = beef.to_binary().unwrap();
    let roots = HashMap::from([(u64::from(PARENT_HEIGHT), root)]);

    let expected = Verdict::NotJudged {
        offset: offset_of(&bytes, &output_bytes(1, MARKER)),
        txid: *child.txid().as_wire_bytes(),
        input: 0,
        cause: NotJudgedCause::Confiscation,
    };
    for tip in [None, Some(tip_at(800_000))] {
        let chain = Chain { roots: &roots, tip };
        let verdict = verify_stream(bytes.as_slice(), chain, None).unwrap();
        assert_eq!(verdict, expected, "tip {tip:?}");
        assert!(verdict.is_decline(), "the form is a decline, never invalid");
    }
}

// ---------------------------------------------------------------------------
// The confiscation form as an unproven ancestor
// ---------------------------------------------------------------------------

/// A proven grandparent, an unproven confiscation transaction spending it (its
/// first output the marker, its second a spendable `OP_TRUE`), and an unproven
/// subject spending that second output. Returns the BEEF, the roots, the
/// confiscation transaction's id and the offset of its marker output.
fn ancestor_bundle() -> (Vec<u8>, HashMap<u64, Hash32>, Hash32, Vec<u8>) {
    let funding = TransactionInput::new(Txid::from_wire_bytes([0xBB; 32]), 0);
    let mut grandparent = Transaction::with_params(
        1,
        vec![funding],
        vec![TransactionOutput::new(1_000, locking(&[OP_TRUE]))],
        0,
    );
    grandparent.merkle_path = Some(MerklePath::from_coinbase_txid(
        grandparent.txid(),
        PARENT_HEIGHT,
    ));
    let root = *grandparent
        .merkle_path
        .as_ref()
        .unwrap()
        .compute_root(None)
        .unwrap()
        .as_wire_bytes();

    let mut ctx_input = TransactionInput::with_source_transaction(grandparent, 0);
    ctx_input.set_unlocking_script(UnlockingScript::new());
    let ctx = Transaction::with_params(
        1,
        vec![ctx_input],
        vec![
            TransactionOutput::new(1, locking(MARKER)),
            TransactionOutput::new(1, locking(&[OP_TRUE])),
        ],
        0,
    );
    let ctx_id = *ctx.txid().as_wire_bytes();

    let mut subject_input = TransactionInput::with_source_transaction(ctx, 1);
    subject_input.set_unlocking_script(UnlockingScript::new());
    let subject = Transaction::with_params(
        1,
        vec![subject_input],
        vec![TransactionOutput::new(1, locking(&[OP_TRUE]))],
        0,
    );

    let bytes = subject.to_beef(true).unwrap();
    let marker_output = output_bytes(1, MARKER);
    (
        bytes,
        HashMap::from([(u64::from(PARENT_HEIGHT), root)]),
        ctx_id,
        marker_output,
    )
}

#[tokio::test]
async fn an_unproven_confiscation_ancestor_is_declined_before_the_subject_1900() {
    let (bytes, roots, ctx_id, marker_output) = ancestor_bundle();
    let expected = Verdict::NotJudged {
        offset: offset_of(&bytes, &marker_output),
        txid: ctx_id,
        input: 0,
        cause: NotJudgedCause::Confiscation,
    };
    // The subject through verify_stream, and all three readers.
    for (tip, with_params) in settings() {
        let chain = Chain { roots: &roots, tip };
        assert_eq!(
            verify_stream(bytes.as_slice(), chain, None).unwrap(),
            expected,
            "verify_stream, tip {tip:?}"
        );
        for (door, verdict) in three_verifiers(&bytes, None, tip, with_params).await {
            assert_eq!(
                verdict, expected,
                "{door}, tip {tip:?}, params {with_params}"
            );
        }
    }
}

#[tokio::test]
async fn the_maturity_of_an_unproven_confiscation_ancestor_is_the_one_decline_at_its_bound_and_below_1900(
) {
    // The confiscation maturity is 1,000 blocks. An unproven confiscation
    // ancestor makes the coin the subject spends; the decline is the whole of
    // what bytes and a tip can say about it, so it is the same at a tip one
    // below the maturity bound above the proven floor, at the bound, and with
    // no tip at all. One call is the whole.
    let (bytes, _roots, ctx_id, marker_output) = ancestor_bundle();
    let expected = Verdict::NotJudged {
        offset: offset_of(&bytes, &marker_output),
        txid: ctx_id,
        input: 0,
        cause: NotJudgedCause::Confiscation,
    };
    let below = PARENT_HEIGHT + 1_000 - 1;
    let at = PARENT_HEIGHT + 1_000;
    for tip in [None, Some(tip_at(below)), Some(tip_at(at))] {
        for with_params in [false, true] {
            for (door, verdict) in three_verifiers(&bytes, None, tip, with_params).await {
                assert_eq!(
                    verdict, expected,
                    "{door}, tip {tip:?}, params {with_params}: one decline at every maturity"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// A first output one byte short of the form, and the prefix semantics
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_first_output_one_byte_short_of_the_form_is_judged_as_before_1900() {
    // `OP_FALSE OP_RETURN` and a push of `cft`: a valid script one byte short
    // of the marker, so no confiscation transaction. The child is judged as
    // before: its one OP_TRUE-spending input and OP_TRUE output make it valid.
    let short: &[u8] = &[0x00, 0x6a, 0x03, b'c', b'f', b't'];
    let case = case(&[short, &[OP_TRUE]]);
    for (tip, with_params) in settings() {
        let chain = Chain {
            roots: &case.roots,
            tip,
        };
        let verdict = verify_stream(case.bytes.as_slice(), chain, None).unwrap();
        assert!(
            verdict.is_valid(),
            "one byte short, tip {tip:?}: {verdict:?}"
        );
        for (door, verdict) in three_verifiers(&case.bytes, None, tip, with_params).await {
            assert!(verdict.is_valid(), "{door}: {verdict:?}");
        }
    }
}

#[test]
fn the_form_is_a_prefix_so_a_marker_with_trailing_bytes_still_declines_1900() {
    // A confiscation transaction's first output may carry bytes after the
    // marker; the form is its prefix.
    let mut longer = MARKER.to_vec();
    longer.push(0x00);
    let case = case(&[&longer]);
    let chain = Chain {
        roots: &case.roots,
        tip: Some(tip_at(800_000)),
    };
    assert_eq!(
        verify_stream(case.bytes.as_slice(), chain, None).unwrap(),
        Verdict::NotJudged {
            offset: case.outputs_at[0],
            txid: case.child_id,
            input: 0,
            cause: NotJudgedCause::Confiscation,
        }
    );
}

// ---------------------------------------------------------------------------
// A PROVEN confiscation maker's coin, spent before it matures (#1900)
// ---------------------------------------------------------------------------
//
// A confiscation transaction's outputs mature 1,000 blocks on, as a coinbase's
// mature 100 (the node's CONFISCATION_MATURITY and COINBASE_MATURITY; a spend
// before then is REJECT_INVALID at the node). When the maker is PROVEN in the
// bundle, the depth is read from its BUMP height and the mining tip, so the
// premature spend is a transaction judgment on the bytes and the tip, not a
// decline: the one reader call judges it, as it judges a premature coinbase
// spend. (An UNPROVEN confiscation maker is declined as the form above, so no
// maturity is read from it; and a proven maker is not a coinbase here, so the
// coinbase 100-block gate never stands in for the confiscation 1,000-block
// one.)

/// A PROVEN confiscation maker, in a block at `PARENT_HEIGHT`: not a coinbase
/// (it spends a funding outpoint), its first output the marker and its second
/// a spendable `OP_TRUE`. An unproven `child` spends that second output; with
/// `grandchild`, a second unproven transaction spends the child's output, so
/// the premature spend sits one level below the subject. Returns the BEEF, its
/// roots and the id of the transaction whose premature spend is judged (the
/// child), by this crate's own writers.
fn maker_bundle(grandchild: bool) -> (Vec<u8>, HashMap<u64, Hash32>, Hash32) {
    let funding = TransactionInput::new(Txid::from_wire_bytes([0xCC; 32]), 0);
    let mut maker = Transaction::with_params(
        1,
        vec![funding],
        vec![
            TransactionOutput::new(1, locking(MARKER)),
            TransactionOutput::new(1_000, locking(&[OP_TRUE])),
        ],
        0,
    );
    maker.merkle_path = Some(MerklePath::from_coinbase_txid(maker.txid(), PARENT_HEIGHT));
    let root = *maker
        .merkle_path
        .as_ref()
        .unwrap()
        .compute_root(None)
        .unwrap()
        .as_wire_bytes();
    let roots = HashMap::from([(u64::from(PARENT_HEIGHT), root)]);

    let mut child_input = TransactionInput::with_source_transaction(maker, 1);
    child_input.set_unlocking_script(UnlockingScript::new());
    let child = Transaction::with_params(
        1,
        vec![child_input],
        vec![TransactionOutput::new(1, locking(&[OP_TRUE]))],
        0,
    );
    let child_id = *child.txid().as_wire_bytes();

    let bytes = if grandchild {
        let mut subject_input = TransactionInput::with_source_transaction(child, 0);
        subject_input.set_unlocking_script(UnlockingScript::new());
        let subject = Transaction::with_params(
            1,
            vec![subject_input],
            vec![TransactionOutput::new(1, locking(&[OP_TRUE]))],
            0,
        );
        subject.to_beef(true).unwrap()
    } else {
        child.to_beef(true).unwrap()
    };
    (bytes, roots, child_id)
}

#[tokio::test]
async fn a_proven_confiscation_makers_coin_spent_one_below_the_maturity_bound_is_refused_1900() {
    let (bytes, _roots, child_id) = maker_bundle(false);
    // Next block at PARENT_HEIGHT + 999: depth 999, one below the 1,000 bound.
    let below = tip_at(PARENT_HEIGHT + 998);
    for subject in [None, Some(child_id)] {
        for (door, verdict) in three_verifiers(&bytes, subject, Some(below), true).await {
            assert!(
                matches!(
                    verdict,
                    Verdict::SpendRefused {
                        why: SpendRefusal::PrematureConfiscation { height },
                        txid,
                        ..
                    } if height == u64::from(PARENT_HEIGHT) && txid == child_id
                ),
                "{door}, subject {subject:?}: {verdict:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_proven_confiscation_makers_coin_spent_at_or_after_the_maturity_bound_is_valid_1900() {
    let (bytes, _roots, _child_id) = maker_bundle(false);
    // At the bound (depth 1,000) and one above (depth 1,001).
    for tip in [tip_at(PARENT_HEIGHT + 999), tip_at(PARENT_HEIGHT + 1_000)] {
        for (door, verdict) in three_verifiers(&bytes, None, Some(tip), true).await {
            assert!(verdict.is_valid(), "{door}, tip {tip:?}: {verdict:?}");
        }
    }
}

#[tokio::test]
async fn a_proven_confiscation_makers_coin_cannot_be_matured_without_a_tip_1900() {
    // No mining tip: the maturity cannot be read, so the spend is unverifiable
    // (a decline), never valid and never invalid.
    let (bytes, _roots, child_id) = maker_bundle(false);
    for (door, verdict) in three_verifiers(&bytes, None, None, true).await {
        assert!(
            matches!(
                verdict,
                Verdict::Unverifiable {
                    check: MiningCheck::ConfiscationMaturity,
                    txid,
                    ..
                } if txid == child_id
            ),
            "{door}: {verdict:?}"
        );
        assert!(verdict.is_decline(), "{door}: no tip is a decline");
    }
}

#[tokio::test]
async fn a_premature_spend_of_a_proven_confiscation_maker_below_the_subject_is_the_verdict_1900() {
    // The premature spend sits one level below the subject: the reader judges
    // the ancestor's spend before the subject, so the whole BEEF's verdict is
    // the ancestor's premature confiscation, naming that transaction.
    let (bytes, _roots, child_id) = maker_bundle(true);
    let below = tip_at(PARENT_HEIGHT + 998);
    for (door, verdict) in three_verifiers(&bytes, None, Some(below), true).await {
        assert!(
            matches!(
                verdict,
                Verdict::SpendRefused {
                    why: SpendRefusal::PrematureConfiscation { height },
                    txid,
                    ..
                } if height == u64::from(PARENT_HEIGHT) && txid == child_id
            ),
            "{door}: {verdict:?}"
        );
    }
}

#[test]
fn a_premature_confiscation_refusal_prints_its_rule_1900() {
    assert_eq!(
        SpendRefusal::PrematureConfiscation { height: 700_000 }.to_string(),
        "a proven confiscation output at height 700000 has not matured for the next block"
    );
    assert!(!SpendRefusal::PrematureConfiscation { height: 0 }.is_decline());
}

// ---------------------------------------------------------------------------
// The confiscation maturity byte through a suspended and resumed cursor (#1900)
// ---------------------------------------------------------------------------

/// A `Read` source that hands out the leading `break_at` bytes, then fails: a
/// transport that cuts partway through the stream, so the reader pauses and its
/// cursor can be taken (as `beef_stream_cursor_after_source_error_1793` does).
struct CutAt {
    bytes: Vec<u8>,
    at: usize,
    break_at: usize,
}

impl Read for CutAt {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at >= self.break_at {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "transport cut",
            ));
        }
        let end = (self.at + buf.len()).min(self.break_at);
        let n = end - self.at;
        buf[..n].copy_from_slice(&self.bytes[self.at..end]);
        self.at = end;
        Ok(n)
    }
}

#[test]
fn the_confiscation_maturity_byte_round_trips_through_a_suspended_and_resumed_cursor_1900() {
    // A proven confiscation maker makes the coin an unproven child spends. At a
    // tip of depth 500 (between the coinbase gate of 100 and the confiscation
    // gate of 1,000) the spend is a premature confiscation: only a maturity
    // read back as a confiscation transaction's, not a coinbase's, gives that
    // verdict. The maturity is folded with the maker, so it must survive the
    // cursor's bytes and a resume that judges the child's spend after the pause.
    let (bytes, roots, child_id) = maker_bundle(false);
    let tip = tip_at(PARENT_HEIGHT + 499); // next block PARENT_HEIGHT + 500: depth 500
    let chain = Chain {
        roots: &roots,
        tip: Some(tip),
    };
    let premature = |verdict: &Verdict| {
        matches!(
            verdict,
            Verdict::SpendRefused {
                why: SpendRefusal::PrematureConfiscation { height },
                txid,
                ..
            } if *height == u64::from(PARENT_HEIGHT) && *txid == child_id
        )
    };

    let whole = verify_stream(
        bytes.as_slice(),
        Chain {
            roots: &roots,
            tip: Some(tip),
        },
        None,
    )
    .unwrap();
    assert!(
        premature(&whole),
        "the straight read is premature: {whole:?}"
    );

    // Pause two bytes before the end, inside the last (child) transaction: the
    // maker is folded (its confiscation maturity held in the index) but the
    // child's spend is judged only on resume.
    let break_at = bytes.len() - 2;
    let mut reader = StreamVerifier::new(
        CutAt {
            bytes: bytes.clone(),
            at: 0,
            break_at,
        },
        &chain,
        None,
    );
    loop {
        match reader.step() {
            Ok(Progress::Stepped) => {}
            Ok(Progress::Verdict(v)) => panic!("the cut should pause, not conclude: {v:?}"),
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
                break;
            }
        }
    }
    let cursor = reader.cursor();
    let restored = Cursor::from_binary(&cursor.to_binary()).expect("the cursor reads back");
    assert_eq!(
        restored, cursor,
        "the cursor round-trips, the proven confiscation maker's maturity byte with it"
    );

    let rest = &bytes[restored.offset() as usize..];
    let resumed = StreamVerifier::resume(restored, rest, &chain)
        .run()
        .unwrap();
    assert!(
        premature(&resumed),
        "resumed from the restored cursor, the confiscation maturity still refuses the spend: {resumed:?}"
    );
}

// ---------------------------------------------------------------------------
// Two unproven transactions spending one coin (#1900)
// ---------------------------------------------------------------------------
//
// The streaming readers refuse a bundle whose two unproven transactions spend
// one coin: an in-bundle output is consumed by the first spender and gone for
// the second (`OutputNotAvailable`), a txid-only parent lends no output at all
// (`ParentIsTxidOnly`), an absent parent names no element, and a parent with
// too few outputs or spent past its outputs is `OutputNotAvailable` for every
// spender. No bundle in which two unproven transactions spend one coin is read
// as valid by any streaming reader. The default `Beef::verify_valid` applies no
// such check, so a caller on it keeps the cross-transaction check itself.

/// A proven transaction in a block at `PARENT_HEIGHT` with `n` spendable
/// `OP_TRUE` outputs of 1,000 satoshis each, not a coinbase (it spends a
/// funding outpoint, so no maturity is read from it). Its BUMP comes with it;
/// `three_verifiers` reads the root from the BUMP's bytes.
fn proven_parent(n: usize) -> (Transaction, MerklePath) {
    let funding = TransactionInput::new(Txid::from_wire_bytes([0xAB; 32]), 0);
    let outs = (0..n)
        .map(|_| TransactionOutput::new(1_000, locking(&[OP_TRUE])))
        .collect();
    let parent = Transaction::with_params(1, vec![funding], outs, 0);
    let path = MerklePath::from_coinbase_txid(parent.txid(), PARENT_HEIGHT);
    (parent, path)
}

/// An unproven transaction spending `(parent_txid, vout)`, distinct from its
/// siblings by its single output's value `tag` (1..=1000).
fn spender(parent_txid: Txid, vout: u32, tag: u64) -> Transaction {
    let input = TransactionInput::new(parent_txid, vout);
    Transaction::with_params(
        1,
        vec![input],
        vec![TransactionOutput::new(tag, locking(&[OP_TRUE]))],
        0,
    )
}

/// The three readers' verdicts at a deep tip (depth 100,000: no maturity in
/// play), chain parameters on, subject None.
async fn readers_deep(bytes: &[u8]) -> [(&'static str, Verdict); 3] {
    three_verifiers(bytes, None, Some(tip_at(800_000)), true).await
}

/// Whether the default whole-path door `Beef::verify_valid` reads `bytes` as
/// valid (no mining context, no cross-transaction check).
fn default_valid(bytes: &[u8]) -> bool {
    Beef::from_binary(bytes).unwrap().verify_valid(false).valid
}

#[tokio::test]
async fn two_unproven_spenders_of_a_proven_parents_output_are_refused_1900() {
    let (parent, path) = proven_parent(1);
    let mut beef = Beef::with_version(BEEF_V1);
    let bump = beef.merge_bump(path);
    beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
    beef.merge_raw_tx(spender(parent.txid(), 0, 1).to_binary(), None)
        .unwrap();
    beef.merge_raw_tx(spender(parent.txid(), 0, 2).to_binary(), None)
        .unwrap();
    let bytes = beef.to_binary().unwrap();
    for (door, verdict) in readers_deep(&bytes).await {
        assert!(
            matches!(
                verdict,
                Verdict::SpendRefused {
                    why: SpendRefusal::OutputNotAvailable { vout: 0 },
                    ..
                }
            ),
            "{door}: {verdict:?}"
        );
    }
    assert!(
        default_valid(&bytes),
        "the default door applies no cross-transaction check"
    );
}

#[tokio::test]
async fn two_unproven_spenders_of_an_unproven_parents_output_are_refused_1900() {
    // A proven grandparent, an unproven parent spending it, and two unproven
    // children spending the parent's one output.
    let (grandparent, path) = proven_parent(1);
    let parent = spender(grandparent.txid(), 0, 1_000);
    let mut beef = Beef::with_version(BEEF_V1);
    let bump = beef.merge_bump(path);
    beef.merge_raw_tx(grandparent.to_binary(), Some(bump))
        .unwrap();
    beef.merge_raw_tx(parent.to_binary(), None).unwrap();
    beef.merge_raw_tx(spender(parent.txid(), 0, 1).to_binary(), None)
        .unwrap();
    beef.merge_raw_tx(spender(parent.txid(), 0, 2).to_binary(), None)
        .unwrap();
    let bytes = beef.to_binary().unwrap();
    for (door, verdict) in readers_deep(&bytes).await {
        assert!(
            matches!(
                verdict,
                Verdict::SpendRefused {
                    why: SpendRefusal::OutputNotAvailable { vout: 0 },
                    ..
                }
            ),
            "{door}: {verdict:?}"
        );
    }
    assert!(default_valid(&bytes), "the default door accepts it");
}

#[tokio::test]
async fn two_unproven_spenders_of_a_txid_only_parents_output_are_refused_1900() {
    // The parent is carried as a txid alone, proven by a BUMP: it lends no
    // output, so every spender of it is `ParentIsTxidOnly`.
    let (parent, path) = proven_parent(1);
    // A txid-only entry is a V2 shape; the BUMP proves the parent's txid, while
    // the parent itself is carried as a txid alone (no body), so it lends no
    // spendable output.
    let mut beef = Beef::with_version(BEEF_V2);
    beef.merge_bump(path);
    beef.merge_txid_only(parent.txid());
    beef.merge_raw_tx(spender(parent.txid(), 0, 1).to_binary(), None)
        .unwrap();
    beef.merge_raw_tx(spender(parent.txid(), 0, 2).to_binary(), None)
        .unwrap();
    let bytes = beef.to_binary().unwrap();
    for (door, verdict) in readers_deep(&bytes).await {
        assert!(
            matches!(
                verdict,
                Verdict::SpendRefused {
                    why: SpendRefusal::ParentIsTxidOnly,
                    ..
                }
            ),
            "{door}: {verdict:?}"
        );
    }
}

#[tokio::test]
async fn a_respend_three_levels_under_a_reconverging_subject_is_refused_1900() {
    // parent (proven, one output) is spent by a and b (a double spend); a2
    // spends a, b2 spends b; the subject spends a2 and b2 (re-converging). The
    // parent:0 double spend sits three levels under the subject.
    let (parent, path) = proven_parent(1);
    let a = spender(parent.txid(), 0, 1);
    let b = spender(parent.txid(), 0, 2);
    let a2 = spender(a.txid(), 0, 1);
    let b2 = spender(b.txid(), 0, 1);
    let subject = Transaction::with_params(
        1,
        vec![
            TransactionInput::new(a2.txid(), 0),
            TransactionInput::new(b2.txid(), 0),
        ],
        vec![TransactionOutput::new(1, locking(&[OP_TRUE]))],
        0,
    );
    let mut beef = Beef::with_version(BEEF_V1);
    let bump = beef.merge_bump(path);
    beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
    for tx in [&a, &b, &a2, &b2, &subject] {
        beef.merge_raw_tx(tx.to_binary(), None).unwrap();
    }
    let bytes = beef.to_binary().unwrap();
    for (door, verdict) in readers_deep(&bytes).await {
        assert!(
            matches!(
                verdict,
                Verdict::SpendRefused {
                    why: SpendRefusal::OutputNotAvailable { vout: 0 },
                    ..
                }
            ),
            "{door}: {verdict:?}"
        );
    }
    assert!(default_valid(&bytes), "the default door accepts it");
}

#[tokio::test]
async fn two_unproven_spenders_of_different_outputs_of_one_parent_are_valid_1900() {
    // The control: two unproven transactions spending DIFFERENT outputs of one
    // proven parent, each a legitimate single spend.
    let (parent, path) = proven_parent(2);
    let mut beef = Beef::with_version(BEEF_V1);
    let bump = beef.merge_bump(path);
    beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
    beef.merge_raw_tx(spender(parent.txid(), 0, 1).to_binary(), None)
        .unwrap();
    beef.merge_raw_tx(spender(parent.txid(), 1, 1).to_binary(), None)
        .unwrap();
    let bytes = beef.to_binary().unwrap();
    for (door, verdict) in readers_deep(&bytes).await {
        assert!(verdict.is_valid(), "{door}: {verdict:?}");
    }
    assert!(
        default_valid(&bytes),
        "the default door accepts the control"
    );
}

#[tokio::test]
async fn an_outpoint_not_a_spendable_in_bundle_output_is_refused_per_spender_1900() {
    // Every shape in which an unproven transaction names an outpoint that is
    // NOT a spendable in-bundle output, with one such spender and with two
    // naming the same outpoint: each is refused per spender, for want of its
    // coin, before any cross-transaction question, so no reader reads such a
    // bundle as valid. (A spendable in-bundle output that two unproven
    // transactions spend is the `*_output_are_refused_1900` pins above.)
    let absent = Txid::from_wire_bytes([0xDD; 32]);
    for n in 1..=2u64 {
        // The parent is absent from the bundle: the input names no element.
        let mut beef = Beef::with_version(BEEF_V1);
        for tag in 1..=n {
            beef.merge_raw_tx(spender(absent, 0, tag).to_binary(), None)
                .unwrap();
        }
        let bytes = beef.to_binary().unwrap();
        for (door, v) in readers_deep(&bytes).await {
            assert!(
                matches!(
                    v,
                    Verdict::Invalid {
                        kind: Kind::InputNamesNoElement,
                        ..
                    }
                ),
                "absent n={n} {door}: {v:?}"
            );
        }

        // The parent is proven but spent past its outputs (vout 3 of one).
        let (parent, path) = proven_parent(1);
        let mut beef = Beef::with_version(BEEF_V1);
        let bump = beef.merge_bump(path);
        beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
        for tag in 1..=n {
            beef.merge_raw_tx(spender(parent.txid(), 3, tag).to_binary(), None)
                .unwrap();
        }
        let bytes = beef.to_binary().unwrap();
        for (door, v) in readers_deep(&bytes).await {
            assert!(
                matches!(
                    v,
                    Verdict::SpendRefused {
                        why: SpendRefusal::OutputNotAvailable { vout: 3 },
                        ..
                    }
                ),
                "past-outputs n={n} {door}: {v:?}"
            );
        }

        // The parent is carried as a txid alone, proven by a BUMP: it lends no
        // output body.
        let (parent, path) = proven_parent(1);
        let mut beef = Beef::with_version(BEEF_V2);
        beef.merge_bump(path);
        beef.merge_txid_only(parent.txid());
        for tag in 1..=n {
            beef.merge_raw_tx(spender(parent.txid(), 0, tag).to_binary(), None)
                .unwrap();
        }
        let bytes = beef.to_binary().unwrap();
        for (door, v) in readers_deep(&bytes).await {
            assert!(
                matches!(
                    v,
                    Verdict::SpendRefused {
                        why: SpendRefusal::ParentIsTxidOnly,
                        ..
                    }
                ),
                "txid-only+bump n={n} {door}: {v:?}"
            );
        }

        // The parent is carried as a txid alone with no BUMP: the stub is not
        // proven, so the bundle is invalid before any spend is judged.
        let (parent, _path) = proven_parent(1);
        let mut beef = Beef::with_version(BEEF_V2);
        beef.merge_txid_only(parent.txid());
        for tag in 1..=n {
            beef.merge_raw_tx(spender(parent.txid(), 0, tag).to_binary(), None)
                .unwrap();
        }
        let bytes = beef.to_binary().unwrap();
        for (door, v) in readers_deep(&bytes).await {
            assert!(
                matches!(
                    v,
                    Verdict::Invalid {
                        kind: Kind::StubNotProven,
                        ..
                    }
                ),
                "txid-only-nobump n={n} {door}: {v:?}"
            );
        }
    }
}
