//! The two rules the streaming BEEF reader holds an unproven transaction to
//! ahead of its spends (`refuse_p2sh_output` and `refuse_non_final` of
//! `src/transaction/beef_stream/index.rs`), each held on both sides of every
//! comparison it makes, through `verify_stream` (#1320).
//!
//! The P2SH output rule: an output is refused only in the exact form of 23
//! bytes, `a9 14 <20 bytes> 87`, and only from the block that reaches the
//! Genesis height. The finality rule: a lock time is judged only when it is
//! set and an input is not final; below 500,000,000 it is a height, held
//! against the next block's height, and from there a time, held against the
//! median time past from the CSV height on and against the next block's time
//! below it.
//!
//! Every BEEF here is written by this crate's own writers (`Transaction`,
//! `MerklePath`, `Beef`): one proven parent and one unproven child spending it;
//! #1834's hold an unproven link between them too, or the child's own proof.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use std::collections::HashMap;

use bsv_rs::block::ChainParams;
use bsv_rs::script::{LockingScript, NotJudgedCause, UnlockingScript};
use bsv_rs::transaction::beef_stream::{
    display_hex, ChainTip, Hash32, Headers, MiningCheck, SpendRefusal,
};
use bsv_rs::transaction::{
    verify_stream, verify_stream_two_pass, verify_stream_two_pass_with_chain_params,
    AsyncByteSource, AsyncStreamVerifier, Beef, BeefStream, Element, MerklePath, MockChainTracker,
    StreamVerifier, Transaction, TransactionInput, TransactionOutput, Txid, Verdict, BEEF_V1,
};

const OP_TRUE: u8 = 0x51;
/// A sequence that leaves its input final.
const FINAL: u32 = u32::MAX;
/// A lock time below this is a block height, and from it a time.
const THRESHOLD: u32 = 500_000_000;
/// The height the parent's proof stands at, below every tip of the finality
/// cases.
const PARENT_HEIGHT: u32 = 700_000;
const TIP_HEIGHT: u32 = 800_000;
const MEDIAN_TIME_PAST: u32 = 1_700_000_000;

// ---------------------------------------------------------------------------
// The fixture: a proven parent and an unproven child, by this crate's writers
// ---------------------------------------------------------------------------

/// One BEEF and what the reader is expected to name in it.
struct Case {
    bytes: Vec<u8>,
    roots: HashMap<u64, Hash32>,
    /// The offset of the child's bytes in the BEEF.
    child_at: u64,
    /// The child's txid, in wire order.
    child_id: Hash32,
    /// The offset in the BEEF of each of the child's outputs.
    outputs_at: Vec<u64>,
}

fn locking(script: &[u8]) -> LockingScript {
    let parsed = LockingScript::from_binary(script).unwrap();
    assert_eq!(parsed.to_binary(), script, "the script is written as given");
    parsed
}

/// A parent proven alone in its block at `parent_height`, with one spendable
/// output for each of the child's inputs, and the child: one input for each
/// sequence, one output for each script, and the lock time.
fn case(parent_height: u32, sequences: &[u32], scripts: &[&[u8]], lock_time: u32) -> Case {
    let funding = TransactionInput::new(Txid::from_wire_bytes([0xAA; 32]), 0);
    let parent = Transaction::with_params(
        1,
        vec![funding],
        sequences
            .iter()
            .map(|_| TransactionOutput::new(1_000, locking(&[OP_TRUE])))
            .collect(),
        0,
    );
    let path = MerklePath::from_coinbase_txid(parent.txid(), parent_height);
    let root = *path.compute_root(None).unwrap().as_wire_bytes();

    let inputs = sequences
        .iter()
        .zip(0u32..)
        .map(|(sequence, vout)| {
            let mut input = TransactionInput::new(parent.txid(), vout);
            input.sequence = *sequence;
            input
        })
        .collect();
    let outputs = scripts
        .iter()
        .map(|script| TransactionOutput::new(1, locking(script)))
        .collect();
    let child = Transaction::with_params(1, inputs, outputs, lock_time);
    let raw = child.to_binary();

    let mut beef = Beef::with_version(BEEF_V1);
    let bump = beef.merge_bump(path);
    beef.merge_raw_tx(parent.to_binary(), Some(bump)).unwrap();
    beef.merge_raw_tx(raw.clone(), None).unwrap();
    let bytes = beef.to_binary().unwrap();

    let found: Vec<usize> = (0..=bytes.len() - raw.len())
        .filter(|at| bytes[*at..].starts_with(&raw))
        .collect();
    assert_eq!(found.len(), 1, "the child's bytes stand once in the BEEF");
    let child_at = found[0] as u64;
    // The layout of a transaction: the version, the input count, 41 bytes an
    // input with an empty unlocking script, the output count, then each
    // output as its amount, its script's length and its script. Every count
    // and length here is below 253, one byte.
    let mut at = child_at + 4 + 1 + 41 * sequences.len() as u64 + 1;
    let mut outputs_at = Vec::new();
    for script in scripts {
        outputs_at.push(at);
        at += 8 + 1 + script.len() as u64;
    }
    assert_eq!(
        at + 4,
        child_at + raw.len() as u64,
        "the layout is the child's"
    );

    Case {
        bytes,
        roots: HashMap::from([(u64::from(parent_height), root)]),
        child_at,
        child_id: *child.txid().as_wire_bytes(),
        outputs_at,
    }
}

/// The headers a case is read under: the parent's root, and a mining tip or
/// none.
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

/// A mainnet tip at `height` whose median time past is `MEDIAN_TIME_PAST`.
fn tip_at(height: u32) -> ChainTip {
    ChainTip::new(height, MEDIAN_TIME_PAST)
}

/// What the reader answered for a case, with the place it named.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    Valid,
    /// The P2SH output rule's refusal: the output's offset and its index.
    P2shOutput {
        at: u64,
        vout: u32,
    },
    /// The finality rule's refusal: the transaction's offset and its lock time.
    NonFinal {
        at: u64,
        lock_time: u32,
    },
    /// The finality rule's decline for want of a chain tip or of the next
    /// block's time: the transaction's offset.
    FinalityUnverifiable {
        at: u64,
    },
}

fn read(case: &Case, tip: Option<ChainTip>) -> Answer {
    let chain = Chain {
        roots: &case.roots,
        tip,
    };
    match verify_stream(case.bytes.as_slice(), chain, None).unwrap() {
        Verdict::Valid { .. } => Answer::Valid,
        Verdict::SpendRefused {
            offset,
            txid,
            input: None,
            why: SpendRefusal::P2shOutput { vout },
        } => {
            assert_eq!(txid, case.child_id, "the child is the one refused");
            Answer::P2shOutput { at: offset, vout }
        }
        Verdict::SpendRefused {
            offset,
            txid,
            input: None,
            why: SpendRefusal::NonFinal { lock_time },
        } => {
            assert_eq!(txid, case.child_id, "the child is the one refused");
            Answer::NonFinal {
                at: offset,
                lock_time,
            }
        }
        Verdict::Unverifiable {
            offset,
            txid,
            input: None,
            check: MiningCheck::Finality,
        } => {
            assert_eq!(txid, case.child_id, "the child is the one declined");
            Answer::FinalityUnverifiable { at: offset }
        }
        other => panic!("an answer of neither rule: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The P2SH output rule
// ---------------------------------------------------------------------------

/// The exact P2SH form: `OP_HASH160`, a push of 20 bytes, `OP_EQUAL`. The 20
/// bytes are `OP_TRUE`s so that every neighbour below still parses as a
/// script.
fn p2sh() -> Vec<u8> {
    let mut script = vec![0xa9, 0x14];
    script.extend([OP_TRUE; 20]);
    script.push(0x87);
    assert_eq!(script.len(), 23);
    script
}

/// The exact form with the byte at `position` set to `byte`.
fn p2sh_with(position: usize, byte: u8) -> Vec<u8> {
    let mut script = p2sh();
    script[position] = byte;
    script
}

/// The scripts one step from the exact form on each side of each of its four
/// conditions: one byte shorter and one byte longer (the three bytes the rule
/// reads standing where they can), and each of the three bytes one below and
/// one above its value at the full length of 23.
fn near_p2sh() -> Vec<(&'static str, Vec<u8>)> {
    let mut longer = p2sh();
    longer.push(0x75);
    vec![
        ("22 bytes", p2sh()[..22].to_vec()),
        ("24 bytes", longer),
        ("byte 0 below a9", p2sh_with(0, 0xa8)),
        ("byte 0 above a9", p2sh_with(0, 0xaa)),
        ("byte 1 below 14", p2sh_with(1, 0x13)),
        ("byte 1 above 14", p2sh_with(1, 0x15)),
        ("byte 22 below 87", p2sh_with(22, 0x86)),
        ("byte 22 above 87", p2sh_with(22, 0x88)),
    ]
}

#[test]
fn an_unproven_output_is_refused_as_p2sh_only_in_the_exact_form_of_23_bytes_1320() {
    let tips = [None, Some(tip_at(TIP_HEIGHT))];

    // The exact form is refused at the output's offset, with a tip past the
    // Genesis height and with none.
    let exact = case(PARENT_HEIGHT, &[FINAL], &[&p2sh()], 0);
    for tip in tips {
        assert_eq!(
            read(&exact, tip),
            Answer::P2shOutput {
                at: exact.outputs_at[0],
                vout: 0
            },
            "the exact form, tip {tip:?}"
        );
    }

    // Each script one step from it is no P2SH output: the length alone does
    // not make one, nor do the three bytes at another length, nor any two of
    // the three with the third one off.
    for (name, script) in near_p2sh() {
        let near = case(PARENT_HEIGHT, &[FINAL], &[&script], 0);
        for tip in tips {
            assert_eq!(read(&near, tip), Answer::Valid, "{name}, tip {tip:?}");
        }
    }

    // Every such script ahead of the exact form in one transaction: the
    // refusal names the exact form's output, the last, and no output before
    // it.
    let near = near_p2sh();
    let mut scripts: Vec<&[u8]> = near.iter().map(|(_, script)| script.as_slice()).collect();
    let last = p2sh();
    scripts.push(&last);
    let mixed = case(PARENT_HEIGHT, &[FINAL], &scripts, 0);
    for tip in tips {
        assert_eq!(
            read(&mixed, tip),
            Answer::P2shOutput {
                at: mixed.outputs_at[8],
                vout: 8
            },
            "the exact form after its neighbours, tip {tip:?}"
        );
    }
}

#[test]
fn the_p2sh_output_rule_holds_from_the_block_that_reaches_the_genesis_height_1320() {
    const GENESIS: u32 = 10_000;
    // The parent is proven below every tip read here.
    let exact = case(9_000, &[FINAL], &[&p2sh()], 0);
    let refused = Answer::P2shOutput {
        at: exact.outputs_at[0],
        vout: 0,
    };
    let tip = |height: u32| {
        Some(
            tip_at(height)
                .with_genesis_height(GENESIS)
                .with_csv_height(0),
        )
    };

    // The next block is the tip's height plus one: two below the Genesis
    // height and one below it the output stands, at it and above it the
    // output is refused.
    assert_eq!(read(&exact, tip(GENESIS - 3)), Answer::Valid);
    assert_eq!(read(&exact, tip(GENESIS - 2)), Answer::Valid);
    assert_eq!(read(&exact, tip(GENESIS - 1)), refused);
    assert_eq!(read(&exact, tip(GENESIS)), refused);
    // With no tip the rule holds: the reader cannot place the transaction
    // below the Genesis height.
    assert_eq!(read(&exact, None), refused);
}

/// An unproven transaction spending output 0 of `source`, with one output of
/// `satoshis` under `script`. The BEEF writers take `source` from its input.
fn spending(source: Transaction, satoshis: u64, script: &[u8]) -> Transaction {
    let mut input = TransactionInput::with_source_transaction(source, 0);
    input.set_unlocking_script(UnlockingScript::new());
    let output = TransactionOutput::new(satoshis, locking(script));
    Transaction::with_params(1, vec![input], vec![output], 0)
}

/// `tx` with a proof that it stands alone in its block at `height`.
fn proven_at(mut tx: Transaction, height: u32) -> Transaction {
    tx.merkle_path = Some(MerklePath::from_coinbase_txid(tx.txid(), height));
    tx
}

/// The one offset at which `part` stands in `bytes`.
fn offset_of(bytes: &[u8], part: &[u8]) -> u64 {
    let mut at = (0..bytes.len()).filter(|at| bytes[*at..].starts_with(part));
    let found = at.next().expect("the bytes hold the part");
    assert_eq!(at.next(), None, "the part stands once");
    found as u64
}

/// The whole BEEF as one chunk.
struct Whole(Option<Vec<u8>>);

impl AsyncByteSource for Whole {
    async fn next_chunk(&mut self) -> std::io::Result<Option<Vec<u8>>> {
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
    let seekable = std::io::Cursor::new(bytes);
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

/// The P2SH output rule judges the block an unproven transaction would be
/// mined in: the next one, whatever the heights of its proven ancestors, as
/// SV Node judges a transaction that arrives alone (v1.2.3
/// `src/validation.cpp:1031-1035`, the rule `:609-622`). A transaction mined
/// below the Genesis height is presented with its proof, and is then valid.
#[tokio::test]
async fn an_unproven_p2sh_output_is_judged_at_the_next_block_when_every_proven_ancestor_is_below_genesis_1834(
) {
    const PROVEN: u32 = 600_000;
    let genesis_height = ChainParams::mainnet().genesis_height;
    assert!(PROVEN + 1 < genesis_height);

    let funding = TransactionInput::new(Txid::from_wire_bytes([0xAA; 32]), 0);
    let coins = vec![
        TransactionOutput::new(1_000, locking(&[OP_TRUE])),
        TransactionOutput::new(1_000, locking(&[OP_TRUE])),
    ];
    let parent = proven_at(Transaction::with_params(1, vec![funding], coins, 0), PROVEN);
    let link = spending(parent.clone(), 950, &[OP_TRUE]);
    let link_id = *link.txid().as_wire_bytes();
    let link_input = [parent.txid().as_wire_bytes().as_slice(), &[0; 4]].concat();
    let direct = spending(parent, 900, &p2sh());
    let linked = spending(link, 900, &p2sh());
    let mined = proven_at(direct.clone(), PROVEN + 1);
    // The refused output as it stands in the BEEF, once: its amount, its
    // script's length and its script.
    let output = [900u64.to_le_bytes().as_slice(), &[23], &p2sh()].concat();

    let mut answers = 0;
    for (row, tx) in [("A", &direct), ("B", &linked), ("H", &mined)] {
        let id = *tx.txid().as_wire_bytes();
        for (bytes, subject) in [
            (tx.to_atomic_beef(true).unwrap(), Some(id)),
            (tx.to_beef(true).unwrap(), None),
        ] {
            for tip in [None, Some(tip_at(900_000))] {
                for with_params in [false, true] {
                    for (door, verdict) in three_verifiers(&bytes, subject, tip, with_params).await
                    {
                        let expected = match (row, with_params) {
                            ("H", _) => {
                                assert!(verdict.is_valid(), "H, {door}: {verdict:?}");
                                answers += 1;
                                continue;
                            }
                            // The chain parameters stop at the link, which
                            // spends a coin from below the Genesis height.
                            ("B", true) => Verdict::NotJudged {
                                offset: offset_of(&bytes, &link_input),
                                txid: link_id,
                                input: 0,
                                cause: NotJudgedCause::PreGenesisCoin {
                                    height: PROVEN,
                                    genesis_height,
                                },
                            },
                            _ => Verdict::SpendRefused {
                                offset: offset_of(&bytes, &output),
                                txid: id,
                                input: None,
                                why: SpendRefusal::P2shOutput { vout: 0 },
                            },
                        };
                        assert_eq!(
                            verdict, expected,
                            "{row}, {door}, subject {subject:?}, tip {tip:?}, chain parameters {with_params}"
                        );
                        answers += 1;
                    }
                }
            }
        }
    }
    // Three rows, two forms of BEEF, two tips, with and without chain
    // parameters, three verifiers.
    assert_eq!(answers, 72);
}

// ---------------------------------------------------------------------------
// The finality rule
// ---------------------------------------------------------------------------

/// A child with one `OP_TRUE` output.
fn locked(sequences: &[u32], lock_time: u32) -> Case {
    case(PARENT_HEIGHT, sequences, &[&[OP_TRUE]], lock_time)
}

#[test]
fn a_lock_time_is_judged_only_when_it_is_set_and_an_input_is_not_final_1320() {
    // No tip: a lock time that is judged cannot be, and the reader declines.
    // So `Valid` here says the lock time was not judged at all.
    let judged = |case: &Case| {
        let answer = read(case, None);
        if answer == Answer::Valid {
            return false;
        }
        assert_eq!(answer, Answer::FinalityUnverifiable { at: case.child_at });
        true
    };

    // A lock time of zero is not judged, whatever the sequences.
    assert!(!judged(&locked(&[0], 0)));
    assert!(!judged(&locked(&[FINAL - 1], 0)));
    assert!(!judged(&locked(&[FINAL], 0)));
    // A lock time that is set is not judged while every input is final.
    assert!(!judged(&locked(&[FINAL], 1)));
    assert!(!judged(&locked(&[FINAL, FINAL], 1)));
    assert!(!judged(&locked(&[FINAL], u32::MAX)));
    // The least lock time that is set, with an input one below final: judged.
    assert!(judged(&locked(&[FINAL - 1], 1)));
    assert!(judged(&locked(&[0], 1)));
    // One input that is not final is enough, wherever it stands.
    assert!(judged(&locked(&[FINAL - 1, FINAL], 1)));
    assert!(judged(&locked(&[FINAL, FINAL - 1], 1)));

    // With a tip, a lock time the next block does not meet stands while every
    // input is final, and is refused once one is not.
    let tip = Some(tip_at(TIP_HEIGHT));
    let unmet = TIP_HEIGHT + 1;
    assert_eq!(read(&locked(&[FINAL], unmet), tip), Answer::Valid);
    assert_eq!(read(&locked(&[FINAL, FINAL], unmet), tip), Answer::Valid);
    let open = locked(&[FINAL, FINAL - 1], unmet);
    assert_eq!(
        read(&open, tip),
        Answer::NonFinal {
            at: open.child_at,
            lock_time: unmet
        }
    );
    // And a lock time of zero stands with a tip too, its input not final.
    assert_eq!(read(&locked(&[0], 0), tip), Answer::Valid);
}

#[test]
fn a_height_lock_is_final_below_the_next_block_height_and_refused_from_it_1320() {
    // The next block's height is the tip's plus one. At this tip the sum, the
    // product and the difference of the tip's height and one are three
    // heights (800,001, 800,000 and 799,999), and the lock times below tell
    // the three apart: only the sum leaves the two lower ones final and
    // refuses the upper two.
    let tip = Some(tip_at(TIP_HEIGHT));
    let read_at = |lock_time: u32| {
        let case = locked(&[0], lock_time);
        (read(&case, tip), case.child_at)
    };

    assert_eq!(read_at(TIP_HEIGHT - 1).0, Answer::Valid);
    assert_eq!(read_at(TIP_HEIGHT).0, Answer::Valid);
    for lock_time in [TIP_HEIGHT + 1, TIP_HEIGHT + 2] {
        let (answer, at) = read_at(lock_time);
        assert_eq!(answer, Answer::NonFinal { at, lock_time });
    }
}

#[test]
fn a_lock_time_is_a_height_below_500_000_000_and_a_time_from_it_1320() {
    // Read as a height each of the three lock times is far above the next
    // block's (800,001) and not final; read as a time each is below the
    // median time past (1,700,000,000) and final. So the answer says which
    // reading the rule took.
    let tip = Some(tip_at(TIP_HEIGHT));

    let below = locked(&[0], THRESHOLD - 1);
    assert_eq!(
        read(&below, tip),
        Answer::NonFinal {
            at: below.child_at,
            lock_time: THRESHOLD - 1
        },
        "one below the threshold is a height"
    );
    assert_eq!(
        read(&locked(&[0], THRESHOLD), tip),
        Answer::Valid,
        "the threshold is a time"
    );
    assert_eq!(
        read(&locked(&[0], THRESHOLD + 1), tip),
        Answer::Valid,
        "one above the threshold is a time"
    );
}

#[test]
fn a_time_lock_is_final_below_the_median_time_past_and_refused_from_it_1320() {
    let tip = Some(tip_at(TIP_HEIGHT));

    assert_eq!(
        read(&locked(&[0], MEDIAN_TIME_PAST - 1), tip),
        Answer::Valid
    );
    for lock_time in [MEDIAN_TIME_PAST, MEDIAN_TIME_PAST + 1] {
        let case = locked(&[0], lock_time);
        assert_eq!(
            read(&case, tip),
            Answer::NonFinal {
                at: case.child_at,
                lock_time
            }
        );
    }
}

#[test]
fn a_time_lock_is_held_to_the_next_block_time_below_the_csv_height_1320() {
    const CSV: u32 = TIP_HEIGHT + 10;
    const LOCK: u32 = MEDIAN_TIME_PAST;
    let case = locked(&[0], LOCK);
    let refused = Answer::NonFinal {
        at: case.child_at,
        lock_time: LOCK,
    };
    // The two clocks disagree about the lock time: one is at it (not final),
    // the other one past it (final). So the answer says which clock was read.
    let tip = |height: u32, median_time_past: u32, next_block_time: Option<u32>| {
        let mut context = ChainTip::new(height, median_time_past).with_csv_height(CSV);
        context.next_block_time = next_block_time;
        Some(context)
    };

    // The next block is the tip's height plus one. Two below the CSV height
    // and one below it the next block's time is read; at it and above it the
    // median time past. At the tip one below the CSV height the sum of its
    // height and one reaches the CSV height, where their product and their
    // difference do not.
    for (height, block_time_is_read) in [
        (CSV - 3, true),
        (CSV - 2, true),
        (CSV - 1, false),
        (CSV, false),
    ] {
        // The median time past says final, the next block's time says not.
        let block_time_refuses = read(&case, tip(height, LOCK + 1, Some(LOCK)));
        // The median time past says not final, the next block's time says final.
        let median_refuses = read(&case, tip(height, LOCK, Some(LOCK + 1)));
        if block_time_is_read {
            assert_eq!(block_time_refuses, refused, "tip {height}");
            assert_eq!(median_refuses, Answer::Valid, "tip {height}");
        } else {
            assert_eq!(block_time_refuses, Answer::Valid, "tip {height}");
            assert_eq!(median_refuses, refused, "tip {height}");
        }
    }

    // Below the CSV height a tip that does not carry the next block's time
    // cannot judge the lock time, and the reader declines; from the CSV
    // height on that time is not asked for.
    assert_eq!(
        read(&case, tip(CSV - 2, LOCK + 1, None)),
        Answer::FinalityUnverifiable { at: case.child_at }
    );
    assert_eq!(read(&case, tip(CSV - 1, LOCK + 1, None)), Answer::Valid);
}
