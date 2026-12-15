//! The last-entry spend answer as a property over generated bundles
//! (bsv-rs#1296): every reader that accepts a bundle answers what the
//! definition answers, so the readers answer alike.
//!
//! Each case is a small pool of transactions (one to five; each spends up to
//! two outputs of earlier ones, or an outpoint outside the bundle; about half
//! carry a one-leaf BUMP of their own) written in a random order as one to
//! six entries, each raw without a BUMP index, raw with its BUMP's index (a
//! transaction that has one) or txid-only, a transaction written once, twice
//! or not at all. So spend edges run in every direction against the wire
//! order, and a txid can be written more than once in any mix of forms. The
//! bytes are this crate's own writer's (`BeefTx::to_writer`,
//! `MerklePath::to_writer`); the generator is a seeded xorshift, so a failure
//! names a case that replays.
//!
//! The readers: `Beef::from_binary` (read before any sort; it accepts when
//! `verify_valid` of a copy answers valid), the synchronous streaming reader
//! with and without its spend checks, and the asynchronous one with and
//! without them (each accepts when its verdict is `Valid`). The oracle is the
//! definition over the entry list, a dozen lines that share no code with the
//! readers: the last entry written in full is the target; no such entry is
//! `NoTransaction`; its txid written by any earlier entry, full or txid-only,
//! is `NotDetermined(RepeatedLastEntry)`; else the earliest entry written in
//! full without a BUMP index whose inputs name the target is
//! `UnprovenSpender`, and none is `NoUnprovenSpender`.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

use std::collections::HashMap;
use std::future::Future;

use bsv_rs::primitives::{sha256d, to_hex, Writer};
use bsv_rs::transaction::beef_stream::Cursor;
use bsv_rs::transaction::Timed;
use bsv_rs::transaction::{
    AsyncByteSource, AsyncStreamVerifier, Beef, BeefTx, LastEntrySpend, LastEntryUndetermined,
    MerklePath, MockChainTracker, Progress, StreamVerifier, Txid, Verdict, BEEF_V2,
};

type Hash32 = [u8; 32];

const HEIGHT: u64 = 800_000;
const OUTPUTS: u32 = 3;
/// The cases run; at least ten thousand.
const CASES: u64 = 40_000;

/// A seeded xorshift64*: the cases replay from their seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// One transaction of the pool.
struct PoolTx {
    raw: Vec<u8>,
    id: Hash32,
    /// The txids its inputs name.
    prevs: Vec<Hash32>,
    /// The index of its BUMP among the bundle's BUMPs, when it has one.
    bump: Option<usize>,
}

/// How an entry is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// The raw transaction, no BUMP index.
    Raw,
    /// The raw transaction with its BUMP's index.
    RawProven,
    /// Its txid alone.
    TxidOnly,
}

/// A transaction of `inputs` (outpoint, value) paying `OUTPUTS` `OP_TRUE`
/// outputs, `salt` keeping two such transactions distinct.
fn transaction(inputs: &[(Hash32, u32)], value_in: u64, salt: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.write_u32_le(1);
    w.write_var_int(inputs.len() as u64);
    for (prev, vout) in inputs {
        w.write_bytes(prev);
        w.write_u32_le(*vout);
        w.write_var_int(0);
        w.write_u32_le(u32::MAX);
    }
    w.write_var_int(u64::from(OUTPUTS));
    let each = (value_in / (u64::from(OUTPUTS) + 1))
        .saturating_sub(salt)
        .max(1);
    for _ in 0..OUTPUTS {
        w.write_u64_le(each);
        w.write_var_int(1);
        w.write_u8(0x51);
    }
    w.write_u32_le(0);
    w.into_bytes()
}

fn display(hash: &Hash32) -> String {
    let mut b = *hash;
    b.reverse();
    to_hex(&b)
}

fn txid(hash: &Hash32) -> Txid {
    display(hash).parse().unwrap()
}

/// One generated case: the pool, the entries and the bytes.
struct Case {
    pool: Vec<PoolTx>,
    entries: Vec<(usize, Form)>,
    bytes: Vec<u8>,
    roots: HashMap<u64, Hash32>,
}

impl Case {
    fn describe(&self, seed: u64) -> String {
        let mut s = format!("case seed {seed}: pool [");
        for (i, t) in self.pool.iter().enumerate() {
            let parents: Vec<usize> = t
                .prevs
                .iter()
                .filter_map(|p| self.pool.iter().position(|q| q.id == *p))
                .collect();
            s.push_str(&format!(
                " T{i}(spends {parents:?}{}{})",
                if t.prevs.len() > parents.len() {
                    " + outside"
                } else {
                    ""
                },
                if t.bump.is_some() { ", has a BUMP" } else { "" }
            ));
        }
        s.push_str(" ], entries [");
        for (t, form) in &self.entries {
            s.push_str(&format!(" T{t}:{form:?}"));
        }
        s.push_str(&format!(" ], bytes {}", to_hex(&self.bytes)));
        s
    }
}

/// One transaction of a pool's plan: the outpoints of earlier transactions it
/// spends (none: an outpoint outside the bundle) and whether it has a BUMP.
type Plan = (Vec<(usize, u32)>, bool);

/// The pool a plan describes, and the bundle of `entries` over it, written by
/// this crate's writers.
fn build(plan: &[Plan], entries: Vec<(usize, Form)>) -> Case {
    let mut pool: Vec<PoolTx> = Vec::new();
    let mut values: Vec<u64> = Vec::new();
    let mut bumps = 0usize;
    let mut roots = HashMap::new();
    let mut merkle_paths = Vec::new();
    for (i, (spends, proven)) in plan.iter().enumerate() {
        let mut inputs = Vec::new();
        let mut value_in = 0u64;
        for (parent, vout) in spends {
            let outpoint = (pool[*parent].id, *vout);
            if !inputs.contains(&outpoint) {
                inputs.push(outpoint);
                value_in += values[*parent];
            }
        }
        if inputs.is_empty() {
            inputs.push(([0xA0 + i as u8; 32], 0));
            value_in = 100_000_000;
        }
        let raw = transaction(&inputs, value_in, i as u64);
        let id = sha256d(&raw);
        let bump = proven.then(|| {
            let height = HEIGHT + bumps as u64;
            merkle_paths.push(MerklePath::from_coinbase_txid(txid(&id), height as u32));
            roots.insert(height, id);
            bumps += 1;
            bumps - 1
        });
        values.push(
            (value_in / (u64::from(OUTPUTS) + 1))
                .saturating_sub(i as u64)
                .max(1),
        );
        pool.push(PoolTx {
            prevs: inputs.iter().map(|(p, _)| *p).collect(),
            raw,
            id,
            bump,
        });
    }
    let mut w = Writer::new();
    w.write_u32_le(BEEF_V2);
    w.write_var_int(merkle_paths.len() as u64);
    for path in &merkle_paths {
        path.to_writer(&mut w).expect("the BUMP is writable");
    }
    w.write_var_int(entries.len() as u64);
    for (t, form) in &entries {
        let tx = &pool[*t];
        let entry = match form {
            Form::Raw => BeefTx::from_raw_tx(tx.raw.clone(), None).unwrap(),
            Form::RawProven => BeefTx::from_raw_tx(tx.raw.clone(), tx.bump).unwrap(),
            Form::TxidOnly => BeefTx::from_txid(txid(&tx.id)),
        };
        entry
            .to_writer(&mut w, BEEF_V2)
            .expect("the entry is writable");
    }
    Case {
        pool,
        entries,
        bytes: w.into_bytes(),
        roots,
    }
}

fn generate(rng: &mut Rng) -> Case {
    let n = 1 + rng.below(5) as usize;
    let mut plan: Vec<Plan> = Vec::new();
    for i in 0..n {
        let mut spends = Vec::new();
        if i > 0 {
            for _ in 0..rng.below(3) {
                let parent = rng.below(i as u64) as usize;
                spends.push((parent, rng.below(u64::from(OUTPUTS)) as u32));
            }
        }
        plan.push((spends, rng.below(2) == 0));
    }
    // Each transaction written once, sometimes twice or not at all, in a
    // random order, at most six entries.
    let mut entries = Vec::new();
    for (t, (_, proven)) in plan.iter().enumerate() {
        let copies = match rng.below(8) {
            0 => 0,
            1 | 2 => 2,
            _ => 1,
        };
        for _ in 0..copies {
            let form = match rng.below(if *proven { 4 } else { 5 }) {
                0 => Form::TxidOnly,
                1 | 2 if *proven => Form::RawProven,
                _ => Form::Raw,
            };
            entries.push((t, form));
        }
    }
    for i in (1..entries.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        entries.swap(i, j);
    }
    entries.truncate(6);
    build(&plan, entries)
}

/// The definition, over the entry list alone.
fn oracle(case: &Case) -> LastEntrySpend {
    let Some(last) = case.entries.iter().rposition(|(_, f)| *f != Form::TxidOnly) else {
        return LastEntrySpend::NoTransaction;
    };
    let target = case.pool[case.entries[last].0].id;
    if case.entries[..last]
        .iter()
        .any(|(t, _)| case.pool[*t].id == target)
    {
        return LastEntrySpend::NotDetermined {
            reason: LastEntryUndetermined::RepeatedLastEntry,
        };
    }
    for (t, form) in &case.entries {
        if *form == Form::Raw && case.pool[*t].prevs.contains(&target) {
            return LastEntrySpend::UnprovenSpender {
                by: txid(&case.pool[*t].id),
            };
        }
    }
    LastEntrySpend::NoUnprovenSpender
}

/// The whole-buffer reader's answer, when it accepts the bundle.
fn whole(bytes: &[u8]) -> Option<LastEntrySpend> {
    let mut beef = Beef::from_binary(bytes).ok()?;
    let answer = beef.last_entry_spend();
    beef.verify_valid(false).valid.then_some(answer)
}

/// The synchronous streaming reader's answer, when its verdict is valid.
fn stream(bytes: &[u8], roots: &HashMap<u64, Hash32>, spends: bool) -> Option<LastEntrySpend> {
    let mut reader = if spends {
        StreamVerifier::new(bytes, roots.clone(), None)
    } else {
        StreamVerifier::structure_only(bytes, roots.clone(), None)
    };
    let verdict = loop {
        match reader.step().expect("the source never fails") {
            Progress::Verdict(v) => break v,
            Progress::Stepped => {}
        }
    };
    matches!(verdict, Verdict::Valid { .. }).then(|| reader.last_entry_spend())
}

/// The bytes in chunks of five.
struct Chunks(Vec<u8>, usize);

impl AsyncByteSource for Chunks {
    fn next_chunk(&mut self) -> impl Future<Output = std::io::Result<Option<Vec<u8>>>> {
        if self.1 == self.0.len() {
            return std::future::ready(Ok(None));
        }
        let end = (self.1 + 5).min(self.0.len());
        let chunk = self.0[self.1..end].to_vec();
        self.1 = end;
        std::future::ready(Ok(Some(chunk)))
    }
}

/// The asynchronous streaming reader's answer, when its verdict is valid.
async fn stream_async(
    bytes: &[u8],
    roots: &HashMap<u64, Hash32>,
    spends: bool,
) -> Option<LastEntrySpend> {
    let mut tracker = MockChainTracker::new(900_000);
    for (height, root) in roots {
        tracker.add_root(*height as u32, display(root));
    }
    let mut reader = if spends {
        AsyncStreamVerifier::new(None)
    } else {
        AsyncStreamVerifier::structure_only(None)
    };
    let verdict = reader
        .run(&mut Chunks(bytes.to_vec(), 0), &tracker)
        .await
        .expect("the source never fails");
    matches!(verdict, Verdict::Valid { .. }).then(|| reader.last_entry_spend())
}

/// A cursor taken at every position of the synchronous reader (before the
/// first step, after each step short of the verdict and at each pause inside a
/// transaction's scripts, the reader pausing between every two inputs) is
/// written, read back
/// and compared equal; a reader resumed from it with the rest of the bytes
/// answers `NotDetermined` or the definition's answer, where its verdict is
/// valid. Returns the number of cursors taken.
fn cursors_round_trip_and_resume(case: &Case, seed: u64, spends: bool) -> u64 {
    let expected = oracle(case);
    let bytes = case.bytes.as_slice();
    let mut reader = if spends {
        StreamVerifier::new(bytes, case.roots.clone(), None)
    } else {
        StreamVerifier::structure_only(bytes, case.roots.clone(), None)
    };
    let mut taken = 0u64;
    loop {
        let cursor = reader.cursor();
        let read_back = Cursor::from_binary(&cursor.to_binary()).unwrap_or_else(|e| {
            panic!(
                "a cursor does not read back ({e}) on {}",
                case.describe(seed)
            )
        });
        assert_eq!(
            read_back,
            cursor,
            "a cursor differs from its round trip on {}",
            case.describe(seed)
        );
        taken += 1;
        let rest = &case.bytes[cursor.offset() as usize..];
        let mut resumed = StreamVerifier::resume(cursor, rest, case.roots.clone());
        let verdict = loop {
            match resumed.step().expect("the source never fails") {
                Progress::Verdict(v) => break v,
                Progress::Stepped => {}
            }
        };
        if matches!(verdict, Verdict::Valid { .. }) {
            let answer = resumed.last_entry_spend();
            assert!(
                matches!(answer, LastEntrySpend::NotDetermined { .. }) || answer == expected,
                "a resumed reader answers {answer:?} where the definition answers \
                 {expected:?} on {}",
                case.describe(seed)
            );
        }
        match reader
            .step_until(&mut || true)
            .expect("the source never fails")
        {
            Timed::Progress(Progress::Verdict(_)) => return taken,
            Timed::Paused | Timed::Progress(Progress::Stepped) => {}
        }
    }
}

/// Each reader's answer on a case, `None` where it refuses the bundle.
async fn answers(case: &Case) -> [(&'static str, Option<LastEntrySpend>); 5] {
    [
        ("whole-buffer", whole(&case.bytes)),
        ("stream, structure", stream(&case.bytes, &case.roots, false)),
        ("stream, spends", stream(&case.bytes, &case.roots, true)),
        (
            "async stream, structure",
            stream_async(&case.bytes, &case.roots, false).await,
        ),
        (
            "async stream, spends",
            stream_async(&case.bytes, &case.roots, true).await,
        ),
    ]
}

/// The structure readers' answers on a directed case: each accepts it and
/// answers `expected`, which is the definition's answer.
async fn structure_readers_answer(case: &Case, expected: &LastEntrySpend) {
    assert_eq!(
        oracle(case),
        *expected,
        "the definition on {}",
        case.describe(0)
    );
    for (reader, answer) in answers(case).await {
        if reader.ends_with("spends") {
            if let Some(answer) = answer {
                assert_eq!(answer, *expected, "the {reader} reader");
            }
        } else {
            assert_eq!(answer.as_ref(), Some(expected), "the {reader} reader");
        }
    }
}

const REPEATED: LastEntrySpend = LastEntrySpend::NotDetermined {
    reason: LastEntryUndetermined::RepeatedLastEntry,
};

/// A copy of the last full transaction's txid held for a parent when the last
/// copy is read, and released after it, is a repeat; a later release of
/// another transaction's held copy does not undo it. T and U each spend their
/// own proven parent, written as a txid alone at the end; each is written raw
/// without an index (held) and then with its BUMP's index.
#[tokio::test]
async fn a_late_released_copy_of_another_txid_does_not_undo_a_repeat_1296() {
    let plan: Vec<Plan> = vec![
        (vec![], true),
        (vec![], true),
        (vec![(0, 0)], true),
        (vec![(1, 0)], true),
    ];
    let case = build(
        &plan,
        vec![
            (2, Form::Raw),
            (3, Form::Raw),
            (3, Form::RawProven),
            (2, Form::RawProven),
            (0, Form::TxidOnly),
            (1, Form::TxidOnly),
        ],
    );
    structure_readers_answer(&case, &REPEATED).await;
}

/// A txid-only entry of the last full transaction's own txid written AFTER it
/// is no repeat, even when the last copy is held for a parent until a later
/// txid-only entry releases it: nothing spends it.
#[tokio::test]
async fn a_trailing_txid_only_entry_of_a_held_last_copy_is_no_repeat_1296() {
    let plan: Vec<Plan> = vec![(vec![], true), (vec![(0, 0)], true)];
    let case = build(
        &plan,
        vec![(1, Form::Raw), (1, Form::TxidOnly), (0, Form::TxidOnly)],
    );
    structure_readers_answer(&case, &LastEntrySpend::NoUnprovenSpender).await;
}

/// A copy of the last full transaction held for a parent and released, by a
/// txid-only entry of that parent, after the last copy was read marks a late
/// repeat; a cursor taken at every position of such a bundle equals its own
/// round trip, and a reader resumed from it answers `NotDetermined`, never a
/// definite answer it cannot back.
#[test]
fn a_cursor_taken_after_a_late_repeat_equals_its_round_trip_1296() {
    let plan: Vec<Plan> = vec![(vec![], true), (vec![(0, 0)], true)];
    let case = build(
        &plan,
        vec![(1, Form::Raw), (1, Form::RawProven), (0, Form::TxidOnly)],
    );
    assert_eq!(oracle(&case), REPEATED, "{}", case.describe(0));
    assert_eq!(
        stream(&case.bytes, &case.roots, false),
        Some(REPEATED),
        "{}",
        case.describe(0)
    );
    let mut reader =
        StreamVerifier::structure_only(case.bytes.as_slice(), case.roots.clone(), None);
    while reader.step().unwrap() == Progress::Stepped {
        let cursor = reader.cursor();
        assert_eq!(
            Cursor::from_binary(&cursor.to_binary()).unwrap(),
            cursor,
            "a cursor at offset {} differs from its round trip",
            cursor.offset()
        );
        let rest = &case.bytes[cursor.offset() as usize..];
        let mut resumed = StreamVerifier::resume(cursor, rest, case.roots.clone());
        let verdict = loop {
            match resumed.step().unwrap() {
                Progress::Verdict(v) => break v,
                Progress::Stepped => {}
            }
        };
        assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
        assert!(
            matches!(
                resumed.last_entry_spend(),
                LastEntrySpend::NotDetermined { .. }
            ),
            "a resumed reader answers {:?}",
            resumed.last_entry_spend()
        );
    }
    for spends in [false, true] {
        assert!(cursors_round_trip_and_resume(&case, 0, spends) >= 3);
    }
}

/// The same late repeat, then an unproven transaction spending two outputs of
/// the repeated one: a cursor taken while the reading is paused between its
/// two inputs equals its own round trip.
#[test]
fn a_cursor_taken_in_a_pause_after_a_late_repeat_equals_its_round_trip_1296() {
    let plan: Vec<Plan> = vec![
        (vec![], true),
        (vec![(0, 0)], true),
        (vec![(1, 0), (1, 1)], false),
    ];
    let case = build(
        &plan,
        vec![
            (1, Form::Raw),
            (1, Form::RawProven),
            (0, Form::TxidOnly),
            (2, Form::Raw),
        ],
    );
    let mut reader = StreamVerifier::new(case.bytes.as_slice(), case.roots.clone(), None);
    let mut pauses = 0;
    let verdict = loop {
        match reader.step_until(&mut || true).unwrap() {
            Timed::Paused => {
                pauses += 1;
                let cursor = reader.cursor();
                assert_eq!(
                    Cursor::from_binary(&cursor.to_binary()).unwrap(),
                    cursor,
                    "a paused cursor differs from its round trip on {}",
                    case.describe(0)
                );
            }
            Timed::Progress(Progress::Verdict(v)) => break v,
            Timed::Progress(Progress::Stepped) => {}
        }
    };
    assert!(pauses > 0, "no pause on {}", case.describe(0));
    assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
    assert_eq!(reader.last_entry_spend(), oracle(&case));
    assert!(cursors_round_trip_and_resume(&case, 0, true) >= 5);
}

/// While a transaction's scripts are paused (`Timed::Paused`) it has not
/// folded, so its candidate names no folded transaction and the answer is
/// `NotDetermined(Resumed)`, whatever its spender or repeat; at the verdict the
/// answer is the definition's.
#[test]
fn a_reading_paused_inside_the_last_transaction_is_not_determined_1296() {
    // F proven; Y spends two of its outputs (so a pause between them); C
    // spends Y.
    let plan: Vec<Plan> = vec![
        (vec![], true),
        (vec![(0, 0), (0, 1)], true),
        (vec![(1, 0)], false),
    ];
    let shapes = [
        vec![(0, Form::RawProven), (1, Form::Raw)],
        vec![(0, Form::RawProven), (2, Form::Raw), (1, Form::Raw)],
        vec![(0, Form::RawProven), (1, Form::TxidOnly), (1, Form::Raw)],
    ];
    for entries in shapes {
        let case = build(&plan, entries);
        let mut reader = StreamVerifier::new(case.bytes.as_slice(), case.roots.clone(), None);
        let mut pauses = 0;
        let verdict = loop {
            match reader.step_until(&mut || true).unwrap() {
                Timed::Paused => {
                    pauses += 1;
                    assert_eq!(
                        reader.last_entry_spend(),
                        LastEntrySpend::NotDetermined {
                            reason: LastEntryUndetermined::Resumed
                        },
                        "paused on {}",
                        case.describe(0)
                    );
                }
                Timed::Progress(Progress::Verdict(v)) => break v,
                Timed::Progress(Progress::Stepped) => {}
            }
        };
        assert!(pauses > 0, "no pause on {}", case.describe(0));
        assert!(matches!(verdict, Verdict::Valid { .. }), "{verdict:?}");
        assert_eq!(
            reader.last_entry_spend(),
            oracle(&case),
            "{}",
            case.describe(0)
        );
    }
}

/// Every reader that accepts a generated bundle answers the definition's
/// answer; a case where a reader differs fails naming the bundle.
#[tokio::test]
async fn every_reader_that_accepts_a_generated_bundle_answers_the_definition_1296() {
    let mut rng = Rng(0x1296_1296_9E37_79B9);
    let mut accepted = 0u64;
    let mut seen: HashMap<&'static str, u64> = HashMap::new();
    let mut by_reader: HashMap<&'static str, u64> = HashMap::new();
    let mut cursors = 0u64;
    for seed in 0..CASES {
        let case = generate(&mut rng);
        let expected = oracle(&case);
        let answers = answers(&case).await;
        let mut any = false;
        for (reader, answer) in &answers {
            if let Some(answer) = answer {
                any = true;
                *by_reader.entry(reader).or_default() += 1;
                assert_eq!(
                    *answer,
                    expected,
                    "the {reader} reader differs from the definition on {}",
                    case.describe(seed)
                );
            }
        }
        // A cursor at every position reads back equal, and a resumed reader
        // answers `NotDetermined` or the definition's answer.
        cursors += cursors_round_trip_and_resume(&case, seed, false);
        cursors += cursors_round_trip_and_resume(&case, seed, true);
        // The two structure readers accept the same bundles.
        assert_eq!(
            answers[0].1.is_some(),
            answers[1].1.is_some(),
            "the whole-buffer and structure stream readers part on acceptance: {}",
            case.describe(seed)
        );
        if any {
            accepted += 1;
            let class = match expected {
                LastEntrySpend::NoUnprovenSpender => "no unproven spender",
                LastEntrySpend::UnprovenSpender { .. } => "unproven spender",
                LastEntrySpend::NoTransaction => "no transaction",
                LastEntrySpend::NotDetermined { .. } => "repeated",
                _ => "other",
            };
            *seen.entry(class).or_default() += 1;
        }
    }
    // The property is not vacuous: many bundles are accepted, each answer
    // among them.
    eprintln!(
        "{accepted} of {CASES} bundles accepted; answers {seen:?}; readers {by_reader:?}; \
         {cursors} cursors round-tripped and resumed"
    );
    assert!(cursors >= 2 * CASES, "only {cursors} cursors taken");
    assert!(accepted >= 8_000, "only {accepted} bundles accepted");
    for (reader, count) in &by_reader {
        assert!(*count >= 1_000, "the {reader} reader accepts only {count}");
    }
    assert_eq!(
        by_reader.len(),
        5,
        "a reader accepted nothing: {by_reader:?}"
    );
    for class in [
        "no unproven spender",
        "unproven spender",
        "no transaction",
        "repeated",
    ] {
        assert!(
            seen.get(class).copied().unwrap_or(0) >= 100,
            "too few accepted bundles answer {class}: {seen:?}"
        );
    }
}
