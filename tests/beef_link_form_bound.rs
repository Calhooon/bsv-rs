//! The opt-in whole-form link bound: a caller can cap the heap the WHOLE linked
//! form holds (every link counted, a distinct parent included) at the link
//! doors, OFF BY DEFAULT (bsv-rs #749).
//!
//! The two shared-parent bounds [`BeefLinkLimits`] already carry charge only what
//! a repeated parent re-materializes; the full links (one per distinct parent)
//! are the BEEF's own bytes and go uncounted. The opt-in
//! [`BeefLinkLimits::max_linked_form_heap_bytes`] weighs every link and refuses a
//! form that would hold past the caller's figure. With it unset every door
//! behaves exactly as before, and no bundle that links today is refused.
//!
//! The fixtures are built by this crate's own writer and reader, so they cannot
//! drift from the wire format, and are sized only to what each test needs.
#![cfg(feature = "overlay")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::overlay::{Historian, HistorianConfig, InterpreterFn, SyncHistorian};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, BeefLinkBudget, BeefLinkLimits, MerklePath, MerklePathLeaf, Transaction,
    TransactionInput, TransactionOutput,
};
use bsv_rs::Error;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).expect("OP_TRUE")
}

/// A BEEF of a coinbase-proven source and a chain of `n` distinct unproven
/// parents, each spending the one below it. Returns the bytes and the chain-top
/// txid (the subject whose ancestry the whole chain is). Built by this crate's
/// own writer.
fn chain_beef(n: u32) -> (Vec<u8>, String) {
    let mut source = Transaction::new();
    source
        .add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
        .unwrap();
    source
        .add_output(TransactionOutput::new(1000, op_true()))
        .unwrap();
    let src_id = source.id();

    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        src_id.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(source.to_binary(), Some(bump))
        .expect("the source is one transaction");

    let mut prev = src_id;
    let mut top = prev.clone();
    for _ in 0..n {
        let mut t = Transaction::new();
        t.add_input(TransactionInput::new(prev.parse().unwrap(), 0))
            .unwrap();
        t.add_output(TransactionOutput::new(1, op_true())).unwrap();
        let id = t.id();
        beef.merge_raw_tx(t.to_binary(), None)
            .expect("each chain link is one transaction");
        prev = id.clone();
        top = id;
    }
    (beef.to_binary().expect("the BEEF is writable"), top)
}

/// The smallest form ceiling under which `find_atomic_transaction_limited` links
/// the subject: the figure the meter accumulates for the whole form.
fn figure(beef: &Beef, subject: &str) -> u64 {
    let links = |ceiling: u64| {
        let limits = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(ceiling));
        matches!(
            beef.find_atomic_transaction_limited(subject.parse().unwrap(), &limits),
            Ok(Some(_))
        )
    };
    let (mut lo, mut hi) = (0u64, 1u64);
    while !links(hi) {
        hi = hi.saturating_mul(2);
    }
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if links(mid) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    hi
}

/// A ceiling below a multi-link form's figure, so the chain crosses it early.
const SMALL_CEILING: u64 = 8 * 1024;

fn capped() -> BeefLinkLimits {
    BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(SMALL_CEILING))
}

#[test]
fn a_deep_chain_of_distinct_parents_is_refused_under_the_form_ceiling_at_from_beef() {
    let (bytes, subject) = chain_beef(60);
    let err = Transaction::from_beef_with_limits(&bytes, Some(subject.parse().unwrap()), &capped())
        .expect_err("a deep chain of distinct parents holds past the form ceiling");
    assert!(
        matches!(err, Error::BeefResourceLimit(_)),
        "the refusal is a resource limit of its own class, not {err:?}"
    );
}

#[test]
fn a_deep_chain_is_refused_under_the_form_ceiling_at_find_atomic_transaction() {
    let (bytes, subject) = chain_beef(60);
    let beef = Beef::from_binary(&bytes).expect("parses");
    let err = beef
        .find_atomic_transaction_limited(subject.parse().unwrap(), &capped())
        .expect_err("linking holds past the form ceiling");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

#[test]
fn a_deep_chain_is_refused_under_the_form_ceiling_at_from_atomic_beef() {
    let (bytes, subject) = chain_beef(60);
    // Build an atomic BEEF of the linked subject with this crate's own writer.
    let linked =
        Transaction::from_beef(&bytes, Some(subject.parse().unwrap())).expect("links unbounded");
    let atomic = linked.to_atomic_beef(true).expect("atomic BEEF writes");
    let err = Transaction::from_atomic_beef_with_limits(&atomic, &capped())
        .expect_err("linking the atomic form holds past the ceiling");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

#[test]
fn a_further_spend_on_top_of_a_deep_chain_is_refused_under_the_form_ceiling() {
    // A further unproven transaction spending the chain top: the walk descends
    // the whole chain, and the form ceiling refuses it as it refuses the chain.
    let (bytes, top) = chain_beef(60);
    let mut beef = Beef::from_binary(&bytes).expect("parses");
    let mut spender = Transaction::new();
    spender
        .add_input(TransactionInput::new(top.parse().unwrap(), 0))
        .unwrap();
    spender
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let sid = spender.id();
    beef.merge_raw_tx(spender.to_binary(), None)
        .expect("the spender is one transaction");
    let err = beef
        .find_atomic_transaction_limited(sid.parse().unwrap(), &capped())
        .expect_err("the deeper form holds past the ceiling");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

#[test]
fn with_the_form_ceiling_unset_every_door_links_the_deep_chain_unchanged() {
    fn depth(t: &Transaction) -> usize {
        1 + t
            .inputs()
            .iter()
            .filter_map(|i| i.source_transaction.as_deref())
            .map(depth)
            .sum::<usize>()
    }

    let (bytes, subject) = chain_beef(60);

    // The plain door links the deep chain (the form bound is off by default).
    let plain = Transaction::from_beef(&bytes, Some(subject.parse().unwrap())).expect("links");

    // The limited door with the default limits (form ceiling unset) links the
    // SAME form: same id, same ancestry depth.
    let defaulted = Transaction::from_beef_with_limits(
        &bytes,
        Some(subject.parse().unwrap()),
        &BeefLinkLimits::default(),
    )
    .expect("links under default limits");

    assert_eq!(plain.id(), defaulted.id(), "the linked subject is the same");
    assert_eq!(
        depth(&plain),
        61,
        "the whole distinct-parent chain is linked"
    );
    assert_eq!(
        depth(&plain),
        depth(&defaulted),
        "the linked form is equal with the ceiling unset"
    );

    // find_atomic_transaction (default limits) links it too.
    let beef = Beef::from_binary(&bytes).expect("parses");
    let via_beef = beef
        .find_atomic_transaction(subject.parse().unwrap())
        .expect("within the link bound")
        .expect("links");
    assert_eq!(via_beef.id(), plain.id());
    assert_eq!(depth(&via_beef), 61);
    assert_eq!(
        plain.to_beef(false).unwrap(),
        defaulted.to_beef(false).unwrap(),
        "the linked form writes the same bytes"
    );
}

#[test]
fn an_honest_bundle_links_under_a_form_ceiling_above_its_linked_form() {
    // A short honest chain links when the ceiling sits above its linked form.
    let (bytes, subject) = chain_beef(3);
    let generous = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(1024 * 1024));
    let tx = Transaction::from_beef_with_limits(&bytes, Some(subject.parse().unwrap()), &generous)
        .expect("an honest bundle under a generous ceiling links");
    assert_eq!(tx.id(), subject);
}

#[test]
fn the_form_ceiling_admits_at_the_figure_and_refuses_one_byte_below() {
    let (bytes, subject) = chain_beef(30);
    let beef = Beef::from_binary(&bytes).expect("parses");
    let f = figure(&beef, &subject);
    assert!(f > 0, "the figure is positive");

    let at = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(f));
    assert!(
        matches!(
            beef.find_atomic_transaction_limited(subject.parse().unwrap(), &at),
            Ok(Some(_))
        ),
        "a form ceiling at the figure admits the form"
    );

    let below = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(f - 1));
    let err = beef
        .find_atomic_transaction_limited(subject.parse().unwrap(), &below)
        .expect_err("a ceiling one byte below the figure refuses, before the allocation");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

fn sync_interpreter() -> SyncHistorian<u32, ()> {
    SyncHistorian::<u32, ()>::new(|_tx, idx, _ctx| Some(idx))
}

#[test]
fn the_historian_with_a_form_ceiling_refuses_a_deep_chain() {
    let (bytes, subject) = chain_beef(60);
    let historian = sync_interpreter().with_link_limits(capped());
    let err = historian
        .build_history_from_beef(&bytes, Some(subject.parse().unwrap()), None)
        .expect_err("the Historian's bounded link refuses the deep chain");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

#[test]
fn the_historian_without_a_form_ceiling_builds_history_as_before() {
    let (bytes, subject) = chain_beef(5);

    // Without a ceiling the Historian links with the default limits and walks the
    // ancestry, exactly as a caller that links via from_beef then build_history.
    let historian = sync_interpreter();
    let got = historian
        .build_history_from_beef(&bytes, Some(subject.parse().unwrap()), None)
        .expect("links and walks under default limits");

    let linked = Transaction::from_beef(&bytes, Some(subject.parse().unwrap())).expect("links");
    let want = sync_interpreter().build_history(&linked, None);
    assert_eq!(got, want, "the byte-taking door walks the same history");
    assert!(!got.is_empty(), "the chain has outputs to interpret");
}

#[tokio::test]
async fn the_async_historian_with_a_form_ceiling_refuses_a_deep_chain() {
    let (bytes, subject) = chain_beef(60);
    let interpreter: InterpreterFn<u32, ()> =
        Box::new(|_tx, idx, _ctx| Box::pin(async move { Some(idx) }));
    let historian =
        Historian::new(interpreter, HistorianConfig::default()).with_link_limits(capped());
    let err = historian
        .build_history_from_beef(&bytes, Some(subject.parse().unwrap()), None)
        .await
        .expect_err("the async Historian's bounded link refuses the deep chain");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

// --- The budget doors carry the form ceiling too (bsv-rs #749 fold) ---
// The shared-parent byte and heap bounds leave the full links (one per distinct
// parent) uncounted; a form ceiling on the budget counts them too, per link and
// across a shared pool.

#[test]
fn a_per_link_budget_with_a_form_ceiling_refuses_a_deep_chain() {
    let (bytes, subject) = chain_beef(60);
    let budget = BeefLinkBudget::per_link().with_max_linked_form_heap_bytes(Some(SMALL_CEILING));
    let err = Transaction::from_beef_with_budget(&bytes, Some(subject.parse().unwrap()), &budget)
        .expect_err("a per-link budget's form ceiling refuses the deep distinct-parent chain");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

#[test]
fn a_shared_budget_with_a_form_ceiling_refuses_a_deep_chain() {
    let (bytes, subject) = chain_beef(60);
    let budget = BeefLinkBudget::shared(64 * 1024 * 1024)
        .with_max_linked_form_heap_bytes(Some(SMALL_CEILING));
    let err = Transaction::from_beef_with_budget(&bytes, Some(subject.parse().unwrap()), &budget)
        .expect_err("a shared budget's per-link form ceiling refuses the deep chain");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

#[test]
fn a_form_refusal_on_a_shared_budget_returns_the_pool_whole_749() {
    let (bytes, subject) = chain_beef(60);
    let pool = 64 * 1024 * 1024;
    let budget = BeefLinkBudget::shared(pool).with_max_linked_form_heap_bytes(Some(SMALL_CEILING));
    let err = Transaction::from_beef_with_budget(&bytes, Some(subject.parse().unwrap()), &budget)
        .expect_err("the per-link form ceiling refuses the deep chain");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
    assert_eq!(
        budget.remaining(),
        Some(pool),
        "a refused link holds no share of the shared pool"
    );

    // A shared-proof form draws heap from the pool (each proven parent's BUMP
    // clone) before the form ceiling refuses it: the refusal returns that draw.
    let (bytes, subject) = shared_proof_beef(8);
    let f = figure(&Beef::from_binary(&bytes).expect("parses"), &subject);
    let budget = BeefLinkBudget::shared(pool).with_max_linked_form_heap_bytes(Some(f / 2));
    let err = Transaction::from_beef_with_budget(&bytes, Some(subject.parse().unwrap()), &budget)
        .expect_err("the per-link form ceiling refuses the shared-proof form");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
    assert_eq!(
        budget.remaining(),
        Some(pool),
        "the heap a refused link drew is returned to the pool whole"
    );
}

#[test]
fn a_budget_without_a_form_ceiling_links_the_deep_chain_as_before() {
    let (bytes, subject) = chain_beef(60);
    for budget in [
        BeefLinkBudget::per_link(),
        BeefLinkBudget::shared(256 * 1024 * 1024),
        BeefLinkBudget::unbounded(),
    ] {
        let linked =
            Transaction::from_beef_with_budget(&bytes, Some(subject.parse().unwrap()), &budget)
                .expect("a budget with no form ceiling links the deep distinct-parent chain");
        assert_eq!(linked.transaction().id(), subject);
    }
}

// --- The repeat stub's whole-node heap is counted in the form figure
// (bsv-rs #749 fold; the hunk no shipped test pinned) ---

#[test]
fn a_repeat_input_adds_its_stub_heap_to_the_form_figure() {
    // A parent with one large output spent by N inputs of the subject: each
    // repeat input re-materialises a stub carrying that output, so the whole
    // form's heap figure with two inputs must exceed the one-input figure by
    // about the stub's node heap. A dropped repeat-stub form charge
    // (node_form_heap on the stub) would leave them near equal.
    fn beef_with(inputs: usize) -> (Vec<u8>, String) {
        let mut source = Transaction::new();
        source
            .add_input(TransactionInput::new("22".repeat(32).parse().unwrap(), 0))
            .unwrap();
        source
            .add_output(TransactionOutput::new(1000, op_true()))
            .unwrap();
        let src_id = source.id();
        let mut beef = Beef::new();
        let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
            src_id.parse().unwrap(),
            800_000,
        ));
        beef.merge_raw_tx(source.to_binary(), Some(bump)).unwrap();
        let big = LockingScript::from_binary(&vec![0x51u8; 200_000]).unwrap();
        let mut parent = Transaction::new();
        parent
            .add_input(TransactionInput::new(src_id.parse().unwrap(), 0))
            .unwrap();
        parent.add_output(TransactionOutput::new(1, big)).unwrap();
        let pid = parent.id();
        beef.merge_raw_tx(parent.to_binary(), None).unwrap();
        let mut s = Transaction::new();
        for _ in 0..inputs {
            s.add_input(TransactionInput::new(pid.parse().unwrap(), 0))
                .unwrap();
        }
        s.add_output(TransactionOutput::new(1, op_true())).unwrap();
        let sid = s.id();
        beef.merge_raw_tx(s.to_binary(), None).unwrap();
        (beef.to_binary().unwrap(), sid)
    }
    let (b1, s1) = beef_with(1);
    let (b2, s2) = beef_with(2);
    let f1 = figure(&Beef::from_binary(&b1).unwrap(), &s1);
    let f2 = figure(&Beef::from_binary(&b2).unwrap(), &s2);
    assert!(
        f2 >= f1 + 200_000,
        "a repeat input must add its stub's heap to the form figure: f1={f1} f2={f2}"
    );
}

// --- The `>` boundary of the form charge, pinned independently of `figure()`
// (bsv-rs #749 fold; the missed `>` -> `>=` mutant) ---

#[test]
fn the_form_charge_admits_at_the_exact_figure_and_refuses_one_byte_below() {
    use std::mem::size_of;
    // A BEEF of one unproven subject whose single input spends a txid not in the
    // BEEF, so the walk charges the subject alone: its form figure is
    // node_form_heap(subject, 0), computable here from the public type sizes and
    // the subject's wire length WITHOUT calling the door, so the `>` boundary is
    // pinned independently of figure() (which recomputes the boundary through the
    // same door and so passes under both `>` and `>=`).
    let mut subject = Transaction::new();
    subject
        .add_input(TransactionInput::new("aa".repeat(32).parse().unwrap(), 0))
        .unwrap();
    subject
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let sid = subject.id();
    let mut beef = Beef::new();
    beef.merge_raw_tx(subject.to_binary(), None).unwrap();
    let parsed = Beef::from_binary(&beef.to_binary().unwrap()).unwrap();

    // node_form_heap(subject, 0): the struct backings of the transaction and its
    // one input and one output (the input's source txid inline in its struct
    // since #845, a `Txid`, where a 64-character `String` on the heap was
    // charged 64 more until then), twice the wire length and 64 for the txid
    // hex cache; no proof.
    let wire = subject.to_binary().len() as u64;
    // The input's struct is charged less its held `source_output`, which a
    // re-materialized node never carries (#1180; `stub_struct_heap`).
    let struct_heap = (size_of::<Transaction>() + size_of::<TransactionInput>()
        - size_of::<Option<TransactionOutput>>()
        + size_of::<TransactionOutput>()) as u64;
    let form_used = struct_heap + wire * 2 + 64;

    // At a ceiling exactly equal to the figure the form is admitted (the check is
    // `form_used > ceiling`, false at equality); a `>=` mutant would refuse here.
    let at = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(form_used));
    assert!(
        matches!(
            parsed.find_atomic_transaction_limited(sid.parse().unwrap(), &at),
            Ok(Some(_))
        ),
        "a ceiling at the exact form figure {form_used} admits the form"
    );
    // One byte below the figure refuses.
    let below = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(form_used - 1));
    let err = parsed
        .find_atomic_transaction_limited(sid.parse().unwrap(), &below)
        .expect_err("a ceiling one byte below the exact figure refuses");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

// --- The form ceiling's edge on a shared budget (#705: the complete mutation
// run's survivors at the shared meter's form comparison) ---

#[test]
fn a_shared_budget_admits_a_form_at_its_ceiling_and_refuses_one_byte_below_705() {
    // The figure is read through the per-link door, whose own edge the test
    // above pins without the door; the shared budget's per-link ceiling is
    // then held to the same figure.
    let (bytes, subject) = chain_beef(5);
    let subject_txid = subject.parse().unwrap();
    let f = figure(&Beef::from_binary(&bytes).expect("parses"), &subject);
    let pool = 64 * 1024 * 1024;
    let shared =
        |ceiling: u64| BeefLinkBudget::shared(pool).with_max_linked_form_heap_bytes(Some(ceiling));

    let at = shared(f);
    let linked = Transaction::from_beef_with_budget(&bytes, Some(subject_txid), &at)
        .expect("a form at exactly the ceiling is admitted on a shared budget");
    assert_eq!(linked.id(), subject);
    drop(linked);
    // A ceiling well above the form admits it too: the form is refused past
    // its ceiling, never under it.
    let above = shared(f * 2);
    let linked = Transaction::from_beef_with_budget(&bytes, Some(subject_txid), &above)
        .expect("a form under its ceiling is admitted on a shared budget");
    assert_eq!(linked.id(), subject);
    drop(linked);

    let below = shared(f - 1);
    let err = Transaction::from_beef_with_budget(&bytes, Some(subject_txid), &below)
        .expect_err("a ceiling one byte below the form refuses it");
    assert!(
        matches!(&err, Error::BeefResourceLimit(m) if m.contains("whole linked form")),
        "{err:?}"
    );
}

// --- The ceiling edges (bsv-rs #749 fold) ---

#[test]
fn a_form_ceiling_of_zero_refuses_even_a_trivial_link() {
    let (bytes, subject) = chain_beef(1);
    let zero = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(0));
    let err = Transaction::from_beef_with_limits(&bytes, Some(subject.parse().unwrap()), &zero)
        .expect_err("a ceiling of zero refuses every link, the subject's own node included");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");
}

#[test]
fn a_form_ceiling_of_u64_max_links_as_unbounded() {
    let (bytes, subject) = chain_beef(60);
    let max = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(u64::MAX));
    let tx = Transaction::from_beef_with_limits(&bytes, Some(subject.parse().unwrap()), &max)
        .expect("a ceiling of u64::MAX never refuses (the running figure saturates below it)");
    assert_eq!(tx.id(), subject);
}

// --- A form carrying a shared proof is weighed and refused (bsv-rs #749 fold) ---

/// A BEEF whose `parents` distinct transactions are all proven by ONE BUMP
/// (each at its level 0), with an unproven subject spending output 0 of every
/// one of them. The linked form holds each proven parent carrying a clone of the
/// shared BUMP, so the form charge weighs the proof each proven node holds.
fn shared_proof_beef(parents: usize) -> (Vec<u8>, String) {
    shared_parents_beef(parents, true)
}

/// As [`shared_proof_beef`], with the parents merged unproven when `proven` is
/// false: the same transactions, so the two forms differ by the proofs alone.
fn shared_parents_beef(parents: usize, proven: bool) -> (Vec<u8>, String) {
    assert!(parents.is_power_of_two());
    let parents: Vec<Transaction> = (0..parents)
        .map(|i| {
            let mut p = Transaction::new();
            let mut input = TransactionInput::new(format!("{:064x}", i + 1).parse().unwrap(), 0);
            input.unlocking_script = Some(UnlockingScript::new());
            p.inputs_mut().push(input);
            p.outputs_mut()
                .push(TransactionOutput::new(1000, op_true()));
            p
        })
        .collect();
    let leaves: Vec<MerklePathLeaf> = parents
        .iter()
        .enumerate()
        .map(|(i, p)| MerklePathLeaf::new_txid(i as u64, p.txid()))
        .collect();
    let height = parents.len().trailing_zeros() as usize;
    let mut path = vec![leaves];
    for _ in 1..height {
        path.push(Vec::new());
    }
    let bump = MerklePath::new(800_000, path).expect("one BUMP proving every parent");
    let mut beef = Beef::new();
    let bump_index = proven.then(|| beef.merge_bump(bump));
    for p in &parents {
        beef.merge_raw_tx(p.to_binary(), bump_index).unwrap();
    }
    let mut subject = Transaction::new();
    for p in &parents {
        subject
            .add_input(TransactionInput::new(p.txid(), 0))
            .unwrap();
    }
    subject
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let sid = subject.id();
    beef.merge_raw_tx(subject.to_binary(), None).unwrap();
    (beef.to_binary().unwrap(), sid)
}

#[test]
fn a_shared_proof_form_is_refused_under_a_ceiling_below_it() {
    let (bytes, subject) = shared_proof_beef(8);
    let beef = Beef::from_binary(&bytes).expect("parses");
    // The form holds eight proven parents, each carrying a clone of the shared
    // BUMP; its figure counts the proof each holds. A ceiling below the figure
    // refuses it.
    let f = figure(&beef, &subject);
    assert!(f > 0, "the shared-proof form has a positive figure");
    // The same parents unproven: the two figures differ by the proofs alone, so
    // each of the eight proven parents' form charge carries the eight-leaf BUMP.
    let (plain_bytes, plain_subject) = shared_parents_beef(8, false);
    assert_eq!(
        plain_subject, subject,
        "the same subject over the same parents"
    );
    let unproven = figure(&Beef::from_binary(&plain_bytes).expect("parses"), &subject);
    // A leaf's charge is its struct: since #843 it owns no buffer (its hash
    // was a 64-character text on the heap until then).
    let leaf = std::mem::size_of::<MerklePathLeaf>() as u64;
    assert!(
        f >= unproven + 8 * 8 * leaf,
        "each of the eight proven parents' form charge carries the eight-leaf shared BUMP: \
         f={f}, unproven={unproven}"
    );
    assert!(
        f < unproven + 8 * 8 * leaf * 2,
        "the charge is the struct per leaf, not twice it: f={f}, unproven={unproven}"
    );
    let ceiling = BeefLinkLimits::default().with_max_linked_form_heap_bytes(Some(f / 2));
    let err = beef
        .find_atomic_transaction_limited(subject.parse().unwrap(), &ceiling)
        .expect_err("a shared-proof form holds past a ceiling below its figure");
    assert!(matches!(err, Error::BeefResourceLimit(_)), "{err:?}");

    // With the ceiling unset the same shared-proof bundle links.
    let linked = beef
        .find_atomic_transaction_limited(subject.parse().unwrap(), &BeefLinkLimits::default())
        .expect("links with the form ceiling unset")
        .expect("the subject is in the BEEF");
    assert_eq!(linked.id(), subject);
}
