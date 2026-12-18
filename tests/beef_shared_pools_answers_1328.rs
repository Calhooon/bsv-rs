//! The shared link pool and the shared parse pool answer as they did before
//! their one reservation step was written once (#1328).
//!
//! A link of a BEEF whose child names one parent many times, and the parse
//! readers (`Beef`, `Transaction`, `MerklePath`) over bytes this crate's own
//! writer made, are run against a shared pool at every size around the edge
//! each needs (none, one byte short, exact, one over, and twice that for two
//! links held at once); each answer (the subject linked, or the refusal's
//! variant and words with the bytes it names) and the pool's remaining bytes
//! after each step and after each drop are written as a line, and the lines
//! are hashed. Every figure of a line is written by name (an edge, or the
//! pool's room when the last take does not fit) and no number of the words
//! is touched, so one digest holds on every target; the figures' values are
//! the target's struct sizes, pinned on the targets of 64 bits. The digests
//! were taken on the code before the change, so a refusal's words, an edge
//! that moves by a byte or a share not returned turns the test red.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code

use bsv_rs::primitives::{sha256, to_hex};
use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{
    Beef, BeefLinkBudget, BeefParseBudget, LinkedTransaction, MerklePath, Transaction,
    TransactionInput, TransactionOutput, Txid,
};
use bsv_rs::Result;

fn op_true() -> LockingScript {
    LockingScript::from_binary(&[0x51]).unwrap()
}

/// A proven parent of `outputs` outputs and a child of as many inputs naming
/// it, in one BEEF: the shape whose link re-materializes the parent per input.
fn shared_parent_beef(outputs: u32) -> (Beef, Txid, Transaction) {
    let mut parent = Transaction::new();
    let mut first = TransactionInput::new("22".repeat(32).parse().unwrap(), 0);
    first.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
    parent.add_input(first).unwrap();
    for _ in 0..outputs {
        parent
            .add_output(TransactionOutput::new(1, op_true()))
            .unwrap();
    }
    parent.merkle_path = Some(MerklePath::from_coinbase_txid(parent.txid(), 800_000));
    let mut child = Transaction::new();
    for index in 0..outputs {
        let mut input = TransactionInput::new(parent.txid(), index);
        input.source_transaction = Some(Box::new(parent.clone()));
        input.unlocking_script = Some(UnlockingScript::from_binary(&[0x51]).unwrap());
        child.add_input(input).unwrap();
    }
    child
        .add_output(TransactionOutput::new(1, op_true()))
        .unwrap();
    let beef = Beef::from_binary(&child.to_beef(false).unwrap()).unwrap();
    (beef, child.txid(), parent)
}

/// The figures of one subject's lines written by name, so one digest holds on
/// every target: the bytes a pool is charged are the target's `size_of`, the
/// edges they draw are not.
struct Figures {
    /// What the subject takes from a pool that can hold it.
    need: u64,
    /// The one figure of its lines that is no edge: the pool's room when the
    /// subject's last take does not fit (less than `need - 1` by that take).
    room: Option<u64>,
}

impl Figures {
    /// `n` as the edge it is (`0`, `need` or twice `need`, and one either
    /// side), else as the subject's room, which must be one figure.
    fn name(&mut self, n: u64) -> String {
        for k in 0..3u64 {
            let base = k * self.need;
            for (d, at) in [
                ("-1", base.checked_sub(1)),
                ("", Some(base)),
                ("+1", base.checked_add(1)),
            ] {
                if at == Some(n) {
                    return format!("<{k}n{d}>");
                }
            }
        }
        assert!(
            *self.room.get_or_insert(n) == n,
            "two figures that are no edge: {n} and {:?}",
            self.room
        );
        "<room>".to_string()
    }

    fn remaining(&mut self, remaining: Option<u64>) -> String {
        match remaining {
            Some(n) => format!("Some({})", self.name(n)),
            None => "None".to_string(),
        }
    }

    /// The subject's answer: `ok` and what `ok` writes, or `err`, the
    /// refusal's variant and its words with the figures of `(A of C)` (the
    /// pool's available bytes of its capacity) named; no other number of the
    /// words is touched.
    fn answer<T>(&mut self, result: &Result<T>, ok: impl Fn(&T) -> String) -> String {
        let error = match result {
            Ok(value) => return format!("ok {}", ok(value)),
            Err(error) => format!("{error:?}"),
        };
        let mut out = String::from("err ");
        let mut rest = error.as_str();
        while let Some(at) = rest.find('(') {
            out.push_str(&rest[..=at]);
            rest = &rest[at + 1..];
            let figures = rest.find(')').and_then(|end| {
                let (available, capacity) = rest[..end].split_once(" of ")?;
                Some((available.parse().ok()?, capacity.parse().ok()?, end))
            });
            if let Some((available, capacity, end)) = figures {
                let available = self.name(available);
                out.push_str(&format!("{available} of {}", self.name(capacity)));
                rest = &rest[end..];
            }
        }
        out.push_str(rest);
        out
    }
}

fn digest(lines: &[String]) -> String {
    to_hex(&sha256(lines.join("\n").as_bytes()))
}

#[test]
fn the_shared_link_pool_answers_as_before_its_reservation_was_shared_1328() {
    let (beef, subject, _) = shared_parent_beef(6);
    // What one link takes from a pool that can hold it.
    let probe = BeefLinkBudget::shared(u64::MAX);
    let held = beef.find_atomic_transaction_with_budget(subject, &probe);
    let need = u64::MAX - probe.remaining().unwrap();
    drop(held);
    assert!(need > 0, "the link takes nothing from the pool");
    assert_eq!(probe.remaining(), Some(u64::MAX), "a share is not returned");
    let mut figures = Figures { need, room: None };
    let mut out = Vec::new();
    for total in [
        0,
        1,
        need - 1,
        need,
        need + 1,
        2 * need - 1,
        2 * need,
        2 * need + 1,
    ] {
        let pool = BeefLinkBudget::shared(total);
        let clone = pool.clone();
        let first = beef.find_atomic_transaction_with_budget(subject, &pool);
        let linked =
            |tx: &Option<LinkedTransaction>| format!("{:?}", tx.as_ref().map(|tx| tx.id()));
        let at = figures.name(total);
        out.push(format!(
            "{at} first {} remaining {}",
            figures.answer(&first, linked),
            figures.remaining(pool.remaining())
        ));
        let second = beef.find_atomic_transaction_with_budget(subject, &clone);
        out.push(format!(
            "{at} second {} remaining {}",
            figures.answer(&second, linked),
            figures.remaining(clone.remaining())
        ));
        drop(first);
        out.push(format!(
            "{at} first dropped {}",
            figures.remaining(pool.remaining())
        ));
        drop(second);
        out.push(format!(
            "{at} both dropped {}",
            figures.remaining(pool.remaining())
        ));
        assert_eq!(pool.remaining(), Some(total), "a share is not returned");
    }
    // The lines name the figures, not their values; the values are the
    // weights of this target's structs, pinned where the suite runs most.
    let room = figures.room.expect("no refusal left the pool a room");
    assert!(room < need - 1, "the room is past the edge");
    #[cfg(target_pointer_width = "64")]
    assert_eq!(
        (need, room),
        (6576, 1295),
        "one link's take from the pool moved"
    );
    let refusals = out.iter().filter(|line| line.contains("err ")).count();
    assert!(refusals == 9, "not the refusals of the edges: {out:#?}");
    assert_eq!(
        (out.len(), digest(&out).as_str()),
        (
            32,
            "52c61b1a69428e5244a4f53bd1f575a517f9f9a2cebfc0679724223add1370f8"
        ),
        "the shared link pool's answer moved (one link takes {need} bytes): {out:#?}"
    );
}

/// The smallest shared pool `read` passes under, by bisection over `0..=hi`.
fn least_pool(hi: u64, read: &dyn Fn(&BeefParseBudget) -> bool) -> u64 {
    let (mut lo, mut hi) = (0u64, hi);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if read(&BeefParseBudget::shared(mid)) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

#[test]
fn the_shared_parse_pool_answers_as_before_its_reservation_was_shared_1328() {
    type Reader<'a> = (
        &'a str,
        Box<dyn Fn(&BeefParseBudget) -> Result<String> + 'a>,
    );
    let (mut beef, _, parent) = shared_parent_beef(40);
    let beef_bytes = beef.to_binary().unwrap();
    let tx_bytes = parent.to_binary();
    let bump_bytes = parent.merkle_path.as_ref().unwrap().to_binary().unwrap();
    let readers: Vec<Reader<'_>> = vec![
        (
            "beef",
            Box::new(|budget| {
                Beef::from_binary_with_parse_budget(&beef_bytes, budget)
                    .map(|beef| format!("{}", beef.txs().len()))
            }),
        ),
        (
            "transaction",
            Box::new(|budget| {
                Transaction::from_binary_with_parse_budget(&tx_bytes, budget).map(|tx| tx.id())
            }),
        ),
        (
            "bump",
            Box::new(|budget| {
                MerklePath::from_binary_with_parse_budget(&bump_bytes, budget)
                    .map(|path| path.block_height.to_string())
            }),
        ),
    ];
    let mut out = Vec::new();
    let mut needs = Vec::new();
    for (name, read) in &readers {
        let need = least_pool(1 << 32, &|budget| read(budget).is_ok());
        assert!(need > 0, "{name}: the parse takes nothing from the pool");
        let mut figures = Figures { need, room: None };
        for total in [0, 1, need - 1, need, need + 1] {
            let pool = BeefParseBudget::shared(total);
            let result = read(&pool);
            out.push(format!(
                "{name} {} {} remaining {}",
                figures.name(total),
                figures.answer(&result, Clone::clone),
                figures.remaining(pool.remaining())
            ));
            assert_eq!(
                pool.remaining(),
                Some(total),
                "a parse's share is not returned"
            );
        }
        assert!(
            figures.room.is_none_or(|room| room < need - 1),
            "{name}: the room is past the edge"
        );
        needs.push((need, figures.room));
    }
    let refusals = out.iter().filter(|line| line.contains("err ")).count();
    assert!(refusals == 9, "not three refusals a reader: {out:#?}");
    // as the link's figures: the values, on the targets of 64 bits
    if cfg!(target_pointer_width = "64") {
        assert_eq!(
            needs,
            [(26120, Some(18615)), (7072, None), (520, None)],
            "a parse's take from the pool moved"
        );
    }
    assert_eq!(
        (out.len(), digest(&out).as_str()),
        (
            15,
            "8f5d1d14e1b71fc42b86cb81aead165c8d8fabade7336812b95c3e6ee8f953f4"
        ),
        "the shared parse pool's answer moved: {out:#?}"
    );
}
