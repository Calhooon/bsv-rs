//! The streaming readers' element memory bound (#91), for the targets that
//! read a BEEF by the stream: a small budget drawn from the input, so a decline is
//! reached, and the law a decline is held to. A budget moves no verdict but to
//! the reader's decline: under one, a reading answers what it answers with
//! none, or `Verdict::ReaderDeclined`, never another verdict, so a decline is
//! never read as invalid bytes and never as a valid BEEF.
#![allow(dead_code)] // each target uses the doors it needs

use bsv_rs::transaction::beef_stream::{Headers, StreamError};
use bsv_rs::transaction::{
    BeefStream, Cursor, Progress, StreamMemoryBound, StreamMemoryBudget, StreamVerifier, Verdict,
};

/// The steps a reading is given before the law stops looking (each step reads
/// a byte or releases a held transaction, so a short input ends well inside).
const STEPS: usize = 1 << 16;

/// A budget drawn from the bytes, with no byte of the input's layout taken: a
/// fold of them chooses the element bound, absent one time in four, else a
/// figure a short BEEF passes (under 1,088 bytes).
pub fn drawn_from(data: &[u8]) -> StreamMemoryBudget {
    let fold = data.iter().fold(0x9E37_79B9u32, |acc, byte| {
        acc.rotate_left(5) ^ u32::from(*byte)
    });
    let element = (fold & 3 != 0).then(|| u64::from(64 + (fold >> 2) % 1_024));
    StreamMemoryBudget::new().with_element_bytes(element)
}

/// The law on two verdicts of one reading, with no budget and under one.
pub fn holds(plain: &Verdict, bounded: &Verdict, budget: &StreamMemoryBudget) {
    assert!(
        !matches!(plain, Verdict::ReaderDeclined(_)),
        "a reader with no budget declined"
    );
    match bounded {
        Verdict::ReaderDeclined(decline) => {
            assert!(bounded.is_decline() && !bounded.is_valid());
            assert!(
                decline.needed > decline.limit,
                "a decline needs more than its limit"
            );
            assert_eq!(decline.bound, StreamMemoryBound::Element);
            assert_eq!(
                budget.element_bytes,
                Some(decline.limit),
                "a decline names the bound the caller set"
            );
        }
        other => assert_eq!(other, plain, "a budget moved a verdict that is no decline"),
    }
}

/// The law at the element door: a `BeefStream` under the budget yields the
/// elements the unbounded stream yields, then ends as it does or at a decline.
pub fn holds_for_the_elements(data: &[u8], budget: &StreamMemoryBudget) {
    let mut plain = BeefStream::new(data);
    let mut bounded = BeefStream::new(data).with_stream_memory_budget(budget.clone());
    loop {
        match (plain.next_element(), bounded.next_element()) {
            (Ok(Some(a)), Ok(Some(b))) => assert_eq!(a, b, "a budget moved an element"),
            (Ok(None), Ok(None)) => return,
            (_, Err(StreamError::ReaderDeclined(decline))) => {
                assert_eq!(budget.element_bytes, Some(decline.limit));
                assert!(decline.needed > decline.limit);
                // A declined stream answers its decline at every later call and
                // never reads as one that ended; as an iterator it then ends.
                for _ in 0..2 {
                    match bounded.next_element() {
                        Err(StreamError::ReaderDeclined(again)) => assert_eq!(again, decline),
                        other => panic!("a declined stream answered {other:?}"),
                    }
                }
                assert!(
                    bounded.next().is_none(),
                    "the iterator ends after a decline"
                );
                return;
            }
            (Err(StreamError::Refused(a)), Err(StreamError::Refused(b))) => {
                assert_eq!(a, b, "a budget moved a refusal");
                return;
            }
            (a, b) => panic!("the two streams part: {a:?} and {b:?}"),
        }
    }
}

/// The fold of the bytes the draws read.
fn fold(data: &[u8]) -> u32 {
    data.iter().fold(0x85EB_CA6Bu32, |acc, byte| {
        acc.rotate_left(7) ^ u32::from(*byte)
    })
}

/// A reading stepped to its verdict, when it comes within the steps.
fn verdict_of<H: Headers>(reader: &mut StreamVerifier<&[u8], H>) -> Option<Verdict> {
    for _ in 0..STEPS {
        match reader.step().expect("a slice never fails to read") {
            Progress::Stepped => {}
            Progress::Verdict(verdict) => return Some(verdict),
        }
    }
    None
}

/// The law at every moment (#91): `open` a reader, `resume`
/// one from a cursor over the bytes after it (`None` when the cursor stands
/// past them). The reader opens with no budget or, at times, a looser one;
/// the budget set (or tightened) after a number of steps drawn from `data` is
/// judged by what the reader holds at the next step, and the reading answers
/// what it answers with none or the reader's decline; the cursor a decline
/// leaves, resumed under the same budget, declines again with the same fields
/// (the element and its offset among them), and under an element bound of 0
/// declines again no later (never `Valid`, never invalid bytes), and resumed
/// with no budget it reads on, never to a decline. A reader of two passes is
/// held to the same law.
pub fn holds_at_every_moment<'a, H: Headers>(
    data: &'a [u8],
    plain: &Verdict,
    budget: &StreamMemoryBudget,
    open: impl Fn() -> StreamVerifier<&'a [u8], H>,
    resume: impl Fn(Cursor) -> Option<StreamVerifier<&'a [u8], H>>,
) {
    let mut reader = open();
    let looser = looser_than(budget);
    if fold(data) & 8 != 0 {
        reader = reader.with_stream_memory_budget(looser.clone());
    }
    for _ in 0..fold(data) % 8 {
        match reader.step().expect("a slice never fails to read") {
            Progress::Stepped => {}
            Progress::Verdict(verdict) => {
                holds(plain, &verdict, &looser);
                return;
            }
        }
    }
    let mut reader = reader.with_stream_memory_budget(budget.clone());
    let Some(bounded) = verdict_of(&mut reader) else {
        return;
    };
    holds(plain, &bounded, budget);
    let Verdict::ReaderDeclined(decline) = &bounded else {
        return;
    };
    let cursor = reader.cursor();
    let tighter = budget.clone().with_element_bytes(Some(0));
    for again in [budget.clone(), tighter] {
        let Some(resumed) = resume(cursor.clone()) else {
            return;
        };
        let mut resumed = resumed.with_stream_memory_budget(again.clone());
        if let Some(verdict) = verdict_of(&mut resumed) {
            let Verdict::ReaderDeclined(second) = &verdict else {
                panic!("a decline resumed under the same or a tighter budget answered {verdict:?}");
            };
            if again == *budget {
                // The same budget: the same decline, field for field.
                assert_eq!(second, decline, "a decline resumed under the same budget");
            } else {
                // A tighter one: no later than there.
                assert!(
                    second.offset <= decline.offset,
                    "a tighter budget declined later"
                );
            }
        }
    }
    let Some(mut unbounded) = resume(cursor) else {
        return;
    };
    if let Some(verdict) = verdict_of(&mut unbounded) {
        assert!(
            !matches!(verdict, Verdict::ReaderDeclined(_)),
            "a reading with no budget declined"
        );
    }
}

/// A budget looser than `budget`: its element bound doubled and raised by 64,
/// absent where it is absent.
fn looser_than(budget: &StreamMemoryBudget) -> StreamMemoryBudget {
    let loosened = budget
        .element_bytes
        .map(|b| b.saturating_mul(2).saturating_add(64));
    StreamMemoryBudget::new().with_element_bytes(loosened)
}
