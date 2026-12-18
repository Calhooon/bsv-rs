//! The streaming readers' memory budget (#91), for the targets that read a
//! BEEF by the stream: a small budget drawn from the input, so a decline is
//! reached, and the law a decline is held to. A budget moves no verdict but to
//! the reader's decline: under one, a reading answers what it answers with
//! none, or `Verdict::ReaderDeclined`, never another verdict, so a decline is
//! never read as invalid bytes and never as a valid BEEF.
#![allow(dead_code)] // each target uses the doors it needs

use bsv_rs::transaction::beef_stream::StreamError;
use bsv_rs::transaction::{BeefStream, StreamMemoryBudget, Verdict};

/// A budget drawn from the bytes, with no byte of the input's layout taken: a
/// fold of them chooses each bound, absent one time in four, else a figure a
/// short BEEF passes (the element's under 1,088 bytes, the index's under 4,096).
pub fn drawn_from(data: &[u8]) -> StreamMemoryBudget {
    let fold = data.iter().fold(0x9E37_79B9u32, |acc, byte| {
        acc.rotate_left(5) ^ u32::from(*byte)
    });
    let element = (fold & 3 != 0).then(|| u64::from(64 + (fold >> 2) % 1_024));
    let index = (fold >> 12 & 3 != 0).then(|| u64::from((fold >> 14) % 4_096));
    StreamMemoryBudget::new()
        .with_element_bytes(element)
        .with_index_bytes(index)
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
            assert!(
                budget.element_bytes == Some(decline.limit)
                    || budget.index_bytes == Some(decline.limit),
                "a decline names a bound the caller set"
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
                assert!(
                    matches!(bounded.next_element(), Ok(None)),
                    "a declined stream has ended"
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
