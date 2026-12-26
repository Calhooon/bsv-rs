//! #1874: what the readers of an outpoint's text (`txid.vout`) hold while they
//! refuse a long one, measured by `dhat`. The format fixes the part count at
//! two, so a reader has nothing to keep of a text of more parts: 1 MiB of dots
//! is refused for less than its own length beside it. Each reader collected
//! the parts before it tested their count, and held 32 times that length.
//!
//! One test, for a `dhat` profiler counts every thread of the process: a second
//! test's text would be in the figures of the first.
#![cfg(feature = "wallet")]
#![allow(clippy::unwrap_used)] // test assertions

use bsv_rs::wallet::validation::parse_wallet_outpoint;
use bsv_rs::wallet::Outpoint;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The length of the text each reader is given: 1 MiB.
const DOTS: usize = 1 << 20;

/// `read` refuses the text, whose characters its refusal counts, and holds
/// less than the text's own length beside it.
fn refuses_within_the_text<E: ToString>(
    reader: &str,
    text: &str,
    read: impl Fn(&str) -> Result<Outpoint, E>,
) {
    let profiler = dhat::Profiler::builder().testing().build();
    let refusal = read(text).map_err(|refusal| refusal.to_string());
    let held = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    eprintln!("{reader}: {held} bytes held on {DOTS} dots");
    let refusal = refusal.unwrap_err();
    assert!(
        refusal.contains("got an outpoint text of 1048576 characters"),
        "{reader}: {refusal}"
    );
    assert!(
        held < DOTS,
        "{reader} held {held} bytes on a text of {DOTS} dots"
    );
}

#[test]
fn an_outpoint_reader_holds_less_than_a_text_of_dots_1874() {
    let json = format!("\"{}\"", ".".repeat(DOTS));
    let dots = json.trim_matches('"');
    refuses_within_the_text("Outpoint::from_string", dots, Outpoint::from_string);
    refuses_within_the_text("parse_wallet_outpoint", dots, parse_wallet_outpoint);
    refuses_within_the_text("the serde text reader", &json, |text| {
        serde_json::from_str(text)
    });
}
