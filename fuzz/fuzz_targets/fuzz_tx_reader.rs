#![no_main]
//! `TxReader`, the streaming reader for one transaction (#1842), against this crate's
//! whole-transaction readers on the same bytes. Byte 0 chooses how the rest is cut; the rest is
//! the transaction. The assertions: the reader accepts exactly the bytes
//! `SpendingTransaction::from_bytes` accepts, with each field and the txid those of the whole
//! parse and the events rebuilding the bytes; where a transaction has bytes after it, the reader
//! stops at its last byte; a refusal is terminal; and the cuts change neither an event nor a
//! refusal.
use libfuzzer_sys::fuzz_target;

#[path = "../../tests/support/tx_events.rs"]
mod tx_events;

fuzz_target!(|data: &[u8]| {
    let Some((&cut, data)) = data.split_first() else {
        return;
    };
    tx_events::agrees_with_the_whole_parse(data);
    let whole = tx_events::read([data]);
    assert_eq!(tx_events::read(data.chunks(1 + usize::from(cut))), whole);
    let (front, back) = data.split_at(usize::from(cut).min(data.len()));
    assert_eq!(tx_events::read([front, &[], back]), whole);
});
