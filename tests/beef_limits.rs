//! No size or count limits on a BEEF (bsv-stack-lean, the no-limits program
//! NL-3; bsv-rs 0.4.0). Through 0.3 `Beef::from_binary_with_limits` refused
//! a BEEF over a byte length, a BUMP count or a transaction count (P0-5,
//! #57); from 0.4.0 its limits were memory hints alone, and 0.9.0 removed
//! the door with its `BeefLimits` (#843d10). A count the bytes cannot honor
//! is refused where the bytes run out, never for the count.
#![cfg(feature = "transaction")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing

use bsv_rs::script::{LockingScript, UnlockingScript};
use bsv_rs::transaction::{Beef, MerklePath, Transaction, TransactionInput, TransactionOutput};

/// A BEEF of `n` transactions: `tx[0]` proven, `tx[i]` spending `tx[i-1]:0`.
fn chain_beef(n: usize) -> (Beef, String) {
    let lock = LockingScript::from_binary(&[0x51]).expect("OP_TRUE");
    let mut funding = Transaction::new();
    let mut input = TransactionInput::new("aa".repeat(32).parse().unwrap(), 0);
    input.unlocking_script = Some(UnlockingScript::new());
    funding.inputs_mut().push(input);
    funding
        .outputs_mut()
        .push(TransactionOutput::new(1_000, lock.clone()));
    let mut prev = funding.id();
    let mut beef = Beef::new();
    let bump = beef.merge_bump(MerklePath::from_coinbase_txid(
        prev.parse().unwrap(),
        800_000,
    ));
    beef.merge_raw_tx(funding.to_binary(), Some(bump))
        .expect("the bytes are one transaction");
    for _ in 1..n {
        let mut tx = Transaction::new();
        let mut input = TransactionInput::new(prev.parse().unwrap(), 0);
        input.unlocking_script = Some(UnlockingScript::new());
        tx.inputs_mut().push(input);
        tx.outputs_mut()
            .push(TransactionOutput::new(1_000, lock.clone()));
        prev = tx.id();
        beef.merge_raw_tx(tx.to_binary(), None)
            .expect("the bytes are one transaction");
    }
    (beef, prev)
}

fn chain_bytes(n: usize) -> (Vec<u8>, String) {
    let (mut beef, subject) = chain_beef(n);
    (beef.to_binary().expect("the BEEF is writable"), subject)
}

/// A count prefix that claims 4,294,967,295 transactions over no bytes: the
/// count is read, nothing is reserved for it, and the refusal is for the
/// bytes that are not there. 0.3.35 answered `over max_txs 1000`.
#[test]
fn a_claimed_count_is_refused_for_the_bytes_and_reserves_nothing() {
    let (bytes, _) = chain_bytes(2);
    let mut beef = Beef::from_binary(&bytes).expect("parses");
    beef.retain_txs(|_| false);
    let mut writer = bsv_rs::primitives::Writer::new();
    beef.to_writer(&mut writer).expect("the BEEF is writable");
    let mut claimed = writer.into_bytes();
    // The last byte is the tx count (0); claim 0xFFFFFFFF transactions instead.
    claimed.pop();
    claimed.extend_from_slice(&[0xfe, 0xff, 0xff, 0xff, 0xff]);
    let error = Beef::from_binary(&claimed).expect_err("no bytes");
    // The parse is the stream's decoder (#86): the refusal in its words,
    // a field cut short where the entry that was due begins.
    assert_eq!(
        error,
        bsv_rs::Error::BeefError(format!(
            "invalid BEEF at byte {}: Truncated {{ needed: 1 }}",
            claimed.len()
        )),
        "the refusal is the bytes running out: {error:?}"
    );
    let message = error.to_string();
    assert!(!message.contains("max_"), "no limit is named: {message}");
}
