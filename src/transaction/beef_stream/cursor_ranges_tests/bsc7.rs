//! The cross-bundle single-spend rule at the cursor (BSC7): a resume cursor
//! carries the coins the folded entries have spent, so a reread refuses a
//! second spend of one of them. Each test takes a cursor this crate's writer
//! writes and reads it, or rewrites one field of its spent region and reads it.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use super::*;

/// A valid `BSC7` cursor whose spent set holds two coins. Returns the cursor,
/// the byte position of its spent region in the bytes its writer produces, and
/// that region's bytes (the count varint and the two outpoints). The position
/// is the one at which removing the region's bytes reproduces a `BSC6` cursor
/// of the same state (its set emptied), so a coincidental match of the region's
/// bytes elsewhere (the edges carry the same outpoints) is not taken.
fn bsc7_cursor() -> (Cursor, usize, Vec<u8>) {
    let (maker, spender) = parent_and_child();
    let bumps = [bump(&spender, HEIGHT), bump(&maker, LATER)];
    let bytes = beef(&bumps, &[(&spender, Some(0)), (&maker, Some(1))]);
    let hdrs = headers(&[(&spender, HEIGHT), (&maker, LATER)]);
    let seen = cursors(&bytes, &hdrs, true);
    let cursor = seen
        .into_iter()
        .find(|c| c.to_binary()[..4] == *b"BSC7")
        .expect("a BSC7 cursor while both coins are outstanding");
    assert_eq!(reread(&cursor).unwrap().to_binary(), cursor.to_binary());
    let full = cursor.to_binary();
    // The bytes the writer puts for the set: the count, then each outpoint by
    // txid and little-endian vout, by outpoint ascending (`write_spent`).
    let mut coins: Vec<(Hash32, u32)> = cursor.index.spent.iter().copied().collect();
    assert_eq!(coins.len(), 2, "two coins outstanding");
    coins.sort_unstable();
    let mut section = vec![coins.len() as u8];
    for (txid, vout) in &coins {
        section.extend_from_slice(txid);
        section.extend_from_slice(&vout.to_le_bytes());
    }
    // The same cursor with the set emptied writes BSC6 and no region.
    let mut emptied = cursor.clone();
    for coin in &coins {
        emptied.index.spent.remove(coin);
    }
    let empty = emptied.to_binary();
    assert_eq!(empty[..4], *b"BSC6", "an emptied set writes BSC6");
    assert_eq!(
        full.len() - empty.len(),
        section.len(),
        "the region's length"
    );
    // The one position whose removal reproduces the emptied bytes (past the
    // magic the two differ only by the region).
    let at = (4..=full.len() - section.len())
        .find(|&p| {
            full[p..p + section.len()] == section[..] && {
                let mut spliced = full[..p].to_vec();
                spliced.extend_from_slice(&full[p + section.len()..]);
                spliced[4..] == empty[4..]
            }
        })
        .expect("the spent region");
    (cursor, at, section)
}

#[test]
fn a_cursor_claiming_a_spent_set_with_mode_byte_zero_is_refused() {
    // The writer never writes a spent set beside the mode byte `0`.
    let (cursor, _, _) = bsc7_cursor();
    assert!(reread(&cursor).is_ok());
    let mut changed = cursor;
    changed.index.check_spends = false;
    // The writer keeps BSC7 (a coin is outstanding) and writes mode byte `0`.
    assert_eq!(changed.to_binary()[..4], *b"BSC7");
    assert_eq!(
        reread(&changed).unwrap_err(),
        not_a_cursor("a spent set under a structure-only cursor")
    );
}

#[test]
fn a_cursor_whose_spent_set_is_empty_is_refused() {
    // The writer carries the set only when it is not empty (a BSC6 cursor
    // otherwise); a BSC7 count of zero is a shape it never writes.
    let (cursor, at, section) = bsc7_cursor();
    let full = cursor.to_binary();
    assert!(Cursor::from_binary(&full).is_ok());
    // Replace [count = 2][two outpoints] with [count = 0].
    let mut blob = full[..at].to_vec();
    blob.push(0x00);
    blob.extend_from_slice(&full[at + section.len()..]);
    assert_eq!(
        Cursor::from_binary(&blob).unwrap_err(),
        not_a_cursor("an empty spent set")
    );
}

#[test]
fn a_cursor_whose_spent_coins_are_not_ascending_is_refused() {
    // The writer sorts the set strictly ascending by outpoint; a descending
    // pair, and a repeat, are shapes it never writes.
    let (cursor, at, section) = bsc7_cursor();
    let full = cursor.to_binary();
    assert_eq!(
        section.len(),
        1 + 2 * (32 + 4),
        "the count and two 36-byte outpoints"
    );
    assert_eq!(section[0], 0x02, "two coins, a one-byte count");
    // Past the count byte, each outpoint is 36 bytes (a txid and a vout).
    let first = section[1..=36].to_vec();
    let second = section[37..=72].to_vec();
    assert!(first < second, "the writer wrote them ascending");
    for pair in [[&second, &first], [&first, &first]] {
        let mut blob = full[..=at].to_vec();
        blob.extend_from_slice(pair[0]);
        blob.extend_from_slice(pair[1]);
        blob.extend_from_slice(&full[at + section.len()..]);
        assert_eq!(
            Cursor::from_binary(&blob).unwrap_err(),
            not_a_cursor("spent coins out of order")
        );
    }
}

/// The spent region of a BSC7 cursor rewritten to hold one outpoint, with the
/// rest of the cursor's bytes unchanged.
fn with_one_spent_coin(txid: &[u8; 32], vout: u32) -> Vec<u8> {
    let (cursor, at, section) = bsc7_cursor();
    let full = cursor.to_binary();
    assert!(Cursor::from_binary(&full).is_ok());
    let mut region = vec![0x01u8];
    region.extend_from_slice(txid);
    region.extend_from_slice(&vout.to_le_bytes());
    let mut blob = full[..at].to_vec();
    blob.extend_from_slice(&region);
    blob.extend_from_slice(&full[at + section.len()..]);
    blob
}

#[test]
fn a_cursor_whose_spent_set_names_a_coinbase_null_outpoint_is_refused() {
    // A coinbase names no prior coin, so the writer never records its null
    // outpoint (`[0; 32]:u32::MAX`) as a coin a folded entry spent.
    let blob = with_one_spent_coin(&[0; 32], u32::MAX);
    assert_eq!(
        Cursor::from_binary(&blob).unwrap_err(),
        not_a_cursor("a coinbase null outpoint in the spent set")
    );
}

#[test]
fn a_cursor_naming_a_coin_a_raw_entry_still_holds_as_spent_is_refused() {
    // A coin a raw entry of the bundle still holds unspent carries its spent
    // state through that output; the writer never records it in this set. At
    // the BSC7 pause the spender has folded as a raw entry and still holds its
    // own output 0, so that outpoint is a coin the set must never name.
    let (_maker, spender) = parent_and_child();
    let held = spender.hash();
    let (cursor, _, _) = bsc7_cursor();
    assert!(
        cursor.index.output_available(&held, 0),
        "the spender's own output 0 is held by its raw entry"
    );
    let blob = with_one_spent_coin(&held, 0);
    assert_eq!(
        Cursor::from_binary(&blob).unwrap_err(),
        not_a_cursor("a spent coin a raw entry of the bundle still holds")
    );
}
