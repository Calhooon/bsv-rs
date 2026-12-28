//! The resume check's coinbase branch (#1170): `BeefIndex::check_recorded_proofs`
//! reads each coinbase entry's later carriers through one sorted index of the
//! re-proven set (`cursor_ranges.rs`). Each test builds an index state by hand
//! and holds the indexed check to a straight walk of the recorded proofs kept
//! here, or counts the reads of the set it notes.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
#![cfg(test)] // Test-only, file-wide: the lexical architecture guards read it so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test code: a failed unwrap is the test failing.

use super::super::cursor_ranges::{coinbase_reads, fit, reset_coinbase_reads};
use super::super::door::Boxed;
use super::super::*;

/// A txid holding `i` in its low bytes, distinct and ordered by `i`.
fn txid_of(i: u64) -> Hash32 {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&i.to_le_bytes());
    h
}

/// A raw coinbase entry at `height`, no outputs kept.
fn coinbase_entry(height: u64) -> TxEntry {
    TxEntry {
        at: 0,
        prevs: Boxed::empty(),
        raw: true,
        reached: false,
        matured: Some(Matured::Coinbase(height)),
        outputs: None,
        live: 0,
        proof_set_aside: false,
        floor: 0,
    }
}

/// A direct, independent walk of a cursor's recorded proofs kept in the test
/// module as the differential's oracle: for each coinbase entry it scans the
/// later-carrier set in place. The indexed check is pinned to its verdict, its
/// error text and which entry it names before the rest.
fn straight_walk_recorded_proofs(idx: &BeefIndex) -> Result<(), &'static str> {
    straight_walk_with(idx, true)
}

/// The straight walk, its coinbase branch reading the later carriers when
/// `carriers` is set and the proven position alone when not: a round whose
/// answer moves without them is one where a carrier decides the verdict.
fn straight_walk_with(idx: &BeefIndex, carriers: bool) -> Result<(), &'static str> {
    let bumps = idx.bumps.len() as u64;
    if idx.proven.values().any(|&place| place >= bumps) {
        return Err("a proven position");
    }
    for (txid, place) in &idx.proven_again {
        match idx.proven.get(txid) {
            Some(&earliest) if earliest < *place && *place < bumps => {}
            _ => return Err("a later proven position"),
        }
    }
    let mut txids: Vec<&Hash32> = idx.txs.keys().collect();
    txids.sort_unstable();
    for txid in txids {
        let entry = &idx.txs[txid];
        if !entry.raw && (!idx.proven.contains_key(txid) || entry.matured.is_some()) {
            return Err("a txid-only entry");
        }
        if let Some(height) = entry.matured.map(Matured::height) {
            let carried_at_height = |place: u64| {
                fit(place, usize::BITS)
                    .and_then(|p| idx.bumps.get(p))
                    .is_some_and(|bump| bump.0 == height)
            };
            let proven = idx.proven.get(txid).copied().into_iter();
            let again = idx
                .proven_again
                .iter()
                .filter(|(t, _)| carriers && t == txid)
                .map(|(_, place)| *place);
            if !proven.chain(again).any(carried_at_height) {
                return Err("a maturity height");
            }
        }
    }
    Ok(())
}

#[test]
fn the_single_pass_coinbase_check_agrees_with_a_straight_walk_1170() {
    // Many small states drawn from a few txids, so an entry's proven position,
    // its later carriers and its table entry collide and the coinbase branch
    // reads real carriers: the indexed check returns the straight walk's
    // verdict, error text and the entry named before the rest on every one.
    let mut seed = 0x1234_5678_9abc_def0u64;
    let draw = |s: &mut u64, m: u64| {
        *s = s
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (*s >> 33) % m
    };
    // The rounds whose verdict a later carrier decides (the straight walk
    // answers otherwise with the carriers dropped): the coinbase branch's
    // range read is reached on real carriers, counted so a draw that stops
    // reaching them fails.
    let mut decisive = 0u32;
    for round in 0..4_000u64 {
        let mut idx = BeefIndex::structure_only();
        for _ in 0..=draw(&mut seed, 5) {
            idx.bumps
                .push((draw(&mut seed, 3), txid_of(draw(&mut seed, 4))));
        }
        let nb = idx.bumps.len() as u64;
        // A place is mostly a BUMP of the cursor, one time in eight one past them.
        let place = |s: &mut u64| if draw(s, 8) == 0 { nb } else { draw(s, nb) };
        for _ in 0..=draw(&mut seed, 4) {
            let txid = txid_of(draw(&mut seed, 4));
            if draw(&mut seed, 2) == 0 {
                let at = place(&mut seed);
                idx.proven.entry(txid).or_insert(at);
            }
            if draw(&mut seed, 2) == 0 {
                // Mostly later than the earliest (one past the BUMPs where there
                // is no room), one time in eight anywhere, so the later-position
                // refusal is reached too.
                let later = if draw(&mut seed, 8) == 0 {
                    draw(&mut seed, nb + 1)
                } else {
                    let earliest = *idx.proven.entry(txid).or_insert(0);
                    earliest + 1 + draw(&mut seed, nb.saturating_sub(earliest + 1).max(1))
                };
                idx.proven_again.insert((txid, later));
            }
            if draw(&mut seed, 2) == 0 {
                let matured =
                    (draw(&mut seed, 2) == 0).then(|| Matured::Coinbase(draw(&mut seed, 3)));
                idx.txs.insert(
                    txid,
                    TxEntry {
                        at: 0,
                        prevs: Boxed::empty(),
                        // Raw three times in four: a txid-only entry
                        // is refused before the coinbase branch.
                        raw: draw(&mut seed, 4) != 0,
                        reached: false,
                        matured,
                        outputs: None,
                        live: 0,
                        proof_set_aside: false,
                        floor: 0,
                    },
                );
            }
        }
        let expected = straight_walk_recorded_proofs(&idx);
        if expected != straight_walk_with(&idx, false) {
            decisive += 1;
        }
        assert_eq!(idx.check_recorded_proofs(), expected, "round {round}");
    }
    assert!(
        decisive >= 50,
        "the coinbase branch read a deciding carrier in {decisive} rounds"
    );
}

#[test]
fn the_coinbase_check_reads_the_re_proven_set_once_1170() {
    // A valid cursor of `n` coinbase entries, each with a later carrier in the
    // re-proven set, so the coinbase branch runs for every entry. The reads it
    // makes of that set are counted; on `n` and on `4n` they stay within a
    // constant times `n log n` (the constant cancels in the comparison below).
    const SLACK: u64 = 2;
    fn valid_state(n: u64) -> BeefIndex {
        const BASE: u64 = 500_000;
        let mut idx = BeefIndex::structure_only();
        // Positions `i` and `n + i` both at height `BASE + i`.
        for i in 0..n {
            idx.bumps.push((BASE + i, txid_of(i)));
        }
        for i in 0..n {
            idx.bumps.push((BASE + i, txid_of(i)));
        }
        for i in 0..n {
            let txid = txid_of(i);
            idx.proven.insert(txid, i);
            idx.proven_again.insert((txid, n + i));
            idx.txs.insert(txid, coinbase_entry(BASE + i));
        }
        idx
    }
    let reads_for = |n: u64| -> u64 {
        let idx = valid_state(n);
        reset_coinbase_reads();
        assert_eq!(idx.check_recorded_proofs(), Ok(()), "n = {n}");
        coinbase_reads()
    };
    let (n, big) = (64u64, 256u64); // big = 4 * n
    let reads_n = reads_for(n);
    let reads_big = reads_for(big);
    // The count is the reads the check reports through `note_coinbase_reads`;
    // it pins the shape of the indexed read, not every loop a later change
    // could add. The index built once and each entry's own range of one: 2n
    // reads. On the straight walk no read is noted, so this line is the one
    // red before.
    assert_eq!(
        (reads_n, reads_big),
        (2 * n, 2 * big),
        "the coinbase branch was not counted"
    );
    // `x * bit_length(x)`, a stand-in for `x log x`; the growth check is
    // constant-free: reads_big / f(big) <= SLACK * reads_n / f(n).
    let f = |x: u64| x * u64::from(u64::BITS - x.max(1).leading_zeros());
    assert!(
        reads_big * f(n) <= SLACK * reads_n * f(big),
        "coinbase reads exceeded a constant times n log n: n={n} reads={reads_n}, 4n={big} reads={reads_big}"
    );
}

#[test]
fn a_cursor_with_no_coinbase_entry_does_not_index_the_re_proven_set_1170() {
    // A valid cursor with proven entries and later carriers but no coinbase
    // entry: the coinbase branch never runs, so the index is never built and
    // the read count stays at zero (the index is built only when a coinbase
    // entry is reached).
    const N: u64 = 32;
    let mut idx = BeefIndex::structure_only();
    for i in 0..N {
        idx.bumps.push((i, txid_of(i)));
    }
    for i in 0..N {
        idx.bumps.push((i, txid_of(i)));
    }
    for i in 0..N {
        let txid = txid_of(i);
        idx.proven.insert(txid, i);
        idx.proven_again.insert((txid, N + i));
        // A raw, non-coinbase table entry: valid, and the coinbase branch skips it.
        idx.txs.insert(
            txid,
            TxEntry {
                at: 0,
                prevs: Boxed::empty(),
                raw: true,
                reached: false,
                matured: None,
                outputs: None,
                live: 0,
                proof_set_aside: false,
                floor: 0,
            },
        );
    }
    reset_coinbase_reads();
    assert_eq!(idx.check_recorded_proofs(), Ok(()));
    assert_eq!(
        coinbase_reads(),
        0,
        "a cursor with no coinbase entry indexed the re-proven set"
    );
}

#[test]
fn a_coinbase_entry_reads_its_own_range_of_the_index_not_the_whole_set_1170() {
    // One coinbase txid holds `K` later carriers; the re-proven set also holds
    // `EXTRA` carriers of other (non-coinbase) txids, so the set is far larger
    // than the one coinbase txid's range. The coinbase branch indexes the set
    // once (that many reads) and then reads exactly its own range `K`: the
    // per-entry read is the range of the index, not the whole set.
    const K: u64 = 16;
    const EXTRA: u64 = 240; // the set dwarfs the one coinbase txid's range
    const H: u64 = 777_000;
    let mut idx = BeefIndex::structure_only();
    // bumps[0] carries the coinbase txid at height H via its proven position 0;
    // the rest give every place used below a slot in range.
    idx.bumps.push((H, txid_of(0)));
    for _ in 1..(K + 4) {
        idx.bumps.push((0, txid_of(0)));
    }
    // The one coinbase txid (txid_of(0) sorts lowest): proven position 0, then
    // K later carriers at places 1..=K.
    idx.proven.insert(txid_of(0), 0);
    for c in 0..K {
        idx.proven_again.insert((txid_of(0), 1 + c));
    }
    idx.txs.insert(txid_of(0), coinbase_entry(H));
    // EXTRA unrelated carriers of other txids, held in `proven`/`proven_again`
    // only (never in `txs`, so never the subject of a coinbase check).
    for j in 0..EXTRA {
        let other = txid_of(1_000 + j);
        idx.proven.insert(other, 1);
        idx.proven_again.insert((other, 2));
    }
    reset_coinbase_reads();
    assert_eq!(idx.check_recorded_proofs(), Ok(()));
    // One index build (the whole set) and one range read (the coinbase txid's K).
    let set = idx.proven_again.len() as u64;
    assert_eq!(
        coinbase_reads(),
        set + K,
        "the coinbase entry read other than its own range of the index"
    );
}

#[test]
fn a_coinbase_entry_is_not_carried_by_a_neighbouring_txids_carrier_1170() {
    // Two coinbase txids a < b, both proven at BUMP 0 (height 10); a's later
    // carrier is BUMP 1 (height 11), b's is BUMP 2 (height 12). Each entry's
    // height is read from its own range alone: a range that spills onto the
    // neighbour's carrier would accept the two refused states below.
    let (a, b) = (txid_of(1), txid_of(2));
    let state = |ha: u64, hb: u64| {
        let mut idx = BeefIndex::structure_only();
        for h in [10, 11, 12] {
            idx.bumps.push((h, a));
        }
        idx.proven.insert(a, 0);
        idx.proven.insert(b, 0);
        idx.proven_again.insert((a, 1));
        idx.proven_again.insert((b, 2));
        idx.txs.insert(a, coinbase_entry(ha));
        idx.txs.insert(b, coinbase_entry(hb));
        idx
    };
    assert_eq!(state(11, 12).check_recorded_proofs(), Ok(()));
    assert_eq!(
        state(12, 12).check_recorded_proofs(),
        Err("a maturity height")
    );
    assert_eq!(
        state(11, 11).check_recorded_proofs(),
        Err("a maturity height")
    );
    for idx in [state(11, 12), state(12, 12), state(11, 11)] {
        assert_eq!(
            idx.check_recorded_proofs(),
            straight_walk_recorded_proofs(&idx)
        );
    }
}
