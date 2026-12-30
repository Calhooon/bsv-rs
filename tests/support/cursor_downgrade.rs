//! Test-only surgery: downgrade a BSC6 cursor (this version's only magic) to
//! the body an earlier version wrote, so the earlier read paths stay pinned
//! though this version writes only BSC6.
//!
//! This version's BSC6 adds, over the plain BSC3 an earlier version wrote: the
//! last raw transaction's serialized length (8 bytes) and fold-time proof word
//! (1, or 9 when a proof vouches) after its offset; the atomic subject's entry
//! (a presence byte, and when present a txid, offset, length and proof word);
//! and two trailing presence bytes, one for the held set and one for the
//! metered work (both 0 for a cursor that holds nothing and meters nothing).
//! These helpers strip exactly those additions.
//!
//! Not a parser: the helpers walk the fixed header and the two raw-entry
//! regions (which are start-relative), then copy the variable sections (bumps,
//! proven, `proven_again`, txs, edges, wanted) verbatim by an end-relative tail.
//! They model only the between-elements cursors the pins use (no pause, no held
//! set, no metered work), and assert that shape.
#![allow(dead_code)]

/// Walks the fixed header and the two BSC6 raw-entry regions. Returns the body
/// AFTER the 4-byte magic with the last raw entry rewritten to the earlier
/// layout (txid and offset only, no length, no proof word) and the subject
/// entry dropped, together with the index into `stored` of the first byte after
/// the subject entry (the start of the bumps section).
fn head_and_last_raw(stored: &[u8]) -> (Vec<u8>, usize) {
    assert_eq!(&stored[..4], b"BSC6", "not a BSC6 cursor");
    let skip_opt = |bin: &[u8], at: &mut usize| {
        *at += if bin[*at] == 1 { 33 } else { 1 };
    };
    let mut i = 4 + 1; // magic + check_spends
    skip_opt(stored, &mut i); // the cursor's subject
    i += 8 + 8 + 1 + 4; // pos, k, phase, version
    skip_opt(stored, &mut i); // the frame's subject
    i += 8 + 8 + 8 + 8; // bumps_left, txs_left, steps, work
                        // Everything between the magic and the last raw entry is unchanged.
    let mut body = stored[4..i].to_vec();
    // The last raw entry: keep its presence, txid and offset; drop the BSC6
    // length and proof word.
    if stored[i] == 0 {
        body.push(0);
        i += 1;
    } else {
        body.extend_from_slice(&stored[i..i + 1 + 32 + 8]); // presence, txid, offset
        i += 1 + 32 + 8;
        i += 8; // the length (BSC6 only)
        i += if stored[i] == 1 { 1 + 8 } else { 1 }; // the proof word (BSC6 only)
    }
    // The subject entry (BSC6 only): drop it whole.
    if stored[i] == 0 {
        i += 1;
    } else {
        i += 1 + 32 + 8 + 8; // presence, txid, offset, length
        i += if stored[i] == 1 { 1 + 8 } else { 1 }; // the proof word
    }
    (body, i)
}

/// A BSV var-int from `bin` at `at`, advancing it.
fn read_varint(bin: &[u8], at: &mut usize) -> u64 {
    let lead = bin[*at];
    *at += 1;
    match lead {
        0xfd => {
            let v = u64::from(u16::from_le_bytes([bin[*at], bin[*at + 1]]));
            *at += 2;
            v
        }
        0xfe => {
            let v = u64::from(u32::from_le_bytes([
                bin[*at],
                bin[*at + 1],
                bin[*at + 2],
                bin[*at + 3],
            ]));
            *at += 4;
            v
        }
        0xff => {
            let mut word = [0u8; 8];
            word.copy_from_slice(&bin[*at..*at + 8]);
            *at += 8;
            u64::from_le_bytes(word)
        }
        n => u64::from(n),
    }
}

/// The index into `stored` of the byte at which the bumps section begins (just
/// after the subject entry), the same fixed header and two raw-entry regions
/// BSC6 and BSC7 share.
fn body_start(stored: &[u8]) -> usize {
    let skip_opt = |at: &mut usize| {
        *at += if stored[*at] == 1 { 33 } else { 1 };
    };
    let mut i = 4 + 1; // magic + check_spends
    skip_opt(&mut i); // the cursor's subject
    i += 8 + 8 + 1 + 4; // pos, k, phase, version
    skip_opt(&mut i); // the frame's subject
    i += 8 + 8 + 8 + 8; // bumps_left, txs_left, steps, work
    if stored[i] == 0 {
        i += 1;
    } else {
        i += 1 + 32 + 8; // presence, txid, offset
        i += 8; // the length
        i += if stored[i] == 1 { 1 + 8 } else { 1 }; // the proof word
    }
    if stored[i] == 0 {
        i += 1;
    } else {
        i += 1 + 32 + 8 + 8; // presence, txid, offset, length
        i += if stored[i] == 1 { 1 + 8 } else { 1 }; // the proof word
    }
    i
}

/// The BSC6 body this version writes for the same state as a BSC7 cursor: the
/// leading word set to BSC6 and the spent set (a var-int count then its
/// outpoints, after the transactions and before the edges) dropped, so a
/// BSC6 read pins the same state with an empty spent set. A cursor that is
/// already BSC6 is returned unchanged.
pub(crate) fn strip_spent(stored: &[u8]) -> Vec<u8> {
    if &stored[..4] != b"BSC7" {
        return stored.to_vec();
    }
    let mut at = body_start(stored);
    // bumps, proven and proven_again: a var-int count, then fixed 40-byte rows.
    for _ in 0..3 {
        let rows = read_varint(stored, &mut at);
        at += rows as usize * 40;
    }
    // txs: a var-int count, each txid, offset, flags, maturity and outputs.
    let txs = read_varint(stored, &mut at);
    for _ in 0..txs {
        at += 32 + 8 + 1; // txid, at, flags
        let maturity = stored[at];
        at += 1;
        if maturity == 1 || maturity == 2 {
            at += 8;
        }
        let outputs = read_varint(stored, &mut at);
        for _ in 0..outputs {
            let present = stored[at];
            at += 1;
            if present == 1 {
                at += 8; // satoshis
                let script = read_varint(stored, &mut at);
                at += script as usize;
            }
        }
    }
    // The spent set begins here: its var-int count, then 36-byte outpoints.
    let start = at;
    let count = read_varint(stored, &mut at);
    at += count as usize * (32 + 4);
    let end = at;
    let mut out = b"BSC6".to_vec();
    out.extend_from_slice(&stored[4..start]);
    out.extend_from_slice(&stored[end..]);
    out
}

/// The BSC3 body an earlier version wrote for the same state: BSC6 with the
/// last raw entry's length and proof word stripped, the subject entry dropped,
/// and the two trailing presence bytes (held, metered) removed. The cursor must
/// hold nothing, meter nothing and carry no pause.
pub(crate) fn to_bsc3(stored: &[u8]) -> Vec<u8> {
    let stored = &strip_spent(stored);
    assert_eq!(
        &stored[stored.len() - 2..],
        &[0, 0],
        "the pin cursor holds nothing and meters nothing"
    );
    let (mut body, i) = head_and_last_raw(stored);
    // bumps, proven, proven_again, txs, edges and the wanted byte, less the two
    // trailing presence bytes BSC6 appends.
    body.extend_from_slice(&stored[i..stored.len() - 2]);
    let mut out = b"BSC3".to_vec();
    out.extend_from_slice(&body);
    out
}

/// The BSC2 body 0.5.0 to 0.8.0 wrote for the same state: BSC3 without the
/// input count and the edges. `edges_tail` is how many bytes from the end of
/// `stored` the edges section begins: the input count (8), the edges (the
/// caller's own count), the wanted byte (1) and BSC6's two trailing presence
/// bytes (2). The wanted byte is re-emitted as 0 (BSC2 keeps the outputs).
pub(crate) fn to_bsc2(stored: &[u8], edges_tail: usize) -> Vec<u8> {
    let stored = &strip_spent(stored);
    assert_eq!(
        &stored[stored.len() - 2..],
        &[0, 0],
        "the pin cursor holds nothing and meters nothing"
    );
    let (mut body, i) = head_and_last_raw(stored);
    // bumps, proven, proven_again and txs, less the input count, the edges, the
    // wanted byte and BSC6's two trailing presence bytes.
    body.extend_from_slice(&stored[i..stored.len() - edges_tail]);
    body.push(0); // BSC2 has no edges; the wanted byte is 0.
    let mut out = b"BSC2".to_vec();
    out.extend_from_slice(&body);
    out
}
