//! The heap of reading an authentication message's two byte members (#1861): a
//! message is read before its sender is known, so what a member costs is by the
//! entries present, never by a key's number, and at the largest message a
//! transport admits the object form, its keys plain and in any order and its
//! values one digit, holds no more than the array of one-digit byte values of a
//! message of that length. One long key or value costs up to about twice the
//! message, by its text: an escape, a nested value and a long decimal are
//! measured below. Counted by this binary's own allocator (`dhat`'s).
//!
//! The bounds stand before the read: the HTTP transport reads a handshake
//! reply's body under `maxHandshakeResponseBytes`, 1 MiB by default
//! (`src/auth/transports/http/handshake.rs`, `body::read`, then the parse),
//! the WebSocket transport takes a message of at most 64 MiB from its socket
//! (`src/auth/transports/websocket_transport.rs`, `connection_config`), and the
//! Socket.IO transport reads a frame its caller's frame source hands it, whose
//! size is that source's: its message is read from the event's own text by the
//! same reader.
#![cfg(feature = "auth")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test assertions.

use bsv_rs::auth::AuthMessage;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

#[path = "support/heap_count.rs"]
mod heap_count;
#[path = "support/heap_peak.rs"]
mod heap_peak;

/// One profiler a process: the tests of this file run one at a time.
static PROFILER: std::sync::Mutex<()> = std::sync::Mutex::new(());

const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const MEMBERS: [&str; 2] = ["payload", "signature"];

fn message(member: &str, text: &str) -> String {
    format!(
        r#"{{"version":"0.1","messageType":"general","identityKey":"{KEY}","{member}":{text}}}"#
    )
}

/// The bytes asked of the allocator to refuse a message whose `member` is `text`.
fn refused(member: &str, text: &str) -> u64 {
    let body = message(member, text);
    let (counted, read) = heap_count::least_heap(
        || (),
        |()| serde_json::from_str::<AuthMessage>(&body).map(drop),
    );
    assert!(read.is_err(), "{text:.60} is read");
    counted.bytes
}

/// The most bytes held at once while `body` is read, counted again while it is
/// above `enough` ([`heap_peak::least_within`]), and the message if it was read.
fn peak_of(body: &str, enough: u64) -> (u64, Option<AuthMessage>) {
    let mut message = None;
    let peak = heap_peak::least_within(enough, || {
        let profiler = dhat::Profiler::builder().testing().build();
        let read = serde_json::from_str::<AuthMessage>(body);
        let peak = dhat::HeapStats::get().max_bytes as u64;
        drop(profiler);
        message = read.ok();
        peak
    });
    (peak, message)
}

/// As [`peak_of`], of a message that is read: the peak, and the length of its
/// `member`.
fn peak(body: &str, member: &str, enough: u64) -> (u64, usize) {
    let (peak, read) = peak_of(body, enough);
    let read = read.expect("the message is read");
    let bytes = if member == "payload" {
        read.payload
    } else {
        read.signature
    };
    (peak, bytes.expect("the member is there").len())
}

/// The forms a member is measured in: the array, and the object with its keys
/// in order, last to first and shuffled.
const FORMS: [&str; 4] = ["array", "in order", "reversed", "shuffled"];

/// `0..entries` in an order that is the same on every run and no order at all.
fn shuffled(entries: usize) -> Vec<usize> {
    let mut keys: Vec<usize> = (0..entries).collect();
    let mut draw = 0x1861_9e37_79b9_7f4a_u64;
    for last in (1..entries).rev() {
        draw ^= draw << 13;
        draw ^= draw >> 7;
        draw ^= draw << 17;
        keys.swap(last, (draw % (last as u64 + 1)) as usize);
    }
    keys
}

/// The least text an entry of key `index` has, `"index":0,`.
fn width(index: usize) -> usize {
    index.to_string().len() + 5
}

/// How many entries of the least text fit `room`, their keys `0..n`.
fn fit(room: usize) -> usize {
    let (mut left, mut entries) = (room + 1, 0);
    while width(entries) <= left {
        left -= width(entries);
        entries += 1;
    }
    entries
}

/// What a message of `bound` bytes leaves to the entries of its `member`.
fn room(member: &str, bound: usize) -> usize {
    bound - message(member, "").len() - 2
}

/// A message of exactly `bound` bytes, spaces after it, whose `member` is `text`.
fn padded(member: &str, text: &str, bound: usize) -> String {
    let mut body = message(member, text);
    assert!(body.len() <= bound, "{} bytes", body.len());
    body.push_str(&" ".repeat(bound - body.len()));
    body
}

/// The object whose keys are `keys` in that order, each value a `0`.
fn object(keys: impl IntoIterator<Item = usize>) -> String {
    use std::fmt::Write;
    let mut text = String::from("{");
    for index in keys {
        write!(text, r#""{index}":0,"#).unwrap();
    }
    text.pop();
    text.push('}');
    text
}

/// A message of exactly `bound` bytes whose `member` holds as many entries as
/// fit, each of the least text an entry has, in one of [`FORMS`].
fn largest(member: &str, bound: usize, form: &str) -> (String, usize) {
    let room = room(member, bound);
    let (text, entries) = if form == "array" {
        let entries = room.div_ceil(2);
        let zeros = "0,".repeat(entries);
        (format!("[{}]", zeros.trim_end_matches(',')), entries)
    } else {
        let entries = fit(room);
        let text = match form {
            "in order" => object(0..entries),
            "reversed" => object((0..entries).rev()),
            _ => object(shuffled(entries)),
        };
        (text, entries)
    };
    (padded(member, &text, bound), entries)
}

/// The most held at once for the array form filling a message of `bound` bytes.
fn array_peak(bound: usize) -> u64 {
    peak(&largest("payload", bound, "array").0, "payload", 0).0
}

/// `keys` with `repeated` as often as still fits `room`, before them or after.
fn with_repeats(room: usize, keys: Vec<usize>, repeated: usize, before: bool) -> Vec<usize> {
    let used: usize = keys.iter().map(|&index| width(index)).sum();
    let repeats = std::iter::repeat_n(repeated, (room + 1 - used) / width(repeated));
    if before {
        repeats.chain(keys).collect()
    } else {
        keys.into_iter().chain(repeats).collect()
    }
}

/// The object whose notes are the most of its text (a key of 8192 to 9999 is
/// noted in four bytes of its entry's nine), its last key the highest the
/// entries present admit: nothing is refused until the notes are read.
fn noted_most(room: usize) -> Vec<usize> {
    let count = (room + 1 - 16) / width(8_192);
    std::iter::repeat_n(8_192, count).chain([count]).collect()
}

/// Three objects that held more than the array form while the notes stood in
/// blocks of a sixteenth, were noted again as they were placed and were placed
/// 4,096 at least at a time: 18,591 bytes, 526,060 and 1,049,706, where this
/// test fails. Measured now: 12,340, 487,195 and 929,631, against the array's 16,387,
/// 524,291 and 1,048,579.
#[test]
fn three_orders_and_mixes_cost_no_more_than_the_array_of_their_length_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let repeated = |index, times| std::iter::repeat_n(index, times);
    let gap = repeated(35_891, 14_500).chain(repeated(64, 129_061));
    for (bound, text, reads) in [
        (32 << 10, object((0..3_749).rev()), true),
        (1 << 20, object(gap.chain([143_561])), false),
        (
            2 << 20,
            object(repeated(8_192, 224_932).chain((0..=8_192).rev())),
            true,
        ),
    ] {
        let array = array_peak(bound);
        let (peak, read) = peak_of(&padded("payload", &text, bound), array);
        println!("{bound} bytes: {peak} bytes, the array {array}");
        assert_eq!(read.is_some(), reads, "{bound} bytes");
        assert!(peak <= array, "{bound} bytes: {peak} against {array}");
    }
}

/// Orders and mixes of keys at one length: none, a quarter, a half and fifteen
/// sixteenths of the indices that fit, in order, last to first or shuffled, and
/// the rest of the text one key repeated, before them or after, a key whose
/// note is much of its text; and [`noted_most`]. At 32 KiB all 49, at 1 MiB,
/// the largest reply the HTTP transport admits by default, the nine out of order
/// that hold the most. Measured, the most is 15,105 bytes at 32 KiB, where the
/// array is 16,387, and 500,271 at 1 MiB, where it is 524,291.
#[test]
fn an_object_of_any_order_and_mix_costs_no_more_than_the_array_of_its_length_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (bound, orders) in [(32 << 10, 0..3), (1 << 20, 2..3)] {
        let room = room("payload", bound);
        let array = array_peak(bound);
        let mut objects = vec![(String::from("noted most"), noted_most(room))];
        for order in orders {
            for sixteenths in [0, 4, 8, 15] {
                for (repeated, before) in [(64, false), (8_192, false), (64, true), (8_192, true)] {
                    if bound > 32 << 10 && before != (repeated == 64) {
                        continue;
                    }
                    let count = fit(room) * sixteenths / 16;
                    let keys = match order {
                        0 => (0..count).collect(),
                        1 => (0..count).rev().collect(),
                        _ => shuffled(count),
                    };
                    objects.push((
                        format!("order {order}, {sixteenths}/16, {repeated} before: {before}"),
                        with_repeats(room, keys, repeated, before),
                    ));
                }
            }
        }
        assert_eq!(objects.len(), if bound == 32 << 10 { 49 } else { 9 });
        let mut most = (0, "");
        for (name, keys) in &objects {
            let body = padded("payload", &object(keys.iter().copied()), bound);
            let (peak, _) = peak_of(&body, array);
            assert!(
                peak <= array,
                "{bound} bytes, {name}: {peak} against {array}"
            );
            most = most.max((peak, name));
        }
        println!("{bound} bytes: the most {most:?}, the array {array}");
    }
}

/// An object whose one key is a large index is refused for what a small wrong
/// index costs, at each member. Measured, the bytes asked of the allocator for
/// the whole message: 299 for the key `1`, 371 for `4294967295` (past the byte
/// bound), 299 for `268435455` (its last index), 371 for one past a `u64` (the
/// two past the bound are refused at the key, in a longer text); before this
/// reader the object was refused unread for 331.
#[test]
fn a_lone_large_index_is_refused_for_what_a_small_one_costs_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for member in MEMBERS {
        let small = refused(member, r#"{"1":1}"#);
        for key in ["4294967295", "268435455", "18446744073709551616"] {
            let large = refused(member, &format!(r#"{{"{key}":1}}"#));
            println!("{member} {key}: {large} bytes, the key 1: {small} bytes");
            assert!(large <= small + 96, "{key}: {large} bytes against {small}");
            assert!(large <= 600, "{key}: {large} bytes");
        }
    }
}

/// A message of exactly `bound` bytes whose payload is `open`, a filling of `a`
/// repeated, and `close`.
fn filled(bound: usize, open: &str, a: &str, close: &str) -> String {
    let left = bound - message("payload", "").len() - open.len() - close.len();
    let text = format!("{open}{}{close}", a.repeat(left / a.len()));
    padded("payload", &text, bound)
}

/// One long key or value fills the message, 1 MiB and 64 MiB. A key that is
/// no index is refused where it stands: a plain one, digits or not, for what
/// the key `1` costs, 121 bytes held at most at either size; read into a
/// `String` first, as this reader first did, it held the key itself, and an
/// escaped one the key twice over, and this test fails. A plain text in a
/// value's place costs nothing either. A key or a value written with an escape
/// is unescaped by the JSON reader before it is handed on: with the escape at its
/// start, as here, it is held in no more than the message's own length; the tests
/// below hold the escape that comes late.
#[test]
fn a_long_key_or_value_is_held_once_at_most_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut past = Vec::new();
    for bound in [1 << 20, 64 << 20] {
        let (small, _) = peak_of(&message("payload", r#"{"1":0}"#), 0);
        for (name, body, reads, ceiling) in [
            (
                "a key of digits",
                filled(bound, "{\"", "9", "\":0}"),
                false,
                small,
            ),
            (
                "a plain key",
                filled(bound, "{\"", "a", "\":0}"),
                false,
                small,
            ),
            (
                "an escaped key",
                filled(bound, "{\"\\\"", "a", "\":0}"),
                false,
                bound as u64,
            ),
            (
                "a plain value",
                filled(bound, "{\"0\":\"", "a", "\",\"0\":0}"),
                true,
                small,
            ),
            (
                "an escaped value",
                filled(bound, "{\"0\":\"\\\"", "a", "\",\"0\":0}"),
                true,
                bound as u64,
            ),
            (
                "a nested object's escaped key",
                filled(bound, "{\"0\":{\"\\\"", "a", "\":1},\"0\":0}"),
                true,
                bound as u64,
            ),
            (
                "a nested array",
                filled(bound, "{\"0\":[0", ",0", "],\"0\":0}"),
                true,
                small,
            ),
        ] {
            let (peak, read) = peak_of(&body, ceiling);
            println!("{bound} bytes, {name}: peak {peak} bytes, the key 1: {small}");
            assert_eq!(read.is_some(), reads, "{name}");
            if peak > ceiling {
                past.push(format!("{bound} bytes, {name}: {peak} bytes"));
            }
        }
    }
    assert!(past.is_empty(), "{past:#?}");
}

/// The bytes a ceiling below stands above its measured figure.
const MARGIN: u64 = 1024;

/// Reads the payload [`filled`] makes of `open`, `a` and `close` at 1 MiB and at
/// 64 MiB, read or refused as `reads` says, and holds the most held at once to
/// `measured`, a figure a size, and [`MARGIN`].
fn holds(open: &str, a: &str, close: &str, reads: bool, measured: [u64; 2]) {
    for (bound, measured) in [1 << 20, 64 << 20].into_iter().zip(measured) {
        let ceiling = measured + MARGIN;
        let (peak, read) = peak_of(&filled(bound, open, a, close), ceiling);
        println!("{bound} bytes, {open:.12}..{close:.24}: peak {peak} bytes");
        assert_eq!(read.is_some(), reads, "{bound} bytes");
        assert!(peak <= ceiling, "{bound} bytes: {peak} against {ceiling}");
    }
}

/// A key whose one escape is its last character is held at about twice the
/// message: the JSON reader's buffer takes the text whole, then doubles for the
/// character the escape stands for.
#[test]
fn a_key_escaped_late_is_held_at_twice_the_message_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    holds("{\"", "a", "\\n\":0}", false, [2_096_987, 134_217_563]);
}

/// A value whose one escape is its last character is held as such a key is, in an
/// object that is read: the later entry of its key is the one that counts.
#[test]
fn a_value_escaped_late_is_held_at_twice_the_message_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let close = "\\n\",\"0\":0}";
    holds("{\"0\":\"", "a", close, true, [2_096_861, 134_217_437]);
}

/// A late-escaped value of half the message is still held while the other member
/// is read, an array that fills the rest: the JSON reader keeps its buffer until
/// the message ends. The same value written without the escape leaves the array's
/// own bytes alone.
#[test]
fn a_value_escaped_late_is_held_until_the_message_ends_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (bound, plain, escaped) in [
        (1 << 20, 262_148, 1_310_724),
        (64 << 20, 16_777_220, 83_886_084),
    ] {
        for (end, measured) in [("nn", plain), ("\\n", escaped)] {
            let text = "a".repeat(bound / 2);
            let open = format!("{{\"0\":\"{text}{end}\",\"0\":0}},\"signature\":[0");
            let ceiling = measured + MARGIN;
            let (peak, read) = peak_of(&filled(bound, &open, ",0", "]"), ceiling);
            println!("{bound} bytes, the value ends in {end}: peak {peak} bytes");
            assert_eq!(read.and_then(|read| read.payload), Some(vec![0]));
            assert!(peak <= ceiling, "{bound} bytes: {peak} against {ceiling}");
        }
    }
}

/// An array nested as deep as the message allows is held at a byte a level, in a
/// buffer of the JSON reader's that doubles as it grows: never closed, the
/// message is refused; closed, half as many levels fit and it is read.
#[test]
fn a_deeply_nested_value_is_held_at_a_byte_a_level_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let close = ",\"0\":0}";
    holds("{\"0\":", "[", close, false, [1_048_659, 67_108_947]);
    for (bound, measured) in [(1 << 20, 524_299), (64 << 20, 33_554_443)] {
        let levels = (room("payload", bound) - close.len() - 3) / 2;
        let text = format!(
            "{{\"0\":{}{}{close}",
            "[".repeat(levels),
            "]".repeat(levels)
        );
        let ceiling = measured + MARGIN;
        let (peak, read) = peak_of(&padded("payload", &text, bound), ceiling);
        println!("{bound} bytes, {levels} levels closed: peak {peak} bytes");
        assert!(read.is_some(), "{bound} bytes");
        assert!(peak <= ceiling, "{bound} bytes: {peak} against {ceiling}");
    }
}

/// A decimal of more significant digits than a `u64` holds is held at about twice
/// its own length: the JSON reader's buffer takes its leading zeros whole, then
/// doubles for the digits after them. With a single digit after the zeros
/// nothing of it is held.
#[test]
fn a_long_decimal_is_held_at_twice_its_length_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let digits = "100000000000000000000}";
    holds("{\"0\":0.", "0", digits, true, [2_096_835, 134_217_411]);
    holds("{\"0\":0.", "0", "1}", true, [67, 67]);
}

/// The ceiling of the 1 MiB reply's object with its keys in order.
const IN_ORDER_REPLY: u64 = 135_000;

/// The most held at once for a message of `bound` bytes filled by one `member`
/// in each of [`FORMS`], the array first.
fn peaks(member: &str, bound: usize) -> [u64; 4] {
    let mut array = 0;
    FORMS.map(|form| {
        let (body, entries) = largest(member, bound, form);
        // Counted again while above what the test below holds the form to.
        let enough = if form == "in order" {
            IN_ORDER_REPLY
        } else {
            array
        };
        assert_eq!(body.len(), bound);
        let (peak, read) = peak(&body, member, enough);
        assert_eq!(read, entries, "{member} {form}");
        println!("{bound} bytes, {member} {form}: {entries} entries, peak {peak} bytes");
        array = array.max(if form == "array" { peak } else { 0 });
        peak
    })
}

/// The largest reply the HTTP transport admits by default, 1 MiB, filled by one
/// member with entries of the least text an entry has. Measured, the most held
/// at once, the same at either member:
///
/// - the array, 524,220 entries: 524,291 bytes, as before this reader (524,291);
/// - the object with its keys in order, 105,413 entries: 131,075 bytes;
/// - the object with its keys last to first: 444,588 bytes, 4.22 an entry;
/// - the object with its keys shuffled: 444,659 bytes.
///
/// An object out of order is pinned under the array's own figure of the same
/// run. Held in a map keyed by index, as this reader first held one, the object
/// last to first was 4,037,584 bytes and this test fails.
#[test]
fn the_largest_handshake_reply_costs_no_more_as_an_object_than_as_an_array_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for member in MEMBERS {
        let [array, in_order, reversed, shuffled] = peaks(member, 1024 * 1024);
        assert!(array <= 530_000, "{member}: the array, {array} bytes");
        assert!(
            in_order <= IN_ORDER_REPLY,
            "{member}: in order, {in_order} bytes"
        );
        assert!(reversed <= array, "{member}: reversed, {reversed} bytes");
        assert!(shuffled <= array, "{member}: shuffled, {shuffled} bytes");
    }
}

/// The most held at once for the largest message the WebSocket transport
/// admits, 64 MiB, filled by one member's array (33,554,364 entries), as before
/// this reader: the figure no object form of a message of that length may pass.
const WEBSOCKET_ARRAY: u64 = 33_554_435;

/// The most held at once for a message of 64 MiB filled by `member` in `form`.
fn websocket(member: &str, form: &str) -> u64 {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (body, entries) = largest(member, 64 << 20, form);
    assert_eq!(body.len(), 64 << 20);
    let (peak, read) = peak(&body, member, WEBSOCKET_ARRAY);
    assert_eq!(read, entries, "{member} {form}");
    println!("64 MiB, {member} {form}: {entries} entries, peak {peak} bytes");
    peak
}

#[test]
fn the_largest_websocket_message_in_the_array_form_costs_as_it_did_1861() {
    for member in MEMBERS {
        assert_eq!(websocket(member, "array"), WEBSOCKET_ARRAY, "{member}");
    }
}

#[test]
fn the_largest_websocket_message_with_its_keys_in_order_costs_a_byte_an_entry_1861() {
    let peak = websocket("payload", "in order");
    assert!(peak <= 9_000_000, "a peak of {peak} bytes");
}

/// The object with its keys last to first, 5,684,986 entries: 29,070,972 bytes
/// held at most, 5.11 an entry, under the array's 33,554,435. Held in a map
/// keyed by index, as this reader first held one, it was 257,343,237 bytes and
/// this test fails. (In order it is 8,388,611 bytes, shuffled 29,071,852; each
/// takes a hundred seconds under this binary's allocator, so each is a test of
/// its own, at one member: the reader is the one at both, as the reply above
/// holds at each.)
#[test]
fn the_largest_websocket_message_with_its_keys_last_to_first_costs_no_more_than_an_array_1861() {
    let peak = websocket("signature", "reversed");
    assert!(peak <= WEBSOCKET_ARRAY, "a peak of {peak} bytes");
}

#[test]
fn the_largest_websocket_message_with_its_keys_shuffled_costs_no_more_than_an_array_1861() {
    let peak = websocket("payload", "shuffled");
    assert!(peak <= WEBSOCKET_ARRAY, "a peak of {peak} bytes");
}

/// The object that held the most of 596 orders and mixes of keys measured at
/// this length ([`noted_most`]'s): 32,021,552 bytes, 0.95 of the array's.
#[test]
fn the_largest_websocket_message_of_the_most_notes_costs_no_more_than_an_array_1861() {
    let _serial = PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let bound = 64 << 20;
    let text = object(noted_most(room("payload", bound)));
    let (peak, read) = peak_of(&padded("payload", &text, bound), WEBSOCKET_ARRAY);
    println!("64 MiB, the most notes: peak {peak} bytes");
    assert!(read.is_none());
    assert!(peak <= WEBSOCKET_ARRAY, "a peak of {peak} bytes");
}
