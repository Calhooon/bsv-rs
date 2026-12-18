//! #514, the design's step L7: the engine's readers of decimal and
//! hexadecimal text against `num-bigint`'s own (`BigUint::from_str_radix`
//! and `BigInt::from_str_radix`, the readers `BigNumber` used before the
//! crate's own engine) on the same text: the value in the engine's canonical form where
//! both take it, the refusal in the same words where both refuse. A table of
//! every lenient and refused form, every ASCII byte in each place of a text,
//! and seeded digits at every count across the limb's and the decimal
//! chunk's boundaries, a `_` and a sign among them. Each reader is also run
//! with its reservations counted: one holds every limb, and a refusal of it
//! is an `Err`.
#![cfg(test)]

use super::super::bridge::from_bigint;
use super::super::with_engine_grants;
use super::*;
use num_bigint::{BigInt, BigUint};
use num_traits::Num;

/// Every reader: a radix, and whether a sign is read.
const READERS: [(Radix, bool); 4] = [
    (Radix::Dec, true),
    (Radix::Dec, false),
    (Radix::Hex, true),
    (Radix::Hex, false),
];

/// The engine's reading, a refusal in its displayed words.
fn engine(text: &str, radix: Radix, signed: bool) -> Result<Large, String> {
    let digits = if signed {
        signed_digits(text, radix)
    } else {
        unsigned_digits(text, radix)
    }
    .map_err(|refusal| refusal.words().to_string())?;
    // one reservation holds every limb: a second one is refused here
    Ok(with_engine_grants(1, || from_digits(&digits)).expect("one reservation holds the limbs"))
}

/// `num-bigint`'s reading in the engine's form, a refusal in its displayed
/// words.
fn first(text: &str, radix: Radix, signed: bool) -> Result<Large, String> {
    let base = u32::from(radix.base());
    let value = if signed {
        BigInt::from_str_radix(text, base)
    } else {
        BigUint::from_str_radix(text, base).map(BigInt::from)
    }
    .map_err(|refusal| refusal.to_string())?;
    Ok(from_bigint(&value).expect("room"))
}

/// What a run of texts reached: values taken and each refusal.
#[derive(Default, Debug)]
struct Reach {
    taken: u32,
    negative: u32,
    empty: u32,
    invalid: u32,
}

/// Both readings of `text` by every reader are one answer.
fn alike(text: &str, reach: &mut Reach) {
    for (radix, signed) in READERS {
        let ours = engine(text, radix, signed);
        assert_eq!(
            ours,
            first(text, radix, signed),
            "{text:?} read as {radix:?}, signed {signed}"
        );
        match ours {
            Ok(value) => {
                reach.taken += 1;
                reach.negative += u32::from(value.negative);
            }
            Err(words) if words == TextRefusal::Empty.words() => reach.empty += 1,
            Err(words) => {
                assert_eq!(words, TextRefusal::InvalidDigit.words());
                reach.invalid += 1;
            }
        }
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn every_form_the_first_reader_takes_or_refuses_is_read_alike_in_its_words_514() {
    let forms = [
        "",
        "+",
        "-",
        "++",
        "--",
        "+-",
        "-+",
        "++5",
        "+-5",
        "-+5",
        "--5",
        "+5",
        "-5",
        "5",
        "_",
        "_5",
        "+_5",
        "-_5",
        "5_",
        "5__",
        "5__5",
        "1_000",
        "-1_000_",
        "f_f",
        "+f",
        "-f",
        "F",
        "aF",
        "g",
        "G",
        "z",
        "Z",
        "0x5",
        "0X5",
        " 5",
        "5 ",
        "5\n",
        "-0",
        "+0",
        "0",
        "000",
        "-000",
        "0_",
        "-0_0",
        "é",
        "5é",
        "٣",
        "5\u{0}",
        "1.0",
        "1e5",
        "/",
        ":",
        "@",
        "[",
        "`",
        "{",
        "18446744073709551615",
        "18446744073709551616",
        "-18446744073709551616",
        "ffffffffffffffff",
        "10000000000000000",
        "-10000000000000000",
        "9999999999999999999",
        "10000000000000000000",
        "999999999",
        "1000000000",
    ];
    let mut reach = Reach::default();
    for form in forms {
        alike(form, &mut reach);
    }
    // every ASCII byte alone, after a digit, before one and after a sign
    for byte in 0..128u8 {
        let c = char::from(byte);
        for text in [
            format!("{c}"),
            format!("1{c}"),
            format!("{c}1"),
            format!("-{c}1"),
        ] {
            alike(&text, &mut reach);
        }
    }
    assert!(reach.taken > 300, "{reach:?}");
    assert!(reach.negative > 20, "{reach:?}");
    assert!(reach.empty >= 12, "{reach:?}");
    assert!(reach.invalid > 1_000, "{reach:?}");
}

/// A text of `count` digits of `radix` of kind `kind` (random, the largest
/// digit throughout, zeros then a one, a one then zeros), a `_` put among
/// them and a sign before them where the generator says.
fn text_of(rng: &mut Rng, radix: Radix, count: usize, kind: u64) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefABCDEF";
    let base = usize::from(radix.base());
    let top = if base == 10 { 10 } else { DIGITS.len() };
    let mut text = String::new();
    match rng.below(4) {
        0 => text.push('-'),
        1 => text.push('+'),
        _ => {}
    }
    for i in 0..count {
        let digit = match kind {
            0 => DIGITS[rng.below(top as u64) as usize],
            1 => DIGITS[base - 1],
            2 if i + 1 == count => b'1',
            3 if i == 0 => b'1',
            _ => b'0',
        };
        text.push(char::from(digit));
        if rng.below(16) == 0 {
            text.push('_');
        }
    }
    text
}

#[test]
fn seeded_digits_at_every_count_across_the_limb_and_chunk_boundaries_are_read_alike_514() {
    let mut rng = Rng(0x5eed_0514_0007_0001);
    let mut counts: Vec<usize> = (1..=80).collect();
    // one either side of a multiple of both limbs' digits, and long texts
    counts.extend([
        127, 128, 129, 151, 152, 153, 170, 171, 172, 303, 304, 305, 1000, 4097,
    ]);
    let mut reach = Reach::default();
    for &count in &counts {
        for kind in 0..4 {
            for radix in [Radix::Dec, Radix::Hex] {
                for _ in 0..3 {
                    alike(&text_of(&mut rng, radix, count, kind), &mut reach);
                }
            }
        }
    }
    assert!(reach.taken > 3_000, "{reach:?}");
    assert!(reach.negative > 300, "{reach:?}");
    // a hexadecimal digit in a decimal text, a sign before an unsigned one
    assert!(reach.invalid > 1_000, "{reach:?}");
}

#[test]
fn the_limbs_reserved_are_the_limbs_the_largest_text_of_each_count_fills_514() {
    for count in 1..=200usize {
        for (radix, digit, per_limb) in [
            (Radix::Dec, "9", DEC_CHUNK.1),
            (Radix::Hex, "f", LIMB_BITS as usize / 4),
        ] {
            let text = digit.repeat(count);
            let digits = unsigned_digits(&text, radix).expect("digits");
            assert_eq!(digits.count, count);
            let value = from_digits(&digits).expect("room");
            let room = limb_room(count, per_limb);
            assert_eq!(
                room,
                count.div_ceil(per_limb),
                "{count} digits of {radix:?}"
            );
            assert!(value.mag.len() <= room, "{count} digits of {radix:?}");
            assert_eq!(value.mag.capacity(), room, "{count} digits of {radix:?}");
            if radix == Radix::Hex {
                assert_eq!(value.mag.len(), room, "{count} hexadecimal digits");
            }
        }
    }
}

#[test]
fn a_readers_refused_reservation_is_an_err_514() {
    for (text, radix) in [
        ("5", Radix::Dec),
        ("123456789012345678901234567890", Radix::Dec),
        ("f", Radix::Hex),
        ("123456789abcdef0123456789abcdef", Radix::Hex),
    ] {
        let digits = signed_digits(text, radix).expect("digits");
        assert!(
            with_engine_grants(0, || from_digits(&digits)).is_err(),
            "{text} read with no reservation granted"
        );
        assert!(with_engine_grants(1, || from_digits(&digits)).is_ok());
    }
}

#[test]
fn a_carry_past_the_room_asks_the_allocator_and_its_refusal_is_an_err_514() {
    // the fold's own step, on a magnitude with no spare room
    let mut mag: Vec<Limb> = Vec::new();
    mag.try_reserve_exact(1).expect("room");
    mag.push(Limb::MAX);
    assert_eq!(mag.capacity(), 1);
    assert!(with_engine_grants(0, || mul_add_limb(&mut mag, 10, 9)).is_err());
    let mut mag = vec![Limb::MAX, 7];
    mul_add_limb(&mut mag, 10, 9).expect("room");
    // (B - 1) * 10 + 9 = 10 B - 1: the low limb B - 1, carry 9; 7 * 10 + 9
    assert_eq!(mag, [Limb::MAX, 79]);
    let mut mag = vec![Limb::MAX];
    mul_add_limb(&mut mag, Limb::MAX, Limb::MAX).expect("room");
    // (B - 1)^2 + (B - 1) = B (B - 1)
    assert_eq!(mag, [0, Limb::MAX]);
}

#[test]
fn a_refusal_is_displayed_in_the_first_readers_words_514() {
    assert_eq!(
        TextRefusal::Empty.words(),
        "cannot parse integer from empty string"
    );
    assert_eq!(
        TextRefusal::InvalidDigit.words(),
        "invalid digit found in string"
    );
}
