//! `bignum_engine_int.rs`'s unit tests (#514, step L7): `BigNumber`'s text
//! readers on the number engine carry no value to `num-bigint` or back, read
//! by the bridge's count of the values it carried.
#![cfg(test)]

use crate::primitives::BigNumber;
use num_bigint::BigInt;

/// How many values `f` carried to `num-bigint` or back.
fn crossed_by<T>(f: impl FnOnce() -> T) -> (T, u64) {
    use crate::primitives::number::CROSSINGS;
    CROSSINGS.with(|n| n.set(0));
    let out = f();
    (out, CROSSINGS.with(std::cell::Cell::get))
}

#[test]
fn the_text_readers_carry_no_value_to_num_bigint_514() {
    // the count reads a crossing: a value lent as `num-bigint`'s is one
    let (_, crossed) = crossed_by(|| BigNumber::from_i64(5).as_bigint().bits());
    assert_eq!(crossed, 1, "a small value lent");
    let long = "123456789".repeat(40);
    let (_, crossed) = crossed_by(|| BigNumber::from_bigint(long.parse::<BigInt>().expect("dec")));
    assert_eq!(crossed, 1, "a large value taken");
    let texts = [
        "0",
        "5",
        "-5",
        "+5",
        "1_000",
        "ff",
        "-0xFF",
        "",
        "-",
        "x",
        "1 2",
        &long,
        &format!("-{long}"),
    ];
    let (mut taken, mut refused) = (0u32, 0u32);
    for text in texts {
        for (door, read) in [
            ("from_hex", BigNumber::from_hex as fn(&str) -> _),
            ("from_dec_str", BigNumber::from_dec_str),
        ] {
            let (answer, crossed) = crossed_by(|| read(text));
            assert_eq!(crossed, 0, "{door}({text:?}) crossed");
            match answer {
                Ok(_) => taken += 1,
                Err(_) => refused += 1,
            }
        }
    }
    assert!(
        taken >= 16 && refused >= 6,
        "{taken} taken, {refused} refused"
    );
}
