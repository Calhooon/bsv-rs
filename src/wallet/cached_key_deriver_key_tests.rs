//! The cache key written on the stack against today's, kept here as the
//! oracle (#92). A hit of [`CachedKeyDeriver`] writes its key with no heap
//! block; these tests hold that it is byte for byte the key the heap-built
//! form (`today`, the functions of 5f33819ae copied word for word) writes,
//! and that every refusal is the same `Error`, so no two derivations share a
//! key that did not share one before (#1636).
#![cfg(test)]

use super::*;
use crate::wallet::SecurityLevel;
use crate::Error;

/// The heap-built cache key of 5f33819ae, word for word: the oracle.
mod today {
    use crate::error::Result;
    use crate::wallet::{Counterparty, Protocol};

    pub(super) fn cache_key(
        method: &str,
        protocol: &Protocol,
        key_id: &str,
        counterparty: &Counterparty,
        for_self: Option<bool>,
    ) -> Result<String> {
        let invoice_number = compute_invoice_number(protocol, key_id)?;
        let cp_str = counterparty_key(counterparty);
        let for_self_str = for_self.map(|b| b.to_string()).unwrap_or_default();
        Ok(format!("{method}:{invoice_number}:{cp_str}:{for_self_str}"))
    }

    /// `derive_private_key_raw`'s key text.
    pub(super) fn raw_cache_key(invoice_number: &str, counterparty: &Counterparty) -> String {
        format!(
            "priv_raw:{}:{}",
            invoice_number,
            counterparty_key(counterparty)
        )
    }

    fn counterparty_key(counterparty: &Counterparty) -> String {
        match counterparty {
            Counterparty::Self_ => "self".to_string(),
            Counterparty::Anyone => "anyone".to_string(),
            Counterparty::Other(pk) => pk.to_hex(),
        }
    }

    fn compute_invoice_number(protocol: &Protocol, key_id: &str) -> Result<String> {
        // Validate security level
        let level = protocol.security_level.as_u8();
        if level > 2 {
            return Err(crate::Error::ProtocolValidationError(
                "security level must be 0, 1, or 2".to_string(),
            ));
        }

        // Validate key ID
        validate_key_id(key_id)?;

        // Validate and normalize protocol name
        let protocol_name = validate_protocol_name(&protocol.protocol_name)?;

        Ok(format!("{level}-{protocol_name}-{key_id}"))
    }

    fn validate_key_id(key_id: &str) -> crate::Result<()> {
        if key_id.is_empty() {
            return Err(crate::Error::ProtocolValidationError(
                "key ID must be at least 1 character".to_string(),
            ));
        }
        if key_id.len() > 800 {
            return Err(crate::Error::ProtocolValidationError(
                "key ID must be 800 characters or less".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_protocol_name(name: &str) -> crate::Result<String> {
        let protocol_name = name.trim().to_lowercase();

        // Determine max length based on protocol type
        let max_len = if protocol_name.starts_with("specific linkage revelation ") {
            430
        } else {
            400
        };

        if protocol_name.len() > max_len {
            return Err(crate::Error::ProtocolValidationError(format!(
                "protocol name must be {max_len} characters or less"
            )));
        }
        if protocol_name.len() < 5 {
            return Err(crate::Error::ProtocolValidationError(
                "protocol name must be at least 5 characters".to_string(),
            ));
        }
        if protocol_name.contains("  ") {
            return Err(crate::Error::ProtocolValidationError(
                "protocol name cannot contain consecutive spaces".to_string(),
            ));
        }
        if !protocol_name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == ' ')
        {
            return Err(crate::Error::ProtocolValidationError(
                "protocol name can only contain lowercase letters, numbers, and spaces".to_string(),
            ));
        }
        if protocol_name.ends_with(" protocol") {
            return Err(crate::Error::ProtocolValidationError(
                "protocol name should not end with ' protocol'".to_string(),
            ));
        }

        Ok(protocol_name)
    }
}

/// The methods whose keys go through `cache_key`, each with the `for_self`
/// values its derivation passes: `pub` both ways, `priv` and `sym` none.
const METHODS: [(&str, &[Option<bool>]); 3] = [
    ("pub", &[Some(true), Some(false)]),
    ("priv", &[None]),
    ("sym", &[None]),
];

const LEVELS: [SecurityLevel; 3] = [
    SecurityLevel::Silent,
    SecurityLevel::App,
    SecurityLevel::Counterparty,
];

/// The key the deriver files a request under, as it is written today.
fn key_now(
    method: &str,
    protocol: &Protocol,
    key_id: &str,
    counterparty: &Counterparty,
    for_self: Option<bool>,
) -> crate::Result<String> {
    CachedKeyDeriver::with_cache_key(method, protocol, key_id, counterparty, for_self, |key| {
        Ok(key.to_owned())
    })
}

fn raw_key_now(invoice_number: &str, counterparty: &Counterparty) -> crate::Result<String> {
    CachedKeyDeriver::with_raw_cache_key(invoice_number, counterparty, |key| Ok(key.to_owned()))
}

/// Whether the request's key is written on the stack: `Some(true)` when it
/// is, `Some(false)` when it takes the heap-built form, `None` refused.
fn on_the_stack(
    method: &str,
    protocol: &Protocol,
    key_id: &str,
    counterparty: &Counterparty,
    for_self: Option<bool>,
) -> Option<bool> {
    CachedKeyDeriver::stack_cache_key(method, protocol, key_id, counterparty, for_self)
        .ok()
        .map(|key| key.is_some())
}

fn counterparties() -> [Counterparty; 4] {
    let key = |byte: u8| {
        PrivateKey::from_bytes(&[byte; 32])
            .expect("a scalar below the order")
            .public_key()
    };
    [
        Counterparty::Self_,
        Counterparty::Anyone,
        Counterparty::Other(key(9)),
        // A key whose hex holds digits past 9 in both nibbles' places.
        Counterparty::Other(key(0xfe)),
    ]
}

/// Holds the stack key equal to the oracle's for every method and `for_self`
/// and counterparty, answers how many requests were admitted, and holds that
/// an admitted request whose name is ASCII and fits was written on the stack.
fn assert_as_today(level: SecurityLevel, name: &str, key_id: &str) -> usize {
    let protocol = Protocol::new(level, name);
    let mut admitted = 0;
    for counterparty in counterparties() {
        for (method, selves) in METHODS {
            for &for_self in selves {
                let oracle = today::cache_key(method, &protocol, key_id, &counterparty, for_self);
                let now = key_now(method, &protocol, key_id, &counterparty, for_self);
                assert_eq!(
                    now, oracle,
                    "{method} {level:?} {name:?} {key_id:?} {counterparty:?} {for_self:?}"
                );
                if oracle.is_ok() {
                    admitted += 1;
                    if name.is_ascii() {
                        assert_eq!(
                            on_the_stack(method, &protocol, key_id, &counterparty, for_self),
                            Some(true),
                            "an admitted ASCII request takes the heap: {name:?} {key_id:?}"
                        );
                    }
                }
            }
        }
    }
    admitted
}

/// Text of `len` bytes from `unit` repeated, cut to the length.
fn of_len(unit: &str, len: usize) -> String {
    unit.repeat(len / unit.len().max(1) + 1)
        .get(..len)
        .expect("ASCII unit")
        .to_owned()
}

/// (a) Every level, the name and the key ID at each length bound and one
/// inside and one outside it, every counterparty kind, `for_self` both ways
/// and every method: the stack key is the oracle's bytes, a refusal the
/// oracle's `Error`.
#[test]
fn the_stack_key_is_todays_key_at_every_bound_92() {
    const LINKAGE: &str = "specific linkage revelation ";
    let mut names = Vec::new();
    for len in [4, 5, 6, 399, 400, 401] {
        names.push(of_len("abc d", len));
    }
    for len in [429, 430, 431] {
        names.push(format!("{LINKAGE}{}", of_len("x", len - LINKAGE.len())));
    }
    names.extend(
        [
            "Hello World",
            "HELLO WORLD",
            "  hello world  ",
            "\t\n\x0b\x0c\rhello world\r\n",
            "hello  world",
            "hello world protocol",
            "Hello World PROTOCOL",
            "hello-world",
            "hello:world",
            "hello_world",
            "hello world 2",
            "Specific Linkage Revelation abc",
            " a b ",
        ]
        .map(String::from),
    );
    let key_ids = [
        String::new(),
        "k".to_owned(),
        "k2".to_owned(),
        of_len("k:-", 799),
        of_len("k:-", 800),
        of_len("k:-", 801),
        "a:b".to_owned(),
        " key ".to_owned(),
        "clé".to_owned(),
    ];
    let mut cases = 0;
    let mut admitted = 0;
    for level in LEVELS {
        for name in &names {
            for key_id in &key_ids {
                admitted += assert_as_today(level, name, key_id);
                cases += 1;
            }
        }
    }
    println!("#92 fixed: {cases} (level, name, key ID) cases, {admitted} admitted requests");
    assert!(
        admitted > 1_000,
        "the grid admits too little to judge: {admitted}"
    );
}

/// (a) A refusal is the same `Error` value as today's, the level's, the key
/// ID's and the name's, in that order when more than one is wrong.
#[test]
fn a_refusal_is_todays_error_in_todays_order_92() {
    let counterparty = Counterparty::Self_;
    for (name, key_id) in [
        ("ab", ""),
        ("hello world", ""),
        ("ab", "k"),
        ("hello  world", &of_len("k", 801)),
        (&of_len("a", 401), "k"),
    ] {
        let protocol = Protocol::new(SecurityLevel::App, name);
        let oracle = today::cache_key("sym", &protocol, key_id, &counterparty, None);
        assert!(matches!(oracle, Err(Error::ProtocolValidationError(_))));
        assert_eq!(
            key_now("sym", &protocol, key_id, &counterparty, None),
            oracle
        );
    }
}

/// splitmix64: a fixed sequence from a fixed seed, on every target.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).expect("small")).expect("below n")
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        from.get(self.below(from.len())).expect("in range")
    }

    /// A length near one of the bounds, or anywhere up to 100 past one.
    fn length(&mut self, bounds: &[usize]) -> usize {
        match self.below(4) {
            0 => {
                let bound = *self.pick(bounds);
                self.below(bound + 100)
            }
            1 => self.below(12),
            _ => (self.pick(bounds) + self.below(5)).saturating_sub(2),
        }
    }
}

/// Characters a name or key ID is drawn from, by weight: the admitted ones
/// most, then the ones the validation trims, folds or refuses, the
/// separators the key is joined with, and text past ASCII (the Kelvin sign
/// folds to `k`, U+0130 to two characters, U+0085 and U+00A0 are trimmed).
const COMMON: &[char] = &[
    'a', 'b', 'k', 'x', 'z', 'A', 'K', 'Z', '0', '9', ' ', ' ', 'q', 'Q',
];
const RARE: &[char] = &[
    '\t', '\n', '\x0b', '\x0c', '\r', '-', ':', '_', '\u{212a}', '\u{130}', '\u{85}', '\u{a0}',
    'é', 'Σ', '\0', '~',
];

fn text(draws: &mut Draws, len: usize, rare_one_in: usize) -> String {
    let mut out = String::new();
    while out.len() < len {
        let c = if draws.below(rare_one_in) == 0 {
            *draws.pick(RARE)
        } else {
            *draws.pick(COMMON)
        };
        // A space after a space mostly redrawn, so a run of words is common
        // and two spaces (refused in a name) are still drawn.
        if c == ' ' && out.ends_with(' ') && draws.below(8) != 0 {
            continue;
        }
        out.push(c);
    }
    out
}

fn name(draws: &mut Draws) -> String {
    let len = draws.length(&[5, 12, 40, 400, 430, 1_300]);
    // About one name in three holds a rare character, at any length.
    let mut body = text(draws, len, len.saturating_mul(3).max(10));
    if draws.below(6) == 0 {
        body = format!(
            "{}{body}",
            draws.pick(&[
                "specific linkage revelation ",
                "Specific LINKAGE revelation "
            ])
        );
    }
    if draws.below(8) == 0 {
        body.push_str(draws.pick(&[" protocol", " PROTOCOL", "protocol"]));
    }
    let edge = ["", " ", "  ", "\t", "\r\n", "\x0b", "\u{85}", "\u{a0}"];
    format!("{}{body}{}", draws.pick(&edge), draws.pick(&edge))
}

/// (b) 24,000 requests drawn from a fixed seed across the admitted space and
/// its edges: each key, or each refusal, is the oracle's, and an admitted
/// ASCII request is written on the stack. The raw derivation's key is drawn
/// beside it, its invoice number up to past the buffer.
#[test]
fn a_seeded_property_holds_the_stack_key_to_todays_92() {
    const SEED: u64 = 0x0092_1636;
    const DRAWS: usize = 24_000;
    let mut draws = Draws(SEED);
    let counterparties = counterparties();
    let (mut admitted, mut refused, mut heap) = (0, 0, 0);
    for _ in 0..DRAWS {
        let level = *draws.pick(&LEVELS);
        let name = name(&mut draws);
        let key_len = draws.length(&[1, 8, 40, 800]);
        let key_id = text(&mut draws, key_len, 6);
        let counterparty = draws.pick(&counterparties);
        let (method, selves) = *draws.pick(&METHODS);
        let for_self = *draws.pick(selves);
        let protocol = Protocol::new(level, name.as_str());
        let oracle = today::cache_key(method, &protocol, &key_id, counterparty, for_self);
        assert_eq!(
            key_now(method, &protocol, &key_id, counterparty, for_self),
            oracle,
            "seed {SEED:#x}: {method} {level:?} {name:?} {key_id:?} {for_self:?}"
        );
        match (&oracle, name.is_ascii()) {
            (Ok(_), true) => {
                admitted += 1;
                assert_eq!(
                    on_the_stack(method, &protocol, &key_id, counterparty, for_self),
                    Some(true),
                    "seed {SEED:#x}: {name:?}"
                );
            }
            (Ok(_), false) => {
                admitted += 1;
                heap += 1;
            }
            (Err(_), _) => refused += 1,
        }
        let invoice_len = draws.length(&[1_235, 40]);
        let invoice = text(&mut draws, invoice_len, 10);
        assert_eq!(
            raw_key_now(&invoice, counterparty),
            Ok(today::raw_cache_key(&invoice, counterparty)),
            "seed {SEED:#x}: raw {invoice:?}"
        );
    }
    println!(
        "#92 property: seed {SEED:#x}, {DRAWS} requests: {admitted} admitted ({heap} past ASCII), {refused} refused"
    );
    assert!(
        admitted > DRAWS / 5 && refused > DRAWS / 5,
        "{admitted} admitted, {refused} refused"
    );
}

/// (c) A name past ASCII, and a name or an invoice number too long for the
/// buffer, take today's code whole: the same key or the same refusal.
#[test]
fn past_ascii_and_past_the_buffer_take_todays_code_92() {
    let counterparty = Counterparty::Self_;
    let long = of_len("abcd ", 2_000);
    for (name, admitted) in [
        // The Kelvin sign lower-cases to `k`: admitted, as today.
        ("\u{212a}elvin scale", true),
        // U+0085 and U+00A0 are trimmed as whitespace: admitted.
        ("\u{85}hello world\u{a0}", true),
        // U+0130 lower-cases to two characters: refused.
        ("\u{130}stanbul names", false),
        ("ΣΙΓΜΑ names", false),
        ("hello wörld", false),
        (long.as_str(), false),
    ] {
        for level in LEVELS {
            let protocol = Protocol::new(level, name);
            for (method, selves) in METHODS {
                for &for_self in selves {
                    let oracle = today::cache_key(method, &protocol, "k", &counterparty, for_self);
                    assert_eq!(oracle.is_ok(), admitted, "{name:?}");
                    assert_eq!(
                        on_the_stack(method, &protocol, "k", &counterparty, for_self),
                        Some(false)
                    );
                    assert_eq!(
                        key_now(method, &protocol, "k", &counterparty, for_self),
                        oracle
                    );
                }
            }
        }
    }
    for len in [1_234, 1_235, 1_236, 5_000] {
        let invoice = of_len("2-a b-k:", len);
        for counterparty in counterparties() {
            assert_eq!(
                raw_key_now(&invoice, &counterparty),
                Ok(today::raw_cache_key(&invoice, &counterparty))
            );
        }
    }
}

/// A request of `cache_key`: its method, protocol, key ID, counterparty and
/// `for_self`.
type Request<'a> = (&'a str, Protocol, &'a str, Counterparty, Option<bool>);

/// (d) No two derivations share a key. #1636's pair: a name that holds `:`
/// is refused, so it never meets the valid request whose fields join to the
/// same text. And one pair a join of the stack writer: the method and the
/// level (`:`), the level and the name (`-`), the name and the key ID (`-`),
/// the key ID and the counterparty (`:`), the counterparty and `for_self`
/// (`:`), and the raw derivation's invoice number beside `priv`'s, which
/// share one cache: each pair admitted is two keys.
#[test]
fn no_two_derivations_share_a_key_at_any_join_92() {
    let other = counterparties()[2].clone();
    let p = |level, name: &str| Protocol::new(level, name);
    // #1636: "payments" with key ID "a:b" against "payments:a" with "b".
    let valid = key_now(
        "sym",
        &p(SecurityLevel::App, "payments"),
        "a:b",
        &Counterparty::Self_,
        None,
    );
    let malformed = key_now(
        "sym",
        &p(SecurityLevel::App, "payments:a"),
        "b",
        &Counterparty::Self_,
        None,
    );
    assert!(valid.is_ok());
    assert_eq!(
        malformed,
        today::cache_key(
            "sym",
            &p(SecurityLevel::App, "payments:a"),
            "b",
            &Counterparty::Self_,
            None
        )
    );
    assert!(malformed.is_err());
    // The name and the key ID: a name cannot hold the `-` that would move
    // its boundary, so "hello-a" with "b" is refused beside "hello" with "a-b".
    assert!(key_now(
        "priv",
        &p(SecurityLevel::App, "hello-a"),
        "b",
        &Counterparty::Self_,
        None
    )
    .is_err());
    let pairs: [[Request<'_>; 2]; 6] = [
        // The method and the level.
        [
            (
                "priv",
                p(SecurityLevel::App, "hello world"),
                "k",
                Counterparty::Self_,
                None,
            ),
            (
                "pub",
                p(SecurityLevel::App, "hello world"),
                "k",
                Counterparty::Self_,
                None,
            ),
        ],
        // The level and the name.
        [
            (
                "priv",
                p(SecurityLevel::App, "1 hello"),
                "k",
                Counterparty::Self_,
                None,
            ),
            (
                "priv",
                p(SecurityLevel::Silent, "hello"),
                "k",
                Counterparty::Self_,
                None,
            ),
        ],
        // The name and the key ID.
        [
            (
                "priv",
                p(SecurityLevel::App, "hello"),
                "a-b",
                Counterparty::Self_,
                None,
            ),
            (
                "priv",
                p(SecurityLevel::App, "hello a"),
                "b",
                Counterparty::Self_,
                None,
            ),
        ],
        // The key ID and the counterparty.
        [
            (
                "priv",
                p(SecurityLevel::App, "hello"),
                "k:self",
                Counterparty::Anyone,
                None,
            ),
            (
                "priv",
                p(SecurityLevel::App, "hello"),
                "k",
                Counterparty::Self_,
                None,
            ),
        ],
        // The counterparty and `for_self`.
        [
            (
                "pub",
                p(SecurityLevel::App, "hello"),
                "k",
                other.clone(),
                Some(false),
            ),
            (
                "pub",
                p(SecurityLevel::App, "hello"),
                "k:anyone",
                Counterparty::Anyone,
                Some(false),
            ),
        ],
        // `for_self` both ways.
        [
            (
                "pub",
                p(SecurityLevel::App, "hello"),
                "k",
                other.clone(),
                Some(true),
            ),
            (
                "pub",
                p(SecurityLevel::App, "hello"),
                "k",
                other,
                Some(false),
            ),
        ],
    ];
    for [a, b] in &pairs {
        let ka = key_now(a.0, &a.1, a.2, &a.3, a.4).expect("admitted");
        let kb = key_now(b.0, &b.1, b.2, &b.3, b.4).expect("admitted");
        assert_ne!(ka, kb);
        assert_eq!(
            ka,
            today::cache_key(a.0, &a.1, a.2, &a.3, a.4).expect("admitted")
        );
        assert_eq!(
            kb,
            today::cache_key(b.0, &b.1, b.2, &b.3, b.4).expect("admitted")
        );
    }
    // The raw derivation shares the private cache with `priv`: its invoice
    // number "1-hello-k" names the same text, never the same key.
    let raw = raw_key_now("1-hello-k", &Counterparty::Self_).expect("a key");
    let priv_key = key_now(
        "priv",
        &p(SecurityLevel::App, "hello"),
        "k",
        &Counterparty::Self_,
        None,
    )
    .expect("admitted");
    assert_ne!(raw, priv_key);
    assert_eq!(
        (raw.as_str(), priv_key.as_str()),
        ("priv_raw:1-hello-k:self", "priv:1-hello-k:self:")
    );
}

/// (e) The room is what its comment states: each part at its longest with
/// its separators, 1,311 bytes, one more than the longest key a request
/// validation admits. That key, `pub` with `false` over the longest name,
/// key ID and counterparty admitted, is written by the stack writer whole,
/// 1,310 bytes, the oracle's; one byte more in the name or the key ID is
/// refused, so no admitted key is longer.
#[test]
fn the_room_is_each_part_at_its_longest_and_the_longest_key_fits_92() {
    const LINKAGE: &str = "specific linkage revelation ";
    let name = format!("{LINKAGE}{}", of_len("x", 430 - LINKAGE.len()));
    let key_id = of_len("k:-", 800);
    let other = counterparties()[2].clone();
    let protocol = Protocol::new(SecurityLevel::Counterparty, &name);
    let longest = |method: &str, for_self: Option<bool>| {
        let key = CachedKeyDeriver::stack_cache_key(method, &protocol, &key_id, &other, for_self)
            .expect("admitted")
            .expect("written on the stack");
        let text = key.as_str().expect("UTF-8").to_owned();
        assert_eq!(
            Ok(text.clone()),
            today::cache_key(method, &protocol, &key_id, &other, for_self)
        );
        text
    };
    let pub_false = longest("pub", Some(false));
    assert_eq!(pub_false.len(), 1_310, "the longest key admitted");
    assert_eq!(longest("pub", Some(true)).len(), 1_309);
    assert_eq!(longest("priv", None).len(), 1_306);
    assert_eq!(longest("sym", None).len(), 1_305);
    // Each part at its longest: `pub`'s longest key with the longest method.
    assert_eq!(KEY_ROOM, pub_false.len() - "pub".len() + "priv".len());
    assert_eq!(KEY_ROOM, 1_311);
    // One byte past the longest name or key ID is refused.
    let past_name = Protocol::new(SecurityLevel::Counterparty, format!("{name}x"));
    let past_key_id = format!("{key_id}k");
    for (protocol, key_id) in [(&past_name, &key_id), (&protocol, &past_key_id)] {
        assert!(today::cache_key("pub", protocol, key_id, &other, Some(false)).is_err());
        assert!(key_now("pub", protocol, key_id, &other, Some(false)).is_err());
    }
}
