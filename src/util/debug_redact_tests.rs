#![cfg(test)]
//! The unit tests of `debug_redact`.
use super::*;

fn url(text: &str) -> String {
    format!("{:?}", Url(text))
}

#[test]
fn host_pairs_print_each_host_redacted_beside_its_value() {
    let hosts: std::collections::BTreeMap<String, u8> = [
        ("https://u:p@a.invalid/x?q=1#f".to_owned(), 1),
        ("https://b.invalid".to_owned(), 2),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        format!("{:?}", host_pairs(&hosts)),
        "[(\"https://b.invalid\", 2), \
         (\"https://<redacted>@a.invalid/x?<redacted>#<redacted>\", 1)]"
    );
}

#[test]
fn a_url_prints_its_scheme_host_port_and_path() {
    assert_eq!(url("https://arc.taal.com"), "\"https://arc.taal.com\"");
    assert_eq!(
        url("https://api.example.com:8443/v1/tx"),
        "\"https://api.example.com:8443/v1/tx\""
    );
    assert_eq!(url("ws://[::1]:3000/socket"), "\"ws://[::1]:3000/socket\"");
    assert_eq!(url("http://localhost:/"), "\"http://localhost:/\"");
}

/// The host test of `redacted_url` (#1369): a host is read when it is plain
/// (letters, digits and `-._~%`) or a bracketed address of hex digits, `:` and
/// `.`; an empty host, a character outside both and a bracketed host with one
/// outside its own set are not a URL here.
#[test]
fn a_url_host_is_read_plain_or_bracketed_and_refused_otherwise_1369() {
    for (text, read) in [
        ("https://a-b.c_d~e%20/x", true),
        ("ws://[::1]/x", true),
        ("ws://[fe80::1.2.3.4]:9", true),
        ("https:///x", false),
        ("https://a^b/x", false),
        ("ws://[::g]/x", false),
        ("ws://[a-b]/x", false),
        ("https://[]/x", true),
        ("https://a]/x", false),
    ] {
        assert_eq!(redacted_url(text).is_some(), read, "{text}");
    }
}

/// The fixed words that stand for a withheld text of `text`'s length where
/// the URL given holds a secret part.
#[cfg(feature = "transaction")]
fn withheld_for(text: &str) -> String {
    format!(
        "an answer text of {} bytes is withheld: the request URL holds a secret part",
        text.len()
    )
}

/// The fixed words that stand for a withheld text of `text`'s length where
/// the answer came from another URL than the one given.
#[cfg(feature = "transaction")]
fn withheld_elsewhere(text: &str) -> String {
    format!(
        "an answer text of {} bytes is withheld: the answer came from another URL than the one \
         given",
        text.len()
    )
}

/// The decision for an answer whose request was given `asked` and that
/// came from it, `text` as the decision writes it.
#[cfg(feature = "transaction")]
fn answer_text<'a>(text: &'a str, asked: &str) -> std::borrow::Cow<'a, str> {
    AnswerText::for_answer(asked, asked).of(text)
}

/// A request URL with a user part, a password, a query value or a
/// fragment of eight bytes or more withholds the answer's text whole, whatever the text
/// holds; the decision reads the URL alone (#1671).
#[cfg(feature = "transaction")]
#[test]
fn an_answer_to_a_url_with_a_secret_part_is_withheld_whole_1671() {
    let answer = "Cannot PUT /put/file?sig=<anything>; the rest";
    for asked in [
        "https://username:password@a.invalid:8443/put/file#frag",
        "https://u@a.invalid/put/file",
        "https://:p@a.invalid/",
        "https://a.invalid/put/file?sig=EIGHT888",
        "https://a.invalid/put/file?a=1&EIGHT888",
        "https://a.invalid?sig=EIGHT888#x",
        "not a url?x=EIGHT888",
        "https://a.invalid/x#fragment=LONGER_THAN_EIGHT",
        "https://a.invalid/x?a=1;b=SEVEN77",
        "https://a.invalid/x?token=abcd;efgh",
    ] {
        assert_eq!(answer_text(answer, asked), withheld_for(answer), "{asked}");
        assert!(AnswerText::for_answer(asked, asked).withheld(), "{asked}");
    }
    assert_eq!(
        AnswerText::for_answer("https://u@a.invalid/", "https://u@a.invalid/").words(1234),
        Some(
            "an answer text of 1234 bytes is withheld: the request URL holds a secret part".into()
        )
    );
}

/// A URL with no user part, a query under eight bytes and a fragment under
/// eight bytes hands the answer back as it came, borrowed (#1671).
#[cfg(feature = "transaction")]
#[test]
fn an_answer_to_a_url_with_short_values_alone_is_written_as_received_1671() {
    let text = "Cannot PUT /put/file?k=SEVEN77 here, see https://b.invalid/?q=other";
    for asked in [
        "https://a.invalid/put/file",
        "https://a.invalid/put/file?k=SVN77",
        "https://a.invalid/a@b?k=1",
        "http://127.0.0.1:3000/v1/tx",
        "http://[::1]:8080/v1/tx",
        "https://a.invalid/x?",
        "https://a.invalid/x?a;b=1",
        "https://a.invalid/x#short",
        "https://a.invalid",
        "ws://a.invalid/socket?a",
    ] {
        assert!(
            matches!(
                answer_text(text, asked),
                std::borrow::Cow::Borrowed(same) if same == text
            ),
            "{asked}"
        );
    }
}

/// The decision reads the URL as the HTTP client's parser reads it, and
/// fails closed (#1671): a user part written in a form that parser accepts
/// without `://` after the scheme, or with slashes, backslashes or a tab
/// between them; a query component after a `;`; and a text that parser
/// refuses, each withholds the answer whole.
#[cfg(feature = "transaction")]
#[test]
fn an_answer_to_a_url_the_parser_reads_with_a_secret_part_is_withheld_1671() {
    let answer = "Bad request at /x";
    let user_part = [
        "http:///u:SECRET12@a.invalid/x",
        "http:u:SECRET12@a.invalid/x",
        "https:\\\\u:SECRET12@a.invalid/x",
        "http:/\\u:SECRET12@a.invalid/x",
        "http:\t//u:SECRET12@a.invalid/x",
    ];
    for asked in user_part {
        let parsed = url::Url::parse(asked).expect(asked);
        assert_eq!(parsed.username(), "u", "{asked}");
        assert_eq!(parsed.password(), Some("SECRET12"), "{asked}");
    }
    let unparsed = ["not a url", "", "http://a.invalid:99999/x", "http://[::1/x"];
    for asked in unparsed {
        assert!(url::Url::parse(asked).is_err(), "{asked}");
    }
    let query = ["https://a.invalid/x?SECRET1234;b=1"];
    for asked in user_part.into_iter().chain(query).chain(unparsed) {
        assert_eq!(
            answer_text(answer, asked),
            withheld_for(answer),
            "{asked:?}"
        );
    }
}

/// The query is read whole, never split (#1671): a query of seven bytes
/// is written and one of eight withheld whatever its values; a value a
/// server reads across an `&` (`a=1234&5678`, split on `;` alone) and a
/// component with no key whose base64 text ends in `=` padding are
/// withheld, each query eight bytes or more.
#[cfg(feature = "transaction")]
#[test]
fn a_query_is_read_whole_seven_bytes_written_eight_withheld_1671() {
    let decide = |url: &str| AnswerText::for_answer(url, url).withheld();
    assert!(!decide("https://a.invalid/x?a=bcdef"));
    assert!(decide("https://a.invalid/x?a=bcdefg"));
    assert!(decide("https://a.invalid/x?a=1234&5678"));
    assert!(decide("https://a.invalid/x?QUJDREVGRw=="));
}

/// The decision reads both URLs of an answer, the one the request was
/// given and the one the answer came from: where they differ once parsed
/// the text is withheld, whatever either holds; where they are equal once
/// parsed it is decided by the URL given; one that does not parse withholds
/// it (#1671).
#[cfg(feature = "transaction")]
#[test]
fn the_decision_reads_the_url_given_and_the_url_the_answer_came_from_1671() {
    let clean = "https://a.invalid/x";
    let secret = "https://a.invalid/dest?token=SECRET1234";
    assert!(!AnswerText::for_answer(clean, clean).withheld());
    assert!(!AnswerText::for_answer("HTTPS://A.invalid:443/x", clean).withheld());
    assert!(AnswerText::for_answer(clean, "https://a.invalid/y").withheld());
    assert!(AnswerText::for_answer(clean, secret).withheld());
    assert!(AnswerText::for_answer(secret, clean).withheld());
    assert!(AnswerText::for_answer(clean, "not a url").withheld());
    assert!(AnswerText::for_answer("not a url", "not a url").withheld());
    assert_eq!(
        AnswerText::for_answer(clean, secret).of("SECRET1234"),
        withheld_elsewhere("SECRET1234")
    );
}

/// The fixed words state the reason that holds (#1671): the secret-part
/// form where the URL given holds a secret part or does not parse, whatever
/// URL the answer came from; the other-URL form where the URL given holds
/// none and the answer came from another URL (or one that does not parse);
/// no words where the text is written.
#[cfg(feature = "transaction")]
#[test]
fn the_fixed_words_state_the_reason_that_holds_1671() {
    let text = "denied: the request is not known";
    let clean = "https://a.invalid/x";
    let secret = "https://a.invalid/x?token=SECRET1234";
    let other = "https://a.invalid/y";
    for (given, answered) in [(secret, secret), (secret, other), (secret, "not a url")] {
        let shown = AnswerText::for_answer(given, answered);
        assert_eq!(shown.of(text), withheld_for(text), "{given} {answered}");
    }
    for answered in [other, secret, "not a url"] {
        assert_eq!(
            AnswerText::for_answer("not a url", answered).of(text),
            withheld_for(text),
            "{answered}"
        );
        assert_eq!(
            AnswerText::for_answer(clean, answered).of(text),
            withheld_elsewhere(text),
            "{answered}"
        );
    }
    assert_eq!(AnswerText::for_answer(clean, clean).words(text.len()), None);
}

/// Over drawn answers and drawn URLs, what stands for a withheld text is
/// one of the two fixed forms with the text's length and nothing else: no
/// byte of the answer or of either URL enters it (#1671).
#[cfg(feature = "transaction")]
#[test]
fn the_fixed_words_hold_nothing_of_the_answer_or_of_either_url_1671() {
    let mut state: u64 = 0x1671_1671_1671_1671;
    let mut draw = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % u64::try_from(bound).unwrap_or(1)).unwrap_or(0)
    };
    let alphabet: Vec<char> = "aZ09:/?#@&=;%.-_ ~\\\t\u{e9}\u{1f600}".chars().collect();
    let text = |draw: &mut dyn FnMut(usize) -> usize, most: usize| -> String {
        (0..draw(most))
            .map(|_| alphabet.get(draw(alphabet.len())).copied().unwrap_or('a'))
            .collect()
    };
    let (mut secret_forms, mut other_forms) = (0, 0);
    for _ in 0..2000 {
        let answer = text(&mut draw, 40);
        let given = format!("https://a.invalid/{}", text(&mut draw, 24));
        let answered = if draw(2) == 0 {
            given.clone()
        } else {
            format!("https://b.invalid/{}", text(&mut draw, 24))
        };
        let shown = AnswerText::for_answer(&given, &answered);
        let written = shown.of(&answer);
        if !shown.withheld() {
            assert_eq!(written, answer);
            continue;
        }
        if written == withheld_for(&answer) {
            secret_forms += 1;
        } else {
            assert_eq!(written, withheld_elsewhere(&answer), "{given} {answered}");
            other_forms += 1;
        }
    }
    assert!(
        secret_forms > 0 && other_forms > 0,
        "{secret_forms} {other_forms}"
    );
}

/// A query the door's public reader accepts, handed whole, is no secret
/// part; one it refuses is decided as any other, and so is every other
/// part (#1671).
#[cfg(feature = "transaction")]
#[test]
fn a_query_value_the_public_reader_accepts_is_no_secret_part_1671() {
    let public: fn(&str) -> bool = |query| query == "key=PUBLIC_LOOKUP_KEY";
    let decide = |url: &str| AnswerText::for_answer_with_public_query(url, url, public).withheld();
    assert!(!decide("https://a.invalid/find?key=PUBLIC_LOOKUP_KEY"));
    assert!(decide("https://a.invalid/find?key=NOT_THE_KEY_FORM"));
    assert!(decide(
        "https://a.invalid/find?key=PUBLIC_LOOKUP_KEY&t=SECRET1234"
    ));
    assert!(decide("https://u:p@a.invalid/find?key=PUBLIC_LOOKUP_KEY"));
    assert!(decide(
        "https://a.invalid/find?key=PUBLIC_LOOKUP_KEY#FRAGMENT1"
    ));
    assert!(AnswerText::for_answer_with_public_query(
        "https://a.invalid/find?key=PUBLIC_LOOKUP_KEY",
        "https://a.invalid/other?key=PUBLIC_LOOKUP_KEY",
        public
    )
    .withheld());
    assert!(AnswerText::for_answer(
        "https://a.invalid/find?key=PUBLIC_LOOKUP_KEY",
        "https://a.invalid/find?key=PUBLIC_LOOKUP_KEY"
    )
    .withheld());
}

#[test]
fn a_json_value_and_a_maps_names_print_no_content_1671() {
    let value = serde_json::json!({"secret": "MARKER"});
    assert_eq!(format!("{:?}", JsonBytes(&value)), "<19 bytes>");
    let map: std::collections::BTreeMap<String, u8> = [("a".to_owned(), 1), ("b".to_owned(), 2)]
        .into_iter()
        .collect();
    assert_eq!(
        format!("{:?}", names(map.keys())),
        "{\"a\": <redacted>, \"b\": <redacted>}"
    );
}

#[test]
fn a_url_in_a_sentence_prints_redacted_and_unquoted_1671() {
    assert_eq!(
        Url("https://user:pass@host.invalid:8443/p?api_key=k#frag").to_string(),
        "https://<redacted>@host.invalid:8443/p?<redacted>#<redacted>"
    );
    assert_eq!(
        Url("https://api.example.com/v1/tx").to_string(),
        "https://api.example.com/v1/tx"
    );
    assert_eq!(Url("not a url").to_string(), "<unparsed url>");
}

#[test]
fn user_info_a_query_and_a_fragment_are_redacted() {
    assert_eq!(
        url("https://user:pass@host.invalid/p?api_key=k#frag"),
        "\"https://<redacted>@host.invalid/p?<redacted>#<redacted>\""
    );
    assert_eq!(
        url("https://key@h.invalid"),
        "\"https://<redacted>@h.invalid\""
    );
    assert_eq!(
        url("https://h.invalid?x"),
        "\"https://h.invalid?<redacted>\""
    );
    assert_eq!(
        url("https://h.invalid/#x?y"),
        "\"https://h.invalid/#<redacted>\""
    );
    assert_eq!(
        url("https://h.invalid/?"),
        "\"https://h.invalid/?<redacted>\""
    );
    // An `@` in the path is not user info.
    assert_eq!(url("https://h.invalid/a@b"), "\"https://h.invalid/a@b\"");
    // User info with `@` inside it: the last `@` ends it.
    assert_eq!(
        url("https://a@b:c@h.invalid/"),
        "\"https://<redacted>@h.invalid/\""
    );
}

#[test]
fn text_that_is_no_url_prints_nothing_of_itself() {
    for text in [
        "",
        "arc.taal.com",
        "user:pass@host",
        "mailto:someone@example.com",
        "https://",
        "https://host:secret/",
        "https://user:pa/ss@host/",
        "https://user:pa?ss@host/",
        "https://h.invalid/a b",
        "https://h.invalid/\u{e9}",
        "https://h.invalid/\"",
        "https://u:p\\@h.invalid/",
        "1https://h.invalid",
        "https://[::1/",
        "https://[::1]x/",
        "https://h\u{0}st/",
    ] {
        assert_eq!(url(text), "<unparsed url>", "{text:?}");
    }
}

#[test]
fn an_optional_url_prints_as_the_derive_would_shape_it() {
    assert_eq!(format!("{:?}", OptionUrl(&None)), "None");
    assert_eq!(
        format!("{:?}", OptionUrl(&Some("https://u@h.invalid/".into()))),
        "Some(\"https://<redacted>@h.invalid/\")"
    );
}

#[test]
fn a_byte_payload_prints_its_length_and_nothing_of_itself() {
    assert_eq!(format!("{:?}", Bytes(b"")), "<0 bytes>");
    assert_eq!(format!("{:?}", Bytes(b"PLAINTEXT_SECRET")), "<16 bytes>");
    assert!(!format!("{:?}", Bytes(b"PLAINTEXT_SECRET")).contains("PLAINTEXT"));
}

#[test]
fn an_optional_byte_payload_prints_as_the_derive_would_shape_it() {
    assert_eq!(format!("{:?}", OptBytes::<Vec<u8>>(&None)), "None");
    assert_eq!(
        format!("{:?}", OptBytes(&Some(b"abcd".to_vec()))),
        "Some(<4 bytes>)"
    );
    assert!(!format!("{:?}", OptBytes(&Some(b"SECRET".to_vec()))).contains("SECRET"));
}

#[test]
fn a_content_map_prints_its_names_and_redacts_its_values() {
    let mut map = std::collections::BTreeMap::new();
    map.insert("name".to_owned(), "PLAINTEXT_NAME".to_owned());
    map.insert("email".to_owned(), "PLAINTEXT_EMAIL".to_owned());
    let printed = format!("{:?}", RedactedMap(&map));
    assert_eq!(printed, "{\"email\": <redacted>, \"name\": <redacted>}");
    assert!(!printed.contains("PLAINTEXT"));
}

#[test]
fn an_optional_content_map_prints_as_the_derive_would_shape_it() {
    assert_eq!(
        format!(
            "{:?}",
            OptionRedactedMap::<std::collections::BTreeMap<String, String>>(&None)
        ),
        "None"
    );
    let mut map = std::collections::BTreeMap::new();
    map.insert("name".to_owned(), "PLAINTEXT_NAME".to_owned());
    let printed = format!("{:?}", OptionRedactedMap(&Some(map)));
    assert_eq!(printed, "Some({\"name\": <redacted>})");
    assert!(!printed.contains("PLAINTEXT"));
}

#[test]
fn every_header_value_is_redacted_but_the_public_names() {
    let list = vec![
        ("Cookie".to_owned(), "c=1".to_owned()),
        ("Content-Type".to_owned(), "text/plain".to_owned()),
        ("X-BSV-AUTH-NONCE".to_owned(), "bm9uY2U=".to_owned()),
        ("x-bsv-topic".to_owned(), "t".to_owned()),
    ];
    assert_eq!(
        format!("{:?}", HeaderList(&list)),
        "[(\"Cookie\", <redacted>), (\"Content-Type\", \"text/plain\"), \
         (\"X-BSV-AUTH-NONCE\", \"bm9uY2U=\"), (\"x-bsv-topic\", <redacted>)]"
    );
    let map: std::collections::HashMap<String, String> =
        [("Set-Cookie".to_owned(), "s".to_owned())].into();
    assert_eq!(
        format!("{:?}", HeaderMap(&map)),
        "{\"Set-Cookie\": <redacted>}"
    );
}

#[cfg(feature = "auth")]
#[test]
fn the_public_bsv_names_are_the_transports_constants() {
    use crate::auth::transports::http::headers;
    let constants = [
        headers::VERSION,
        headers::IDENTITY_KEY,
        headers::NONCE,
        headers::YOUR_NONCE,
        headers::SIGNATURE,
        headers::MESSAGE_TYPE,
        headers::REQUEST_ID,
        headers::REQUESTED_CERTIFICATES,
    ];
    let bsv: Vec<&str> = PUBLIC_HEADERS
        .iter()
        .copied()
        .filter(|n| n.starts_with("x-bsv-"))
        .collect();
    assert_eq!(bsv, constants);
}

/// The whole list, not its `x-bsv-` part alone: a name added outside the
/// prefix (`x-vendor-auth`), removed or changed fails here.
#[cfg(feature = "auth")]
#[test]
fn the_public_header_names_are_exactly_the_eleven_held() {
    use crate::auth::transports::http::headers;
    let expected = [
        "content-type",
        "content-length",
        "accept",
        headers::VERSION,
        headers::IDENTITY_KEY,
        headers::NONCE,
        headers::YOUR_NONCE,
        headers::SIGNATURE,
        headers::MESSAGE_TYPE,
        headers::REQUEST_ID,
        headers::REQUESTED_CERTIFICATES,
    ];
    assert_eq!(PUBLIC_HEADERS, expected);
}
