//! The dispatch's reader of an inbound frame (`authmessage_event_arg`) held to
//! the reader it was cut from (#1879), to the two reads the dispatch made
//! before either (`SocketIoPacket::decode`, then `decode_event_args_text`) and
//! to the decoder alone, over generated frames.
#![cfg(test)]

use super::*;

/// The reader with an event's name read by a type of its own, as it stood.
mod before {
    use super::super::*;

    const AUTH_MESSAGE_EVENT: &str = "authMessage";

    struct Strict;

    impl<'de> serde::Deserialize<'de> for Strict {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(StrictVisitor)
        }
    }

    struct StrictVisitor;

    impl<'de> serde::de::Visitor<'de> for StrictVisitor {
        type Value = Strict;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("any JSON value")
        }

        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Strict, E> {
            Ok(Strict)
        }
        fn visit_some<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Strict, D::Error> {
            deserializer.deserialize_any(StrictVisitor)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
            while seq.next_element::<Strict>()?.is_some() {}
            Ok(Strict)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
            while map.next_entry::<Strict, Strict>()?.is_some() {}
            Ok(Strict)
        }
    }

    struct Head(bool);

    impl<'de> serde::Deserialize<'de> for Head {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(HeadVisitor)
        }
    }

    struct HeadVisitor;

    impl<'de> serde::de::Visitor<'de> for HeadVisitor {
        type Value = Head;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("a Socket.IO event name")
        }

        fn visit_str<E: serde::de::Error>(self, name: &str) -> Result<Head, E> {
            Ok(Head(name == AUTH_MESSAGE_EVENT))
        }
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Head, E> {
            Ok(Head(false))
        }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Head, E> {
            Ok(Head(false))
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Head, E> {
            Ok(Head(false))
        }
        fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Head, E> {
            Ok(Head(false))
        }
        fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Head, E> {
            Ok(Head(false))
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Head, E> {
            Ok(Head(false))
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Head, E> {
            Ok(Head(false))
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Head, E> {
            Ok(Head(false))
        }
        fn visit_some<D: serde::Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Head, D::Error> {
            deserializer
                .deserialize_any(StrictVisitor)
                .map(|Strict| Head(false))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Head, A::Error> {
            while seq.next_element::<Strict>()?.is_some() {}
            Ok(Head(false))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Head, A::Error> {
            while map.next_entry::<Strict, Strict>()?.is_some() {}
            Ok(Head(false))
        }
    }

    pub(super) struct DispatchHead {
        pub(super) is_auth_message: bool,
        pub(super) has_argument: bool,
    }

    impl<'de> serde::Deserialize<'de> for DispatchHead {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_seq(DispatchHeadVisitor)
        }
    }

    struct DispatchHeadVisitor;

    impl<'de> serde::de::Visitor<'de> for DispatchHeadVisitor {
        type Value = DispatchHead;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("a Socket.IO event argument array")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<DispatchHead, A::Error> {
            let head = seq.next_element::<Head>()?;
            let is_auth_message = matches!(head, Some(Head(true)));
            let has_argument = seq.next_element::<Strict>()?.is_some();
            while seq.next_element::<Strict>()?.is_some() {}
            Ok(DispatchHead {
                is_auth_message,
                has_argument,
            })
        }
    }

    pub(super) fn authmessage_event_arg(raw: &str) -> Option<Box<RawValue>> {
        let mut chars = raw.chars();
        if chars.next() != Some('2') {
            return None;
        }
        let (_nsp, rest) = split_namespace(chars.as_str());
        let (run, payload) = packet_rules::split_id_run(rest);
        packet_rules::read_id(run).ok()?;
        let head: DispatchHead = json::from_str(payload).ok()?;
        if !head.is_auth_message || !head.has_argument {
            return None;
        }
        decode_event_args_text(raw).ok()?.into_iter().nth(1)
    }
}

/// Members of the private name for a number: strings that are one number,
/// strings that are not, and every other kind of value.
const NUMBER_MEMBERS: &[&str] = &[
    r#""0""#,
    r#""-0""#,
    r#""1.50""#,
    r#""\u0031E+2""#,
    r#""1e400""#,
    r#""18446744073709551616""#,
    r#""""#,
    r#"" 1""#,
    r#""1 ""#,
    r#""+1""#,
    r#""01""#,
    r#""1.""#,
    r#""1 2""#,
    r#""NaN""#,
    r#""text""#,
    r#""[1]""#,
    r#""\ud834""#,
    "0",
    "1.5",
    "null",
    "true",
    "[]",
    r#"["1"]"#,
    "{}",
    r#"{"a":"1"}"#,
    r#"{"$serde_json::private::Number":"1"}"#,
];

/// The JSON reader's private member name for a raw value.
const PRIVATE_NAME: &str = "$serde_json::private::RawValue";

/// Whether this build's JSON reader keeps a number's text (its
/// `arbitrary_precision` feature), seen by a number no double holds.
fn keeps_number_texts() -> bool {
    json::from_str::<Value>("1e400").is_ok()
}

/// A seeded generator (xorshift64*): the same frames on every run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let word = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33;
        usize::try_from(word).unwrap() % n
    }

    fn pick(&mut self, items: &[&'static str]) -> &'static str {
        items[self.below(items.len())]
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    /// Mostly nothing, else white space of a kind JSON takes or does not.
    fn space(&mut self) -> &'static str {
        if self.chance(92) {
            return "";
        }
        self.pick(&[
            " ", "\n", "\t", "\r", "\r\n  ", " ", "\n", "\u{b}", "\u{a0}", "\u{feff}",
        ])
    }

    /// An event's name: the one dispatched, spelt plainly or by escapes, names
    /// near it, reserved names, and values that are no text.
    fn name(&mut self) -> String {
        if self.chance(60) {
            return r#""authMessage""#.into();
        }
        if self.chance(8) {
            return self.value(1);
        }
        self.pick(&[
            r#""\u0061uthMessage""#,
            r#""auth\u004dessage""#,
            r#""auth\u004Dessage""#,
            r#""authMessage ""#,
            r#"" authMessage""#,
            r#""authmessage""#,
            r#""authMessag""#,
            r#""authMessages""#,
            r#""authMessage\u0000""#,
            r#""\\u0061uthMessage""#,
            r#""auth\/Message""#,
            "\"\u{ff41}uthMessage\"",
            r#""\uff41uthMessage""#,
            r#""\ud834""#,
            r#""""#,
            r#""other""#,
            r#""connect""#,
            r#""disconnect""#,
            "7",
            "1e400",
            "null",
            "true",
            r#"["authMessage"]"#,
            r#"{"authMessage":1}"#,
            r#"{"$serde_json::private::RawValue":"\"authMessage\""}"#,
            r#"{"$serde_json::private::RawValue":"\"other\""}"#,
            r#"{"$serde_json::private::Number":"1"}"#,
            r#"{"$serde_json::private::Number":"authMessage"}"#,
        ])
        .into()
    }

    /// A value of any JSON kind, some of them no JSON.
    fn value(&mut self, depth: usize) -> String {
        if self.chance(2) {
            return self.nest();
        }
        if self.chance(3) {
            return self.private_object();
        }
        if self.chance(3) {
            return self.number_object();
        }
        match self.below(if depth == 0 { 6 } else { 10 }) {
            0 | 1 => self
                .pick(&[
                    "0",
                    "-0",
                    "-0.0",
                    "1",
                    "-1",
                    "1.5",
                    "1E3",
                    "1e-400",
                    "1e308",
                    "1e309",
                    "-1e400",
                    "18446744073709551615",
                    "18446744073709551616",
                    "-9223372036854775809",
                    "01",
                    "1.",
                    "+1",
                    ".5",
                    "-",
                    "NaN",
                    "0.1000000000000000055511151231257827",
                ])
                .into(),
            2 => self
                .pick(&["null", "true", "false", "nul", "True", ""])
                .into(),
            3..=5 => self
                .pick(&[
                    r#""""#,
                    r#""text""#,
                    r#""authMessage""#,
                    r#""\ud834\udd1e""#,
                    r#""\ud834""#,
                    r#""\udd1e""#,
                    r#""\u00e9""#,
                    "\"\u{e9}\u{1d11e}\"",
                    r#""a\nb\\""#,
                    r#""a\/b""#,
                    r#""\x""#,
                    r#""\u12""#,
                    "\"a\nb\"",
                    r#""open"#,
                    r#""],\"""#,
                ])
                .into(),
            6 | 7 => {
                let items: Vec<String> =
                    (0..self.below(4)).map(|_| self.value(depth - 1)).collect();
                self.list("[", &items, "]")
            }
            _ => {
                let members: Vec<String> = (0..self.below(4))
                    .map(|_| {
                        let key = self.pick(&[
                            r#""a""#,
                            r#""b""#,
                            r#""a""#,
                            r#""\ud834""#,
                            r#""\u0061""#,
                            r#""$serde_json::private::RawValue""#,
                            r#""$serde_json::private::RawValues""#,
                            r#""$serde_json::private::RawValu""#,
                            r#""$serde_json::private::Number""#,
                            r#""$serde_json::private::Number ""#,
                            r#""$serde_json::private::Numbe""#,
                            "1",
                        ]);
                        let (left, right) = (self.space(), self.space());
                        format!("{key}{left}:{right}{}", self.value(depth - 1))
                    })
                    .collect();
                self.list("{", &members, "}")
            }
        }
    }

    /// The object the decoder takes for the value inside it, and near it.
    fn private_object(&mut self) -> String {
        let key = self.pick(&[
            r#""$serde_json::private::RawValue""#,
            r#""\u0024serde_json::private::RawValue""#,
        ]);
        let inner = self.pick(&[
            r#""1""#,
            r#""{\"a\":[1,2]}""#,
            r#""\"authMessage\"""#,
            r#"" 1""#,
            r#""1e400""#,
            r#""[""#,
            r#""{\"$serde_json::private::RawValue\":\"1\"}""#,
            "1",
            "null",
        ]);
        let more = self.pick(&["", "", "", r#","a":1"#]);
        format!("{{{key}:{inner}{more}}}")
    }

    /// An object that holds the private member name for a number, first or
    /// later, its member of any kind, now and then deep in lists and objects.
    fn number_object(&mut self) -> String {
        let key = self.pick(&[
            r#""$serde_json::private::Number""#,
            r#""\u0024serde_json::private::Number""#,
        ]);
        let before = self.pick(&["", "", "", r#""a":1,"#]);
        let member = if self.chance(20) {
            self.value(1)
        } else {
            self.pick(NUMBER_MEMBERS).into()
        };
        let after = self.pick(&["", "", "", r#","a":1"#]);
        let mut text = format!("{{{before}{key}:{member}{after}}}");
        if self.chance(20) {
            for _ in 0..self.below(130) {
                text = if self.chance(50) {
                    format!("[{text}]")
                } else {
                    format!(r#"{{"a":{text}}}"#)
                };
            }
        }
        text
    }

    /// A value nested around the recursion limit, in lists, objects or both.
    fn nest(&mut self) -> String {
        let depth = [3, 60, 124, 125, 126, 127, 128, 129, 200][self.below(9)];
        let shape = self.below(3);
        let object = |level: usize| shape == 1 || (shape == 2 && level.is_multiple_of(2));
        let mut text = String::new();
        for level in 0..depth {
            text.push_str(if object(level) { r#"{"a":"# } else { "[" });
        }
        text.push('0');
        for level in (0..depth).rev() {
            text.push(if object(level) { '}' } else { ']' });
        }
        text
    }

    fn list(&mut self, open: &str, items: &[String], close: &str) -> String {
        let mut text = String::from(open);
        for (index, item) in items.iter().enumerate() {
            if index > 0 {
                text.push(',');
            }
            text.push_str(self.space());
            text.push_str(item);
            text.push_str(self.space());
        }
        if self.chance(1) {
            text.push(',');
        }
        text + close
    }

    /// A Socket.IO frame: its type, attachment count, namespace, id and
    /// payload, what follows them, and now and then one character of it lost.
    fn frame(&mut self) -> String {
        let mut frame = String::from(if self.chance(88) {
            "2"
        } else {
            self.pick(&["0", "1", "3", "4", "5", "6", "9", "x", "", " ", "\u{e9}"])
        });
        if self.chance(3) {
            frame.push_str(self.pick(&["0-", "1-", "12-", "-"]));
        }
        if self.chance(20) {
            frame.push_str(self.pick(&[
                "/,",
                "/room,",
                "/a?b=[1],",
                "/authMessage,",
                "/room",
                ",",
            ]));
        }
        if self.chance(20) {
            frame.push_str(self.pick(&[
                "0",
                "17",
                "007",
                " ",
                " 5 ",
                "1 2",
                "\u{feff}12\u{3000}",
                "\u{b}",
                "18446744073709551615",
                "18446744073709551616",
                "-1",
            ]));
        }
        if self.chance(95) {
            let mut items = vec![self.name()];
            items.extend((0..self.below(4)).map(|_| self.value(3)));
            if self.chance(3) {
                items.clear();
            }
            frame.push_str(&self.list("[", &items, "]"));
        } else {
            frame.push_str(&self.value(2));
        }
        if self.chance(6) {
            frame.push_str(self.pick(&[" ", "\n", "\t\r", "]", "x", "0", ",", "\u{a0}", "\0"]));
        }
        if self.chance(4) {
            let lost = self.below(frame.chars().count() + 1);
            frame = frame
                .chars()
                .enumerate()
                .filter_map(|(at, c)| (at != lost).then_some(c))
                .collect();
        }
        frame
    }
}

/// The text after a frame's type, namespace and id, as the reader cuts it.
fn payload(frame: &str) -> &str {
    let mut chars = frame.chars();
    chars.next();
    packet_rules::split_id_run(split_namespace(chars.as_str()).1).1
}

/// The argument the decoder reads of an `authMessage` EVENT.
fn decoder_reads(frame: &str) -> Option<Value> {
    match SocketIoPacket::decode(frame) {
        Ok(SocketIoPacket::Event { data, .. }) if data.first()? == "authMessage" => {
            data.into_iter().nth(1)
        }
        _ => None,
    }
}

/// How many frames of a run the readers handed on, refused in the payload, and
/// refused where the decoder reads them; how many hold the private name for a
/// number, and how many of those the reader refuses and its earlier form read.
#[derive(Default)]
struct Seen {
    handed_on: usize,
    refused: usize,
    decoder_alone: usize,
    number_name: usize,
    number_name_refused: usize,
}

/// One frame through every reader.
fn compare(frame: &str, seen: &mut Seen) {
    let read = authmessage_event_arg(frame);
    let text = read.as_deref().map(RawValue::get);

    // The reader it was cut from: the argument's text, the verdict on the
    // argument array and every word of a refusal. That form read the private
    // name for a number as any other name, in every build.
    let names_number = frame.replace(r"\u0024", "$").contains(NUMBER_NAME);
    let head = json::from_str::<DispatchHead>(payload(frame))
        .map(|head| (head.is_auth_message, head.has_argument))
        .map_err(|e| e.to_string());
    let head_was = json::from_str::<before::DispatchHead>(payload(frame))
        .map(|head| (head.is_auth_message, head.has_argument))
        .map_err(|e| e.to_string());
    if names_number && number_name_has_a_meaning() && head.is_err() {
        assert!(text.is_none(), "{frame:?}");
        seen.number_name_refused += usize::from(head_was.is_ok());
    } else {
        let was = before::authmessage_event_arg(frame);
        assert_eq!(text, was.as_deref().map(RawValue::get), "{frame:?}");
        assert_eq!(head, head_was, "{frame:?}");
    }

    // The two reads of the dispatch before either.
    let decoded = decoder_reads(frame);
    let two_reads = decoded.as_ref().and_then(|_| {
        let args = decode_event_args_text(frame).ok()?;
        args.into_iter().nth(1)
    });
    assert_eq!(text, two_reads.as_deref().map(RawValue::get), "{frame:?}");

    // The decoder: the same argument, save where the private name stands.
    match (&decoded, text) {
        (Some(_), None) => {
            let plain = frame.replace(r"\u0024", "$");
            assert!(plain.contains(PRIVATE_NAME), "{frame:?}");
            seen.decoder_alone += 1;
        }
        _ => assert_eq!(
            decoded,
            text.map(|text| json::from_str(text).unwrap()),
            "{frame:?}"
        ),
    }
    seen.number_name += usize::from(names_number);
    seen.handed_on += usize::from(text.is_some());
    seen.refused += usize::from(head.is_err());
}

/// A quarter of the generated frames, 520,000 in all.
fn sweep(seed: u64) {
    let mut rng = Rng(seed);
    let mut seen = Seen::default();
    for _ in 0..130_000 {
        compare(&rng.frame(), &mut seen);
    }
    println!(
        "130000 frames: {} handed on, {} arrays refused, {} read by the decoder alone, \
         {} with the private name for a number, {} of them refused for it",
        seen.handed_on,
        seen.refused,
        seen.decoder_alone,
        seen.number_name,
        seen.number_name_refused
    );
    // Each kind is met, so the agreement is not that of readers that refuse all
    assert!(seen.handed_on > 5_000 && seen.refused > 5_000 && seen.decoder_alone > 100);
    assert!(seen.number_name > 5_000);
    // That name is refused for its member in the one build that gives it a meaning
    assert_eq!(seen.number_name_refused > 500, keeps_number_texts());
    assert_eq!(seen.number_name_refused > 0, keeps_number_texts());
}

#[test]
fn the_reader_answers_as_before_on_generated_frames_1_1879() {
    sweep(1);
}

#[test]
fn the_reader_answers_as_before_on_generated_frames_2_1879() {
    sweep(2);
}

#[test]
fn the_reader_answers_as_before_on_generated_frames_3_1879() {
    sweep(3);
}

#[test]
fn the_reader_answers_as_before_on_generated_frames_4_1879() {
    sweep(4);
}

/// The decoder reads each of these frames to the argument `1`, and the
/// dispatch refuses each: the one kind of frame on which the two differ.
#[test]
fn the_private_raw_value_name_is_read_by_the_decoder_and_refused_here_1879() {
    for frame in [
        r#"2[{"$serde_json::private::RawValue":"\"authMessage\""},1]"#,
        r#"2["authMessage",{"$serde_json::private::RawValue":"1"}]"#,
        r#"2["authMessage",{"\u0024serde_json::private::RawValue":"1"}]"#,
        r#"2["authMessage",1,{"$serde_json::private::RawValue":"1"}]"#,
        r#"2["authMessage",1,[{"a":{"$serde_json::private::RawValue":"1"}}]]"#,
    ] {
        assert_eq!(decoder_reads(frame), Some(Value::from(1)), "{frame}");
        assert!(authmessage_event_arg(frame).is_none(), "{frame}");
        compare(frame, &mut Seen::default());
    }
    // A member after the first, or a name one character longer or shorter, is
    // any other name to both
    for argument in [
        r#"{"a":1,"$serde_json::private::RawValue":"1"}"#,
        r#"{"$serde_json::private::RawValues":"1"}"#,
        r#"{"$serde_json::private::RawValu":"1"}"#,
    ] {
        let frame = format!(r#"2["authMessage",{argument}]"#);
        assert!(decoder_reads(&frame).is_some(), "{frame}");
        let read = authmessage_event_arg(&frame).unwrap();
        assert_eq!(read.get(), argument);
    }
}

/// An object that holds the private member name for a number is answered as the
/// two reads answer it, in the build this runs in: any other object where the
/// name has no meaning, and where it has one, a number if the name stands first
/// and alone and its member is a string that is one.
#[test]
fn the_private_number_name_is_answered_as_a_value_read_answers_it_1879() {
    assert_eq!(number_name_has_a_meaning(), keeps_number_texts());
    let deep = |object: &str| format!("{}{object}{}", "[".repeat(100), "]".repeat(100));
    for member in NUMBER_MEMBERS {
        if member.contains("ud834") {
            continue; // refused in every build, for its lone surrogate
        }
        let is_number = NUMBER_MEMBERS[..6].contains(member);
        for (object, read_as_number) in [
            (format!(r#"{{"{NUMBER_NAME}":{member}}}"#), is_number),
            (
                format!(r#"{{"\u0024{}":{member}}}"#, &NUMBER_NAME[1..]),
                is_number,
            ),
            (format!(r#"{{"{NUMBER_NAME}":{member},"a":1}}"#), false),
        ] {
            let read = !number_name_has_a_meaning() || read_as_number;
            for arguments in [
                object.clone(),
                format!("1,{object}"),
                format!(r#"{{"b":[{object}]}}"#),
                deep(&object),
            ] {
                let frame = format!(r#"2["authMessage",{arguments}]"#);
                assert_eq!(authmessage_event_arg(&frame).is_some(), read, "{frame}");
                compare(&frame, &mut Seen::default());
            }
        }
        // After another member the name is any other name, in every build,
        // and what it holds is read as any value is
        let own = json::from_str::<Value>(member).is_ok();
        let frame = format!(r#"2["authMessage",{{"a":1,"{NUMBER_NAME}":{member}}}]"#);
        assert_eq!(authmessage_event_arg(&frame).is_some(), own, "{frame}");
        compare(&frame, &mut Seen::default());
    }
}

/// The private member name for a number is matched whole: a name one character
/// longer or shorter is any other name, in every build, so its member may be of
/// any kind.
#[test]
fn a_name_near_the_private_number_name_is_any_other_name_1879() {
    for name in [
        "$serde_json::private::Number ",
        "$serde_json::private::Numbe",
    ] {
        let argument = format!(r#"{{"{name}":1}}"#);
        let frame = format!(r#"2["authMessage",{argument}]"#);
        let read = authmessage_event_arg(&frame);
        assert_eq!(read.as_deref().map(RawValue::get), Some(argument.as_str()));
        assert_eq!(decoder_reads(&frame).unwrap()[name], 1, "{frame}");
        compare(&frame, &mut Seen::default());
    }
}

/// What the reader does with that name's member where the name has a meaning,
/// asked directly, so that a build that gives it none runs those lines too.
#[test]
fn the_member_of_the_private_number_name_is_one_number_1879() {
    struct Member;

    impl<'de> serde::Deserialize<'de> for Member {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_map(MemberVisitor)
        }
    }

    struct MemberVisitor;

    impl<'de> serde::de::Visitor<'de> for MemberVisitor {
        type Value = Member;

        fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.write_str("an object")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Member, A::Error> {
            assert!(matches!(map.next_key()?, Some(Strict::NumberName)));
            read_number_member(map).map(|_| Member)
        }
    }

    for member in NUMBER_MEMBERS {
        // A number no double holds is one only where a number keeps its text
        let is_number = NUMBER_MEMBERS[..6].contains(member)
            && (*member != r#""1e400""# || keeps_number_texts());
        for (after, read) in [("", is_number), (r#","a":1"#, false)] {
            let object = format!(r#"{{"{NUMBER_NAME}":{member}{after}}}"#);
            assert_eq!(json::from_str::<Member>(&object).is_ok(), read, "{object}");
            if number_name_has_a_meaning() {
                assert_eq!(json::from_str::<Value>(&object).is_ok(), read, "{object}");
            }
        }
    }
}

/// The argument array of an event passed over is read whole: what refuses an
/// `authMessage` refuses it, in the words a `Value` read has for it.
#[test]
fn an_event_passed_over_is_still_read_whole_1879() {
    let deep = format!("{}0{}", "[".repeat(127), "]".repeat(127));
    let under = format!("{}0{}", "[".repeat(126), "]".repeat(126));
    for name in [r#""other""#, r#""authMessage""#, "7"] {
        for last in [
            "1e400",
            r#""\ud834""#,
            "nul",
            "01",
            "{",
            r#"{"a"}"#,
            deep.as_str(),
        ] {
            for args in [last.to_string(), format!("1,{last}"), format!("1,2,{last}")] {
                let array = format!("[{name},{args}]");
                let refusal = json::from_str::<DispatchHead>(&array).err();
                let value = json::from_str::<Value>(&array).err();
                // A build that keeps a number's text ranges no number
                let read = last == "1e400" && keeps_number_texts();
                assert_eq!(refusal.is_none(), read, "{array}");
                assert_eq!(
                    refusal.map(|e| e.to_string()),
                    value.map(|e| e.to_string()),
                    "{array}"
                );
            }
        }
        let array = format!("[{name},1,{under}]");
        let head = json::from_str::<DispatchHead>(&array).unwrap();
        assert_eq!(head.is_auth_message, name == r#""authMessage""#);
        assert!(head.has_argument);
    }
}
