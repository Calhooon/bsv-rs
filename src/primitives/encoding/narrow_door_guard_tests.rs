#![cfg(test)]
//! No reader of the crate reads a count or a length of outside bytes through
//! `Reader::read_var_int_num` or `Reader::read_var_bytes` (#1650): each answers
//! a value above `u32::MAX` with a refusal of its own on a 32-bit target alone.
//! Every reader reads through `Reader::read_count` and
//! `Reader::read_counted_bytes`. A 64-bit host never meets that refusal, so
//! this reads the text of every file under `src/`. Beside it, no library code
//! turns an integer into an index by `usize::try_from` or casts a read's
//! answer `as usize` but through `primitives::to_index`, the one conversion
//! the unit tests' width switch narrows, save the listed conversions of
//! values no outside bytes carry or that every target holds whole.

/// The two narrow doors, spelled so this file names neither.
const DOORS: [&str; 2] = [
    concat!("read_var_int", "_num"),
    concat!("read_var", "_bytes"),
];

/// The code of `text`, line for line: every comment and the inside of every
/// string and character literal blanked, so a door named in a comment or a
/// string is not a call.
fn code_of(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let at = |k: usize| chars.get(k).copied().unwrap_or('\0');
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    while i < chars.len() {
        let c = chars[i];
        if c == '/' && at(i + 1) == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && at(i + 1) == '*' {
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && at(i + 1) == '/') {
                if chars[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i += 2;
        } else if c == 'r' && !ident(at(i.wrapping_sub(1))) && matches!(at(i + 1), '"' | '#') {
            // A raw string: `r`, its hashes, a quote, to a quote and as many hashes.
            let mut j = i + 1;
            while at(j) == '#' {
                j += 1;
            }
            if at(j) != '"' {
                out.push(c);
                i += 1;
                continue;
            }
            let close: String = std::iter::once('"')
                .chain(chars[i + 1..j].iter().copied())
                .collect();
            let rest: String = chars[j + 1..].iter().collect();
            let len = rest
                .find(&close)
                .map_or(rest.len(), |end| end + close.len());
            out.extend(rest[..len.min(rest.len())].chars().filter(|&c| c == '\n'));
            i = j + 1 + rest[..len.min(rest.len())].chars().count();
        } else if c == '"' {
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    i += 1;
                }
                if at(i) == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i += 1;
        } else if c == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            // A character literal (a lifetime has no closing quote).
            i += if at(i + 1) == '\\' { 3 } else { 2 };
            while i < chars.len() && chars[i] != '\'' {
                i += 1;
            }
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out.split('\n').map(str::to_owned).collect()
}

/// The lines of `text`, from 1, whose code names either narrow door as a
/// whole word: called, named as a path, passed as a value, written with
/// spaces, or inside a macro's body alike.
fn narrow_door_lines(text: &str) -> Vec<usize> {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    code_of(text)
        .iter()
        .enumerate()
        .filter(|(_, line)| {
            DOORS.iter().any(|door| {
                line.match_indices(door).any(|(at, _)| {
                    let before = line[..at].chars().next_back().is_some_and(ident);
                    let after = line[at + door.len()..].chars().next().is_some_and(ident);
                    !before && !after
                })
            })
        })
        .map(|(i, _)| i + 1)
        .collect()
}

/// The lines of the byte reader's own file that name a door and are not one
/// of the three that must: the two doors' definitions and the length read of
/// `read_var_bytes`. A wrapper the reader grew around a door is one more.
fn extra_lines_of_the_reader(text: &str) -> Vec<String> {
    let code = code_of(text);
    let mut must = vec![
        format!("pub fn {}(&mut self) -> Result<usize> {{", DOORS[0]),
        format!("pub fn {}(&mut self) -> Result<&'a [u8]> {{", DOORS[1]),
        format!("let len = self.{}()?;", DOORS[0]),
    ];
    let mut extra = Vec::new();
    for at in narrow_door_lines(text) {
        let line = code[at - 1].trim();
        match must.iter().position(|m| m == line) {
            Some(found) => drop(must.remove(found)),
            None => extra.push(format!("{at}: {line}")),
        }
    }
    extra
}

#[test]
fn no_reader_of_the_crate_reads_through_a_narrow_door_1650() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let reader = "primitives/encoding/reader.rs";
    // The doors' own tests.
    let own_tests = "primitives/encoding/binary_tests.rs";
    let mut found = Vec::new();
    let mut files = vec![root.clone()];
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        let name = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if path.extension().is_none_or(|e| e != "rs") || name == own_tests {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        if name == reader {
            found.extend(
                extra_lines_of_the_reader(&text)
                    .into_iter()
                    .map(|l| format!("{name}:{l}")),
            );
        } else {
            found.extend(
                narrow_door_lines(&text)
                    .into_iter()
                    .map(|l| format!("{name}:{l}")),
            );
        }
    }
    assert!(
        found.is_empty(),
        "a reader names a narrow door; read through read_count or read_counted_bytes: {found:?}"
    );
}

/// The guard's own shapes: each way a door can be reached is flagged, and a
/// comment, a string and a longer name are not (#1650).
#[test]
fn the_narrow_door_guard_flags_every_shape_of_a_caller_1650() {
    let [int_num, var_bytes] = DOORS;
    let flagged = [
        format!("r.{int_num}()?;"),
        format!("let b = r . {var_bytes} ()?;"),
        format!("f(Reader :: {int_num});"),
        format!(".map(Reader::{var_bytes})"),
        format!("macro_rules! m {{ ($r:expr) => {{ $r.{int_num}() }}; }}"),
        format!("let s = \"//\"; r.{var_bytes}()"),
        format!("fn count(r: &mut Reader) -> usize {{ r.{int_num}().unwrap() }}"),
    ];
    for line in &flagged {
        assert_eq!(narrow_door_lines(line), [1], "not flagged: {line}");
    }
    assert_eq!(
        narrow_door_lines(&format!("x;\n    r\n        .{var_bytes}()")),
        [3]
    );
    let passed = [
        format!("// r.{int_num}()"),
        format!("/// [`{var_bytes}`](Reader::{var_bytes})"),
        format!("/* r.{int_num}() */ let x = 1;"),
        format!("assert!(!src.contains(\"{var_bytes}\"));"),
        format!("let s = r#\"r.{int_num}()\"#;"),
        format!("let c = '\"'; let s = \"{var_bytes}\";"),
        format!("r.{int_num}_strict_u64()"),
        format!("r.my_{var_bytes}()"),
    ];
    for line in &passed {
        assert!(narrow_door_lines(line).is_empty(), "flagged: {line}");
    }

    // The reader's own file: its three lines pass, a wrapper it grows is flagged.
    let reader = format!(
        "pub fn {int_num}(&mut self) -> Result<usize> {{\n\
         pub fn {var_bytes}(&mut self) -> Result<&'a [u8]> {{\n    let len = self.{int_num}()?;\n"
    );
    assert_eq!(extra_lines_of_the_reader(&reader), <[String; 0]>::default());
    let wrapped =
        format!("{reader}pub(crate) fn wide(&mut self) -> Result<usize> {{ self.{int_num}() }}\n");
    assert_eq!(extra_lines_of_the_reader(&wrapped).len(), 1);
}

/// The library's conversions to an index that are not through `to_index`,
/// each a fragment of its line's code and why it stays: a value no outside
/// bytes carry, or one of 32 bits or fewer, whole at every width the crate
/// builds for. One added beside a reader turns the guard red.
const OWN_CONVERSIONS: [(&str, &str, &str); 25] = [
    (
        "primitives/narrow.rs",
        "usize::try_from(value).map_err(|_| PastIndex)",
        "to_index itself",
    ),
    (
        "primitives/narrow.rs",
        "usize::try_from(byte_count_at_index_width",
        "a number's bit count",
    ),
    (
        "primitives/bignum_engine.rs",
        "usize::try_from(value.bits()",
        "a number's bit count",
    ),
    (
        "primitives/number/large.rs",
        "usize::try_from(bits / u64::from(LIMB_BITS)).map_err",
        "a number's bit count",
    ),
    (
        "primitives/number/large.rs",
        "usize::try_from(bits / u64::from(LIMB_BITS)).unwrap_or",
        "a number's bit count",
    ),
    (
        "primitives/number/large/bytes.rs",
        "usize::try_from(bits.div_ceil(8))",
        "a number's bit count",
    ),
    (
        "primitives/number/large/text.rs",
        "usize::try_from(dec_chunk_room(",
        "a number's bit count",
    ),
    (
        "primitives/number/large/text.rs",
        "usize::try_from(bits(value)",
        "a number's bit count",
    ),
    (
        "script/spend/arithmetic_room.rs",
        "usize::try_from(room)",
        "a budget the interpreter computed",
    ),
    (
        "script/spend/arithmetic_room.rs",
        "usize::try_from(len)",
        "a budget the interpreter computed",
    ),
    (
        "script/spend/crypto.rs",
        "usize::try_from(n_sigs)",
        "a script number judged against the key count",
    ),
    (
        "script/spend/crypto.rs",
        "usize::try_from(n_keys),",
        "a script number judged against the key count bound",
    ),
    (
        "script/spend/stack_ops.rs",
        "n >= depth, usize::try_from(n))",
        "a script number judged against the stack's depth",
    ),
    (
        "script/spend/splice.rs",
        "let in_usize = usize::try_from(size);",
        "a script number judged against INT32_MAX",
    ),
    (
        "script/spend/splice.rs",
        "usize::try_from(offset),",
        "a script number judged against the element's size",
    ),
    (
        "script/spend/splice.rs",
        "usize::try_from(len),",
        "a script number judged against the element's size",
    ),
    (
        "script/spend/splice.rs",
        "len > size, usize::try_from(len))",
        "a script number judged against the element's size",
    ),
    (
        "script/spend/splice.rs",
        "usize::try_from(pos),",
        "a script number judged against INT32_MAX and the element's size",
    ),
    (
        "script/p2sh_redeem.rs",
        "usize::try_from(u32::from_le_bytes(",
        "32 bits",
    ),
    (
        "transaction/beef/collect.rs",
        "usize::try_from(decoder.offset())",
        "a position inside the bytes",
    ),
    (
        "kvstore/local.rs",
        "usize::try_from(list_result.total_outputs)",
        "a wallet's answer, refused past usize",
    ),
    (
        "registry/authenticate.rs",
        "let source = usize::try_from(output_index)",
        "32 bits",
    ),
    (
        "registry/authenticate.rs",
        ".get(usize::try_from(output_index).ok()?)?;",
        "32 bits",
    ),
    (
        "wallet/substrates/result_values/certificate.rs",
        "usize::try_from(index).ok()",
        "32 bits",
    ),
    (
        "wallet/wire/flags.rs",
        "usize::try_from(length).map(Some)",
        "8 bits",
    ),
];

/// The code lines of `text`, from 1, outside a `#[cfg(test)]` module's body.
fn library_lines(text: &str) -> Vec<(usize, String)> {
    let code = code_of(text);
    if text.trim_start().starts_with("#![cfg(test)]") {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < code.len() {
        let next = code.get(i + 1).map_or("", |l| l.trim());
        if code[i].trim() == "#[cfg(test)]" && next.starts_with("mod ") && next.ends_with('{') {
            let mut depth = 0i64;
            i += 1;
            while i < code.len() {
                depth += code[i].matches('{').count() as i64 - code[i].matches('}').count() as i64;
                i += 1;
                if depth <= 0 {
                    break;
                }
            }
            continue;
        }
        out.push((i + 1, code[i].clone()));
        i += 1;
    }
    out
}

/// The tokens of a line of code: each name, each `::`, each other mark.
fn tokens(line: &str) -> Vec<String> {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if ident(c) {
            let start = i;
            while i < chars.len() && ident(chars[i]) {
                i += 1;
            }
            out.push(chars[start..i].iter().collect());
        } else if c == ':' && chars.get(i + 1) == Some(&':') {
            out.push("::".to_owned());
            i += 2;
        } else {
            if !c.is_whitespace() {
                out.push(c.to_string());
            }
            i += 1;
        }
    }
    out
}

/// Whether a line of code turns an integer into an index by hand: `usize`'s
/// `try_from` (as a call or a path, spaces or none), or a read's answer cast
/// `as usize`.
fn converts_by_hand(line: &str) -> bool {
    let t = tokens(line);
    let try_from = t.windows(3).any(|w| w == ["usize", "::", "try_from"]);
    let cast = (0..t.len().saturating_sub(1)).any(|at| {
        if t[at] != "as" || t[at + 1] != "usize" || at == 0 {
            return false;
        }
        // The call cast: back over `?` and its argument list to its name.
        let mut k = at - 1;
        if t[k] == "?" && k > 0 {
            k -= 1;
        }
        if t[k] != ")" {
            return false;
        }
        let mut depth = 0;
        loop {
            depth += match t[k].as_str() {
                ")" => 1,
                "(" => -1,
                _ => 0,
            };
            if depth == 0 || k == 0 {
                break;
            }
            k -= 1;
        }
        depth == 0 && k > 0 && (t[k - 1].starts_with("read_") || t[k - 1] == "varint")
    });
    try_from || cast
}

/// The library lines of `name`'s `text` that convert by hand and are not one
/// of `OWN_CONVERSIONS`, and the entries of the list this file matched.
fn hand_conversions(name: &str, text: &str, matched: &mut Vec<usize>) -> Vec<String> {
    let mut found = Vec::new();
    for (at, line) in library_lines(text) {
        if !converts_by_hand(&line) {
            continue;
        }
        let own = OWN_CONVERSIONS
            .iter()
            .position(|(file, fragment, _)| *file == name && line.contains(fragment));
        match own {
            Some(entry) => matched.push(entry),
            None => found.push(format!("{name}:{at}: {}", line.trim())),
        }
    }
    found
}

#[test]
fn no_library_code_converts_an_integer_to_an_index_but_through_to_index_1650() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    let mut matched = Vec::new();
    let mut files = vec![root.clone()];
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let name = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        // A file of tests, by its name or its first line, is no library code.
        let file = name.rsplit('/').next().unwrap_or(&name);
        if file.contains("test") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        found.extend(hand_conversions(&name, &text, &mut matched));
    }
    assert!(
        found.is_empty(),
        "an integer turned into an index by hand; convert through primitives::to_index: {found:?}"
    );
    matched.sort_unstable();
    assert_eq!(
        matched,
        (0..OWN_CONVERSIONS.len()).collect::<Vec<_>>(),
        "each listed conversion is met once"
    );
}

/// The second guard's shapes: each planted caller is flagged, and a comment,
/// a string, a test module, a longer name and a cast of no read pass.
#[test]
fn the_conversion_guard_flags_every_shape_of_a_caller_1650() {
    for line in [
        "let n = usize::try_from(r.read_var_int()?)?;",
        "let n = usize :: try_from(len).ok()?;",
        ".map(usize::try_from)",
        "let n = r.read_var_int()? as usize;",
        "let n = r.read_u64_le() ? as  usize;",
        "let n = self.varint(field, false)? as usize;",
        "match usize::try_from(length) {",
        "if usize::try_from(entry.length).is_ok_and(f) {",
    ] {
        assert!(converts_by_hand(line), "not flagged: {line}");
        let mut matched = Vec::new();
        assert_eq!(
            hand_conversions("x.rs", line, &mut matched).len(),
            1,
            "{line}"
        );
    }
    for line in [
        "// let n = usize::try_from(x);",
        "let s = \"usize::try_from\";",
        "let n = crate::primitives::to_index(r.read_var_int()?)?;",
        "let n = my_usize::try_from_text(x);",
        "let n = byte as usize;",
        "let n = f(x) as usize;",
        "let n = r.read_var_int()? as usize_like;",
        "let n = my_usize::try_from(x);",
    ] {
        let mut matched = Vec::new();
        assert!(
            hand_conversions("x.rs", line, &mut matched).is_empty(),
            "flagged: {line}"
        );
    }
    let in_tests =
        "fn f() {}\n#[cfg(test)]\nmod tests {\n    fn g() { usize::try_from(1u64); }\n}\n";
    assert_eq!(
        hand_conversions("x.rs", in_tests, &mut Vec::new()),
        <[String; 0]>::default()
    );
    let after_tests = format!("{in_tests}fn h() {{ usize::try_from(2u64); }}\n");
    assert_eq!(
        hand_conversions("x.rs", &after_tests, &mut Vec::new()).len(),
        1
    );
    let listed = "let n = usize::try_from(n_sigs)";
    let mut matched = Vec::new();
    assert_eq!(
        hand_conversions("script/spend/crypto.rs", listed, &mut matched),
        <[String; 0]>::default()
    );
    assert_eq!(matched.len(), 1);
}
