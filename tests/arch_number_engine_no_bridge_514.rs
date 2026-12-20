//! #514, the design's step L7 (`docs/a8/design-514-large-form.md`, section
//! 5): no operation of the number engine reaches `num-bigint` outside the
//! tests. The rule reads the crate as the compiler builds it without the
//! unit tests, every feature unknown (`internal-test-doors` among them: its
//! differential doors hand bytes, and their callers hold them to
//! `num-bigint`, a dev-dependency alone): from `src/lib.rs` it follows every
//! `mod` declaration, a `#[path]` among them, past every item a `cfg` the
//! rule knows false skips (`test`), and refuses in what is left the name
//! `num_bigint` and every name `Cargo.toml` gives `num-bigint` by a rename. A
//! `cfg` it does not know (another feature, a target) never hides code; an
//! inner `cfg` known false leaves out the module whose head it stands in (a
//! file or an inline module). A shape it cannot read is a failure that names
//! it, never a silent pass: a file brought in by `include!`, a `mod` inside a
//! macro's tokens, an inner `cfg` known false away from a module's head, and
//! an attribute tied to no item. Comments and strings are no code, so a doc
//! test's text is not read.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::Token;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Truth {
    Yes,
    No,
    Unknown,
}

/// The end of the group opened at `tokens[start]`.
fn after_group(tokens: &[Token<'_>], start: usize) -> usize {
    let close = match tokens[start].text {
        "(" => ")",
        "[" => "]",
        _ => "}",
    };
    let mut i = start + 1;
    while i < tokens.len() {
        match tokens[i].text {
            t if t == close => return i + 1,
            "(" | "[" | "{" => i = after_group(tokens, i),
            _ => i += 1,
        }
    }
    panic!("unbalanced source at line {}", tokens[start].line);
}

/// The end of the item that starts at `tokens[i]`: past its `;`, its `,` or
/// its body, or at the closing bracket of the group it ends (a last field or
/// argument); `None` where no item starts there (an attribute tied to none).
fn after_item(tokens: &[Token<'_>], start: usize) -> Option<usize> {
    let mut i = start;
    while i < tokens.len() {
        match tokens[i].text {
            "{" => return Some(after_group(tokens, i)),
            ";" | "," => return Some(i + 1),
            "(" | "[" => i = after_group(tokens, i),
            "}" | ")" | "]" => break,
            _ => i += 1,
        }
    }
    (i > start).then_some(i)
}

/// A `cfg` predicate in the build the rule reads: the unit
/// tests off, every other fact unknown.
fn cfg_value(tokens: &[Token<'_>]) -> Truth {
    let Some(head) = tokens.first() else {
        return Truth::Unknown;
    };
    if tokens.len() == 1 {
        return if head.text == "test" {
            Truth::No
        } else {
            Truth::Unknown
        };
    }
    if tokens.len() == 3 && tokens[1].text == "=" {
        return Truth::Unknown;
    }
    if tokens.get(1).is_none_or(|t| t.text != "(") {
        return Truth::Unknown;
    }
    let mut values = Vec::new();
    let (mut i, mut from) = (2, 2);
    while i + 1 < tokens.len() {
        match tokens[i].text {
            "(" | "[" | "{" => i = after_group(tokens, i),
            "," => {
                values.push(cfg_value(&tokens[from..i]));
                i += 1;
                from = i;
            }
            _ => i += 1,
        }
    }
    if from < i {
        values.push(cfg_value(&tokens[from..i]));
    }
    match head.text {
        "not" if values.len() == 1 => match values[0] {
            Truth::Yes => Truth::No,
            Truth::No => Truth::Yes,
            Truth::Unknown => Truth::Unknown,
        },
        "all" if values.contains(&Truth::No) => Truth::No,
        "all" if values.iter().all(|v| *v == Truth::Yes) => Truth::Yes,
        "any" if values.contains(&Truth::Yes) => Truth::Yes,
        "any" if !values.is_empty() && values.iter().all(|v| *v == Truth::No) => Truth::No,
        _ => Truth::Unknown,
    }
}

/// A file as the build compiles it: its tokens, attributes kept, and the
/// shapes the rule cannot read, each with its line.
#[derive(Default)]
struct Reading<'a> {
    tokens: Vec<Token<'a>>,
    refused: Vec<(usize, &'static str)>,
}

/// The tokens the build compiles: an item under a `cfg` known false is
/// dropped whole, an inline module whose head carries an inner `cfg` known
/// false is left empty, and a file whose head carries one is empty.
fn compiled<'a>(tokens: &[Token<'a>]) -> Reading<'a> {
    let mut reading = Reading::default();
    if module(tokens, &mut reading) {
        reading.tokens.clear();
    }
    refuse_macro_modules(&reading.tokens.clone(), &mut reading.refused);
    reading
}

/// The tokens of one module's body into `reading`; `true` where an inner
/// `cfg` known false at the body's head leaves the module out.
fn module<'a>(tokens: &[Token<'a>], reading: &mut Reading<'a>) -> bool {
    // only inner attributes read so far: the module's head
    let mut head = true;
    let mut i = 0;
    while i < tokens.len() {
        let t = tokens[i];
        let inner = tokens.get(i + 1).is_some_and(|t| t.text == "!");
        let bracket = i + 1 + usize::from(inner);
        if t.text == "#" && tokens.get(bracket).is_some_and(|t| t.text == "[") {
            let end = after_group(tokens, bracket);
            let attr = &tokens[bracket + 1..end - 1];
            let off = attr.first().is_some_and(|t| t.text == "cfg")
                && attr.get(1).is_some_and(|t| t.text == "(")
                && cfg_value(&attr[2..attr.len() - 1]) == Truth::No;
            match (off, inner) {
                (true, true) if head => return true,
                (true, true) => reading.refused.push((
                    t.line,
                    "an inner `cfg` known false away from its module's head",
                )),
                (true, false) => {
                    if let Some(next) = after_item(tokens, end) {
                        i = next;
                        continue;
                    }
                    reading
                        .refused
                        .push((t.line, "an attribute tied to no item"));
                }
                (false, _) => reading.tokens.extend_from_slice(&tokens[i..end]),
            }
            head &= inner;
            i = end;
            continue;
        }
        head = false;
        let inline = t.text == "mod"
            && tokens.get(i + 1).is_some_and(|n| !n.literal)
            && tokens.get(i + 2).is_some_and(|b| b.text == "{");
        if inline {
            let end = after_group(tokens, i + 2);
            reading.tokens.extend_from_slice(&tokens[i..i + 3]);
            let mark = reading.tokens.len();
            if module(&tokens[i + 3..end - 1], reading) {
                reading.tokens.truncate(mark);
            }
            reading.tokens.push(tokens[end - 1]);
            i = end;
            continue;
        }
        if t.text == "include" && tokens.get(i + 1).is_some_and(|b| b.text == "!") {
            reading
                .refused
                .push((t.line, "a file brought in by `include!`"));
        }
        reading.tokens.push(t);
        i += 1;
    }
    false
}

/// Whether `tokens[i]` opens a macro's tokens: `name!(..)`, `name![..]`,
/// `name! {..}` or `macro_rules! name {..}`; the group's opening.
fn macro_group(tokens: &[Token<'_>], i: usize) -> Option<usize> {
    if tokens.get(i + 1).is_none_or(|t| t.text != "!") || tokens[i].literal {
        return None;
    }
    let open = if tokens[i].text == "macro_rules" {
        i + 3
    } else {
        i + 2
    };
    tokens
        .get(open)
        .is_some_and(|t| matches!(t.text, "(" | "[" | "{"))
        .then_some(open)
}

/// A `mod` inside a macro's tokens, refused: the rule does not expand
/// macros, so the module it may bring in is not read.
fn refuse_macro_modules(tokens: &[Token<'_>], refused: &mut Vec<(usize, &'static str)>) {
    let mut i = 0;
    while i < tokens.len() {
        if let Some(open) = macro_group(tokens, i) {
            let end = after_group(tokens, open);
            if let Some(m) = tokens[open..end]
                .iter()
                .find(|t| t.text == "mod" && !t.literal)
            {
                refused.push((m.line, "a module brought in by a macro"));
            }
            i = end;
            continue;
        }
        i += 1;
    }
}

/// Every name the crate's code may give `num-bigint`: its own and each
/// rename of it in `Cargo.toml` (`name = { package = "num-bigint", .. }`, a
/// dotted `name.package = "num-bigint"`, or a `[..dependencies.name]` table
/// with that package), a string in single quotes or double alike.
fn bigint_names(cargo: &str) -> Vec<String> {
    let mut names = vec!["num_bigint".to_string()];
    let mut table = None;
    for line in cargo.lines().map(str::trim) {
        if line.starts_with('[') {
            table = line
                .trim_matches(|c| c == '[' || c == ']')
                .split_once("dependencies.")
                .map(|(_, name)| name.trim().trim_matches(['"', '\'']).to_string());
            continue;
        }
        // a literal string (single quotes) reads as a basic one
        let compact: String = line
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| if c == '\'' { '"' } else { c })
            .collect();
        if !compact.contains("package=\"num-bigint\"") {
            continue;
        }
        let name = match compact.split_once('=') {
            Some((key, rest)) if key != "package" && rest.starts_with('{') => {
                Some(key.trim_matches('"').to_string())
            }
            Some((key, _)) if key.ends_with(".package") => Some(
                key.trim_end_matches(".package")
                    .trim_matches('"')
                    .to_string(),
            ),
            _ => table.clone(),
        };
        names.extend(name.map(|n| n.replace('-', "_")));
    }
    names
}

/// The sites of `names` in the compiled tokens, as lines.
fn sites(tokens: &[Token<'_>], names: &[String]) -> Vec<usize> {
    tokens
        .iter()
        .filter(|t| !t.literal && names.iter().any(|n| n == t.text))
        .map(|t| t.line)
        .collect()
}

/// The files a `mod` declaration of `tokens` (compiled tokens of a file
/// whose child modules live in `dir`, its `#[path]` read from `here`)
/// brings in.
fn children(tokens: &[Token<'_>], here: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    let mut i = 0;
    while i < tokens.len() {
        if let Some(open) = macro_group(tokens, i) {
            // a macro's tokens: a `mod` in them is refused, not followed
            i = after_group(tokens, open);
            continue;
        }
        if tokens[i].text != "mod" || tokens.get(i + 1).is_none_or(|t| t.literal) {
            i += 1;
            continue;
        }
        let name = tokens[i + 1].text;
        // the `#[path = ".."]` among the attributes just before
        let mut path = None;
        let mut k = i;
        while k > 0 && matches!(tokens[k - 1].text, "pub" | ")" | "crate" | "super" | "(") {
            k -= 1;
        }
        while k >= 1 && tokens[k - 1].text == "]" {
            let open = (0..k - 1)
                .rev()
                .find(|&o| tokens[o].text == "[" && after_group(tokens, o) == k)
                .expect("an attribute's opening");
            if tokens.get(open + 1).is_some_and(|t| t.text == "path") {
                path = tokens
                    .get(open + 3)
                    .map(|t| t.text.trim_matches('"').to_string());
            }
            k = open.saturating_sub(1);
        }
        match tokens.get(i + 2).map(|t| t.text) {
            Some(";") => {
                let file = match path {
                    Some(p) => here.join(p),
                    None if dir.join(format!("{name}.rs")).exists() => {
                        dir.join(format!("{name}.rs"))
                    }
                    None => dir.join(name).join("mod.rs"),
                };
                out.push(file);
                i += 3;
            }
            Some("{") => {
                let end = after_group(tokens, i + 2);
                let inner = dir.join(name);
                children(&tokens[i + 3..end - 1], &inner, &inner, out);
                i = end;
            }
            _ => i += 1,
        }
    }
}

/// A source file of the build: its name, the sites of `num-bigint`'s names
/// and the shapes the rule cannot read in it.
type Read = (String, Vec<usize>, Vec<(usize, &'static str)>);

/// Every source file the build compiles outside the tests, from
/// `src/lib.rs`, with the sites of `num-bigint`'s names in each.
fn the_build() -> Vec<Read> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let names = bigint_names(&arch_support::read("Cargo.toml"));
    let mut queue = vec![root.join("src/lib.rs")];
    let mut out = Vec::new();
    while let Some(file) = queue.pop() {
        // the name written with `/`, as every name of the build is
        let text = arch_support::read(
            &file
                .strip_prefix(&root)
                .expect("inside the crate")
                .to_string_lossy()
                .replace('\\', "/"),
        );
        let Reading { tokens, refused } = compiled(&arch_support::raw_text_tokens(&text));
        if tokens.is_empty() && refused.is_empty() {
            // a file whose inner `cfg` leaves it out of the build
            continue;
        }
        let here = file.parent().expect("a directory").to_path_buf();
        let stem = file.file_stem().and_then(|s| s.to_str()).expect("a name");
        let dir = if matches!(stem, "lib" | "mod") {
            here.clone()
        } else {
            here.join(stem)
        };
        children(&tokens, &here, &dir, &mut queue);
        let name = file
            .strip_prefix(&root)
            .expect("inside the crate")
            .to_string_lossy()
            .replace('\\', "/");
        out.push((name, sites(&tokens, &names), refused));
    }
    out.sort();
    out
}

#[test]
fn no_code_built_outside_the_tests_names_num_bigint_514() {
    let build = the_build();
    let unread: Vec<String> = build
        .iter()
        .flat_map(|(f, _, refused)| {
            refused
                .iter()
                .map(move |(l, what)| format!("{f}:{l}: {what}"))
        })
        .collect();
    assert!(
        unread.is_empty(),
        "a shape this rule cannot read, so it cannot say what the build compiles:\n{}",
        unread.join("\n")
    );
    let named: Vec<String> = build
        .iter()
        .flat_map(|(f, lines, _)| lines.iter().map(move |l| format!("{f}:{l}")))
        .collect();
    assert!(
        named.is_empty(),
        "code built outside the tests names `num_bigint`:\n{}",
        named.join("\n")
    );
    let files: Vec<&str> = build.iter().map(|(f, _, _)| f.as_str()).collect();
    // the reading is the compiler's: the engine, its callers and the test
    // doors are in it, the oracle, the bridge and the unit tests are not
    for built in [
        "src/primitives/number/mod.rs",
        "src/primitives/number/large.rs",
        "src/primitives/number/powers.rs",
        "src/primitives/number/large/div.rs",
        "src/primitives/bignum_engine_int.rs",
        "src/primitives/bignum_inner.rs",
        "src/script/spend/num.rs",
        "src/script/spend/num_int.rs",
        "src/script/script_num.rs",
        "src/primitives/number/large/door.rs",
    ] {
        assert!(files.contains(&built), "{built} is built");
    }
    for unbuilt in [
        "src/primitives/bignum_engine.rs",
        "src/primitives/number/large/bridge.rs",
        "src/primitives/number/powers_tests.rs",
    ] {
        assert!(!files.contains(&unbuilt), "{unbuilt} is not built");
    }
    assert!(files.iter().all(|f| !f.ends_with("_tests.rs")), "{files:?}");
    // the oracle the unit tests and the fuzz targets read is theirs alone
    assert!(
        files.iter().all(|f| !f.contains("tests/support")),
        "{files:?}"
    );
    assert!(files.len() >= 300, "{} files read", files.len());
}

#[test]
fn the_rule_finds_the_name_and_spares_only_what_the_build_leaves_out_514() {
    let names = bigint_names("");
    let found = |text: &str| {
        sites(
            &compiled(&arch_support::raw_text_tokens(text)).tokens,
            &names,
        )
    };
    assert_eq!(found("use num_bigint::BigInt;\n"), vec![1]);
    assert_eq!(
        found("fn f() -> ::num_bigint::BigInt { todo!() }\n"),
        vec![1]
    );
    assert_eq!(
        found("#[cfg(feature = \"wallet\")]\nuse num_bigint::BigInt;\n"),
        vec![2]
    );
    assert_eq!(
        found("#[cfg(not(test))]\nuse num_bigint::BigInt;\n"),
        vec![2]
    );
    assert_eq!(
        found("#[cfg(any(test, feature = \"wallet\"))]\nuse num_bigint::Sign;\n"),
        vec![2]
    );
    // the test doors are built like any feature: a door naming it is refused
    assert_eq!(
        found("#[cfg(feature = \"internal-test-doors\")]\nmod agree { use num_bigint::BigInt; }\n"),
        vec![2]
    );
    for spared in [
        "#[cfg(test)]\nuse num_bigint::BigInt;\n",
        "#[cfg(all(test, feature = \"wallet\"))]\nimpl X { fn f() { num_bigint::f() } }\n",
        "#[cfg(all(test, feature = \"internal-test-doors\"))]\nmod agree { use num_bigint::BigInt; }\n",
        "#[cfg(test)]\nmod bridge;\nuse num_bigint::f;\n",
        "#[cfg(not(not(test)))]\nuse num_bigint::BigInt;\n",
        "#![cfg(test)]\nuse num_bigint::BigInt;\n",
        "// num_bigint in a comment\nconst S: &str = \"num_bigint\";\n",
    ] {
        let lines = found(spared);
        let planted_after = spared.contains("mod bridge;");
        assert_eq!(lines.is_empty(), !planted_after, "{spared}: {lines:?}");
    }
    // a module the build leaves out is not followed; one it builds is
    let mut out = Vec::new();
    let text = "#[cfg(test)]\nmod a;\n#[cfg(feature = \"internal-test-doors\")]\nmod b;\nmod c;\n#[path = \"d_file.rs\"]\nmod d;\n";
    let tokens = compiled(&arch_support::raw_text_tokens(text)).tokens;
    children(&tokens, Path::new("h"), Path::new("h/m"), &mut out);
    assert_eq!(
        out,
        vec![
            PathBuf::from("h/m/b/mod.rs"),
            PathBuf::from("h/m/c/mod.rs"),
            PathBuf::from("h/d_file.rs")
        ]
    );
}

/// What the rule reports of one file's text, `Cargo.toml` being `cargo`:
/// the lines naming `num-bigint` and the shapes it cannot read.
fn flagged(text: &str, cargo: &str) -> (Vec<usize>, Vec<&'static str>) {
    let reading = compiled(&arch_support::raw_text_tokens(text));
    let lines = sites(&reading.tokens, &bigint_names(cargo));
    (
        lines,
        reading.refused.iter().map(|(_, what)| *what).collect(),
    )
}

#[test]
fn a_renamed_dependency_is_found_by_its_new_name_514() {
    for cargo in [
        "[dependencies]\nnb = { package = \"num-bigint\", version = \"0.4\" }\n",
        "[target.'cfg(unix)'.dependencies.big-ints]\nversion = \"0.4\"\npackage = \"num-bigint\"\n",
        "[dependencies]\nnb = { package = 'num-bigint', version = '0.4' }\n",
        "[dependencies.'big-ints']\npackage = 'num-bigint'\n",
        "[dependencies]\nnb.package = \"num-bigint\"\nnb.version = \"0.4\"\n",
    ] {
        let name = if cargo.contains("nb ") || cargo.contains("nb.") {
            "nb"
        } else {
            "big_ints"
        };
        let text = format!("use std::fmt;\nuse {name}::BigInt;\n");
        assert_eq!(flagged(&text, cargo), (vec![2], vec![]), "{cargo}");
    }
    // the crate's own manifest names it under its own name alone today
    assert_eq!(
        bigint_names(&arch_support::read("Cargo.toml")),
        vec!["num_bigint"]
    );
}

#[test]
fn a_module_the_rule_cannot_follow_is_refused_by_name_514() {
    for (text, what) in [
        (
            "include!(\"engine.rs\");\n",
            "a file brought in by `include!`",
        ),
        (
            "macro_rules! m {\n    () => { mod hidden; };\n}\nm!();\n",
            "a module brought in by a macro",
        ),
        ("m! { mod hidden; }\n", "a module brought in by a macro"),
    ] {
        assert_eq!(flagged(text, "").1, vec![what], "{text}");
    }
    // a macro's `mod` is not followed as a file
    let mut out = Vec::new();
    let tokens = compiled(&arch_support::raw_text_tokens("m! { mod hidden; }\n")).tokens;
    children(&tokens, Path::new("h"), Path::new("h/m"), &mut out);
    assert!(out.is_empty(), "{out:?}");
}

#[test]
fn an_inner_cfg_leaves_out_its_own_module_alone_514() {
    // off at an inline module's head: that module alone, the file read on
    let text = "mod a {\n    #![cfg(test)]\n    use num_bigint::A;\n}\nuse num_bigint::BigInt;\n";
    assert_eq!(flagged(text, ""), (vec![5], vec![]));
    // at the file's head, after another inner attribute: the whole file
    let text = "#![allow(dead_code)]\n#![cfg(test)]\nuse num_bigint::BigInt;\n";
    assert_eq!(flagged(text, ""), (vec![], vec![]));
    // away from any module's head: refused
    let text = "use std::fmt;\n#![cfg(test)]\nuse num_bigint::BigInt;\n";
    assert_eq!(
        flagged(text, ""),
        (
            vec![3],
            vec!["an inner `cfg` known false away from its module's head"]
        )
    );
}

#[test]
fn an_attribute_tied_to_no_item_skips_nothing_after_it_514() {
    let text = "mod a {\n    fn f() {}\n    #[cfg(test)]\n}\nuse num_bigint::BigInt;\n";
    assert_eq!(
        flagged(text, ""),
        (vec![5], vec!["an attribute tied to no item"])
    );
    // a last field or argument under a `cfg` ends at its closing bracket
    let text = "fn f(a: u8, #[cfg(test)] b: u8) {}\nuse num_bigint::BigInt;\n";
    assert_eq!(flagged(text, ""), (vec![2], vec![]));
    let text = "struct S { a: u8, #[cfg(test)] b: u8 }\nuse num_bigint::BigInt;\n";
    assert_eq!(flagged(text, ""), (vec![2], vec![]));
}
