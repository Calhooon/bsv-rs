//! #514: every place the interpreter makes, reads, writes or pushes a script
//! number goes through its one number type, `Num` (`src/script/spend/num.rs`),
//! so one change of that type changes the engine at every such site.
//! Read lexically over the interpreter's sources (`src/script/spend/`, its unit
//! test files and its test-only items left out, every other line read):
//! outside the files that define the type and its arm, no source
//! names `BigNumber` or one of `ScriptNum`'s value conversions, but the rows of
//! `ALLOWED`, each a value that is no script number. Inside an `impl` a `Self`
//! is read as the type the `impl` stands for (`use_self` is denied, so an
//! `impl` of `ScriptNum` writes its conversions `Self::`).

mod arch_support;

use std::fs;
use std::path::Path;

/// The names a site that makes or encodes a script number by the shipped
/// engine directly would carry.
const ENGINE_NAMES: [&str; 7] = [
    "BigNumber",
    "BigInt::",
    "num_bigint",
    "ScriptNum::from_bytes",
    "ScriptNum::to_bytes",
    "ScriptNum::try_to_bytes",
    "ScriptNum::minimally_encode",
];

/// The interpreter's files that define the number type and its arm.
const ARMS: [&str; 2] = ["num.rs", "num_int.rs"];

/// A name that stays, with the reason it is no script number.
const ALLOWED: [(&str, &str, &str); 1] = [(
    "signature_read.rs",
    "BigNumber",
    "a DER signature's R or S compared with the curve's order: an integer of the signature, never a stack element read as a number",
)];

fn is_test_file(name: &str) -> bool {
    name == "tests.rs" || name.ends_with("_tests.rs") || name.contains("_tests_")
}

/// The code of a source, every line of it read but these: comment lines; a
/// test-only item, an attribute `#[cfg(test)]` and the one item it gates (a
/// `use`, a `mod x;`, a statement, a function or a block, to the line where its
/// braces close or its `;` ends it), the lines after it read again; and an
/// inline test module (`#[cfg(test)]` over `mod x {`), from its attribute to the
/// end of the file. Braces, brackets and parentheses are counted as written,
/// outside `//` comments, and a gated field, arm or variant ends at its comma.
/// Braces inside a string or a character literal, and a `//` inside a string,
/// are counted as written: a test-only item holding one is read wrongly, and
/// none of the interpreter's does today.
fn code_lines(text: &str) -> Vec<(usize, &str)> {
    let all: Vec<&str> = text.lines().collect();
    let mut lines = Vec::new();
    let mut index = 0;
    while index < all.len() {
        let line = all[index];
        let trimmed = line.trim_start();
        if trimmed.starts_with("#[cfg(test)]") {
            match gated_item_end(&all, index) {
                Some(end) => {
                    index = end + 1;
                    continue;
                }
                None => break,
            }
        }
        if !trimmed.starts_with("//") {
            lines.push((index + 1, line));
        }
        index += 1;
    }
    lines
}

/// The index of the last line of the item the `#[cfg(test)]` at `at` gates, or
/// `None` where that item is an inline module (the scan ends there).
fn gated_item_end(all: &[&str], at: usize) -> Option<usize> {
    let rest = all[at].trim_start()["#[cfg(test)]".len()..].trim();
    let mut start = at;
    if rest.is_empty() {
        // the item opens on the next line that is no attribute, comment or blank
        start = at + 1;
        while all.get(start).is_some_and(|line| {
            let t = line.trim_start();
            t.is_empty() || t.starts_with("#[") || t.starts_with("//")
        }) {
            start += 1;
        }
    }
    let opening = all.get(start).map_or("", |line| line.trim());
    if is_inline_module(opening) {
        return None;
    }
    let mut depth: i64 = 0;
    for (index, line) in all.iter().enumerate().skip(start) {
        let code = line.split("//").next().unwrap_or("");
        let code = if index == at { rest } else { code };
        for ch in code.chars() {
            match ch {
                '{' | '(' | '[' => depth += 1,
                '}' | ')' | ']' => depth -= 1,
                _ => {}
            }
        }
        if depth < 0 {
            // the enclosing item closed: the gated one ended on the line before
            return Some(index.saturating_sub(1).max(at));
        }
        let end = code.trim_end();
        if depth == 0 && (end.ends_with('}') || end.ends_with(';') || end.ends_with(',')) {
            return Some(index);
        }
    }
    Some(all.len() - 1)
}

fn is_inline_module(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    let at_mod = words.iter().position(|word| *word == "mod");
    at_mod.is_some_and(|at| {
        words[..at].iter().all(|word| word.starts_with("pub")) && line.trim_end().ends_with('{')
    })
}

#[test]
fn a_test_only_item_is_left_out_alone_and_the_scan_goes_on_514() {
    let text = "#[cfg(test)]\nuse std::cell::Cell;\nfn a() { BigNumber::one() }\n#[cfg(test)]\nfn b() {\n    BigNumber::two()\n}\nfn c() { BigNumber::three() }\n#[cfg(test)]\nthread_local! {\n    static X: BigNumber = BigNumber::zero();\n}\nfn d() { BigNumber::four() }\n";
    let read: Vec<usize> = code_lines(text).iter().map(|(n, _)| *n).collect();
    assert_eq!(read, vec![3, 8, 13]);
}

#[test]
fn an_inline_test_module_ends_the_scan_and_an_outlined_one_is_left_out_alone_514() {
    let outlined = "fn a() {}\n#[cfg(test)]\n#[path = \"x_tests.rs\"]\nmod tests;\nfn b() { BigNumber::one() }\n";
    let read: Vec<usize> = code_lines(outlined).iter().map(|(n, _)| *n).collect();
    assert_eq!(read, vec![1, 5]);
    let inline =
        "fn a() {}\n#[cfg(test)]\nmod tests {\n    use super::*;\n}\nfn b() { BigNumber::one() }\n";
    let read: Vec<usize> = code_lines(inline).iter().map(|(n, _)| *n).collect();
    assert_eq!(read, vec![1]);
    let public = "#[cfg(test)]\npub(crate) mod helpers {\n}\nBigNumber\n";
    assert_eq!(code_lines(public), <[(usize, &str); 0]>::default());
}

#[test]
fn the_attribute_inside_a_function_leaves_out_its_one_statement_514() {
    let text = "fn f(len: usize) {\n    #[cfg(test)]\n    let len = model(len);\n    BigNumber::from(len);\n}\n";
    let read: Vec<usize> = code_lines(text).iter().map(|(n, _)| *n).collect();
    assert_eq!(read, vec![1, 4, 5]);
    let one_line = "#[cfg(test)] use std::cell::Cell;\nfn g() { BigNumber::one() }\n";
    let read: Vec<usize> = code_lines(one_line).iter().map(|(n, _)| *n).collect();
    assert_eq!(read, vec![2]);
}

#[test]
fn a_test_only_field_arm_or_variant_hides_no_line_after_it_514() {
    let field = "struct S {\n    #[cfg(test)]\n    a: u8,\n    b: BigNumber,\n}\n";
    let read: Vec<usize> = code_lines(field).iter().map(|(n, _)| *n).collect();
    assert_eq!(read, vec![1, 4, 5]);
    let arm = "match x {\n    #[cfg(test)]\n    A => f(),\n    B => BigNumber::one(),\n}\n";
    let read: Vec<usize> = code_lines(arm).iter().map(|(n, _)| *n).collect();
    assert_eq!(read, vec![1, 4, 5]);
    let last = "enum E {\n    A,\n    #[cfg(test)]\n    B\n}\nfn g() { BigNumber::one() }\n";
    let read: Vec<usize> = code_lines(last).iter().map(|(n, _)| *n).collect();
    assert_eq!(read, vec![1, 2, 5, 6]);
}

/// Each engine name a source's code lines carry, as (line, name), a `Self`
/// read as the type of its `impl`.
fn engine_names(text: &str) -> Vec<(usize, &'static str)> {
    let named = arch_support::with_self_named(text);
    let mut found = Vec::new();
    for (line_number, line) in code_lines(&named) {
        for engine in ENGINE_NAMES {
            if line.contains(engine) {
                found.push((line_number, engine));
            }
        }
    }
    found
}

/// A conversion written `Self::` inside an `impl` of `ScriptNum` is the same
/// site as one written with the name; another type's `Self` is none.
#[test]
fn a_conversion_written_with_self_in_the_types_impl_is_found_1334() {
    let text = "impl ScriptNum {\n    fn n(b: &[u8]) -> Result<i64> {\n        Self::from_bytes(b, true)\n    }\n}\nimpl Num {\n    fn n(b: &[u8]) -> Self {\n        Self::from_bytes(b)\n    }\n}\nfn f(n: &Num) -> Vec<u8> { ScriptNum::to_bytes(n) }\n";
    assert_eq!(
        engine_names(text),
        vec![(3, "ScriptNum::from_bytes"), (11, "ScriptNum::to_bytes")]
    );
}

#[test]
fn every_interpreter_number_site_goes_through_num_514() {
    let dir = Path::new("src/script/spend");
    let mut found = Vec::new();
    let mut read = 0;
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "rs"))
        .collect();
    entries.sort();
    for path in entries {
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if is_test_file(&name) || ARMS.contains(&name.as_str()) {
            continue;
        }
        read += 1;
        let text = fs::read_to_string(&path).unwrap();
        let all: Vec<&str> = text.lines().collect();
        // the scan ends at an inline test module: nothing may stand after it
        if let Some(at) = (0..all.len()).find(|&at| {
            all[at].trim_start().starts_with("#[cfg(test)]") && gated_item_end(&all, at).is_none()
        }) {
            let close = all
                .iter()
                .enumerate()
                .skip(at)
                .find(|(_, l)| l.starts_with('}'))
                .map(|(i, _)| i);
            let after = close.map_or(0, |c| {
                all.iter()
                    .skip(c + 1)
                    .filter(|l| !l.trim().is_empty())
                    .count()
            });
            assert_eq!(
                after, 0,
                "src/script/spend/{name}: code after an inline test module is not read"
            );
        }
        for (line_number, engine) in engine_names(&text) {
            if !ALLOWED
                .iter()
                .any(|(file, allowed, _)| *file == name && *allowed == engine)
            {
                found.push(format!("src/script/spend/{name}:{line_number}: `{engine}`"));
            }
        }
    }
    assert!(
        read >= 20,
        "the interpreter's sources were not read ({read})"
    );
    assert!(
        found.is_empty(),
        "a script number made or encoded outside `Num`:\n{}",
        found.join("\n")
    );
}

#[test]
fn each_allowed_row_names_a_name_its_file_still_carries_514() {
    for (file, name, reason) in ALLOWED {
        let text = fs::read_to_string(Path::new("src/script/spend").join(file)).unwrap();
        assert!(
            code_lines(&text)
                .iter()
                .any(|(_, line)| line.contains(name)),
            "`{file}` no longer names `{name}` ({reason}): remove the row"
        );
    }
}
