//! Every allowance in the library states its reason (#1332). `src/lib.rs` denies
//! `clippy::allow_attributes_without_reason` outside the unit tests, and the Clippy step of
//! `ci.yml` runs with `-D warnings` under each of its feature sets, so an `allow(..)` written
//! without `reason = ".."` fails the build wherever one of those builds compiles it.
//!
//! This file holds what that rests on and what Clippy cannot see:
//! - the denial in `src/lib.rs`, at its level, outside the unit tests;
//! - no file under `src/` lowers it, by an `allow(..)`, `expect(..)` or `warn(..)` naming the
//!   lint or the group `clippy::restriction` that holds it, plain or inside a `cfg_attr`, outer
//!   or inner (read over every token, so no `cfg` hides one);
//! - every `allow(..)` and `expect(..)` of the library's code carries its reason, read over the
//!   tokens the shared scanner keeps outside `cfg(test)` (`tests/arch_support`): code under a
//!   `cfg` that none of the step's builds turns on (a 32-bit target's, another target's) is
//!   never linted by Clippy here, and this reading holds it too. A reason has words: Clippy
//!   takes `reason = ""`, this reading does not. An allowance under `cfg_attr(test, ..)` is
//!   the unit tests' and outside the denial.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use arch_support::{group_end, joined, read, scan_tokens_with_attributes, sources, Token};

/// The denial, as `src/lib.rs` writes it.
const DENY: &str = "#![cfg_attr(not(test), deny(clippy::allow_attributes_without_reason))]";

/// Every attribute among `tokens`: its first line and its tokens inside `#[..]`.
fn attributes<'a>(tokens: &'a [Token<'a>]) -> Vec<(usize, &'a [Token<'a>])> {
    let mut out = Vec::new();
    for (i, token) in tokens.iter().enumerate() {
        if token.text != "#" || token.literal {
            continue;
        }
        let bracket = i + 1 + usize::from(tokens.get(i + 1).is_some_and(|t| t.text == "!"));
        if tokens.get(bracket).is_some_and(|t| t.text == "[") {
            let end = group_end(tokens, bracket);
            out.push((token.line, &tokens[bracket + 1..end.saturating_sub(1)]));
        }
    }
    out
}

/// Each `allow (..)`, `expect (..)` or `warn (..)` group of an attribute's tokens: the level and
/// the tokens inside its parentheses.
fn levels<'a>(attr: &'a [Token<'a>]) -> Vec<(&'a str, &'a [Token<'a>])> {
    let mut out = Vec::new();
    for (i, token) in attr.iter().enumerate() {
        if !token.literal
            && matches!(token.text, "allow" | "expect" | "warn")
            && attr.get(i + 1).is_some_and(|t| t.text == "(")
        {
            let end = group_end(attr, i + 1);
            out.push((token.text, &attr[i + 2..end.saturating_sub(1)]));
        }
    }
    out
}

/// Whether a group's tokens name `clippy::<name>` as a whole name.
fn names(group: &[Token<'_>], name: &str) -> bool {
    let text = format!(" {} ", joined(group));
    text.contains(&format!(" clippy :: {name} ")) || text.contains(&format!(" clippy::{name} "))
}

/// The attributes of a text that lower the denial, with their lines.
fn lowerings(tokens: &[Token<'_>]) -> Vec<(usize, String)> {
    attributes(tokens)
        .into_iter()
        .filter(|(_, attr)| {
            levels(attr).iter().any(|(_, group)| {
                names(group, "allow_attributes_without_reason") || names(group, "restriction")
            })
        })
        .map(|(line, attr)| (line, joined(attr)))
        .collect()
}

/// Whether a group holds `reason = ".."` with words in its text: Clippy takes an empty one.
fn states_a_reason(group: &[Token<'_>]) -> bool {
    group.windows(3).any(|w| {
        !w[0].literal
            && w[0].text == "reason"
            && w[1].text == "="
            && w[2].literal
            && w[2]
                .text
                .trim_start_matches('r')
                .trim_matches('#')
                .trim_matches('"')
                .trim()
                != ""
    })
}

/// The allowances of a text's library code with no reason, with their lines: an `allow (..)` or
/// `expect (..)` group stating no reason, outside a `cfg_attr (test, ..)`.
fn reasonless(tokens: &[Token<'_>]) -> Vec<(usize, String)> {
    attributes(tokens)
        .into_iter()
        .filter(|(_, attr)| {
            let tests_alone = attr.len() > 3
                && attr[0].text == "cfg_attr"
                && attr[2].text == "test"
                && attr[3].text == ",";
            !tests_alone
                && levels(attr)
                    .iter()
                    .any(|(level, group)| *level != "warn" && !states_a_reason(group))
        })
        .map(|(line, attr)| (line, joined(attr)))
        .collect()
}

#[test]
fn the_library_denies_an_allowance_without_its_reason_1332() {
    let lib = read("src/lib.rs");
    let found: Vec<&str> = lib
        .lines()
        .filter(|line| line.contains("allow_attributes_without_reason"))
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect();
    assert_eq!(
        found,
        [DENY],
        "src/lib.rs carries the denial once, as written: {DENY}"
    );
}

#[test]
fn no_file_lowers_the_denial_1332() {
    let mut errors = Vec::new();
    for source in sources() {
        for (line, attr) in lowerings(&source.raw_tokens()) {
            errors.push(format!("{}:{line}: #[{attr}]", source.path));
        }
    }
    assert!(
        errors.is_empty(),
        "an attribute lowers the denial of src/lib.rs (#1332):\n{}",
        errors.join("\n")
    );
}

#[test]
fn every_allowance_of_the_library_states_its_reason_1332() {
    let mut errors = Vec::new();
    let mut read = 0;
    for source in sources() {
        let tokens = source.tokens_with_attributes();
        read += attributes(&tokens)
            .iter()
            .filter(|(_, attr)| !levels(attr).is_empty())
            .count();
        for (line, attr) in reasonless(&tokens) {
            errors.push(format!("{}:{line}: #[{attr}]", source.path));
        }
    }
    assert!(
        read > 100,
        "the scan reads the library's allowances, {read} read"
    );
    assert!(
        errors.is_empty(),
        "an allowance of the library without `reason = \"..\"` (#1332):\n{}",
        errors.join("\n")
    );
}

#[test]
fn the_scanner_finds_each_form_1332() {
    let lowered = [
        "#![allow(clippy::allow_attributes_without_reason)]",
        "#[expect(clippy::allow_attributes_without_reason, reason = \"r\")]\nfn f() {}",
        "#[cfg_attr(feature = \"x\", allow(clippy::allow_attributes_without_reason))]\nfn f() {}",
        "#![warn(clippy::allow_attributes_without_reason)]",
        "#![allow(\n    clippy::restriction,\n    reason = \"r\"\n)]",
        "#[cfg(test)]\n#[allow(clippy::allow_attributes_without_reason)]\nfn f() {}",
    ];
    for text in lowered {
        let tokens = arch_support::raw_text_tokens(text);
        assert_eq!(
            lowerings(&tokens).len(),
            1,
            "a lowering not found in {text:?}"
        );
    }
    let kept = [
        "// #![allow(clippy::allow_attributes_without_reason)]",
        "#![allow(clippy::allow_attributes_without_reason_x)]",
        "#![allow(clippy::restriction_x, reason = \"r\")]",
        DENY,
    ];
    for text in kept {
        let tokens = arch_support::raw_text_tokens(text);
        assert!(lowerings(&tokens).is_empty(), "a lowering read in {text:?}");
    }

    let refused = [
        "#[allow(dead_code)]\nfn f() {}",
        "#![allow(deprecated)]",
        "#[expect(clippy::panic)]\nfn f() {}",
        "#[cfg_attr(feature = \"a8-numbers\", allow(dead_code))]\nfn f() {}",
        "#[cfg_attr(target_pointer_width = \"32\", allow(dead_code))]\nfn f() {}",
        "#[cfg(target_pointer_width = \"32\")]\n#[allow(dead_code)]\nfn f() {}",
        "#[allow(\n    unknown_lints,\n    clippy::manual_is_multiple_of\n)]\nfn f() {}",
        "#[allow(dead_code)] // a comment is no reason\nfn f() {}",
        "#[allow(dead_code, reason = \"r\")]\n#[allow(unused_macros)]\nmacro_rules! m { () => {} }",
        "#[doc = \"reason\"]\n#[allow(dead_code)]\nfn f() {}",
        "#[allow(dead_code)]\nconst R: &str = \"reason\";",
        "fn f() {\n    #[allow(clippy::needless_range_loop)]\n    for i in 0..1 {}\n}",
        "#[cfg_attr(all(test, feature = \"x\"), allow(dead_code))]\nfn f() {}",
        "#[cfg_attr(not(test), allow(dead_code))]\nfn f() {}",
        "#[allow(dead_code, reason = \"\")]\nfn f() {}",
        "#[allow(dead_code, reason = \" \")]\nfn f() {}",
        "#[allow(dead_code, reason = r\"\")]\nfn f() {}",
    ];
    for text in refused {
        let tokens = scan_tokens_with_attributes(text);
        assert_eq!(
            reasonless(&tokens).len(),
            1,
            "a reasonless allowance not found in {text:?}"
        );
    }
    let passed = [
        "#[allow(dead_code, reason = \"r\")]\nfn f() {}",
        "#[allow(\n    clippy::panic,\n    reason = \"r\"\n)]\nfn f() {}",
        "#[cfg_attr(feature = \"x\", allow(dead_code, reason = \"r\"))]\nfn f() {}",
        "#[cfg_attr(test, allow(dead_code))]\nfn f() {}",
        "#[cfg(test)]\n#[allow(dead_code)]\nfn f() {}",
        "#[cfg(test)]\nmod tests {\n    #![allow(clippy::unwrap_used)]\n}",
        "#![cfg(test)]\n#![allow(clippy::unwrap_used)]\nfn f() {}",
        "// #[allow(dead_code)]\nfn f() {}",
        "#![cfg_attr(not(test), deny(clippy::allow_attributes_without_reason))]",
    ];
    for text in passed {
        let tokens = scan_tokens_with_attributes(text);
        assert!(
            reasonless(&tokens).is_empty(),
            "a reasonless allowance read in {text:?}"
        );
    }
}
