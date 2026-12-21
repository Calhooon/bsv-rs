//! The `Send` rule, held by the compiler on every target (#843, the decision
//! of 2026-11-17 recorded there): the future of every method of every public async
//! trait, and of every public `async fn` of this crate, is `Send`, with no
//! `cfg` in a public signature, so a broadcast, a lookup or a wallet call can
//! be spawned on a multi-threaded runtime and awaited inside another `Send`
//! trait's method, on native and on wasm32 alike.
//!
//! Each function below is a witness: it is never called, and it compiles only
//! while the future it hands to [`send`] is `Send`. A witness generic over an
//! implementor (`W: WalletInterface`, `B: Broadcaster + ?Sized`) is checked
//! for every implementor at once, by the trait's signature alone. The module
//! is part of the library, not of its tests, so the wasm32 build of the root
//! `CLAUDE.md`'s rule 6 holds the same claims (a `tests/` file is never built
//! for wasm32: its dev-dependencies do not build there).
//!
//! `tests/arch_send_rule_843.rs` holds the census: every `pub async fn` under
//! `src/`, and every `async fn` of a public `#[async_trait]` trait, is named
//! by a `send(..)` line under the `// src/<file>` heading of its file here,
//! and nothing else is. A door added without its witness fails that test by
//! name.
//!
//! Three doors are generic over a future the caller supplies, and their
//! witnesses say what the signatures say: the door's future is `Send` when
//! the caller's is (`AsyncByteSource::next_chunk`, a static trait with no
//! bound either way, under `AsyncStreamVerifier::run` and
//! `verify_stream_async`; the operation of `with_double_spend_retry`).

#![allow(dead_code, reason = "never called: a witness is its own type check")]

#[cfg(feature = "auth")]
mod auth;
#[cfg(feature = "identity")]
mod identity;
#[cfg(feature = "kvstore")]
mod kvstore;
#[cfg(feature = "messages")]
mod messages;
#[cfg(feature = "overlay")]
mod overlay;
#[cfg(feature = "registry")]
mod registry;
#[cfg(feature = "storage")]
mod storage;
mod transaction;
#[cfg(feature = "wallet")]
mod wallet;

/// Hands a witness its arguments. No type implements it: a witness is generic
/// over its source of values, so it is type-checked and never instantiated,
/// and no argument needs constructing.
trait Values {
    /// A value of any type.
    fn any<T>(&self) -> T;
}

/// Compiles only where the future handed to it is `Send`.
fn send<T: Send>(_future: T) {}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;

    /// The text's code alone: every comment and every string or character literal is blanked,
    /// so a brace or a name inside one moves no depth and names nothing.
    fn code_of(text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
        while i < chars.len() {
            let at = |k: usize| chars.get(i + k).copied();
            if at(0) == Some('/') && at(1) == Some('/') {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            } else if at(0) == Some('/') && at(1) == Some('*') {
                let mut nest = 0usize;
                while i < chars.len() {
                    if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                        nest += 1;
                        i += 2;
                    } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                        nest -= 1;
                        i += 2;
                        if nest == 0 {
                            break;
                        }
                    } else {
                        out.push(blank(chars[i]));
                        i += 1;
                    }
                }
            } else if let Some((open, hashes)) = raw_string_at(&chars, i) {
                // a raw string: `r"..."`, `r#"..."#`, `br#"..."#`
                i += open;
                while i < chars.len() {
                    if chars[i] == '"' && (1..=hashes).all(|h| chars.get(i + h) == Some(&'#')) {
                        i += 1 + hashes;
                        break;
                    }
                    out.push(blank(chars[i]));
                    i += 1;
                }
            } else if at(0) == Some('"')
                || (at(0) == Some('\'') && (at(1) == Some('\\') || at(2) == Some('\'')))
            {
                let quote = chars[i];
                i += 1;
                while i < chars.len() && chars[i] != quote {
                    if chars[i] == '\\' {
                        out.push(' ');
                        i += 1;
                    }
                    if let Some(&c) = chars.get(i) {
                        out.push(blank(c));
                    }
                    i += 1;
                }
                i += 1;
            } else {
                out.push(chars[i]);
                i += 1;
            }
        }
        out
    }

    /// Where a raw string opens at `i` (`r`, `br` or `cr`, its `#`s, its `"`): the length of
    /// that opening and the count of its `#`s.
    fn raw_string_at(chars: &[char], i: usize) -> Option<(usize, usize)> {
        let word_before = i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
        let r = match chars.get(i..i + 2)? {
            ['r', _] => 1,
            ['b' | 'c', 'r'] => 2,
            _ => return None,
        };
        let hashes = chars[i + r..].iter().take_while(|c| **c == '#').count();
        (!word_before && chars.get(i + r + hashes) == Some(&'"'))
            .then_some((r + hashes + 1, hashes))
    }

    /// The code's tokens: each name whole, each other character alone.
    fn tokens(code: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut start = None;
        for (at, c) in code.char_indices() {
            let word = c.is_alphanumeric() || c == '_';
            match (word, start) {
                (true, None) => start = Some(at),
                (false, Some(from)) => {
                    out.push(&code[from..at]);
                    start = None;
                }
                _ => {}
            }
            if !word && !c.is_whitespace() {
                out.push(&code[at..at + c.len_utf8()]);
            }
        }
        if let Some(from) = start {
            out.push(&code[from..]);
        }
        out
    }

    /// The index after the group that opens at `open` (`(`, `[` or `{`).
    fn after_group(toks: &[&str], open: usize) -> usize {
        let mut depth = 0usize;
        for (k, t) in toks.iter().enumerate().skip(open) {
            match *t {
                "(" | "[" | "{" => depth += 1,
                ")" | "]" | "}" => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return k + 1;
                    }
                }
                _ => {}
            }
        }
        toks.len()
    }

    /// Every `#[async_trait]` `pub trait` the file's code declares outside its test code: an
    /// item under `#[cfg(test)]` is skipped to its end, a module under `#![cfg(test)]` to its
    /// closing brace (the whole file where that attribute opens it), and the scan goes on after.
    fn find_pub_async_traits(text: &str) -> Vec<String> {
        let code = code_of(text);
        let toks = tokens(&code);
        let mut out = Vec::new();
        let mut async_attr = false;
        let mut depth = 0usize;
        let mut i = 0;
        while i < toks.len() {
            if toks[i] == "#" {
                let inner = toks.get(i + 1) == Some(&"!");
                let open = i + 1 + usize::from(inner);
                if toks.get(open) == Some(&"[") {
                    let end = after_group(&toks, open);
                    let attr = &toks[open + 1..end.saturating_sub(1)];
                    if attr == ["cfg", "(", "test", ")"] {
                        if inner && depth == 0 {
                            return out;
                        }
                        let mut k = end;
                        i = if inner {
                            // to the closing brace of the module the attribute stands in
                            while k < toks.len() && toks[k] != "}" {
                                k = if matches!(toks[k], "(" | "[" | "{") {
                                    after_group(&toks, k)
                                } else {
                                    k + 1
                                };
                            }
                            k
                        } else {
                            // the gated item: its other attributes, then to its `;` or its body's end
                            loop {
                                match toks.get(k) {
                                    None => break k,
                                    Some(&";") => break k + 1,
                                    Some(&"{") => break after_group(&toks, k),
                                    Some(&("(" | "[")) => k = after_group(&toks, k),
                                    Some(_) => k += 1,
                                }
                            }
                        };
                        async_attr = false;
                        continue;
                    }
                    async_attr |= attr.contains(&"async_trait");
                    i = end;
                    continue;
                }
            }
            match toks[i] {
                "{" => depth += 1,
                "}" => depth = depth.saturating_sub(1),
                "pub" if async_attr => {
                    let rest = &toks[i + 1..];
                    let rest = rest.strip_prefix(&["unsafe"]).unwrap_or(rest);
                    if let ["trait", name, ..] = rest {
                        out.push((*name).to_owned());
                    }
                }
                _ => {}
            }
            async_attr &= matches!(toks[i], "pub" | "unsafe");
            i += 1;
        }
        out
    }

    fn walk_rs(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk_rs(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// `path` as text from the crate's root (`src/...`), written with `/` on every platform, so
    /// a comparison with a literal holding `/` reads it the same on Windows.
    fn rel_text(src_dir: &Path, path: &Path) -> String {
        match path.strip_prefix(src_dir) {
            Ok(p) => format!("src/{}", p.to_string_lossy().replace('\\', "/")),
            Err(_) => path.to_string_lossy().replace('\\', "/"),
        }
    }

    #[test]
    fn rel_text_writes_the_separator_as_a_slash_on_every_platform() {
        let src_dir = Path::new("crate").join("src");
        // a path whose components a backslash joins, as `Path::display` writes one on Windows
        let path = src_dir.join("send_rule\\witness.rs");
        assert_eq!(rel_text(&src_dir, &path), "src/send_rule/witness.rs");
        let outside = Path::new("elsewhere\\x_tests.rs");
        assert_eq!(rel_text(&src_dir, outside), "elsewhere/x_tests.rs");
    }

    /// Each trait of `trait_files` whose name is not a whole name in the code of the witnesses
    /// (a comment or a literal names nothing; `Store` is not named by `LocalKVStore`).
    fn missing_witnesses(trait_files: &[(String, String)], witness_corpus: &str) -> Vec<String> {
        let code = code_of(witness_corpus);
        let named: BTreeSet<&str> = tokens(&code).into_iter().collect();
        let mut missing = Vec::new();
        for (rel, text) in trait_files {
            for name in find_pub_async_traits(text) {
                if !named.contains(name.as_str()) {
                    missing.push(format!(
                        "{rel} declares `#[async_trait] pub trait {name}` without a witness in \
                         src/send_rule/; add a `Send` witness there and register it in \
                         tests/arch_send_rule_843.rs"
                    ));
                }
            }
        }
        missing
    }

    /// Catches an unwitnessed `#[async_trait] pub trait` during `cargo test --lib` itself,
    /// not only when running `tests/arch_send_rule_843.rs`.
    #[test]
    fn every_pub_async_trait_has_a_send_rule_witness() {
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk_rs(&src_dir, &mut files);
        files.sort();

        let mut witness_corpus = String::new();
        let mut prod_files = Vec::new();
        for path in files {
            let rel = rel_text(&src_dir, &path);
            let text = fs::read_to_string(&path).expect("read source");
            if rel.starts_with("src/send_rule/") {
                witness_corpus.push_str(&text);
                witness_corpus.push('\n');
            } else if !rel.ends_with("_tests.rs") && rel != "src/send_rule.rs" {
                prod_files.push((rel, text));
            }
        }

        let errors = missing_witnesses(&prod_files, &witness_corpus);
        assert!(errors.is_empty(), "{}", errors.join("\n"));

        // Planted: each an unwitnessed pub async trait the scan must refuse by name.
        let plants = [
            ("plain", "#[async_trait]\npub trait PlantedDoor: Send + Sync {}\n", "PlantedDoor"),
            (
                "after a gated module declared by name",
                "#[cfg(test)]\nmod t;\n#[async_trait]\npub trait PlantedDoor {}\n",
                "PlantedDoor",
            ),
            (
                "after a gated `use` and a gated test module with a brace in a string",
                "#[cfg(test)]\nuse x::y;\n#[cfg(test)]\nmod tests {\n    const S: &str = \"{\";\n}\n\
                 #[async_trait]\npub trait PlantedDoor {}\n",
                "PlantedDoor",
            ),
            (
                "after an inline module whose own attribute gates it",
                "mod t {\n    #![cfg(test)]\n    fn f() {}\n}\n#[async_trait::async_trait]\n\
                 pub trait PlantedDoor {}\n",
                "PlantedDoor",
            ),
            (
                "named only inside a longer witness name",
                "#[cfg_attr(target_arch = \"wasm32\", async_trait)]\npub trait Facilitator {}\n",
                "Facilitator",
            ),
            (
                "named only inside a longer witness name, a store",
                "#[async_trait]\npub trait Store {}\n",
                "Store",
            ),
        ];
        let passed: Vec<&str> = plants
            .iter()
            .filter(|(_, text, name)| {
                let planted = [("src/auth/utils/planted.rs".to_owned(), (*text).to_owned())];
                let errors = missing_witnesses(&planted, &witness_corpus);
                !(errors.len() == 1 && errors[0].contains(&format!("pub trait {name}`")))
            })
            .map(|(what, _, _)| *what)
            .collect();
        assert!(
            passed.is_empty(),
            "plants the scan did not refuse: {passed:?}"
        );

        // the scan reads every public async trait of the tree, those after a test module too
        let mut seen: Vec<String> = prod_files
            .iter()
            .flat_map(|(_, text)| find_pub_async_traits(text))
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [
                "Broadcaster",
                "ChainTracker",
                "OverlayBroadcastFacilitator",
                "OverlayLookupFacilitator",
                "SocketIoFrameSource",
                "Transport",
                "WalletInterface",
                "WalletWire",
            ],
            "the scan reads every public async trait"
        );
        assert!(
            witness_corpus.contains("LocalKVStore")
                && witness_corpus.contains("OverlayLookupFacilitator"),
            "the two longer names the last two plants hide in are in the witnesses"
        );
    }
}
