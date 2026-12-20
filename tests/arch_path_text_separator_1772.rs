//! A test that names a file of the tree by a path written with `/` reads no path made text with
//! the platform's separator (#1772).
//!
//! `Path::display`, `Path::to_string_lossy` and `Path::to_str` write a path with the separator of
//! the system the test runs on: `\` on Windows. A test that turned a path into text that way and
//! then found a file by comparing that text with a literal holding `/` (`ends_with`,
//! `starts_with`, `strip_prefix`, `strip_suffix`, `contains`, `==`, `!=`) passed on every Linux and macOS
//! runner and failed on Windows alone, where no pull request ran it: `tests/arch_ci_downloads_retry_1183.rs`'s
//! `n.ends_with(&format!("workflows/{file}"))` over the names its `workflow_texts` wrote with
//! `.display()` (mended by #1767).
//!
//! The rule, read from the tokens the compiler lexes (comments and literals opaque, so a name in
//! a comment or a string is no site, and a renamed binding is still followed): a function of a
//! file under `tests/` or `src/` *makes a path text* where it calls `display`, `to_string_lossy` or
//! `to_str` on a path of more than one part and does not, in the same statement, write the
//! separator as `/` (`.replace('\\', "/")`, or `MAIN_SEPARATOR` replaced); a call through a
//! single part (`file_name`, `file_stem`, `extension`) holds no separator, and one inside a
//! message (`panic!`, an assertion's, `expect`'s, a print) is read by a person. A function that
//! makes one, or calls by name a function of the same file that does, compares no text with a
//! literal holding `/` between two names and splits no text at a lone `/` (`split`, `rsplit`,
//! `splitn`, `rsplitn`, `split_once`, `rsplit_once`, `split_terminator` by `'/'` or `"/"`). Each
//! refused site names its file, line and function.
//!
//! Not seen: a path text that crosses into another file's function (a support module's), one
//! passed through a struct field or a closure stored apart, a comparison or a split by a variable
//! that holds a `/` literal, and a `splitn` whose count is more than one token. Within those
//! bounds it reads the shape that failed and its near siblings: the three conversions, the five
//! comparisons, the seven splits and the two equalities, in the function itself or one of its
//! callers in the file.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use arch_support::{every_code_token, group_end, Token};

/// The conversions that write a path with the platform's separator.
const CONVERSIONS: &[&str] = &["display", "to_string_lossy", "to_str"];

/// The calls whose result is one part of a path, which holds no separator.
const ONE_PART: &[&str] = &["file_name", "file_stem", "extension"];

/// The comparisons of a text with another, by method.
const COMPARISONS: &[&str] = &[
    "ends_with",
    "starts_with",
    "strip_prefix",
    "strip_suffix",
    "contains",
];

/// The splits of a text, by method: each refused when it splits a path made text at a lone `/`
/// (`'/'` or `"/"`), which on Windows is no separator of it.
const SPLITS: &[&str] = &[
    "split",
    "rsplit",
    "splitn",
    "rsplitn",
    "split_once",
    "rsplit_once",
    "split_terminator",
];

/// The keywords a receiver chain can stand after, each of which ends the walk back to it.
const KEYWORDS: &[&str] = &[
    "if", "else", "while", "match", "return", "in", "let", "mut", "move", "break",
];

/// The macros and methods whose arguments are a message a person reads.
const MESSAGES: &[&str] = &[
    "panic",
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "unreachable",
    "println",
    "eprintln",
    "print",
    "eprint",
    "expect",
    "unwrap_or_else",
];

/// Every `.rs` file under `tests/` and `src/`, as `(path from the crate's root written with /, text)`.
fn test_files() -> Vec<(String, String)> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .expect("read a folder of tests")
            .map(|e| e.expect("an entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                visit(root, &path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let name = path
                    .strip_prefix(root)
                    .expect("under the root")
                    .to_string_lossy()
                    .replace('\\', "/");
                let text = fs::read_to_string(&path).expect("read a test file");
                out.push((name, text.replace("\r\n", "\n")));
            }
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    visit(&root, &root.join("tests"), &mut out);
    // a unit test under `src/` walks the tree the same way
    visit(&root, &root.join("src"), &mut out);
    out
}

/// The functions of a token stream: `(name, first token of the body, one past its end)`, an
/// inner function its own entry as well as a part of its outer one's body.
fn functions(tokens: &[Token<'_>]) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    for (at, token) in tokens.iter().enumerate() {
        if token.literal || token.text != "fn" {
            continue;
        }
        let Some(name) = tokens.get(at + 1).filter(|t| !t.literal) else {
            continue;
        };
        // the body: the first `{` after the name at the signature's own depth, unless a `;`
        // ends a declaration first
        let mut depth = 0i32;
        let mut body = None;
        for (i, t) in tokens.iter().enumerate().skip(at + 2) {
            if t.literal {
                continue;
            }
            match t.text {
                "(" | "[" | "<" => depth += 1,
                ")" | "]" | ">" => depth -= 1,
                "{" if depth <= 0 => {
                    body = Some(i);
                    break;
                }
                ";" if depth <= 0 => break,
                _ => {}
            }
        }
        if let Some(open) = body {
            out.push((name.text.to_owned(), open, group_end(tokens, open)));
        }
    }
    out
}

/// The spans of the arguments of every message macro or method in `tokens[from..to]`.
fn message_spans(tokens: &[Token<'_>], from: usize, to: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for at in from..to {
        let t = tokens[at];
        if t.literal || !MESSAGES.contains(&t.text) {
            continue;
        }
        let macro_call = tokens.get(at + 1).is_some_and(|n| n.text == "!");
        let open = at + 1 + usize::from(macro_call);
        if tokens
            .get(open)
            .is_some_and(|o| matches!(o.text, "(" | "[" | "{"))
        {
            out.push((open, group_end(tokens, open)));
        }
    }
    out
}

/// Where the statement around `at` ends: the next `;` or `,` at its own depth, or the group
/// that holds it closing.
fn statement_end(tokens: &[Token<'_>], at: usize, to: usize) -> usize {
    let mut depth = 0i32;
    for (i, t) in tokens.iter().enumerate().take(to).skip(at) {
        if t.literal {
            continue;
        }
        match t.text {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" => {
                if depth == 0 {
                    return i;
                }
                depth -= 1;
            }
            ";" | "," if depth == 0 => return i,
            _ => {}
        }
    }
    to
}

/// Where the receiver chain of the method at `at` begins: back over `.`, names, `::`, `?`, `&`
/// and whole groups to the first token that is none of them.
fn chain_start(tokens: &[Token<'_>], at: usize) -> usize {
    let mut i = at;
    while i > 0 {
        let t = tokens[i - 1];
        if t.literal {
            i -= 1;
            continue;
        }
        match t.text {
            ")" | "]" => {
                // back to the group's opening
                let mut depth = 0i32;
                let mut j = i - 1;
                loop {
                    match tokens[j].text {
                        ")" | "]" if !tokens[j].literal => depth += 1,
                        "(" | "[" if !tokens[j].literal => depth -= 1,
                        _ => {}
                    }
                    if depth == 0 || j == 0 {
                        break;
                    }
                    j -= 1;
                }
                i = j;
            }
            "." | "::" | "?" | "&" => i -= 1,
            // a keyword begins no receiver: `if rel.starts_with(..)` reads `rel`
            text if KEYWORDS.contains(&text) => break,
            text if text.chars().all(|c| c.is_alphanumeric() || c == '_') => i -= 1,
            _ => break,
        }
    }
    i
}

/// Whether `tokens[from..to]` writes the separator as `/`: a `replace` of `'\\'` or of
/// `MAIN_SEPARATOR`.
fn writes_slash(tokens: &[Token<'_>], from: usize, to: usize) -> bool {
    (from..to).any(|i| {
        tokens[i].text == "replace"
            && tokens[i + 1..to.min(i + 6)]
                .iter()
                .any(|t| t.text == "'\\\\'" || t.text == "MAIN_SEPARATOR")
    })
}

/// The lines of `tokens[from..to]` where a path is made text with the platform's separator.
fn path_texts(tokens: &[Token<'_>], from: usize, to: usize) -> Vec<usize> {
    let messages = message_spans(tokens, from, to);
    let mut out = Vec::new();
    for at in from..to {
        let t = tokens[at];
        let called = !t.literal
            && CONVERSIONS.contains(&t.text)
            && at > 0
            && tokens[at - 1].text == "."
            && tokens.get(at + 1).is_some_and(|n| n.text == "(")
            && tokens.get(at + 2).is_some_and(|n| n.text == ")");
        if !called || messages.iter().any(|(a, b)| *a < at && at < *b) {
            continue;
        }
        let start = chain_start(tokens, at - 1);
        // a closure's parameter (`|n| n.to_str()`) reads the chain the closure is given to
        let reach = if start >= 1 && tokens[start - 1].text == "|" {
            start.saturating_sub(12)
        } else {
            start
        };
        if tokens[reach..at]
            .iter()
            .any(|c| !c.literal && ONE_PART.contains(&c.text))
        {
            continue;
        }
        // `to_str` names a path's conversion only on a chain that reads a path
        if t.text == "to_str"
            && !tokens[start..at].iter().any(|c| {
                !c.literal
                    && matches!(
                        c.text,
                        "path"
                            | "strip_prefix"
                            | "join"
                            | "parent"
                            | "as_path"
                            | "Path"
                            | "PathBuf"
                    )
            })
        {
            continue;
        }
        if writes_slash(tokens, start, statement_end(tokens, at, to)) {
            continue;
        }
        out.push(t.line);
    }
    out
}

/// Whether a literal holds a `/` between two characters of a name (a path, not a division or a
/// URL's scheme alone).
fn holds_a_path(literal: &str) -> bool {
    let chars: Vec<char> = literal.chars().collect();
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '-' | '}' | '{' | '*');
    chars
        .windows(3)
        .any(|w| w[1] == '/' && part(w[0]) && part(w[2]))
}

/// The comparisons in `tokens[from..to]` of a text with a literal holding a path: the line, the
/// comparison's name and where the compared text's chain begins.
fn path_comparisons(tokens: &[Token<'_>], from: usize, to: usize) -> Vec<(usize, String, usize)> {
    let mut out = Vec::new();
    for at in from..to {
        let t = tokens[at];
        if t.literal {
            continue;
        }
        let method = at > 0
            && tokens[at - 1].text == "."
            && tokens.get(at + 1).is_some_and(|n| n.text == "(");
        // a split's separator: its first argument, or its second after `splitn`'s count
        let split_at = if matches!(t.text, "splitn" | "rsplitn") {
            tokens
                .get(at + 3)
                .filter(|c| c.text == ",")
                .and_then(|_| tokens.get(at + 4))
        } else {
            tokens.get(at + 2)
        };
        if method
            && SPLITS.contains(&t.text)
            && split_at.is_some_and(|a| a.literal && matches!(a.text, "'/'" | "\"/\""))
        {
            let start = chain_start(tokens, at - 1);
            out.push((t.line, t.text.to_owned(), start.max(from)));
            continue;
        }
        let argument = if method && COMPARISONS.contains(&t.text) {
            // `("..")`, `(&"..")`, `(&format!("..", ..))` or `(format!("..", ..))`
            tokens[at + 2..to.min(at + 7)]
                .iter()
                .find(|a| a.literal || !matches!(a.text, "&" | "format" | "!" | "("))
        } else if t.text == "==" {
            tokens.get(at + 1)
        } else if t.text == "!" && tokens.get(at + 1).is_some_and(|n| n.text == "=") {
            // the lexer writes `!=` as `!` and `=`
            tokens.get(at + 2)
        } else {
            None
        };
        if argument.is_some_and(|a| a.literal && holds_a_path(a.text)) {
            // the receiver of a method, the left side of an equality
            let start = chain_start(tokens, at - usize::from(tokens[at - 1].text == "."));
            let how = if t.text == "!" { "!=" } else { t.text };
            out.push((t.line, how.to_owned(), start.max(from)));
        }
    }
    out
}

/// Whether `tokens[from..to]` calls by name one of `fns`.
fn calls_one_of(tokens: &[Token<'_>], from: usize, to: usize, fns: &BTreeSet<String>) -> bool {
    (from..to).any(|i| {
        !tokens[i].literal
            && fns.contains(tokens[i].text)
            && tokens.get(i + 1).is_some_and(|n| n.text == "(")
            && (i == 0 || !matches!(tokens[i - 1].text, "." | "fn"))
    })
}

/// The names in `tokens[from..to]` that hold a path made text: a `let` whose value makes one,
/// calls a function of `fns` or reads a name already held; the names a `for` takes from such a
/// name; and the parameters of a closure given to a method of such a name's iteration
/// (`files.iter().find(|(n, _)| ..)`).
fn tainted_names(
    tokens: &[Token<'_>],
    from: usize,
    to: usize,
    fns: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    let idents = |a: usize, b: usize| -> Vec<String> {
        tokens[a..b]
            .iter()
            .filter(|t| {
                !t.literal
                    && t.text
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_lowercase() || c == '_')
                    && t.text.chars().all(|c| c.is_alphanumeric() || c == '_')
                    && !matches!(t.text, "mut" | "ref" | "_")
            })
            .map(|t| t.text.to_owned())
            .collect()
    };
    loop {
        let before = names.len();
        for at in from..to {
            let t = tokens[at];
            if t.literal {
                continue;
            }
            let reads = |a: usize, b: usize, names: &BTreeSet<String>| {
                !path_texts(tokens, a, b).is_empty()
                    || calls_one_of(tokens, a, b, fns)
                    || tokens[a..b]
                        .iter()
                        .any(|x| !x.literal && names.contains(x.text))
            };
            if t.text == "let" {
                let Some(eq) = (at..to).find(|i| tokens[*i].text == "=") else {
                    continue;
                };
                // `if let` and `while let` end at their block
                let end = statement_end(tokens, eq + 1, to);
                let end = (eq + 1..end)
                    .find(|i| tokens[*i].text == "{" && tokens[*i - 1].text != "!")
                    .filter(|_| matches!(tokens[at - 1].text, "if" | "while"))
                    .unwrap_or(end);
                if reads(eq + 1, end, &names) {
                    names.extend(idents(at + 1, eq));
                }
            } else if t.text == "for" {
                let Some(inn) = (at..to).find(|i| tokens[*i].text == "in") else {
                    continue;
                };
                let Some(open) = (inn..to).find(|i| tokens[*i].text == "{") else {
                    continue;
                };
                if reads(inn + 1, open, &names) {
                    names.extend(idents(at + 1, inn));
                }
            } else if t.text == "|" && at > 0 && matches!(tokens[at - 1].text, "(" | ",") {
                // a closure's parameters, the closure an argument of a call on a held chain
                let Some(close) = (at + 1..to).find(|i| tokens[*i].text == "|") else {
                    continue;
                };
                let start = chain_start(tokens, at - 1);
                if reads(start, at, &names) {
                    names.extend(idents(at + 1, close));
                }
            }
        }
        if names.len() == before {
            return names;
        }
    }
}

/// The refusals of one file: each comparison by a path literal in a function that makes a path
/// text, or calls a function of the file that does.
fn refusals(path: &str, text: &str) -> Vec<String> {
    let tokens = every_code_token(text, false);
    let fns = functions(&tokens);
    let mut tainted: BTreeSet<String> = fns
        .iter()
        .filter(|(_, from, to)| !path_texts(&tokens, *from, *to).is_empty())
        .map(|(name, _, _)| name.clone())
        .collect();
    // a caller of a function that makes a path text reads what it returns
    loop {
        let before = tainted.len();
        for (name, from, to) in &fns {
            let calls = (*from..*to).any(|i| {
                !tokens[i].literal
                    && tainted.contains(tokens[i].text)
                    && tokens.get(i + 1).is_some_and(|n| n.text == "(")
                    && (i == 0 || !matches!(tokens[i - 1].text, "." | "fn"))
            });
            if calls {
                tainted.insert(name.clone());
            }
        }
        if tainted.len() == before {
            break;
        }
    }
    let mut errors = Vec::new();
    for (name, from, to) in &fns {
        if !tainted.contains(name) {
            continue;
        }
        // a function nested in this one is judged as its own entry
        let inner: Vec<(usize, usize)> = fns
            .iter()
            .filter(|(_, f, t)| from < f && t <= to)
            .map(|(_, f, t)| (*f, *t))
            .collect();
        let names = tainted_names(&tokens, *from, *to, &tainted);
        for (line, how, start) in path_comparisons(&tokens, *from, *to) {
            let nested = inner
                .iter()
                .any(|(f, t)| (tokens[*f].line..=tokens[t - 1].line).contains(&line));
            let end = (start..*to)
                .find(|i| {
                    tokens[*i].line == line
                        && (matches!(tokens[*i].text, "==" | "!")
                            || COMPARISONS.contains(&tokens[*i].text)
                            || SPLITS.contains(&tokens[*i].text))
                })
                .unwrap_or(start);
            let reads = names.contains(tokens[start].text)
                || !path_texts(&tokens, start, end + 1).is_empty()
                || calls_one_of(&tokens, start, end, &tainted);
            if !nested && reads {
                errors.push(format!(
                    "{path}:{line}: `{name}` compares a text by a path written with `/` (`{how}`) where it reads a path made text with the platform's separator: compare `Path`s, or write the text with `/` (`.replace('\\\\', \"/\")`)"
                ));
            }
        }
    }
    errors.sort();
    errors.dedup();
    errors
}

#[test]
fn no_test_finds_a_file_by_a_slash_in_a_path_made_text_with_the_platforms_separator_1772() {
    let files = test_files();
    assert!(
        files.len() > 300,
        "the tests were not read: {}",
        files.len()
    );
    assert!(files
        .iter()
        .any(|(p, _)| p == "tests/arch_ci_downloads_retry_1183.rs"));
    let errors: Vec<String> = files.iter().flat_map(|(p, t)| refusals(p, t)).collect();
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// The shape that failed on Windows (#1767's former line), and its near siblings, each refused;
/// the mended shapes pass.
#[test]
fn the_former_windows_shape_and_its_siblings_are_refused_1772() {
    let producer = "fn names() -> Vec<(String, String)> {\n    paths().into_iter().map(|p| {\n        let name = p.strip_prefix(root()).expect(\"under the root\").display().to_string();\n        (name, read(&p))\n    }).collect()\n}\n";
    let former = format!(
        "{producer}fn find(file: &str) {{\n    let files = names();\n    let found = files.iter().find(|(n, _)| n.ends_with(&format!(\"workflows/{{file}}\")));\n}}\n"
    );
    assert_eq!(
        refusals("t.rs", &former),
        ["t.rs:9: `find` compares a text by a path written with `/` (`ends_with`) where it reads a path made text with the platform's separator: compare `Path`s, or write the text with `/` (`.replace('\\\\', \"/\")`)"]
    );
    let siblings = [
        // another conversion, another comparison, in the producer itself
        "fn a(p: &Path) -> bool {\n    let s = p.to_string_lossy();\n    s.starts_with(\"src/wallet/\")\n}\n",
        "fn b(p: &Path) -> bool {\n    p.join(\"x\").to_str().unwrap().strip_suffix(\"x/y.rs\").is_some()\n}\n",
        "fn c(p: &Path) -> bool {\n    let n = p.display().to_string();\n    n == \".github/workflows/ci.yml\"\n}\n",
        "fn c2(p: &Path) -> bool {\n    let n = p.display().to_string();\n    n != \".github/workflows/ci.yml\"\n}\n",
        // the binding renamed, the call reached through two callers
        "fn d(p: &Path) -> String { p.display().to_string() }\nfn e(p: &Path) -> String { d(p) }\nfn f(p: &Path) -> bool {\n    let renamed = e(p);\n    renamed.strip_prefix(\"tests/support/\").is_some()\n}\n",
        // the same, the callers written ahead of what they call
        "fn f(p: &Path) -> bool {\n    let renamed = e(p);\n    renamed.strip_prefix(\"tests/support/\").is_some()\n}\nfn e(p: &Path) -> String { d(p) }\nfn d(p: &Path) -> String { p.display().to_string() }\n",
        // `contains`, the nearest sibling of the comparison that failed
        "fn h(p: &Path) -> bool {\n    p.display().to_string().contains(\"workflows/ci.yml\")\n}\n",
        // a path text split at a lone `/`, by a char, by a string and after `splitn`'s count
        "fn i(p: &Path) -> Option<String> {\n    let n = p.display().to_string();\n    n.split('/').last().map(str::to_owned)\n}\n",
        "fn j(p: &Path) -> bool {\n    p.to_string_lossy().split_once(\"/\").is_some()\n}\n",
        "fn k(p: &Path) -> usize {\n    p.display().to_string().rsplitn(2, '/').count()\n}\n",
        // a unit test's path made text in a closure's `format!`, then compared (the former
        // line of `src/send_rule.rs`)
        "fn w(src: &Path, path: &Path) -> bool {\n    let rel = path.strip_prefix(src).map_or_else(\n        |_| path.display().to_string(),\n        |p| format!(\"src/{}\", p.display()),\n    );\n    if rel.starts_with(\"src/send_rule/\") {\n        return true;\n    }\n    false\n}\n",
    ];
    for text in siblings {
        assert_eq!(refusals("t.rs", text).len(), 1, "{text}");
    }
    // the mends: the separator written as `/`, a lookup that splits at either separator, `Path`s
    // compared, a single part, a message, and a comparison in a function that makes no path text
    let mended = [
        "fn a(p: &Path) -> bool {\n    let s = p.to_string_lossy().replace('\\\\', \"/\");\n    s.starts_with(\"src/wallet/\")\n}\n",
        "fn b(n: &str, file: &str) -> bool {\n    let mut parts = n.rsplit(['/', '\\\\']);\n    parts.next() == Some(file) && parts.next() == Some(\"workflows\")\n}\n",
        "fn c(p: &Path) -> bool {\n    p.ends_with(\"workflows/ci.yml\")\n}\n",
        "fn d(p: &Path) -> bool {\n    let n = p.file_name().unwrap().to_string_lossy();\n    n.starts_with(\"a/b\")\n}\n",
        "fn e(p: &Path, s: &str) {\n    assert!(s.starts_with(\"src/x/\"), \"{}\", p.display());\n}\n",
        "fn f(line: &str) -> bool {\n    line.starts_with(\"uses: actions/checkout@\")\n}\n",
        // a path in a comment or a string is no site
        "fn g(p: &Path) -> String {\n    // p.display() then .ends_with(\"a/b\")\n    \"p.display() .ends_with(\\\"a/b\\\")\".to_owned()\n}\n",
        // a text that is no path split at `/`, and a path text split at either separator
        "fn h(line: &str) -> usize {\n    line.split('/').count()\n}\n",
        "fn i(p: &Path) -> usize {\n    p.display().to_string().split(['/', '\\\\']).count()\n}\n",
    ];
    for text in mended {
        assert_eq!(refusals("t.rs", text), Vec::<String>::new(), "{text}");
    }
}
