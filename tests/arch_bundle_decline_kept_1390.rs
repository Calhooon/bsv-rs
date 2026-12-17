//! bsv-rs#1390: a parse-budget decline of a bundle read is an answer of its
//! own wherever the crate handles the read's error.
//!
//! The doors that read a bundle under a `BeefParseBudget` (`DOORS`) answer a
//! budget reached as `Error::BeefResourceLimit`. This test finds, in every
//! file under `src/` outside `src/transaction/` (where the doors live) and
//! outside test code, each call of a door and of every function that hands a
//! door's error on (a carrier: a function whose body propagates such a call
//! with `?` or returns it as its last expression, found to a fixed point),
//! and judges how the call's error is handled. Read as keeping the decline:
//! `?` (and a call that is its function's last expression), a `map_err`
//! whose argument keeps the decline (`Error::decline_or`, a closure that
//! asks `is_decline`, the facilitator's `beef_parse_refusal`), a `match`
//! whose arms name the decline and hold no wildcard, a value bound by `let`
//! and then propagated, the one named skip of an output a door iterates
//! (`Error::read_or_skip`), and the named surfacing of a whole-answer read
//! (`Error::surface_decline`, which keeps the decline and leaves an
//! otherwise-unread answer `None`). Refused: `.ok()`, `.err()`, `.is_err()`,
//! `.unwrap_or*`, a `map_err` whose argument does not keep the decline (a
//! closure that ignores its argument among them), `if let Ok`/`let Ok`, a
//! `match` with an `Err(_)` or `_` arm or with no arm naming the decline, a
//! binding never propagated nor skipped. `EXEMPT` names each site where a refusal is the
//! design, with its reason. `HANDED` names each site whose bound value is
//! handed to another function of the same file that matches it under the
//! same name: the call's own chain is judged where it stands, as at any
//! site (a decline dropped there is refused), and the binding left is
//! followed by its text to that function (held in the tuple the request's
//! future answers, the function called after the site, the same name bound
//! there before its `match`), whose arms are judged as a match at the site
//! is. A chain written over lines is read back to its receiver on the line
//! above. The census (`SITES`) counts every site read, so a new one is seen
//! on its pull request.
//!
//! What it cannot see, stated: a function reached through a trait method's
//! dispatch (the lookup facilitator's answer, judged at the resolver by its
//! own match on the resource classes), an error handed on through a closure
//! stored and called later, and a call written through a macro. The scan is
//! lexical: comments and literals are masked, `#[cfg(test)]` items are
//! blanked, and a call is found by its name followed by `(`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
#![cfg(feature = "full")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The doors that read a bundle under a parse budget.
const DOORS: &[&str] = &[
    "from_binary_with_parse_budget",
    "from_beef_subject_with_budget",
    "from_beef_with_limits_and_parse_budget",
    "from_beef_with_parse_budget",
    "from_atomic_beef_with_parse_budget",
];

/// Names too common to find on any receiver: found called through a path
/// (`::name(`) or on `self` (`self.name(`) alone.
const GENERIC: &[&str] = &[
    "read",
    "admit",
    "lookup",
    "query",
    "spend",
    "get",
    "check",
    "open",
    "parse",
    "sign",
    "record",
    "subject",
    "new",
    "send",
    "load",
    "remove",
    "set",
    "clear",
    "has",
    "run",
    "insert",
    "push",
    "take",
    "write",
    "contains",
    "extend",
    "keys",
    "list",
    "count",
    "batch_get",
    "batch_set",
    "batch_remove",
    "get_entry",
    "len",
    "is_empty",
];

/// A text that keeps the decline, read in a `map_err` argument or a match.
const KEEPS: &[&str] = &[
    "decline_or",
    "is_decline",
    "BeefResourceLimit",
    "Code::Decline",
    "beef_parse_refusal",
];

/// A site whose refusal is the design: (file, enclosing function, callee,
/// reason).
const EXEMPT: &[(&str, &str, &str, &str)] = &[(
    "src/identity/contacts_legacy.rs",
    "rewrite_old_tokens",
    "rewrite_one",
    "a load's re-write of a 0.8 token that fails for any reason, a decline \
     among them, is deferred: the contact is shown from its token and the \
     re-write tried at the next load (#1096); the load's answer does not \
     depend on it",
)];

/// A site whose bound value is matched in another function of its file:
/// (file, enclosing function, callee, the binding, the function that
/// matches it under that name). The lookup resolver's answers are bound in
/// the request's future and matched where each answer is taken (#1325).
/// Two sites, each read by the scan (`every_handed_site_is_one_the_scan_reads_1325`).
const HANDED: &[(&str, &str, &str, &str, &str)] = &[
    (
        "src/overlay/lookup_resolver/discovery.rs",
        "find_competent_hosts",
        "lookup_bounded",
        "result",
        "take_tracker_answer",
    ),
    (
        "src/overlay/lookup_resolver/query.rs",
        "query_with_text",
        "lookup_bounded",
        "result",
        "merge_answers",
    ),
];

/// The arms of `match <binding> {` in the function `handler` of `fns`:
/// `None` when they keep the decline, else why not.
fn judge_handed(b: &[u8], fns: &[Function], binding: &str, handler: &str) -> Option<String> {
    let Some(f) = fns.iter().find(|f| f.name == handler) else {
        return Some(format!("the handler `{handler}` is not in the file"));
    };
    let body = String::from_utf8_lossy(&b[f.body.0..=f.body.1]).to_string();
    let needle = format!("match {binding} {{");
    let Some(p) = body.find(&needle) else {
        return Some(format!("`{handler}` holds no `{needle}`"));
    };
    let open = f.body.0 + p + needle.len() - 1;
    let arms = String::from_utf8_lossy(&b[open..=close_of(b, open)]).to_string();
    if !arms.contains("Err(") {
        return Some(format!(
            "`{handler}`'s match on `{binding}` names no `Err` arm"
        ));
    }
    judge_arms(&arms)
}

/// `name` held in a tuple of `text` (`(name, ..`, `.., name, ..`,
/// `.., name)`), as a whole identifier.
fn in_tuple(text: &str, name: &str) -> bool {
    [
        format!("({name},"),
        format!(", {name},"),
        format!(", {name})"),
    ]
    .iter()
    .any(|form| text.contains(form.as_str()))
}

/// How a `HANDED` site's bound value reaches its handler, read from the
/// text: the binding is held in a tuple after the call (the request's
/// future answers it), the enclosing function calls the handler after the
/// call, and the handler binds the same name (a parameter or a tuple
/// pattern) before its `match`. `None` when all three hold, else which
/// does not.
fn reaches(b: &[u8], after: usize, f: &Function, binding: &str, handler: &str) -> Option<String> {
    let rest = String::from_utf8_lossy(&b[after..f.body.1]).to_string();
    if !in_tuple(&rest, binding) {
        return Some(format!("`{binding}` is held in no tuple after the call"));
    }
    if !rest.contains(&format!("{handler}(")) {
        return Some(format!("`{}` calls no `{handler}` after the call", f.name));
    }
    let text = String::from_utf8_lossy(b).to_string();
    let Some(head) = text.find(&format!("fn {handler}(")) else {
        return Some(format!("the handler `{handler}` is not in the file"));
    };
    let Some(m) = text[head..].find(&format!("match {binding} {{")) else {
        return Some(format!("`{handler}` holds no `match {binding} {{`"));
    };
    let before = &text[head..head + m];
    if before.contains(&format!("let {binding} =")) {
        return Some(format!(
            "`{handler}` binds `{binding}` again before its match"
        ));
    }
    if !(before.contains(&format!("{binding}:")) || in_tuple(before, binding)) {
        return Some(format!(
            "`{handler}` does not bind `{binding}` before its match"
        ));
    }
    None
}

/// A call judged where it stands, or, for a `HANDED` site, by its own chain
/// and then by the match of the function its bound value is handed to: a
/// decline dropped at the call (a `map_err` that loses it, `.ok()`, an
/// `unwrap_or*`, `let _`, a wildcard arm) is refused where it stands, and
/// only the binding handed on is read in the handler, once the text shows
/// it reaches the handler (`reaches`).
fn judge_site(
    rel: &str,
    b: &[u8],
    fns: &[Function],
    f: &Function,
    callee: &str,
    (at, paren): (usize, usize),
) -> (&'static str, Option<String>) {
    let here = judge(b, at, paren, f.body);
    let handed = HANDED
        .iter()
        .find(|(file, func, name, _, _)| *file == rel && *func == f.name && *name == callee);
    let Some((_, _, _, binding, handler)) = handed else {
        return here;
    };
    // The call's own chain is judged where it stands: only the binding
    // handed on is read in the handler.
    let handed_on = format!("`let {binding}` never propagated");
    if here.0 == "refused" && here.1.as_deref() != Some(handed_on.as_str()) {
        return here;
    }
    let (_, after) = tail(b, close_of(b, paren));
    let refusal =
        reaches(b, after, f, binding, handler).or_else(|| judge_handed(b, fns, binding, handler));
    (
        if refusal.is_none() {
            "match"
        } else {
            "refused"
        },
        refusal,
    )
}

/// The sites the scan reads on this tree, by how each is handled; the two
/// `HANDED` sites are among those read as `match`.
const SITES: &[(&str, usize)] = &[
    ("bound", 6),
    ("exempt", 1),
    ("kept", 10),
    ("match", 4),
    ("propagated", 55),
    ("skip", 7),
    ("surfaced", 2),
];

// ----------------------------------------------------------------------
// The scanner

/// `src` with comments and the contents of string and char literals
/// replaced by spaces (newlines kept), so a byte offset means the same in
/// both.
fn mask(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut out[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    while i < b.len() {
        if b[i..].starts_with(b"//") {
            let end = b[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(b.len(), |p| i + p);
            blank(&mut out, i, end);
            i = end;
        } else if b[i..].starts_with(b"/*") {
            let (mut depth, mut j) = (0usize, i);
            while j < b.len() {
                if b[j..].starts_with(b"/*") {
                    depth += 1;
                    j += 2;
                } else if b[j..].starts_with(b"*/") {
                    depth -= 1;
                    j += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    j += 1;
                }
            }
            blank(&mut out, i, j);
            i = j;
        } else if (b[i] == b'r' || (b[i] == b'b' && b.get(i + 1) == Some(&b'r')))
            && (i == 0 || !is_ident(b[i - 1]))
            && {
                let k = if b[i] == b'b' { i + 2 } else { i + 1 };
                let hashes = b[k..].iter().take_while(|&&c| c == b'#').count();
                b.get(k + hashes) == Some(&b'"')
            }
        {
            let k = if b[i] == b'b' { i + 2 } else { i + 1 };
            let hashes = b[k..].iter().take_while(|&&c| c == b'#').count();
            let open = k + hashes + 1;
            let mut close = Vec::from(&b"\""[..]);
            close.extend(std::iter::repeat_n(b'#', hashes));
            let end = (open..b.len())
                .find(|&j| b[j..].starts_with(&close))
                .map_or(b.len(), |j| j + close.len());
            blank(&mut out, open, end.saturating_sub(close.len()));
            i = end;
        } else if b[i] == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            blank(&mut out, i + 1, j.min(b.len()));
            i = j + 1;
        } else if b[i] == b'\'' {
            // A char literal ('a', '\n', '\u{..}', '\''), not a lifetime.
            let lit = if b.get(i + 1) == Some(&b'\\') {
                (i + 2..b.len().min(i + 12)).find(|&j| b[j] == b'\'')
            } else if b.get(i + 2) == Some(&b'\'') {
                Some(i + 2)
            } else {
                let width = src[i + 1..].chars().next().map_or(1, char::len_utf8);
                (b.get(i + 1 + width) == Some(&b'\'')).then_some(i + 1 + width)
            };
            match lit {
                Some(end) => {
                    blank(&mut out, i + 1, end);
                    i = end + 1;
                }
                None => i += 1,
            }
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_default()
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The offset of the bracket that closes the one at `open`.
fn close_of(b: &[u8], open: usize) -> usize {
    let (o, c) = (
        b[open],
        match b[open] {
            b'(' => b')',
            b'[' => b']',
            _ => b'}',
        },
    );
    let mut depth = 0usize;
    for (j, &ch) in b.iter().enumerate().skip(open) {
        if ch == o {
            depth += 1;
        } else if ch == c {
            depth -= 1;
            if depth == 0 {
                return j;
            }
        }
    }
    b.len() - 1
}

/// Every `#[cfg(test)]` item blanked (its attributes and its body).
fn without_tests(masked: &str) -> String {
    let mut b = masked.as_bytes().to_vec();
    let needle = b"#[cfg(test)]";
    let mut from = 0;
    while let Some(p) = b[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
    {
        let mut j = p + needle.len();
        let end = loop {
            match b.get(j) {
                None => break b.len(),
                Some(b'{') => break close_of(&b, j) + 1,
                Some(b';') => break j + 1,
                Some(_) => j += 1,
            }
        };
        for c in &mut b[p..end] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
        from = end;
    }
    String::from_utf8(b).unwrap_or_default()
}

/// A function's name and its body's span.
struct Function {
    name: String,
    body: (usize, usize),
}

fn functions(b: &[u8]) -> Vec<Function> {
    let mut found = Vec::new();
    let mut i = 0;
    while i + 3 < b.len() {
        if b[i..].starts_with(b"fn ") && (i == 0 || !is_ident(b[i - 1])) {
            let start = i + 3;
            let len = b[start..].iter().take_while(|&&c| is_ident(c)).count();
            let name = String::from_utf8_lossy(&b[start..start + len]).to_string();
            // The body opens at the first `{` outside the signature's
            // brackets, unless a `;` ends a declaration first.
            let (mut j, mut depth) = (start + len, 0i32);
            let open = loop {
                match b.get(j) {
                    None => break None,
                    Some(b'(' | b'[' | b'<') => depth += 1,
                    Some(b')' | b']') => depth -= 1,
                    Some(b'>') if b.get(j - 1) != Some(&b'-') => depth -= 1,
                    Some(b';') if depth <= 0 => break None,
                    Some(b'{') if depth <= 0 => break Some(j),
                    _ => {}
                }
                j += 1;
            };
            if let Some(open) = open {
                found.push(Function {
                    name,
                    body: (open, close_of(b, open)),
                });
            }
            i = start + len;
        } else {
            i += 1;
        }
    }
    found
}

/// One call of a watched name.
#[derive(Debug)]
struct Site {
    file: String,
    line: usize,
    function: String,
    callee: String,
    handling: &'static str,
    refusal: Option<String>,
}

/// Every identifier of `b` and the offsets it stands at.
fn identifiers(b: &[u8]) -> BTreeMap<String, Vec<usize>> {
    let mut found: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut i = 0;
    while i < b.len() {
        if is_ident(b[i]) && (i == 0 || !is_ident(b[i - 1])) {
            let len = b[i..].iter().take_while(|&&c| is_ident(c)).count();
            if !b[i].is_ascii_digit() {
                found
                    .entry(String::from_utf8_lossy(&b[i..i + len]).to_string())
                    .or_default()
                    .push(i);
            }
            i += len;
        } else {
            i += 1;
        }
    }
    found
}

/// The calls of `name` (its offsets in `idents`) in `b`: (the name's
/// offset, the offset of its `(`).
fn calls_of(b: &[u8], idents: &BTreeMap<String, Vec<usize>>, name: &str) -> Vec<(usize, usize)> {
    let generic = GENERIC.contains(&name);
    let mut found = Vec::new();
    for &p in idents.get(name).map(Vec::as_slice).unwrap_or_default() {
        let i = p + name.len();
        let paren = i + b[i..]
            .iter()
            .take_while(|c| c.is_ascii_whitespace())
            .count();
        if b.get(paren) != Some(&b'(') {
            continue;
        }
        let before = String::from_utf8_lossy(&b[p.saturating_sub(5)..p]).to_string();
        let on_self = before.ends_with("self.");
        if before.ends_with("fn ") || generic && !before.ends_with("::") && !on_self {
            continue;
        }
        found.push((p, paren));
    }
    found
}

/// The expression's start: back over its receiver or path (`self.x.`,
/// `Type::`, `super::m::`).
fn expression_start(b: &[u8], name_at: usize) -> usize {
    let mut s = name_at;
    loop {
        if s >= 2 && &b[s - 2..s] == b"::" {
            s -= 2;
        } else if s >= 1 && b[s - 1] == b'.' {
            s -= 1;
        } else {
            return s;
        }
        // A chain written over lines: the receiver ends a line above.
        while s > 0 && b[s - 1].is_ascii_whitespace() {
            s -= 1;
        }
        if s > 0 && b[s - 1] == b')' {
            // A receiver ending in a call: back over its brackets.
            let mut depth = 0i32;
            while s > 0 {
                s -= 1;
                match b[s] {
                    b')' => depth += 1,
                    b'(' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
        }
        while s > 0 && (is_ident(b[s - 1]) || b[s - 1] == b'&') {
            s -= 1;
        }
    }
}

/// The method chain after the call's `)`: each link's name and argument
/// text, `?` as `"?"`, `.await` as `"await"`; and the offset after it.
fn tail(b: &[u8], close: usize) -> (Vec<(String, String)>, usize) {
    let mut links = Vec::new();
    let mut j = close + 1;
    loop {
        let k = j + b[j..]
            .iter()
            .take_while(|c| c.is_ascii_whitespace())
            .count();
        if b.get(k) == Some(&b'?') {
            links.push(("?".into(), String::new()));
            j = k + 1;
        } else if b.get(k) == Some(&b'.') {
            let s = k + 1;
            let len = b[s..].iter().take_while(|&&c| is_ident(c)).count();
            let name = String::from_utf8_lossy(&b[s..s + len]).to_string();
            let after = s + len;
            let after = after
                + b[after..]
                    .iter()
                    .take_while(|c| c.is_ascii_whitespace())
                    .count();
            if name == "await" {
                links.push((name, String::new()));
                j = after;
            } else if b.get(after) == Some(&b'(') {
                let end = close_of(b, after);
                links.push((
                    name,
                    String::from_utf8_lossy(&b[after + 1..end]).to_string(),
                ));
                j = end + 1;
            } else {
                return (links, k);
            }
        } else {
            return (links, k);
        }
    }
}

/// The innermost `(` open at `at`, and the identifier before it.
fn enclosing_call(b: &[u8], at: usize, floor: usize) -> Option<String> {
    let mut depth = 0i32;
    let mut s = at;
    while s > floor {
        s -= 1;
        match b[s] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' => {
                let e = s;
                let len = b[..e].iter().rev().take_while(|&&c| is_ident(c)).count();
                return Some(String::from_utf8_lossy(&b[e - len..e]).to_string());
            }
            b'[' | b'{' => return None,
            _ => {}
        }
    }
    None
}

/// The statement's start before `at`: after the last `;`, `{` or `}` open
/// at depth 0.
fn statement_start(b: &[u8], at: usize, floor: usize) -> usize {
    let mut depth = 0i32;
    let mut s = at;
    while s > floor {
        s -= 1;
        match b[s] {
            b')' | b']' => depth += 1,
            b'(' | b'[' => depth -= 1,
            b';' | b'{' | b'}' if depth <= 0 => return s + 1,
            _ => {}
        }
    }
    floor
}

/// How one site handles the error, and why it is refused when it is.
fn judge(
    b: &[u8],
    name_at: usize,
    paren: usize,
    body: (usize, usize),
) -> (&'static str, Option<String>) {
    let mut close = close_of(b, paren);
    let mut start = expression_start(b, name_at);
    // A call that is a closure's whole body (`.map(|v| door(..))`) is
    // judged at the call the closure is handed to.
    loop {
        let (links, after) = tail(b, close);
        let open = enclosing_open(b, start, body.0);
        let Some(open) = open else { break };
        let inner = String::from_utf8_lossy(&b[open + 1..start]).to_string();
        let inner = inner.trim();
        let closure = inner.starts_with('|')
            && inner.ends_with('|')
            && links.is_empty()
            && b[after] == b')'
            && after == close_of(b, open);
        if !closure {
            break;
        }
        let len = b[..open].iter().rev().take_while(|&&c| is_ident(c)).count();
        if len == 0 {
            break;
        }
        start = expression_start(b, open - len);
        close = close_of(b, open);
    }
    let (links, after) = tail(b, close);
    let mut mapped = false;
    for (link, arg) in &links {
        match link.as_str() {
            "?" => return (if mapped { "kept" } else { "propagated" }, None),
            "map_err" => {
                if KEEPS.iter().any(|k| arg.contains(k)) {
                    mapped = true;
                    continue;
                }
                return (
                    "refused",
                    Some(format!(
                        "`.map_err({})` does not keep the decline",
                        arg.trim()
                    )),
                );
            }
            "ok" | "err" | "is_err" | "is_ok" | "unwrap_or" | "unwrap_or_default"
            | "unwrap_or_else" | "or" | "or_else" | "map_or" | "map_or_else" => {
                if link == "ok"
                    && enclosing_call(b, start, body.0).as_deref() == Some("read_or_skip")
                {
                    return ("skip", None);
                }
                return ("refused", Some(format!("`.{link}()` discards the error")));
            }
            _ => {}
        }
    }
    match enclosing_call(b, start, body.0).as_deref() {
        Some("read_or_skip") => return ("skip", None),
        Some("surface_decline") => {
            // The surfacing keeps the decline only if its own result is not
            // then discarded: a `.ok()`/`.unwrap_or*`/`.err()` after the
            // `surface_decline(..)` call drops the surfaced `Err`, where `?`,
            // a bind and a `.map(..)` keep it.
            if let Some(open) = enclosing_open(b, start, body.0) {
                let (outer, _) = tail(b, close_of(b, open));
                if let Some((link, _)) = outer.iter().find(|(l, _)| {
                    matches!(
                        l.as_str(),
                        "ok" | "err"
                            | "is_err"
                            | "is_ok"
                            | "unwrap_or"
                            | "unwrap_or_default"
                            | "unwrap_or_else"
                            | "or"
                            | "or_else"
                            | "map_or"
                            | "map_or_else"
                    )
                }) {
                    return (
                        "refused",
                        Some(format!(
                            "`.{link}()` after `surface_decline` discards the decline"
                        )),
                    );
                }
            }
            return ("surfaced", None);
        }
        _ => {}
    }
    let stmt = statement_start(b, start, body.0);
    let prefix = String::from_utf8_lossy(&b[stmt..start]).to_string();
    let prefix = prefix.trim();
    if prefix.ends_with("match") {
        if b.get(after) != Some(&b'{') {
            return ("refused", Some("a match whose arms were not found".into()));
        }
        let arms = String::from_utf8_lossy(&b[after..=close_of(b, after)]).to_string();
        return match judge_arms(&arms) {
            None => ("match", None),
            Some(why) => ("refused", Some(why)),
        };
    }
    if prefix.contains("let Ok(") || prefix.contains("let Ok (") {
        return ("refused", Some("`let Ok(..)` discards the error".into()));
    }
    if let Some(rest) = prefix.strip_prefix("let ") {
        let name: String = rest
            .trim_start_matches("mut ")
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let after_text = String::from_utf8_lossy(&b[after..body.1]).to_string();
        let used = !name.is_empty()
            && name != "_"
            && (after_text.contains(&format!("{name}?"))
                || after_text.trim_end().ends_with(&name)
                || after_text.contains(&format!("return {name}")));
        if used {
            return ("bound", None);
        }
        if !name.is_empty() && after_text.contains(&format!("read_or_skip({name})")) {
            return ("skip", None);
        }
        // The value matched later (`match name {`), its arms judged as a
        // match on the call is.
        let needle = format!("match {name} {{");
        if let Some(p) = (!name.is_empty())
            .then(|| after_text.find(&needle))
            .flatten()
        {
            let open = after + p + needle.len() - 1;
            let arms = String::from_utf8_lossy(&b[open..=close_of(b, open)]).to_string();
            return match judge_arms(&arms) {
                None => ("match", None),
                Some(why) => ("refused", Some(why)),
            };
        }
        return ("refused", Some(format!("`let {name}` never propagated")));
    }
    // The last expression of its block (its value is the block's), or a
    // value returned.
    if b.get(after) == Some(&b'}') || prefix.ends_with("return") {
        return (if mapped { "kept" } else { "propagated" }, None);
    }
    if mapped && b.get(after) == Some(&b')') {
        return ("kept", None);
    }
    (
        "refused",
        Some(format!("the error is not handed on (`{prefix}`)")),
    )
}

/// A match's arms over the call's value: `None` when they keep the
/// decline, else why not.
fn judge_arms(arms: &str) -> Option<String> {
    let wildcard = arms.contains("Err(_)")
        || arms.contains("Err(..)")
        || arms
            .split(['{', ','])
            .any(|a| a.trim_start().starts_with("_ =>"));
    if wildcard {
        return Some("a match arm discards the error".into());
    }
    if arms.contains("Err(") && !KEEPS.iter().any(|k| arms.contains(k)) && !passes_through(arms) {
        return Some("a match whose error arms do not name the decline".into());
    }
    None
}

/// Every `Err(name) =>` arm of `arms` hands `name` on as it came
/// (`name`, `Err(name)`, `return Err(name)`).
fn passes_through(arms: &str) -> bool {
    let mut rest = arms;
    let mut any = false;
    while let Some(p) = rest.find("Err(") {
        let tail = &rest[p + 4..];
        let name: String = tail
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let after = tail[name.len()..].trim_start();
        let Some(arm) = after
            .strip_prefix(')')
            .map(str::trim_start)
            .and_then(|a| a.strip_prefix("=>"))
        else {
            rest = tail;
            continue;
        };
        let arm = arm.trim_start();
        let handed = [
            name.clone(),
            format!("Err({name})"),
            format!("return Err({name})"),
        ]
        .iter()
        .any(|h| {
            arm.starts_with(h.as_str())
                && !arm[h.len()..].starts_with(|c: char| is_ident(c as u8) || c == '.')
        });
        if name.is_empty() || !handed {
            return false;
        }
        any = true;
        rest = tail;
    }
    any
}

/// The innermost bracket open at `at`, when it is a `(`.
fn enclosing_open(b: &[u8], at: usize, floor: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut s = at;
    while s > floor {
        s -= 1;
        match b[s] {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            b'(' => return Some(s),
            b'[' | b'{' => return None,
            _ => {}
        }
    }
    None
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every source of the scan: (its path from the root, its text with
/// comments, literals and test items blanked).
fn sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    files.sort();
    files
        .into_iter()
        .filter_map(|path| {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let stem = path.file_stem().unwrap().to_string_lossy().to_string();
            // The doors' own module, the `Send` rule's witnesses (each a
            // call handed to `send`, never run) and test files.
            if rel.starts_with("src/transaction/")
                || rel.starts_with("src/send_rule")
                || stem.ends_with("_tests")
                || stem == "tests"
            {
                return None;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let masked = mask(&text);
            if masked.trim_start().starts_with("#![cfg(test)]") {
                return None;
            }
            Some((rel, without_tests(&masked)))
        })
        .collect()
}

/// The carriers of a door's error over `files`, to a fixed point, beside
/// the doors.
fn watched(files: &[(String, String)]) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = DOORS.iter().map(std::string::ToString::to_string).collect();
    loop {
        let mut grown = names.clone();
        for (rel, text) in files {
            let b = text.as_bytes();
            let (fns, idents) = (functions(b), identifiers(b));
            for name in &names {
                for (at, paren) in calls_of(b, &idents, name) {
                    let Some(f) = fns
                        .iter()
                        .filter(|f| f.body.0 < at && at < f.body.1)
                        .min_by_key(|f| f.body.1 - f.body.0)
                    else {
                        continue;
                    };
                    let (handling, _) = judge_site(rel, b, &fns, f, name, (at, paren));
                    if matches!(
                        handling,
                        "propagated" | "kept" | "match" | "bound" | "surfaced"
                    ) && !GENERIC.contains(&f.name.as_str())
                    {
                        grown.insert(f.name.clone());
                    }
                }
            }
        }
        if grown == names {
            return names;
        }
        names = grown;
    }
}

fn sites(files: &[(String, String)]) -> Vec<Site> {
    let names = watched(files);
    let mut found = Vec::new();
    for (rel, text) in files {
        let b = text.as_bytes();
        let (fns, idents) = (functions(b), identifiers(b));
        for name in &names {
            for (at, paren) in calls_of(b, &idents, name) {
                let Some(f) = fns
                    .iter()
                    .filter(|f| f.body.0 < at && at < f.body.1)
                    .min_by_key(|f| f.body.1 - f.body.0)
                else {
                    continue;
                };
                let (mut handling, refusal) = judge_site(rel, b, &fns, f, name, (at, paren));
                let exempt = EXEMPT.iter().any(|(file, func, callee, _)| {
                    *file == rel && *func == f.name && callee == name
                });
                if exempt {
                    handling = "exempt";
                }
                found.push(Site {
                    file: rel.clone(),
                    line: b[..at]
                        .iter()
                        .fold(0usize, |n, &c| n + usize::from(c == b'\n'))
                        + 1,
                    function: f.name.clone(),
                    callee: name.clone(),
                    handling,
                    refusal: if exempt { None } else { refusal },
                });
            }
        }
    }
    found
}

#[test]
fn every_handling_of_a_bundle_reads_error_keeps_the_decline_1390() {
    let files = sources();
    let found = sites(&files);
    let refused: Vec<String> = found
        .iter()
        .filter_map(|s| {
            s.refusal.as_ref().map(|r| {
                format!(
                    "{}:{} in `{}` calling `{}`: {r}",
                    s.file, s.line, s.function, s.callee
                )
            })
        })
        .collect();
    assert!(
        refused.is_empty(),
        "a bundle read's error handled without keeping the decline (map it through \
         `Error::decline_or`, surface a whole-answer read through `Error::surface_decline`, \
         skip an iterated output through `Error::read_or_skip`, or add the site to `EXEMPT` \
         with its reason):\n{}",
        refused.join("\n")
    );
    let mut census: BTreeMap<&str, usize> = BTreeMap::new();
    for s in &found {
        *census.entry(s.handling).or_default() += 1;
    }
    let pinned: BTreeMap<&str, usize> = SITES.iter().copied().filter(|(_, n)| *n > 0).collect();
    let listing: Vec<String> = found
        .iter()
        .map(|s| {
            format!(
                "{}:{} {} -> {} [{}]",
                s.file, s.line, s.function, s.callee, s.handling
            )
        })
        .collect();
    assert_eq!(
        census,
        pinned,
        "the sites read moved; read each new one and pin the census:\n{}",
        listing.join("\n")
    );
}

#[test]
fn every_exempt_site_is_one_the_scan_reads_1390() {
    let files = sources();
    let found = sites(&files);
    for (file, func, callee, reason) in EXEMPT {
        assert_ne!(*reason, "");
        assert!(
            found.iter().any(|s| s.file == *file
                && s.function == *func
                && s.callee == *callee
                && s.handling == "exempt"),
            "the exempt site {file} `{func}` -> `{callee}` is read nowhere"
        );
    }
}

#[test]
fn every_handed_site_is_one_the_scan_reads_1325() {
    let files = sources();
    let found = sites(&files);
    for (file, func, callee, _, handler) in HANDED {
        assert!(
            found.iter().any(|s| s.file == *file
                && s.function == *func
                && s.callee == *callee
                && s.handling == "match"),
            "the handed site {file} `{func}` -> `{callee}`, matched in `{handler}`, is read nowhere"
        );
    }
    let handed = found
        .iter()
        .filter(|s| {
            HANDED.iter().any(|(file, func, callee, _, _)| {
                s.file == *file && s.function == *func && s.callee == *callee
            })
        })
        .count();
    assert_eq!(handed, HANDED.len(), "each handed row names one site");
    assert_eq!(HANDED.len(), 2);
    assert_eq!(found.len(), SITES.iter().map(|(_, n)| n).sum::<usize>());
    assert_eq!(found.len(), 85);
}

#[test]
fn a_handed_value_matched_with_a_wildcard_is_refused_1325() {
    let src = "fn handler(result: u8) { match result { Ok(v) => {} Err(_) => {} } }\n";
    let b = src.as_bytes();
    let fns = functions(b);
    assert!(judge_handed(b, &fns, "result", "handler").is_some());
    assert!(judge_handed(b, &fns, "result", "absent").is_some());
    let kept = "fn handler(result: u8) { match result { Ok(v) => {} \
                Err(Error::BeefResourceLimit(_)) => {} Err(e) => {} } }\n";
    let b = kept.as_bytes();
    let fns = functions(b);
    assert_eq!(judge_handed(b, &fns, "result", "handler"), None);
}

/// A `HANDED` site planted in the file and function its row names: `call`
/// is the statement that binds the answer in the request's future,
/// `rest` what follows the future in the enclosing function, `handler` the
/// handler's signature and body. The judgment of the call of
/// `lookup_bounded` there.
fn handed_judged(call: &str, rest: &str, handler: &str) -> (&'static str, Option<String>) {
    let src = format!(
        "fn query_with_text() -> Result<u8> {{ let futures = available.iter().map(|host| \
         async move {{ {call} (host, result, elapsed) }}).collect(); {rest} }}\n{handler}\n"
    );
    let masked = without_tests(&mask(&src));
    let b = masked.as_bytes();
    let (fns, idents) = (functions(b), identifiers(b));
    let f = fns.iter().find(|f| f.name == "query_with_text").unwrap();
    let calls = calls_of(b, &idents, "lookup_bounded");
    assert_eq!(calls.len(), 1, "one planted call");
    judge_site(
        "src/overlay/lookup_resolver/query.rs",
        b,
        &fns,
        f,
        "lookup_bounded",
        calls[0],
    )
}

const HANDED_REST: &str =
    "let results = join_all(futures).await; self.merge_answers(results).await";
const HANDED_HANDLER: &str = "async fn merge_answers(&self, results: R) -> Result<u8> { \
     for (host, result, elapsed) in results { match result { Ok(v) => {} \
     Err(Error::BeefResourceLimit(_)) => {} Err(e) => {} } } Ok(1) }";
const HANDED_CALL: &str = "let result = facilitator.lookup_bounded(&host, &question).await\
     .and_then(|answer| { options.assert_tracked_answer(&answer)?; Ok(answer) });";

#[test]
fn a_handed_site_is_read_as_its_handlers_match_1325() {
    assert_eq!(
        handed_judged(HANDED_CALL, HANDED_REST, HANDED_HANDLER),
        ("match", None)
    );
}

#[test]
fn a_handed_site_whose_call_drops_the_decline_is_refused_1325() {
    let call = "facilitator.lookup_bounded(&host, &question).await";
    for (form, why) in [
        (
            format!("let result = {call}.map_err(|e| Error::OverlayError(e.to_string()));"),
            "`.map_err(|e| Error::OverlayError(e.to_string()))` does not keep the decline",
        ),
        (
            format!("let result = {call}.ok();"),
            "`.ok()` discards the error",
        ),
        (
            format!("let result = {call}.unwrap_or(empty);"),
            "`.unwrap_or()` discards the error",
        ),
        (
            format!("let result = {call}.unwrap_or_default();"),
            "`.unwrap_or_default()` discards the error",
        ),
        (
            format!("let result = {call}.or_else(|_| Ok(empty));"),
            "`.or_else()` discards the error",
        ),
        (
            format!("let _ = {call}; let result = Ok(empty);"),
            "`let _` never propagated",
        ),
        (
            format!("let result = match {call} {{ Ok(v) => Ok(v), _ => Ok(empty) }};"),
            "a match arm discards the error",
        ),
        (
            "let result = match facilitator\n        .lookup_bounded(&host, &question)\n        \
             .await { Ok(v) => Ok(v), _ => Ok(empty) };"
                .to_string(),
            "a match arm discards the error",
        ),
    ] {
        let judged = handed_judged(&form, HANDED_REST, HANDED_HANDLER);
        assert_eq!(judged, ("refused", Some(why.to_string())), "{form}");
    }
}

#[test]
fn a_handed_binding_that_does_not_reach_its_handler_is_refused_1325() {
    // The handler never called.
    let judged = handed_judged(HANDED_CALL, "Ok(1)", HANDED_HANDLER);
    assert_eq!(judged.0, "refused");
    // The handler binds another name before its match.
    let other = HANDED_HANDLER.replace("(host, result, elapsed) in", "(host, answer, elapsed) in");
    assert_eq!(handed_judged(HANDED_CALL, HANDED_REST, &other).0, "refused");
    // The handler matches with a wildcard.
    let wild = HANDED_HANDLER.replace("Err(Error::BeefResourceLimit(_)) => {} Err(e)", "Err(_)");
    assert_eq!(handed_judged(HANDED_CALL, HANDED_REST, &wild).0, "refused");
    // The handler drops the error and matches what is left.
    let dropped = HANDED_HANDLER.replace(
        "{ match result { Ok(v) => {} Err(Error::BeefResourceLimit(_)) => {} Err(e) => {} } }",
        "{ let result = result.ok(); match result { Some(v) => {} None => {} } }",
    );
    assert_ne!(dropped, HANDED_HANDLER);
    assert_eq!(
        handed_judged(HANDED_CALL, HANDED_REST, &dropped),
        (
            "refused",
            Some("`merge_answers` binds `result` again before its match".to_string())
        )
    );
    // The handler's match names no `Err` arm.
    let no_err = HANDED_HANDLER.replace(
        "{ match result { Ok(v) => {} Err(Error::BeefResourceLimit(_)) => {} Err(e) => {} } }",
        "{ match result { Some(v) => {} None => {} } }",
    );
    assert_ne!(no_err, HANDED_HANDLER);
    assert_eq!(
        handed_judged(HANDED_CALL, HANDED_REST, &no_err),
        (
            "refused",
            Some("`merge_answers`'s match on `result` names no `Err` arm".to_string())
        )
    );
}

// ----------------------------------------------------------------------
// The planted cases: each bare form refused, each honest form read.

fn judged(body: &str) -> Vec<(&'static str, bool)> {
    let src = format!(
        "fn carrier() -> Result<u8> {{ Transaction::from_beef_subject_with_budget(a, b, c) }}\n\
         fn site() -> Result<u8> {{\n{body}\n}}\n"
    );
    let files = vec![("src/planted.rs".to_string(), without_tests(&mask(&src)))];
    sites(&files)
        .into_iter()
        .filter(|s| s.function == "site")
        .map(|s| (s.handling, s.refusal.is_some()))
        .collect()
}

fn refused(body: &str) -> bool {
    let j = judged(body);
    !j.is_empty() && j.iter().all(|(_, r)| *r)
}

fn read(body: &str) -> bool {
    let j = judged(body);
    !j.is_empty() && j.iter().all(|(_, r)| !*r)
}

#[test]
fn each_bare_form_is_refused_1390() {
    for bare in [
        "let tx = carrier().ok()?; Ok(1)",
        "let tx = Transaction::from_beef_subject_with_budget(a, b, c).ok()?; Ok(1)",
        "self.carrier().await.map_err(|_| Error::IdentityError(\"x\".into()))?; Ok(1)",
        "carrier().map_err(|e| Error::OverlayError(format!(\"{e}\")))?; Ok(1)",
        "if carrier().is_err() { return Ok(0) } Ok(1)",
        "let n = carrier().unwrap_or(0); Ok(n)",
        "let n = carrier().unwrap_or_default(); Ok(n)",
        "if let Ok(n) = carrier() { return Ok(n) } Ok(1)",
        "let tx = match carrier() { Ok(t) => t, Err(_) => return Ok(0) }; Ok(tx)",
        "let tx = match carrier() { Ok(t) => t, _ => return Ok(0) }; Ok(tx)",
        "let tx = match carrier() { Ok(t) => t, Err(e) => return Err(Error::IdentityError(e.to_string())) }; Ok(tx)",
        "let r = carrier(); Ok(1)",
        "for x in y { carrier().err(); } Ok(1)",
        "let tx = Error::surface_decline(carrier()).unwrap_or(None); Ok(tx)",
        "let tx = Error::surface_decline(carrier()).ok().flatten(); Ok(tx)",
    ] {
        assert!(refused(bare), "a bare form read as honest: {bare}\n{:?}", judged(bare));
    }
}

#[test]
fn each_honest_form_is_read_1390() {
    for honest in [
        "let tx = carrier()?; Ok(tx)",
        "carrier()",
        "self.carrier().await.map_err(Error::decline_or(|_| Error::IdentityError(\"x\".into())))?; Ok(1)",
        "carrier().map_err(|e| if e.is_decline() { e } else { malformed() })?; Ok(1)",
        "let tx = Error::read_or_skip(carrier())?; Ok(tx)",
        "let Some(tx) = Error::read_or_skip(Transaction::from_beef_subject_with_budget(a, b, c)) else { return Ok(0) }; Ok(tx)",
        "let read = carrier(); let tx = Error::read_or_skip(read)?; Ok(tx)",
        "let tx = Error::surface_decline(carrier())?; Ok(tx)",
        "let Some(tx) = Error::surface_decline(Transaction::from_beef_subject_with_budget(a, b, c))? else { return Ok(0) }; Ok(tx)",
        "Error::surface_decline(carrier()).map(|beef| beef.map(|b| b))",
        "match carrier() { Ok(t) => Ok(t), Err(e) if e.is_decline() => Err(e), Err(e) => Err(Error::IdentityError(e.to_string())) }",
        "let r = carrier(); let n = r?; Ok(n)",
        "let r = carrier(); r",
        "return carrier();",
    ] {
        assert!(read(honest), "an honest form refused: {honest}\n{:?}", judged(honest));
    }
}

#[test]
fn the_mask_hides_comments_and_literals_1390() {
    let src = "fn site() -> Result<u8> {\n// carrier().ok()\nlet s = \"carrier().ok()\"; let c = '('; \
               /* carrier().ok() */ Ok(1)\n}\nfn carrier() -> Result<u8> { Transaction::from_beef_subject_with_budget(a) }\n";
    let files = vec![("src/planted.rs".to_string(), without_tests(&mask(src)))];
    assert!(sites(&files).iter().all(|s| s.function != "site"));
    let tests = "#[cfg(test)]\nmod t { fn site() { carrier().ok(); } }\nfn carrier() -> Result<u8> { Transaction::from_beef_subject_with_budget(a) }\n";
    let files = vec![("src/planted.rs".to_string(), without_tests(&mask(tests)))];
    assert!(sites(&files).iter().all(|s| s.function != "site"));
}
