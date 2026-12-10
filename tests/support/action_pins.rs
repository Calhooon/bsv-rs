//! The commit ids the workflows pin their actions by, read from the workflows alone (#1342).
//!
//! A step names an action by a full commit id and its version, `owner/repo@<40 hex> # v4.4.0`,
//! and Dependabot's grouped update moves both in every workflow at once. A test that held a
//! workflow's text with the id written in it would turn red on that update, so a test that
//! compares a workflow's text reads it through [`masked`]: every well-formed pin becomes
//! [`PIN`], and the test's own text writes `owner/repo@PINNED_COMMIT`. The mark stands for "a
//! full commit id with its version" and for nothing less: a tag, a short id or a pin without its
//! version is left as written, so a test that asks for the mark still refuses it. That every
//! workflow names an action by a well-formed id, one id within the workflows the updates reach
//! and one within the judge's two, is held by `tests/arch_ci_scanning_1342.rs`; which id it is
//! (the release's two attestation actions' among them) no test holds, save
//! `Swatinem/rust-cache`'s in `ci.yml`, which `tests/arch_ci_pr_runs_the_required_set.rs` holds
//! to the commit whose hashing rule it derives the push trigger's paths by: every other id is
//! read in the workflow's diff.
#![allow(dead_code)] // Each test that includes this file uses a part of it.

use std::collections::{BTreeMap, BTreeSet};

/// What a well-formed pin reads as through [`masked`].
pub(crate) const PIN: &str = "@PINNED_COMMIT";

/// The length of the commit id at `text[at..]` followed by ` # ` and a version, or `None`.
fn pin_at(text: &str, at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let id = bytes.get(at..at + 40)?;
    if !id
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    let rest = text.get(at + 40..)?.strip_prefix(" # v")?;
    let version = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'.')
        .count();
    (version > 0).then_some(40 + " # v".len() + version)
}

/// `text` with every `@<40 lower-case hex> # v<version>` written [`PIN`].
pub(crate) fn masked(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = 0;
    let mut from = 0;
    while let Some(i) = text[from..].find('@') {
        let at = from + i;
        match pin_at(text, at + 1) {
            Some(len) => {
                out.push_str(&text[rest..at]);
                out.push_str(PIN);
                rest = at + 1 + len;
                from = rest;
            }
            None => from = at + 1,
        }
    }
    out.push_str(&text[rest..]);
    out
}

/// Every `uses:` value of a workflow's text naming an action of another repository
/// (`owner/repo[/path]@ref ...`), its comment kept: a local action (`./`) and a container
/// (`docker://`) are not named.
pub(crate) fn external_uses(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let t = l.trim_start();
            let t = t.strip_prefix("- ").unwrap_or(t);
            t.strip_prefix("uses: ")
        })
        .map(str::trim)
        .filter(|v| !v.starts_with("./") && !v.starts_with("docker://"))
        .map(str::to_string)
        .collect()
}

/// For each action the workflows name, every pin (`<id> # <version>`) they name it by, and
/// each `uses:` value that is no well-formed pin, with its file. An action is its repository
/// (`owner/repo`, the part before a third `/`): two steps of one repository
/// (`github/codeql-action/init` and `github/codeql-action/analyze`) are one action.
pub(crate) fn pins(
    files: &[(String, String)],
) -> (BTreeMap<String, BTreeSet<String>>, Vec<String>) {
    let mut by_action: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut malformed = Vec::new();
    for (name, text) in files {
        for value in external_uses(text) {
            let pinned = value
                .split_once('@')
                .filter(|(_, rest)| pin_at(rest, 0) == Some(rest.len()));
            match pinned {
                Some((action, pin)) => {
                    let repository = action
                        .splitn(3, '/')
                        .take(2)
                        .collect::<Vec<_>>()
                        .join("/")
                        .to_ascii_lowercase();
                    by_action
                        .entry(repository)
                        .or_default()
                        .insert(pin.to_string());
                }
                None => malformed.push(format!("{name}: `uses: {value}`")),
            }
        }
    }
    (by_action, malformed)
}
