//! A public method named `as_`, `to_`, `into_` or `is_` keeps Rust's naming
//! conventions (#1331).
//!
//! The Rust API guidelines give each prefix a receiver and a return (C-CONV,
//! C-GETTER): `as_` borrows and returns a borrow (or, as `Duration::as_secs`
//! does, a primitive scalar); `to_` borrows (or takes a `Copy` receiver by
//! value) and returns an owned value; `into_` takes the receiver by value and
//! returns an owned value; `is_` borrows (or takes a `Copy` receiver by
//! value) and returns `bool`. Clippy's `wrong_self_convention`, denied in CI,
//! reads the receiver; this test reads both, for every function of an `impl`
//! or a trait in `docs/public-surface.txt` (the checked-in text of every
//! public item), an associated function with no receiver among them, since
//! the prefix promises one. A name that keeps the reference's method name, or
//! this crate's older name, against the conventions is a row of `ROWS` with
//! its reason, the reference's file named where the name is the reference's;
//! a row that matches no such function fails, so a row dies with its line.
//!
//! A free function is not read: `to_hex(data)` names a conversion of its
//! argument, not of a receiver.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

use std::collections::BTreeSet;

const SURFACE: &str = "docs/public-surface.txt";

/// The functions that stand against the conventions: `(file under src/,
/// name, reason)`.
const ROWS: &[(&str, &str, &str)] = &[
    (
        "block/header.rs",
        "to_writer",
        "writes into the caller's writer and returns nothing, the form `serde_json::to_writer` names and the reference's `Beef.toWriter` (`packages/sdk/src/transaction/Beef.ts`) takes",
    ),
    (
        "kvstore/interpreter.rs",
        "is_kvstore_token",
        "an associated function of this crate's type that judges its argument, not a receiver, kept from before the 0.9 line so no caller breaks",
    ),
    (
        "script/address.rs",
        "is_valid_address",
        "an associated function of this crate's type that judges its argument, not a receiver, kept from before the 0.9 line so no caller breaks",
    ),
    (
        "script/script.rs",
        "is_multisig",
        "this crate's helper answers the multisig shape (m, n) it found, where a `bool` would drop it; kept so no caller breaks",
    ),
    (
        "script/script_num.rs",
        "is_minimally_encoded",
        "an associated function of this crate's type that judges its argument, not a receiver, kept from before the 0.9 line so no caller breaks; the reference's helper `isMinimallyEncodedHelper` (`packages/sdk/src/script/Spend.ts`) is a free function",
    ),
    (
        "script/script_num.rs",
        "to_bytes",
        "an associated function of this crate's type that converts its argument, not a receiver, kept from before the 0.9 line so no caller breaks",
    ),
    (
        "transaction/beef/inherent.rs",
        "is_valid",
        "the reference's `Beef.isValid` (`packages/sdk/src/transaction/Beef.ts`); `&mut self` because the check may sort the entries in place before it judges them",
    ),
    (
        "transaction/beef/inherent.rs",
        "to_log_string",
        "the reference's `Beef` method of the same name (`packages/sdk/src/transaction/Beef.ts`); `&mut self` because the writer may sort the entries in place before it writes them",
    ),
    (
        "transaction/beef_atomic.rs",
        "to_binary_atomic",
        "the reference's `Beef` method of the same name (`packages/sdk/src/transaction/Beef.ts`); `&mut self` because the writer may sort the entries in place before it writes them",
    ),
    (
        "transaction/beef_tx.rs",
        "is_valid",
        "the reference's `BeefTx.isValid` (`packages/sdk/src/transaction/BeefTx.ts`), a flag that is `undefined` until the entry is judged, so an `Option`",
    ),
    (
        "transaction/beef_writable.rs",
        "to_binary",
        "the reference's `Beef` method of the same name (`packages/sdk/src/transaction/Beef.ts`); `&mut self` because the writer may sort the entries in place before it writes them",
    ),
    (
        "transaction/beef_writable.rs",
        "to_hex",
        "the reference's `Beef` method of the same name (`packages/sdk/src/transaction/Beef.ts`); `&mut self` because the writer may sort the entries in place before it writes them",
    ),
    (
        "transaction/chain_tracker.rs",
        "is_valid_root_for_height",
        "the reference's `ChainTracker.isValidRootForHeight` (`packages/sdk/src/transaction/ChainTracker.ts`), asked of a service, so fallible",
    ),
    (
        "wallet/client.rs",
        "is_authenticated",
        "BRC-100's `isAuthenticated`, the reference's wallet call (`packages/sdk/src/wallet/Wallet.interfaces.ts`), answered through the wallet's fallible call",
    ),
    (
        "wallet/interface.rs",
        "is_authenticated",
        "BRC-100's `isAuthenticated`, the reference's wallet call (`packages/sdk/src/wallet/Wallet.interfaces.ts`), answered through the wallet's fallible call",
    ),
    (
        "wallet/substrates/http_json/wallet_calls.rs",
        "is_authenticated",
        "BRC-100's `isAuthenticated`, the reference's wallet call (`packages/sdk/src/wallet/Wallet.interfaces.ts`), answered through the wallet's fallible call",
    ),
    (
        "wallet/wire/transceiver.rs",
        "is_authenticated",
        "BRC-100's `isAuthenticated`, the reference's wallet call (`packages/sdk/src/wallet/Wallet.interfaces.ts`), answered through the wallet's fallible call",
    ),
];

/// How a function takes its receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Receiver {
    None,
    Shared,
    Unique,
    Value,
}

/// A function of an `impl` or a trait, as the surface writes it.
#[derive(Debug)]
struct Method {
    file: String,
    container: String,
    name: String,
    receiver: Receiver,
    returns: String,
}

/// A function line's name, parameters and return type (`pub`, `const`,
/// `async` and `unsafe` passed over; a trait's items carry no `pub`).
fn function_parts(item: &str) -> Option<(String, String, String)> {
    let mut rest = item;
    for word in ["pub(crate) ", "pub ", "const ", "async ", "unsafe "] {
        rest = rest.strip_prefix(word).unwrap_or(rest);
    }
    let rest = rest.strip_prefix("fn ")?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    let bytes = rest.as_bytes();
    let mut i = name.len();
    if bytes.get(i) == Some(&b'<') {
        let mut depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'<' => depth += 1,
                b'>' if bytes[i - 1] != b'-' => {
                    depth -= 1;
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    if bytes.get(i) != Some(&b'(') {
        return None;
    }
    let open = i;
    let mut depth = 0usize;
    let mut close = open;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    close = i;
                    break;
                }
            }
            _ => {}
        }
        i += 1;
    }
    let params = rest[open + 1..close].trim().to_owned();
    let returns = rest[close + 1..]
        .trim_start()
        .strip_prefix("-> ")
        .map(|r| r.split(" where ").next().unwrap_or(r).trim().to_owned())
        .unwrap_or_default();
    Some((name, params, returns))
}

/// The receiver the parameters open with (`&'a self` is shared).
fn receiver(params: &str) -> Receiver {
    let first = params.split(',').next().unwrap_or("").trim();
    let first = first.strip_prefix("mut ").unwrap_or(first);
    if first == "self" || first.starts_with("self:") {
        return Receiver::Value;
    }
    let Some(rest) = first.strip_prefix('&') else {
        return Receiver::None;
    };
    let rest = if rest.starts_with('\'') {
        rest.split_once(' ').map_or("", |(_, r)| r)
    } else {
        rest
    };
    match rest {
        "self" => Receiver::Shared,
        "mut self" => Receiver::Unique,
        _ => Receiver::None,
    }
}

/// The functions of the surface named with one of the four prefixes.
fn methods(surface: &str) -> Vec<Method> {
    let mut out = Vec::new();
    for line in surface
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let cells: Vec<&str> = line.split('\t').collect();
        assert_eq!(
            cells.len(),
            4,
            "{SURFACE}: a line of other than four cells: {line}"
        );
        let (file, container, item) = (cells[0], cells[1], cells[3]);
        // The surface writes an enclosing `cfg` or inline module ahead of the
        // block (`#[cfg(feature = "wallet")] :: impl Thing`): read the block.
        let container = container.rsplit(" :: ").next().unwrap_or(container);
        if !(container.starts_with("impl") || container.starts_with("trait ")) {
            continue;
        }
        let Some((name, params, returns)) = function_parts(item) else {
            continue;
        };
        if !["as_", "to_", "into_", "is_"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            continue;
        }
        out.push(Method {
            file: file.to_owned(),
            container: container.to_owned(),
            name,
            receiver: receiver(&params),
            returns,
        });
    }
    out
}

/// A primitive scalar, which `as_` may return by value (`Duration::as_secs`).
fn scalar(ty: &str) -> bool {
    matches!(
        ty,
        "u8" | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "bool"
            | "char"
    )
}

/// What a function breaks of its prefix's convention, or `None`.
fn breach(m: &Method) -> Option<&'static str> {
    use Receiver::{None as No, Shared, Unique, Value};
    let borrowed = m.returns.starts_with('&') || m.returns.starts_with("Option<&");
    let ok = if m.name.starts_with("as_") {
        matches!(m.receiver, Shared | Unique | Value) && (borrowed || scalar(&m.returns))
    } else if m.name.starts_with("to_") {
        matches!(m.receiver, Shared | Value) && !m.returns.is_empty() && !borrowed
    } else if m.name.starts_with("into_") {
        m.receiver == Value && !m.returns.is_empty() && !borrowed
    } else {
        matches!(m.receiver, Shared | Value) && m.returns == "bool"
    };
    if ok {
        return None;
    }
    Some(match (m.receiver, m.name.split('_').next().unwrap_or("")) {
        (No, _) => "takes no receiver",
        (_, "as") => "`as_` borrows and returns a borrow or a primitive scalar",
        (_, "to") => "`to_` borrows (or takes a `Copy` receiver) and returns an owned value",
        (_, "into") => "`into_` takes the receiver by value and returns an owned value",
        _ => "`is_` borrows (or takes a `Copy` receiver) and returns `bool`",
    })
}

/// The refusals of a surface against the rows.
fn refusals(surface: &str, rows: &[(&str, &str, &str)]) -> Vec<String> {
    let mut used = BTreeSet::new();
    let mut errors = Vec::new();
    for m in methods(surface) {
        let Some(why) = breach(&m) else { continue };
        if let Some(row) = rows
            .iter()
            .position(|(f, n, _)| *f == m.file && *n == m.name)
        {
            used.insert(row);
            continue;
        }
        errors.push(format!(
            "src/{}: `{}` `{}` (-> `{}`): {why}; rename it, or give it a row with its reason",
            m.file, m.container, m.name, m.returns
        ));
    }
    for (i, (file, name, _)) in rows.iter().enumerate() {
        if !used.contains(&i) {
            errors.push(format!(
                "src/{file}: row `{name}` matches no function against the conventions; delete the row"
            ));
        }
    }
    errors
}

#[test]
fn every_public_method_keeps_its_prefixs_convention_or_has_a_row_1331() {
    let surface = arch_support::read(SURFACE);
    let found = methods(&surface);
    assert!(
        found.len() > 100,
        "{SURFACE}: only {} functions of the four prefixes found; the reading has broken",
        found.len()
    );
    let errors = refusals(&surface, ROWS);
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn every_row_carries_a_reason_1331() {
    for (file, name, reason) in ROWS {
        assert!(reason.len() >= 20, "src/{file}: `{name}` needs a reason");
    }
}

/// One surface line in an `impl Thing`.
fn line(item: &str) -> String {
    format!("a.rs\timpl Thing\t\t{item}\n")
}

#[test]
fn a_planted_misnamed_method_fails_naming_its_file_1331() {
    for item in [
        "pub fn is_open(&self) -> u8",
        "pub fn is_open(&mut self) -> bool",
        "pub fn is_open(value: u8) -> bool",
        "pub fn to_bytes(&self) -> &[u8]",
        "pub fn to_bytes(&mut self) -> Vec<u8>",
        "pub fn into_bytes(&self) -> Vec<u8>",
        "pub fn into_inner(self) -> &'static str",
        "pub fn as_bytes(&self) -> Vec<u8>",
        "pub fn as_text(self) -> String",
        "async fn is_ready(&self) -> Result<bool>",
    ] {
        let errors = refusals(&line(item), &[]);
        assert_eq!(errors.len(), 1, "{item}: {errors:?}");
        assert!(
            errors[0].starts_with("src/a.rs: `impl Thing` "),
            "{errors:?}"
        );
    }
}

#[test]
fn each_convention_passes_1331() {
    for item in [
        "pub fn is_open(&self) -> bool",
        "pub const fn is_open(self) -> bool",
        "pub fn to_bytes(&self) -> Vec<u8>",
        "pub fn to_hex(&self) -> Result<String>",
        "pub fn to_u32(self) -> u32",
        "pub fn into_bytes(self) -> Vec<u8>",
        "pub fn into_parts(mut self) -> (Vec<u8>, u32)",
        "pub fn as_bytes(&self) -> &[u8]",
        "pub fn as_mut(&mut self) -> &mut [u8]",
        "pub fn as_str<'a>(&'a self) -> &'a str",
        "pub fn as_u8(self) -> u8",
        "pub fn as_ref_name(&self) -> Option<&str>",
        "pub fn tone(&self) -> u8",
        "pub fn isolate(&self) -> u8",
    ] {
        let errors = refusals(&line(item), &[]);
        assert!(errors.is_empty(), "{item}: {errors:?}");
    }
    // A free function is not read.
    let errors = refusals("a.rs\t\t\tpub fn to_hex(data: &[u8]) -> String\n", &[]);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn an_impl_under_a_cfg_or_an_inline_mod_is_read_1331() {
    for container in [
        "#[cfg(feature = \"wallet\")] :: impl Thing",
        "mod inner :: impl Thing",
        "#[cfg(feature = \"wallet\")] :: mod inner :: trait Thing",
    ] {
        let surface = format!("a.rs\t{container}\t\tpub fn is_open(&self) -> u8\n");
        let errors = refusals(&surface, &[]);
        assert_eq!(errors.len(), 1, "{container}: {errors:?}");
    }
    // A free function inside an inline module stays unread.
    let errors = refusals(
        "a.rs\tmod inner\t\tpub fn to_hex(data: &[u8]) -> String\n",
        &[],
    );
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn a_row_that_matches_no_function_fails_1331() {
    let errors = refusals(
        &line("pub fn is_open(&self) -> bool"),
        &[("a.rs", "is_open", "a reason long enough to pass")],
    );
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("matches no function"), "{errors:?}");
}
