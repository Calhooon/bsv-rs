//! Internal utilities shared across crate modules.
//!
//! Nothing in this module is part of the public API; it exists purely to
//! provide cfg-gated helpers (wasm32-safe time; `debug_redact`, the header and
//! URL `Debug` helpers; `json`, the one JSON reader;
//! `non_exhaustive_enum!`, an enum's `#[non_exhaustive]`
//! pinned by a doc test written from its definition, #819; `js_trim`, JavaScript's
//! `trim`, #1161) that several feature gates need without forcing them to depend
//! on each other.

#[cfg(feature = "transaction")]
pub(crate) mod debug_redact;
/// A claim of growth held by a count of work, never a clock: the one form
/// of the tests that pin a door linear in its input.
#[cfg(test)]
pub(crate) mod growth_tests;
/// An idle-gap bound for an HTTP exchange: no byte in either direction for
/// the bound ends it, however long a steady transfer takes (#1162).
#[cfg(all(feature = "http", any(feature = "auth", feature = "storage")))]
pub(crate) mod idle_gap;
/// `non_exhaustive_enum!`: an enum's `#[non_exhaustive]` pinned by a doc test
/// written from the definition itself (#819's fold); `assert_no_drop!`, a
/// pinned struct's `Drop` and its pin's path held by the compiler.
///
/// A hand-written `compile_fail` match that names every variant judges the
/// attribute only while it does name every variant: stable rustdoc checks no
/// error number, so once a variant is added and the block is not extended the
/// block fails to compile for the missing arm, with the attribute or without
/// it, and reads `ok` (`Kind` and `Reason` of the BEEF stream stood so from
/// #167 until the fold). The macro's block names the definition's variants by
/// construction, one arm each and no wildcard, so the only thing left for it
/// to fail on is the attribute; its compiling twin, the same arms and a
/// wildcard, fails where the block is broken in another way.
///
/// The file holds no inner attribute (#819's third fold): its own doc tests
/// `include!` it whole, so the macros are held by what they write and what
/// they refuse to compile, not by their text. The doc suite's lines for every
/// pinned type and for those doc tests are read by
/// `tests/arch_non_exhaustive_pins_819.rs` from the log of CI's doc step.
/// The crate's one JSON reader: a struct read from a JSON object alone,
/// by its members' names, at every depth.
#[cfg(feature = "transaction")]
pub(crate) mod json;
pub(crate) mod non_exhaustive;
pub(crate) mod time;
/// A paused Tokio clock held to the wall clock's pace, for the tests of a
/// time bound over a loopback socket (#1162).
#[cfg(test)]
pub(crate) mod wall_paced_clock_tests;

/// How long a unit test waits for an answer a fault could keep from coming (a
/// dispatch, a dropped connection, the end of a call over a loopback socket)
/// before it fails, saying what it waited for. It bounds a hang and decides no
/// verdict: each answer it guards comes within six seconds on a clean tree.
/// It stays well under the shortest test timeout of a mutation run (120 s,
/// `MINIMUM_TEST_TIMEOUT` in `.github/scripts/nightly_mutants.py`), even for a
/// test that waits on it twice, so a fault that keeps an answer away is read
/// as a failing test and not as a run that never ends. A wrong hex text was
/// one: the transport passes over a message whose identity key does not
/// parse, so a test that waited ten minutes for its dispatch outlasted the
/// run's timeout and no fault of the hex encoder could be judged.
/// `tests/arch_test_hang_guard_1689.rs` holds twice the guard under that floor.
///
/// Compiled into the test builds that use it alone: its users are the
/// WebSocket transport's tests (`websocket`), the Socket.IO transport's
/// (`socketio`) and the uploader's time-bound tests (`storage` with `http`), so
/// a test build of any other feature set has no unused constant to refuse.
#[cfg(all(
    test,
    any(
        feature = "websocket",
        feature = "socketio",
        all(feature = "storage", feature = "http")
    )
))]
pub(crate) const TEST_HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(30);

/// JavaScript's `String.prototype.trim` white space: `WhiteSpace` and
/// `LineTerminator` (ECMA-262), Unicode's `White_Space` with U+FEFF and without
/// U+0085. Rust's `char::is_whitespace` differs on those two code points alone:
/// JavaScript trims U+FEFF, which Rust does not, and keeps U+0085, which Rust
/// trims. The one definition in this crate: every reading of the reference's
/// `trim` (the wallet's originator, the overlay advertisement's measurements,
/// the broadcasters' status words, the identity token's texts, the HTTP
/// transport's status text, the payment labels and the Socket.IO packet's id
/// run) reads through it.
#[cfg(feature = "transaction")]
pub(crate) fn is_js_whitespace(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
}

/// JavaScript's `String.prototype.trim`, by [`is_js_whitespace`].
#[cfg(feature = "transaction")]
pub(crate) fn js_trim(value: &str) -> &str {
    value.trim_matches(is_js_whitespace)
}

#[cfg(all(test, feature = "transaction"))]
mod js_trim_tests {
    use super::{is_js_whitespace, js_trim};

    /// ECMA-262's `WhiteSpace` and `LineTerminator`, written out: the set the
    /// payment labels' trim listed by hand before it read `js_trim` (#1161).
    fn ecmascript_listed(c: char) -> bool {
        matches!(
            c,
            '\u{0009}'..='\u{000d}'
                | ' '
                | '\u{00a0}'
                | '\u{1680}'
                | '\u{2000}'..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
        )
    }

    #[test]
    fn the_one_definition_is_the_listed_ecmascript_set_at_every_scalar_1161() {
        for c in (0..=0x10_ffff_u32).filter_map(char::from_u32) {
            assert_eq!(
                is_js_whitespace(c),
                ecmascript_listed(c),
                "U+{:04X}",
                c as u32
            );
        }
    }

    #[test]
    fn js_trim_trims_u_feff_and_keeps_u_0085_1161() {
        assert_eq!(js_trim("\u{feff} a \u{3000}"), "a");
        assert_eq!(js_trim("\u{85}a\u{85}"), "\u{85}a\u{85}");
    }
}
