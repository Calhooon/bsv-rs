#![no_main]
//! The overlay admin token's readers (`decode_overlay_admin_token`,
//! `decode_and_verify_overlay_admin_token`) on arbitrary script bytes, as a
//! SHIP or SLAP discovery reads an advertisement a host answers (#1077):
//! each returns, never panics; a decoded token's name is of the overlay
//! name grammar for its protocol (`tm_` for SHIP, `ls_` for SLAP, then
//! segments of `a` to `z` and `0` to `9` joined by single underscores, at
//! most 256 bytes; checked here by a reading of its own, not the crate's);
//! a token the verifying reader takes, the plain reader takes with the same
//! fields, and under an expected protocol it is of that protocol.
use bsv_rs::overlay::{
    decode_and_verify_overlay_admin_token, decode_overlay_admin_token, OverlayAdminTokenData,
    Protocol,
};
use bsv_rs::script::LockingScript;
use libfuzzer_sys::fuzz_target;

/// The overlay name grammar, read independently of `src/overlay/names.rs`.
fn grammatical(protocol: Protocol, name: &str) -> bool {
    let prefix = match protocol {
        Protocol::Ship => "tm_",
        Protocol::Slap => "ls_",
    };
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    name.len() <= 256
        && !rest.is_empty()
        && !rest.starts_with('_')
        && !rest.ends_with('_')
        && !rest.contains("__")
        && rest
            .bytes()
            .all(|b| b == b'_' || b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn same(a: &OverlayAdminTokenData, b: &OverlayAdminTokenData) -> bool {
    a.protocol == b.protocol
        && a.identity_key.to_compressed() == b.identity_key.to_compressed()
        && a.domain == b.domain
        && a.topic_or_service == b.topic_or_service
}

fuzz_target!(|data: &[u8]| {
    let Ok(script) = LockingScript::from_binary(data) else {
        return;
    };
    let decoded = decode_overlay_admin_token(&script).ok();
    if let Some(token) = &decoded {
        assert!(
            grammatical(token.protocol, &token.topic_or_service),
            "a decoded name off the grammar: {:?}",
            token.topic_or_service
        );
    }
    for expected in [None, Some(Protocol::Ship), Some(Protocol::Slap)] {
        if let Ok(token) = decode_and_verify_overlay_admin_token(&script, expected) {
            let plain = decoded.as_ref().expect("a verified token decodes");
            assert!(same(&token, plain), "the two readers disagree");
            if let Some(protocol) = expected {
                assert_eq!(token.protocol, protocol);
            }
        }
    }
});
