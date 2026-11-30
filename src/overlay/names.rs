//! The overlay name grammar, one rule for both doors that read a topic
//! manager or lookup service name (#1077; the advertisement writers check
//! none, a residue older than #1077): the reference at its head
//! (`ts-stack@57c5f13` `packages/sdk/src/overlay-tools/OverlayNames.ts:13-19`),
//! the prefix (`tm_` or `ls_`) then one or more segments of `a` to `z` and
//! `0` to `9` joined by single underscores, at most
//! [`MAX_OVERLAY_NAME_BYTES`] bytes in all, which admits the BRC-207
//! per-asset names `tm_color_<txid>_<vout>` and `ls_color_<txid>_<vout>`.
//! Read by the broadcast topics (`SHIPBroadcaster.ts:172`, through
//! `topic_broadcaster::requirements`) and by an advertisement's topic or
//! service name (`OverlayAdminTokenTemplate.ts:32-34`, through
//! `admin_token_validation`). Until #1077 both read the pin's
//! `/^(?=.{1,50}$)tm_[a-z]+(?:_[a-z]+)*$/` (`ts-stack@edf6e03`
//! `SHIPBroadcaster.ts:171`, `OverlayAdminTokenTemplate.ts:32-33`).

/// `MAX_OVERLAY_NAME_BYTES` (`OverlayNames.ts:13`). The reference's
/// lookahead `.{1,256}` counts UTF-16 units; every name the pattern
/// admits is ASCII, so the count is its bytes.
pub(crate) const MAX_OVERLAY_NAME_BYTES: usize = 256;

/// `prefix` then `[a-z0-9]+` segments joined by `_`, at most 256 bytes.
pub(crate) fn canonical_overlay_name(prefix: &str, name: &str) -> bool {
    name.len() <= MAX_OVERLAY_NAME_BYTES
        && name.strip_prefix(prefix).is_some_and(|rest| {
            rest.split('_').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            })
        })
}

/// `isOverlayTopicName` (`OverlayNames.ts:22-24`).
pub(crate) fn is_overlay_topic_name(name: &str) -> bool {
    canonical_overlay_name("tm_", name)
}

/// `isOverlayLookupServiceName` (`OverlayNames.ts:27-29`).
pub(crate) fn is_overlay_lookup_service_name(name: &str) -> bool {
    canonical_overlay_name("ls_", name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_is_the_references_head_pattern_1077() {
        for name in [
            "tm_a",
            "tm_1",
            "tm_topic1",
            "tm_ship_discovery",
            "tm_color_4a5e1e4b_0",
            &format!("tm_{}", "a".repeat(253)),
        ] {
            assert!(is_overlay_topic_name(name), "{name}");
            let service = name.replacen("tm_", "ls_", 1);
            assert!(is_overlay_lookup_service_name(&service), "{service}");
            assert!(!is_overlay_lookup_service_name(name), "{name}");
        }
        for name in [
            "",
            "tm_",
            "tm_A",
            "tm_color_4A5E_0",
            "tm__a",
            "tm_a_",
            "tm_a-1",
            "tm_a b",
            "tm_\u{e9}",
            "TM_a",
            &format!("tm_{}", "a".repeat(254)),
        ] {
            assert!(!is_overlay_topic_name(name), "{name}");
        }
    }
}
