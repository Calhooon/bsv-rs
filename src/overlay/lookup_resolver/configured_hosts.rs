//! The constructor's reading of the configured hosts (#1066): the
//! reference's `configuredHosts` and `configuredHostMap` over
//! `canonicalOverlayEndpoint` (`ts-stack@57c5f13`
//! `packages/sdk/src/overlay-tools/LookupResolver.ts:550-618`, called by its
//! constructor at `:1352-1362`), each refusal in its words, each host held as
//! its origin.

use crate::overlay::topic_broadcaster::discovery::ship_origin;
use crate::primitives::{SeededHashMap, SeededHashSet, SeededState};
use crate::{Error, Result};

/// `MAX_QUERY_HOSTS` (`LookupResolver.ts:290`): the hosts one list may hold.
const MAX_QUERY_HOSTS: usize = 32;
/// The services one map may name (`:607`).
const MAX_SERVICES: usize = 256;
/// The UTF-16 code units a host's text may hold (`base.length`, `:555`).
const MAX_HOST_UNITS: usize = 2048;

fn refused(words: String) -> Error {
    Error::OverlayError(words)
}

/// `canonicalOverlayEndpoint(base, 'lookup', allowHTTP).origin`
/// (`:550-579`): an empty text or one past 2048 UTF-16 code units refused
/// first, then the origin rule [`ship_origin`] shares with the reference's
/// `shipEndpoint`, in the same words.
fn canonical_origin(base: &str, allow_http: bool) -> Result<String> {
    if base.is_empty() || base.encode_utf16().count() > MAX_HOST_UNITS {
        return Err(refused(
            "Overlay host must be a bounded absolute URL.".to_string(),
        ));
    }
    ship_origin(base, allow_http)
}

/// `configuredHosts(value, label, allowHTTP)` (`:581-598`): at most 32
/// hosts, each held as its origin, no two of one origin.
pub(super) fn configured_hosts(
    hosts: &[String],
    label: &str,
    allow_http: bool,
) -> Result<Vec<String>> {
    if hosts.len() > MAX_QUERY_HOSTS {
        return Err(refused(format!(
            "{label} must be an array of at most {MAX_QUERY_HOSTS} hosts."
        )));
    }
    let mut seen: SeededHashSet<String> = SeededHashSet::default();
    let mut held = Vec::with_capacity(hosts.len());
    for host in hosts {
        let origin = canonical_origin(host, allow_http)?;
        if !seen.insert(origin.clone()) {
            return Err(refused(format!("{label} contains a duplicate host.")));
        }
        held.push(origin);
    }
    Ok(held)
}

/// The reference's `/^ls_[A-Za-z0-9_-]{1,124}$/` (`:610`).
fn bounded_ls_identifier(service: &str) -> bool {
    service.strip_prefix("ls_").is_some_and(|rest| {
        (1..=124).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}

/// `configuredHostMap(value, label, allowHTTP)` (`:600-618`): at most 256
/// services, each a bounded `ls_` identifier, each list read by
/// [`configured_hosts`] under `<label> for <service>`. The services are
/// walked in byte order (a `HashMap` keeps none; the reference walks its
/// object's insertion order), so of several refused the one named is the
/// first in that order.
pub(super) fn configured_host_map(
    map: &SeededHashMap<String, Vec<String>>,
    label: &str,
    allow_http: bool,
) -> Result<SeededHashMap<String, Vec<String>>> {
    if map.len() > MAX_SERVICES {
        return Err(refused(format!("{label} contains too many services.")));
    }
    let mut services: Vec<&String> = map.keys().collect();
    services.sort();
    let mut held = SeededHashMap::with_capacity_and_hasher(map.len(), SeededState::default());
    for service in services {
        if !bounded_ls_identifier(service) {
            return Err(refused(format!(
                "{label} service names must be bounded ls_ identifiers: {service}"
            )));
        }
        let hosts = configured_hosts(&map[service], &format!("{label} for {service}"), allow_http)?;
        held.insert(service.clone(), hosts);
    }
    Ok(held)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::types::NetworkPreset;

    #[test]
    fn every_presets_trackers_pass_and_are_held_as_written() {
        for preset in [
            NetworkPreset::Mainnet,
            NetworkPreset::Testnet,
            NetworkPreset::Local,
        ] {
            let trackers: Vec<String> = preset
                .slap_trackers()
                .iter()
                .map(ToString::to_string)
                .collect();
            assert_eq!(
                configured_hosts(&trackers, "SLAP trackers", preset.allow_http()),
                Ok(trackers.clone()),
                "{preset:?}"
            );
        }
    }

    #[test]
    fn the_identifier_rule_is_the_references() {
        assert!(bounded_ls_identifier("ls_a"));
        assert!(bounded_ls_identifier(&format!("ls_{}", "A-_9".repeat(31))));
        assert!(!bounded_ls_identifier(&format!("ls_{}", "a".repeat(125))));
        assert!(!bounded_ls_identifier("ls_"));
        assert!(!bounded_ls_identifier("ls_a.b"));
        assert!(!bounded_ls_identifier("tm_a"));
        assert!(!bounded_ls_identifier("ls_\u{e9}"));
    }

    #[test]
    fn the_length_bound_counts_utf16_units() {
        let at = format!("https://{}", "a".repeat(MAX_HOST_UNITS - 8));
        assert!(canonical_origin(&at, false).is_ok());
        let past = format!("{at}a");
        assert_eq!(
            canonical_origin(&past, false),
            Err(Error::OverlayError(
                "Overlay host must be a bounded absolute URL.".into()
            ))
        );
    }

    #[test]
    fn the_length_bound_counts_utf16_units_and_not_utf8_bytes() {
        let unbounded = Err(Error::OverlayError(
            "Overlay host must be a bounded absolute URL.".into(),
        ));
        // 2048 UTF-16 units and 4077 UTF-8 bytes: inside the bound, so the
        // text reaches the origin rule (which refuses the query).
        let at = format!(
            "https://h.example/?{}",
            "\u{e9}".repeat(MAX_HOST_UNITS - 19)
        );
        assert_eq!(at.encode_utf16().count(), MAX_HOST_UNITS);
        assert!(at.len() > MAX_HOST_UNITS);
        assert!(canonical_origin(&at, false).is_err());
        assert_ne!(canonical_origin(&at, false), unbounded);
        let past = format!("{at}\u{e9}");
        assert_eq!(canonical_origin(&past, false), unbounded);
    }
}
