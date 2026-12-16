//! Every advertised host read from an overlay admin token is reduced to a
//! canonical origin before it becomes an outward-request base (#1723).
//!
//! A host learned from an untrusted overlay advertisement (the token's
//! `domain` field) must pass through the one shared rule
//! `topic_broadcaster::discovery::ship_origin` before it is used as a request
//! base, as the reference reduces a discovered host to
//! `canonicalOverlayEndpoint(host, 'lookup', allowHTTP).origin` /
//! `shipEndpoint(host, false).origin` (`ts-stack@4d0ea63`): the path, query
//! and fragment dropped and the scheme parsed and gated, so the facilitator's
//! own scheme guard reads an already-parsed origin and a query-string variant
//! cannot evade the per-host dedup or backoff. The configured hosts take the
//! same rule at construction (`configured_hosts`), and the storage download
//! location is a complete resource URL read as-is (a different shape), so
//! neither is in this scan.
//!
//! Lexically (`arch_support`): every read of a token's `.domain` field under
//! `src/overlay/` outside the unit tests is the argument of `ship_origin`,
//! written `ship_origin(&<token>.domain, ..)`. Any other read is a finding.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

mod arch_support;

/// `file:line` of every `.domain` read under `src/overlay/`, split into those
/// that are an argument of `ship_origin` and those that are not.
fn domain_reads(source: &arch_support::Source) -> (Vec<String>, Vec<String>) {
    let tokens = source.tokens();
    let (mut via_ship_origin, mut other) = (Vec::new(), Vec::new());
    for k in 0..tokens.len() {
        if tokens[k].text != "domain" || k == 0 || tokens[k - 1].text != "." {
            continue;
        }
        let at = format!("{}:{}", source.path, tokens[k].line);
        // The canonical form: `ship_origin ( & <recv> . domain`.
        let normalized = k >= 5
            && tokens[k - 5].text == "ship_origin"
            && tokens[k - 4].text == "("
            && tokens[k - 3].text == "&";
        if normalized {
            via_ship_origin.push(at);
        } else {
            other.push(at);
        }
    }
    (via_ship_origin, other)
}

#[test]
fn every_advertised_host_is_reduced_to_an_origin_before_it_is_an_outward_base() {
    let (mut normalized, mut findings) = (Vec::new(), Vec::new());
    for source in &arch_support::sources() {
        if !source.path.starts_with("src/overlay/") || source.path.ends_with("_tests.rs") {
            continue;
        }
        let (via, other) = domain_reads(source);
        normalized.extend(via);
        findings.extend(other);
    }

    assert!(
        findings.is_empty(),
        "an advertised host's `.domain` is read without being reduced to an origin; read it \
         through `ship_origin(&<token>.domain, ..)` as the SHIP discovery and the configured \
         hosts do:\n{}",
        findings.join("\n")
    );
    // The matcher works: the SLAP discovery and the SHIP discovery each read a
    // token's `.domain` through `ship_origin`, so an empty finding list is a
    // real result, not an empty scan.
    assert!(
        normalized.len() >= 2,
        "the scan found fewer than the two known `ship_origin(&token.domain, ..)` reads \
         ({normalized:?}); the matcher is broken"
    );
}
