//! The reference's public-address table, `isPublicNetworkAddress`
//! (`ts-stack@edf6e03` `packages/sdk/src/storage/PublicHTTPSFetch.ts:60-146`):
//! the one reading of whether an IP address is a public one, shared by the
//! storage provider's URL check (`crate::storage::storage_host`, #1066) and
//! the overlay doors' fetch-time address check
//! (`crate::outward_client`, bsv-rs#1244). The reference holds this table once
//! and asks it of every configured literal and every resolved address; this
//! module is that one table, so a later change to the reference's ranges has
//! one place to land (root `CLAUDE.md` rule 11).
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]
#![allow(dead_code)] // Which function is read depends on the feature set.

use crate::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

/// `isPublicNetworkAddress` on a resolved or literal address: `false` for a
/// loopback, private, link-local, unique-local, documentation or other
/// non-public address, as the reference refuses it.
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => public_v4(address),
        IpAddr::V6(address) => public_v6(address),
    }
}

/// Refuse a URL that names a non-public IP literal before the request, the
/// reference's `checkedTarget` literal check (`ts-stack@edf6e03`
/// `packages/sdk/src/storage/PublicHTTPSFetch.ts:200-203`): a hostname read as
/// an IPv4 or IPv6 literal that is not public is refused in the reference's
/// words. A named host (not a literal) is left to the resolver, because reqwest
/// calls its resolver only for a name and connects to a literal directly
/// (`crate::outward_client`'s secure client checks the resolved answer); a URL
/// that does not parse is left to reqwest, as the doors already do. One copy
/// shared by the overlay facilitators and the storage downloader (bsv-rs#1244),
/// so the literal check is one machine (root `CLAUDE.md` rule 11).
pub(crate) fn refuse_non_public_literal(url: &str) -> Result<()> {
    if let Ok(parsed) = Url::parse(url) {
        let literal = match parsed.host() {
            Some(Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
            _ => None,
        };
        if literal.is_some_and(|ip| !is_public_ip(ip)) {
            return Err(Error::OverlayError(
                "Restricted HTTPS request targets a non-public address".into(),
            ));
        }
    }
    Ok(())
}

/// `isPublicNetworkAddress` on an IPv4 address (`PublicHTTPSFetch.ts:116-129`).
pub(crate) fn public_v4(address: Ipv4Addr) -> bool {
    let [a, b, ..] = address.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 0 || b == 168))
        || (a == 198 && (b == 18 || b == 19 || b == 51))
        || (a == 203 && b == 0)
        || a >= 224)
}

/// `ipv4FromIpv6` (`:101-110`): the IPv4 address an IPv4-compatible,
/// IPv4-mapped, NAT64 or 6to4 address carries.
fn embedded_v4(parts: &[u16; 8]) -> Option<Ipv4Addr> {
    let first_five_zero = parts[..5].iter().all(|&p| p == 0);
    let compatible_or_mapped = first_five_zero && (parts[5] == 0 || parts[5] == 0xffff);
    let nat64 = parts[0] == 0x0064 && parts[1] == 0xff9b && parts[2..6].iter().all(|&p| p == 0);
    let six_to_four = parts[0] == 0x2002;
    if !compatible_or_mapped && !nat64 && !six_to_four {
        return None;
    }
    let (high, low) = if six_to_four {
        (parts[1], parts[2])
    } else {
        (parts[6], parts[7])
    };
    let ([h0, l0], [h1, l1]) = (high.to_be_bytes(), low.to_be_bytes());
    Some(Ipv4Addr::new(h0, l0, h1, l1))
}

/// `isPublicNetworkAddress` on an IPv6 address (`:131-145`).
pub(crate) fn public_v6(address: Ipv6Addr) -> bool {
    let v6 = address.segments();
    if embedded_v4(&v6).is_some_and(|v4| !public_v4(v4)) {
        return false;
    }
    let all_zero = v6.iter().all(|&p| p == 0);
    let loopback = v6[..7].iter().all(|&p| p == 0) && v6[7] == 1;
    let global_unicast = (v6[0] & 0xe000) == 0x2000;
    let iana_special_2001 = v6[0] == 0x2001 && v6[1] < 0x0200;
    let documentation = (v6[0] == 0x2001 && v6[1] == 0x0db8) || (v6[0] & 0xfff0) == 0x3ff0;
    !(all_zero
        || loopback
        || !global_unicast
        || iana_special_2001
        || documentation
        || (v6[0] & 0xfe00) == 0xfc00
        || (v6[0] & 0xffc0) == 0xfe80
        || (v6[0] & 0xffc0) == 0xfec0
        || (v6[0] & 0xff00) == 0xff00)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test code
mod tests {
    use super::*;

    #[test]
    fn the_table_refuses_the_references_non_public_addresses() {
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "100.64.0.1",
            "169.254.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "198.18.0.1",
            "203.0.0.1",
            "224.0.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "64:ff9b::a00:1",
            "2002:c0a8:101::",
            "2001:db8::1",
            "2001:1ff::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "4000::1",
        ] {
            let ip: IpAddr = private.parse().expect("an address");
            assert!(!is_public_ip(ip), "{private} must be non-public");
        }
    }

    #[test]
    fn the_table_passes_the_references_public_addresses() {
        for public in ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "2002:808:808::"] {
            let ip: IpAddr = public.parse().expect("an address");
            assert!(is_public_ip(ip), "{public} must be public");
        }
    }

    // src/public_address.rs: the shared literal check refuses a non-public IP
    // literal host and passes a public literal or a named host, the one copy
    // the overlay facilitators and the storage downloader share (bsv-rs#1244).
    #[test]
    fn the_literal_check_refuses_a_non_public_ip_literal() {
        for refused in [
            "https://10.0.0.1/",
            "http://127.0.0.1:8080/",
            "https://[::1]/",
            "https://169.254.169.254/",
        ] {
            let err = refuse_non_public_literal(refused).expect_err(refused);
            assert!(
                err.to_string().contains("non-public address"),
                "{refused}: {err}"
            );
        }
        for passed in [
            "https://8.8.8.8/",
            "https://[2606:4700::1111]/",
            "https://storage.example/",
        ] {
            assert!(refuse_non_public_literal(passed).is_ok(), "{passed}");
        }
    }
}
