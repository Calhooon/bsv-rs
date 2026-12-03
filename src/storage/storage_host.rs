//! The uploader's reading of its storage provider's URL (#1066): the
//! reference's `normalizeStorageHost` (`ts-stack@57c5f13`
//! `packages/sdk/src/storage/StorageUploader.ts:136-161`, called by its
//! constructor at `:329`) and the address rule it asks of a literal host,
//! `isPublicNetworkAddress` (`storage/PublicHTTPSFetch.ts:60-146`), each
//! refusal in the reference's words.

use crate::wallet::validation::trim_js;
use crate::{Error, Result};
use std::net::{Ipv4Addr, Ipv6Addr};
use url::{Host, Url};

fn refused(words: &str) -> Error {
    Error::OverlayError(words.to_string())
}

/// The storage provider's origin, or the reference's refusal: a text with
/// white space around it (ECMAScript's `trim`), no absolute URL, not an
/// `https:` URL without credentials, query, fragment or a path other than
/// `/`, or a literal address that is not public.
pub(crate) fn storage_origin(text: &str) -> Result<String> {
    if trim_js(text) != text {
        return Err(refused("Storage provider must be an exact HTTPS origin."));
    }
    let url = Url::parse(text)
        .map_err(|_| refused("Storage provider must be an absolute HTTPS origin."))?;
    // JavaScript's `search`, `hash` and `password` are `''` for an empty
    // query, fragment or password; only a non-empty one is refused.
    let empty = |part: Option<&str>| part.is_none_or(str::is_empty);
    if url.scheme() != "https"
        || !url.username().is_empty()
        || !empty(url.password())
        || !empty(url.query())
        || !empty(url.fragment())
        || !(url.path().is_empty() || url.path() == "/")
    {
        return Err(refused(
            "Storage provider must be a credential-free HTTPS origin.",
        ));
    }
    // The reference's `literal` (`:156`): a WHATWG hostname of digits and
    // dots alone is read as an IPv4 address and one holding `:` as an IPv6
    // address. A hostname of digits and dots that no IPv4 reading takes
    // (`.`, `..`, `1.2.3.4..`) is a domain here and a literal there, which
    // `isPublicNetworkAddress` reads as neither form and so as not public.
    let public = match url.host() {
        Some(Host::Ipv4(address)) => public_v4(address),
        Some(Host::Ipv6(address)) => public_v6(address),
        Some(Host::Domain(name)) => !name.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
        None => true,
    };
    if !public {
        return Err(refused(
            "Storage provider must not target a private or special address.",
        ));
    }
    Ok(url.origin().ascii_serialization())
}

/// `isPublicNetworkAddress` on an IPv4 address (`PublicHTTPSFetch.ts:116-129`).
fn public_v4(address: Ipv4Addr) -> bool {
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
    let start = if six_to_four { 1 } else { 6 };
    let [h0, l0] = parts[start].to_be_bytes();
    let [h1, l1] = parts[start + 1].to_be_bytes();
    Some(Ipv4Addr::new(h0, l0, h1, l1))
}

/// `isPublicNetworkAddress` on an IPv6 address (`:131-145`).
fn public_v6(address: Ipv6Addr) -> bool {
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
mod tests {
    use super::*;

    #[test]
    fn the_address_rule_is_the_references() {
        for private in [
            "https://127.0.0.1",
            "https://10.1.2.3",
            "https://100.64.0.1",
            "https://169.254.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://198.18.0.1",
            "https://203.0.0.1",
            "https://224.0.0.1",
            "https://[::1]",
            "https://[::]",
            "https://[::ffff:127.0.0.1]",
            "https://[64:ff9b::a00:1]",
            "https://[2002:c0a8:101::]",
            "https://[2001:db8::1]",
            "https://[2001:1ff::1]",
            "https://[fc00::1]",
            "https://[fe80::1]",
            "https://[ff02::1]",
            "https://[4000::1]",
            "https://0x7f.1",
            // a hostname of digits and dots alone that no IPv4 reading takes
            "https://.",
            "https://..",
            "https://1.2.3.4..",
        ] {
            assert_eq!(
                storage_origin(private),
                Err(refused(
                    "Storage provider must not target a private or special address."
                )),
                "{private}"
            );
        }
        for public in [
            "https://8.8.8.8",
            "https://[2606:4700::1111]",
            "https://[2002:808:808::]",
            "https://storage.example.com",
        ] {
            assert!(storage_origin(public).is_ok(), "{public}");
        }
    }
}
