//! The uploader's reading of its storage provider's URL (#1066): the
//! reference's `normalizeStorageHost` (`ts-stack@57c5f13`
//! `packages/sdk/src/storage/StorageUploader.ts:136-161`, called by its
//! constructor at `:329`) and the address rule it asks of a literal host,
//! `isPublicNetworkAddress` (`storage/PublicHTTPSFetch.ts:60-146`), each
//! refusal in the reference's words.

use crate::public_address::{public_v4, public_v6};
use crate::wallet::validation::trim_js;
use crate::{Error, Result};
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

/// Refuse a storage host or send target on the secure default before the
/// request, the reference's `checkedTarget` on the storage doors' default
/// fetch (`ts-stack@edf6e03` `packages/sdk/src/storage/PublicHTTPSFetch.ts:192-203`,
/// `allowHTTP` off): a URL whose scheme is not `https`, or which carries a user
/// name, a password or a fragment, is refused (`Restricted requests require a
/// credential-free HTTPS URL`), then a non-public IP literal
/// (`crate::public_address::refuse_non_public_literal`, `Restricted HTTPS
/// request targets a non-public address`). The scheme is read through the URL
/// parser, which lower-cases it as the reference's WHATWG URL does. A named
/// host's resolved address is checked by the secure client itself (bsv-rs#1244),
/// which reqwest calls its resolver for; a URL that does not parse is left to
/// reqwest, which rejects it too. One copy shared by the storage downloader's
/// discovered hosts and the uploader's presigned send target (root `CLAUDE.md`
/// rule 11); the caller invokes it only when the `allow_http` escape is off.
#[cfg(feature = "http")]
pub(crate) fn refuse_insecure_host(host: &str) -> Result<()> {
    if let Ok(url) = Url::parse(host) {
        let has_password = url.password().is_some_and(|p| !p.is_empty());
        let has_fragment = url.fragment().is_some_and(|f| !f.is_empty());
        if url.scheme() != "https" || !url.username().is_empty() || has_password || has_fragment {
            return Err(refused(
                "Restricted requests require a credential-free HTTPS URL",
            ));
        }
    }
    crate::public_address::refuse_non_public_literal(host)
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

    // src/storage/storage_host.rs: the shared secure-default check refuses a
    // non-`https` scheme in any case, a user name, a password, a fragment and a
    // non-public IP literal, and passes a credential-free public `https` URL,
    // the one copy the storage downloader and the uploader's send path share
    // (the reference's `checkedTarget`; bsv-rs#1244).
    #[cfg(feature = "http")]
    #[test]
    fn the_shared_check_refuses_insecure_or_non_public_targets() {
        for refused_target in [
            "http://8.8.8.8/",            // a non-https scheme
            "HTTP://8.8.8.8/",            // the scheme in upper case
            "ftp://8.8.8.8/",             // any non-https scheme
            "https://user@8.8.8.8/",      // a user name
            "https://user:pass@8.8.8.8/", // a password
            "https://8.8.8.8/#frag",      // a fragment
            "https://10.0.0.1/",          // a non-public IP literal
            "https://127.0.0.1:9/",       // a loopback literal
            "https://[::1]/",             // an IPv6 loopback literal
        ] {
            assert!(
                refuse_insecure_host(refused_target).is_err(),
                "{refused_target} must be refused"
            );
        }
        for passed in [
            "https://8.8.8.8/",
            "HttpS://8.8.8.8/", // a mixed-case https scheme the parser lower-cases
            "https://[2606:4700::1111]/",
            "https://storage.example/",
            "https://storage.example/path?q=1", // a query is allowed
        ] {
            assert!(refuse_insecure_host(passed).is_ok(), "{passed}");
        }
    }
}
