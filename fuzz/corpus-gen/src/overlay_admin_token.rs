//! `fuzz_overlay_admin_token`'s seeds (#1077): SHIP and SLAP advertisements
//! written by this crate's writer under a fixed key, of a plain name, a
//! digit, a BRC-207 per-asset name, 256 and 257 bytes, an upper-case hex
//! digit and a trailing underscore, so the decoder's name check is reached
//! on both sides of each edge.
use super::Corpus;
use bsv_rs::overlay::{create_signed_overlay_admin_token, Protocol};
use bsv_rs::primitives::PrivateKey;
use std::path::Path;

const TXID: &str = "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b";

pub(crate) fn overlay_admin_token_corpus(base: &Path) {
    let mut seeds = Corpus::new(base, "fuzz_overlay_admin_token");
    let key = PrivateKey::from_bytes(&[7u8; 32]).unwrap();
    for (protocol, prefix) in [(Protocol::Ship, "tm_"), (Protocol::Slap, "ls_")] {
        let names = [
            ("plain", format!("{prefix}ship_discovery")),
            ("digit", format!("{prefix}topic1")),
            ("per-asset", format!("{prefix}color_{TXID}_0")),
            ("256-bytes", format!("{prefix}{}", "a".repeat(253))),
            ("257-bytes", format!("{prefix}{}", "a".repeat(254))),
            ("upper-hex", format!("{prefix}color_4A5E_0")),
            ("trailing-underscore", format!("{prefix}a_")),
        ];
        for (label, name) in names {
            let lock =
                create_signed_overlay_admin_token(&key, protocol, "https://ship.example", &name);
            seeds.add(&format!("{prefix}{label}"), &lock.to_binary());
        }
    }
    seeds.report("fuzz_overlay_admin_token");
}
