//! The unit tests of the broadcasters in a build without the `http` feature
//! (#1328): a broadcast at each of the three broadcasters is a `NO_HTTP`
//! failure naming the transaction in the one set of words, never a success.
//! Built where the library's tests are built without `http` (the 32-bit job
//! of `features.yml` builds them under `full`; `cargo test --lib
//! --no-default-features --features transaction` here). The tests stand in a
//! module of their own under `not(feature = "http")`: with `http` on, a
//! broadcaster asks its service, which the broadcasters' HTTP tests hold.
#![cfg(test)]

#[cfg(not(feature = "http"))]
mod answers {
    #![allow(deprecated)] // ARC's answer stays pinned while the type is deprecated (#350)

    use super::super::{
        ArcBroadcaster, TeranodeBroadcaster, WhatsOnChainBroadcaster, WocBroadcastNetwork,
    };
    use crate::transaction::{BroadcastStatus, Broadcaster, Transaction};

    fn broadcasters() -> crate::Result<[(&'static str, Box<dyn Broadcaster>); 4]> {
        Ok([
            ("ARC", Box::new(ArcBroadcaster::default())),
            (
                "Teranode",
                Box::new(TeranodeBroadcaster::new(
                    "https://teranode.example.com",
                    None,
                )?),
            ),
            (
                "WhatsOnChain mainnet",
                Box::new(WhatsOnChainBroadcaster::mainnet()),
            ),
            (
                "WhatsOnChain with a key",
                Box::new(WhatsOnChainBroadcaster::new(
                    WocBroadcastNetwork::Testnet,
                    Some("a-key".to_string()),
                )),
            ),
        ])
    }

    #[tokio::test]
    async fn a_broadcast_without_http_is_a_no_http_failure_in_its_words_1328() -> crate::Result<()>
    {
        let tx = Transaction::new();
        for (name, broadcaster) in broadcasters()? {
            let failure = broadcaster.broadcast(&tx).await.expect_err(name);
            assert_eq!(failure.status, BroadcastStatus::Error, "{name}");
            assert_eq!(failure.code, "NO_HTTP", "{name}");
            assert_eq!(failure.txid, Some(tx.txid()), "{name}");
            assert_eq!(
                failure.description, "HTTP feature not enabled. Add 'http' feature to Cargo.toml",
                "{name}"
            );
            assert!(failure.more.is_none(), "{name}");
        }
        Ok(())
    }
}
