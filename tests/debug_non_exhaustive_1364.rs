//! The four hand-written `Debug`s that leave a field out on purpose (a client
//! handle, a socket, a lock, a callback) say so with `..`, as
//! `finish_non_exhaustive` writes it (#1364, `clippy::missing_fields_in_debug`
//! denied in the library): `{:?}` ends with `, .. }` and `{:#?}` with a `..`
//! line. Each text is pinned whole, so a field added to or taken from what is
//! printed moves it, and so does the `..` going away.
#![cfg(feature = "transaction")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)] // test code: a failed unwrap is the test failing

/// Both `{:?}` and `{:#?}` of `value`.
fn both<T: std::fmt::Debug>(value: &T) -> [String; 2] {
    [format!("{value:?}"), format!("{value:#?}")]
}

#[test]
fn a_whatsonchain_tracker_debug_says_it_leaves_its_client_out_1364() {
    use bsv_rs::transaction::{WhatsOnChainTracker, WocNetwork};

    let tracker = WhatsOnChainTracker::new(WocNetwork::Testnet).with_timeout_ms(1_234);
    assert_eq!(
        both(&tracker),
        [
            "WhatsOnChainTracker { network: Testnet, base_url_override: None, timeout_ms: 1234, .. }"
                .to_string(),
            "WhatsOnChainTracker {\n    network: Testnet,\n    base_url_override: None,\n    timeout_ms: 1234,\n    ..\n}"
                .to_string(),
        ]
    );
}

#[cfg(feature = "auth")]
#[test]
fn a_fetch_transport_debug_says_it_leaves_its_client_and_callback_out_1364() {
    use bsv_rs::auth::transports::SimplifiedFetchTransport;

    let transport = SimplifiedFetchTransport::new("https://peer.example/");
    assert_eq!(
        both(&transport),
        [
            "SimplifiedFetchTransport { base_url: \"https://peer.example\", .. }".to_string(),
            "SimplifiedFetchTransport {\n    base_url: \"https://peer.example\",\n    ..\n}"
                .to_string(),
        ]
    );
}

#[cfg(feature = "websocket")]
#[test]
fn a_websocket_transport_debug_says_it_leaves_its_socket_out_1364() {
    use bsv_rs::auth::transports::{WebSocketTransport, WebSocketTransportOptions};

    let transport = WebSocketTransport::new(
        WebSocketTransportOptions::new("wss://peer.example/socket")
            .with_read_deadline_secs(Some(7)),
    )
    .expect("a transport")
    .with_connect_timeout_ms(2_500);
    assert_eq!(
        both(&transport),
        [
            "WebSocketTransport { base_url: \"wss://peer.example/socket\", read_deadline_secs: 7, connect_timeout_ms: 2500, .. }"
                .to_string(),
            "WebSocketTransport {\n    base_url: \"wss://peer.example/socket\",\n    read_deadline_secs: 7,\n    connect_timeout_ms: 2500,\n    ..\n}"
                .to_string(),
        ]
    );
}

#[cfg(feature = "kvstore")]
#[test]
fn a_local_kvstore_debug_says_it_leaves_its_options_and_lock_out_1364() {
    use bsv_rs::kvstore::{KVStoreConfig, LocalKVStore};
    use bsv_rs::wallet::ProtoWallet;

    let wallet = ProtoWallet::new(None);
    let config = KVStoreConfig::new().with_protocol_id("debug pins");
    let [wallet_line, wallet_pretty] = both(&wallet);
    let [config_line, config_pretty] = both(&config);
    let indented = |text: &str| text.replace('\n', "\n    ");
    let store = LocalKVStore::new(wallet, config).expect("a store");
    assert_eq!(
        both(&store),
        [
            format!("LocalKVStore {{ wallet: {wallet_line}, config: {config_line}, .. }}"),
            format!(
                "LocalKVStore {{\n    wallet: {},\n    config: {},\n    ..\n}}",
                indented(&wallet_pretty),
                indented(&config_pretty)
            ),
        ]
    );
}
